//! Reading S3 with an AWS signature, against a mock of our own on loopback.
//! The mock is not the AWS Emulator and not AWS. These clients have no test
//! seam: an emulator client really connects to the loopback address.

use super::net::{Client, Endpoint, Get, NetError};
use super::run::Phase;
use super::run_tests::{mock, pki, say, world, write, Act, Fixed, Never, Seenq, World, S3_CAT};
use super::{sigv4, xml};
use crate::plugin::protect::sha256_hex;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroizing;

const KEYS: &str = "[default]
aws_access_key_id = EMULATORSYNTHETIC0001
aws_secret_access_key = SYNTHETIC/canary+secret0123456789";

const RECIPE: &str = "version: 1
plugins:
  - { id: aws_s3_read, version: 0.1.0 }
resources:
  - id: logs
    type: aws_s3_read.bucket
    with: { bucket: example-logs, versioning: enabled }
";

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// The signature
// ---------------------------------------------------------------------------

/// RFC 4231, test cases 1, 2 and 6.
#[test]
fn hmac_gives_the_published_values() {
    for (key, message, want) in [
        (
            vec![0x0b; 20],
            "Hi There",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            b"Jefe".to_vec(),
            "what do ya want for nothing?",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
        (
            vec![0xaa; 131],
            "Test Using Larger Than Block-Size Key - Hash Key First",
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
        ),
    ] {
        let got = sigv4::hmac(&key, message.as_bytes());
        assert_eq!(hex(got.as_slice()), want);
    }
}

#[test]
fn a_time_is_written_as_utc() {
    for (secs, want) in [
        (0, "19700101T000000Z"),
        (951_782_399, "20000228T235959Z"),
        (951_782_400, "20000229T000000Z"),
        (1_369_353_600, "20130524T000000Z"),
        (1_709_251_199, "20240229T235959Z"),
        (1_709_251_200, "20240301T000000Z"),
        (4_102_444_799, "20991231T235959Z"),
    ] {
        assert_eq!(sigv4::timestamp(secs), want);
    }
}

/// The three GET examples that AWS publishes ("Examples: Signature
/// Calculations" of the S3 documentation), with the example key printed there.
#[test]
fn signatures_are_those_of_the_published_examples() {
    let keys = sigv4::Keys {
        id: "AKIDEXAMPLE".into(),
        secret: Zeroizing::new(["wJalrXUtnFEMI/K7MDENG", "/bPxRfiCYEXAMPLEKEY"].concat()),
    };
    let range = [("Range".to_string(), "bytes=0-9".to_string())];
    let sign = |path: &str, headers: &[(String, String)], region: &str| {
        let [_, _, (_, auth)] = sigv4::sign(
            &keys,
            &sigv4::Request {
                method: "GET",
                body: b"",
                region,
                service: "s3",
                host: "examplebucket.s3.amazonaws.com",
                path,
                headers,
                secs: 1_369_353_600,
            },
        );
        auth
    };
    for (path, headers, names, want) in [
        (
            "/test.txt",
            &range[..],
            "host;range;x-amz-content-sha256;x-amz-date",
            "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
        ),
        (
            "/?lifecycle=",
            &[],
            "host;x-amz-content-sha256;x-amz-date",
            "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543",
        ),
        (
            "/?prefix=J&max-keys=2",
            &[],
            "host;x-amz-content-sha256;x-amz-date",
            "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
        ),
    ] {
        assert_eq!(
            sign(path, headers, "us-east-1"),
            format!("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders={names}, Signature={want}")
        );
    }
    assert_ne!(sign("/", &[], "us-east-1"), sign("/", &[], "us-west-2"));
}

// ---------------------------------------------------------------------------
// The XML reader
// ---------------------------------------------------------------------------

#[test]
fn simple_xml_is_read_and_a_missing_last_element_is_told_apart() {
    let at = |doc: &str, path: &str| {
        xml::parse(doc.as_bytes()).and_then(|e| e.text_at(path).map(|t| t.map(str::to_string)))
    };
    let some = |s: &str| Ok(Some(s.to_string()));
    let head = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
    assert_eq!(
        at(
            &format!("{head}<A xmlns=\"http://x/\"><B>v</B>\n <C/></A>\n"),
            "A/B"
        ),
        some("v")
    );
    assert_eq!(
        at("<A><B>&lt;&amp;&gt;&quot;&apos;</B></A>", "A/B"),
        some("<&>\"'")
    );
    assert_eq!(at("<A><B></B></A>", "A/B"), some(""));
    assert_eq!(at("<A/>", "A/B"), Ok(None));
    for (doc, path) in [
        ("<A/>", "B"),
        ("<A/>", "A/B/C"),
        ("<A><B>1</B><B>1</B></A>", "A/B"),
        ("<A><B><C/></B></A>", "A/B"),
    ] {
        assert!(at(doc, path).is_err(), "{doc} {path}");
    }
}

#[test]
fn xml_that_is_not_simple_is_refused() {
    let deep = |n: usize| "<a>".repeat(n) + &"</a>".repeat(n);
    assert!(xml::parse(deep(16).as_bytes()).is_ok());
    let wide = |n: usize| format!("<a>{}</a>", "<b/>".repeat(n));
    assert!(xml::parse(wide(2047).as_bytes()).is_ok());
    for doc in [
        String::new(),
        "text".into(),
        "<A>".into(),
        "<A><B>v</B>".into(),
        "<A></B>".into(),
        "<A/><B/>".into(),
        "<A/>x".into(),
        "<A>x<B/></A>".into(),
        "<!DOCTYPE A><A/>".into(),
        "<!DOCTYPE A [<!ENTITY x \"y\">]><A>&x;</A>".into(),
        "<A>&x;</A>".into(),
        "<A>&#65;</A>".into(),
        "<A>&amp</A>".into(),
        "<A><!-- c --></A>".into(),
        "<A><![CDATA[x]]></A>".into(),
        "<A><?p x?></A>".into(),
        "<?xml version=\"1.1\"?><A/>".into(),
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?><A/>".into(),
        "<x:A/>".into(),
        "<A b=\"c\"/>".into(),
        "<A xmlns=\"a\" xmlns=\"b\"/>".into(),
        "<A xmlns=\"<\"/>".into(),
        "< A/>".into(),
        "<A>\u{0}</A>".into(),
        deep(17),
        wide(2048),
        format!("<A>{}</A>", "x".repeat(64 * 1024)),
    ] {
        assert!(xml::parse(doc.as_bytes()).is_err(), "{:.60}", doc);
    }
    assert!(xml::parse(b"<A>\xff</A>").is_err());
}

// ---------------------------------------------------------------------------
// Where it can connect
// ---------------------------------------------------------------------------

#[test]
fn an_endpoint_is_a_literal_loopback_address() {
    for ok in [
        "http://127.0.0.1:9297",
        "https://127.0.0.1:9297",
        "https://127.1.2.3:1",
    ] {
        assert_eq!(Endpoint::parse(ok).unwrap().to_string(), ok);
    }
    for bad in NOT_LOOPBACK {
        assert!(Endpoint::parse(bad).is_err(), "{bad}");
    }
}

const NOT_LOOPBACK: &[&str] = &[
    "",
    "127.0.0.1:9297",
    "http://127.0.0.1",
    "http://127.0.0.1:0",
    "http://127.0.0.1:9297/",
    "http://127.0.0.1:9297/x",
    "http://127.0.0.1:9297@example.com",
    "http://u@127.0.0.1:9297",
    "ftp://127.0.0.1:9297",
    "http://localhost:9297",
    "http://[::1]:9297",
    "http://[::ffff:127.0.0.1]:9297",
    "http://0.0.0.0:9297",
    "http://10.0.0.1:9297",
    "http://192.0.2.1:9297",
    "http://169.254.169.254:80",
    "http://0177.0.0.1:80",
    "http://2130706433:80",
    "https://s3.us-west-2.amazonaws.com",
    "https://s3.us-west-2.amazonaws.com:443",
    "https://127.0.0.1.amazonaws.com:443",
];

/// Neither client does the work of the other, so a bearer token cannot go to
/// a loopback address and an AWS signature cannot leave the machine.
#[test]
fn a_client_has_one_kind_of_credential_and_place() {
    let s = plain(|_, _| say(200, "<A/>"));
    let at = Endpoint::parse(&format!("http://{}", s.addr)).unwrap();
    let get = |host: &str| Get {
        host: host.into(),
        path: "/".into(),
        headers: vec![],
        service: Some("s3".into()),
        timeout: Duration::from_secs(3),
    };
    let keys = sigv4::Keys {
        id: "EMULATORSYNTHETIC0001".into(),
        secret: Zeroizing::new("SYNTHETIC".into()),
    };
    let token = Zeroizing::new("SYNTHETIC-token".to_string());
    let host = "s3.us-west-2.amazonaws.com";
    let refused = |r: Result<_, NetError>| matches!(r, Err(NetError::Refused(_)));
    assert!(refused(Client::new(None).get_signed(
        &get(host),
        &keys,
        "us-west-2",
        0
    )));
    let local = Client::emulator(None, at);
    assert!(refused(local.get(&get(host), &token)));
    assert!(refused(local.get(&get("127.0.0.1"), &token)));
    // A path cannot change the address.
    for path in ["@example.com/", ":1/", ".example.com/", "1/"] {
        let g = Get {
            path: path.into(),
            ..get(host)
        };
        assert!(
            refused(local.get_signed(&g, &keys, "us-west-2", 0)),
            "{path}"
        );
    }
    assert_eq!(s.seen.lock().unwrap().len(), 0);
    assert!(local.get_signed(&get(host), &keys, "us-west-2", 0).is_ok());
}

// ---------------------------------------------------------------------------
// Whole runs
// ---------------------------------------------------------------------------

struct Plain {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seenq>>>,
}

/// An HTTP server on loopback without TLS; one request per connection.
fn plain(handler: impl Fn(&Seenq, usize) -> Act + Send + 'static) -> Plain {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && matches!(s.read(&mut b), Ok(1)) {
                head.push(b[0]);
            }
            let head = String::from_utf8(head).unwrap();
            let mut w = head.split(' ');
            let q = Seenq {
                method: w.next().unwrap_or_default().into(),
                target: w.next().unwrap_or_default().into(),
                head: head.clone(),
            };
            let n = {
                let mut l = log.lock().unwrap();
                l.push(q.clone());
                l.len()
            };
            if let Act::Say(status, headers, body) = handler(&q, n) {
                let more: String = headers
                    .iter()
                    .map(|(k, v)| format!("{k}: {v}\r\n"))
                    .collect();
                let _ = write!(
                    s,
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\n{more}\r\n",
                    body.len()
                );
                let _ = s.write_all(&body);
            }
        }
    });
    Plain { addr, seen }
}

const STS: &str = "/?Action=GetCallerIdentity&Version=2011-06-15";

fn account(n: &str) -> Act {
    say(200, format!("<GetCallerIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><GetCallerIdentityResult><Account>{n}</Account></GetCallerIdentityResult></GetCallerIdentityResponse>"))
}

/// Confirms the account; `rest` answers for the bucket.
fn aws(rest: impl Fn(usize) -> Act + Send + 'static) -> Plain {
    plain(move |q, n| {
        if q.target == STS {
            account("000000000000")
        } else {
            rest(n)
        }
    })
}

fn versioning(inner: &str) -> Act {
    say(200, format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">{inner}</VersioningConfiguration>"))
}

fn error(status: u16, code: &str) -> Act {
    say(
        status,
        format!("<Error><Code>{code}</Code><Message>text of the service</Message></Error>"),
    )
}

fn profile(endpoint: &str) -> String {
    format!(
        "[api.example-zone]\nplugin = \"aws_s3_read\"\nattest_reads = \"{}\"\nhosts = [\"s3.us-west-2.amazonaws.com\"]\nbind = {{ account = \"000000000000\", region = \"us-west-2\" }}\nauth = {{ kind = \"aws-sigv4\", read = \"secrets/cf.age\" }}\nemulator = \"{endpoint}\"\n",
        sha256_hex(S3_CAT.as_bytes())
    )
}

fn check(w: &World, phase: Phase, s: &Plain) -> (u8, String, usize) {
    w.profile(&profile(&format!("http://{}", s.addr)));
    let before = s.seen.lock().unwrap().len();
    let (r, _) = w.go(phase, RECIPE, &mut Fixed(KEYS), None);
    let sent = s.seen.lock().unwrap().len() - before;
    match r {
        Ok(d) => {
            let t = format!("{}{}{}{:?}", d.text(0), d.text(1), d.json(), d);
            for hidden in ["SYNTHETIC", "canary", "text of the service"] {
                assert!(!t.contains(hidden), "{t}");
            }
            (d.exit_code(), t, sent)
        }
        Err(e) => {
            assert!(!e.message.contains("SYNTHETIC"), "{}", e.message);
            (e.kind.exit_code() as u8, e.message, sent)
        }
    }
}

#[test]
fn a_bucket_is_same_different_absent_or_not_determined() {
    let w = world();
    /// Name, answer, exit codes of plan and audit, text of plan.
    type Row = (&'static str, fn() -> Act, (u8, u8), &'static str);
    let rows: &[Row] = &[
        (
            "same",
            || versioning("<Status>Enabled</Status>"),
            (0, 0),
            "no_difference logs",
        ),
        (
            "more",
            || versioning("<MfaDelete>Disabled</MfaDelete><Status>Enabled</Status>"),
            (0, 0),
            "no_difference logs",
        ),
        (
            "different",
            || versioning("<Status>Suspended</Status>"),
            (0, 7),
            "versioning: observed=suspended desired=enabled",
        ),
        (
            "never set",
            || versioning(""),
            (0, 7),
            "versioning: observed=absent desired=enabled",
        ),
        (
            "absent",
            || error(404, "NoSuchBucket"),
            (0, 7),
            "exists: observed=absent desired=present",
        ),
        // Everything else is "not determined".
        (
            "refused",
            || error(403, "AccessDenied"),
            (4, 6),
            "403, code AccessDenied",
        ),
        (
            "signature",
            || error(403, "SignatureDoesNotMatch"),
            (4, 6),
            "403",
        ),
        (
            "region",
            || error(400, "AuthorizationHeaderMalformed"),
            (4, 6),
            "400",
        ),
        (
            "redirect",
            || {
                Act::Say(
                    301,
                    vec![("location", "http://192.0.2.1/".into())],
                    b"<Error><Code>PermanentRedirect</Code></Error>".to_vec(),
                )
            },
            (4, 6),
            "never followed",
        ),
        (
            "404 of another kind",
            || error(404, "NoSuchKey"),
            (4, 6),
            "404",
        ),
        ("404 without a body", || say(404, ""), (4, 6), "404"),
        (
            "404 that is not XML",
            || say(404, "NoSuchBucket"),
            (4, 6),
            "404",
        ),
        (
            "absent with another status",
            || error(400, "NoSuchBucket"),
            (4, 6),
            "400",
        ),
        (
            "200 with an error",
            || error(200, "NoSuchBucket"),
            (4, 6),
            "does not say success",
        ),
        (
            "another root",
            || say(200, "<Other/>"),
            (4, 6),
            "does not say success",
        ),
        ("empty", || say(200, ""), (4, 6), "not the simple XML"),
        (
            "cut off",
            || say(200, "<VersioningConfiguration><Status>Enabled</Status>"),
            (4, 6),
            "not the simple XML",
        ),
        (
            "twice",
            || versioning("<Status>Enabled</Status><Status>Enabled</Status>"),
            (4, 6),
            "twice",
        ),
        (
            "unknown value",
            || versioning("<Status>On</Status>"),
            (4, 6),
            "does not know",
        ),
        (
            "no value",
            || versioning("<Status/>"),
            (4, 6),
            "does not know",
        ),
        (
            "entity",
            || {
                say(200, "<!DOCTYPE V [<!ENTITY e \"Enabled\">]><VersioningConfiguration><Status>&e;</Status></VersioningConfiguration>")
            },
            (4, 6),
            "not the simple XML",
        ),
        (
            "repeats the secret",
            || versioning("<Status>Enabled</Status><X>SYNTHETIC/canary+secret0123456789</X>"),
            (4, 6),
            "repeats the credential",
        ),
        ("closed", || Act::Close, (4, 6), "not determined"),
        (
            "too many",
            || error(503, "SlowDown"),
            (4, 6),
            "3 of 3 attempts",
        ),
    ];
    for (name, answer, codes, want) in rows {
        let s = aws(move |_| answer());
        for (phase, code) in [(Phase::Plan, codes.0), (Phase::Audit, codes.1)] {
            let (got, t, sent) = check(&w, phase, &s);
            assert_eq!(got, code, "{name}: {t}");
            assert!(phase == Phase::Audit || t.contains(want), "{name}: {t}");
            // The account, then one request for both attributes.
            let requests = if *name == "too many" { 4 } else { 2 };
            assert_eq!(sent, requests, "{name}");
            assert!(t.contains("this is not AWS"), "{t}");
            if codes.1 == 6 {
                assert!(
                    !t.contains("observed=absent") && !t.contains("PASS"),
                    "{name}: {t}"
                );
            }
        }
    }
}

#[test]
fn a_request_is_a_signed_get_and_names_the_account() {
    let w = world();
    let s = aws(|_| versioning("<Status>Enabled</Status>"));
    assert_eq!(check(&w, Phase::Plan, &s).0, 0);
    let seen = s.seen.lock().unwrap().clone();
    let targets: Vec<&str> = seen.iter().map(|q| q.target.as_str()).collect();
    assert_eq!(targets, [STS, "/example-logs?versioning="]);
    for (q, service) in seen.iter().zip(["sts", "s3"]) {
        assert_eq!(q.method, "GET");
        let h = q.head.to_ascii_lowercase();
        assert_eq!(h.matches("\r\nhost: ").count(), 1, "{h}");
        assert!(h.contains(&format!("host: {service}.us-west-2.amazonaws.com\r\n")));
        assert_eq!(h.matches("\r\nauthorization: aws4-hmac-sha256 ").count(), 1);
        assert!(h.contains(&format!("/us-west-2/{service}/aws4_request")));
        assert!(!q.head.contains("canary") && !h.contains("content-length"));
    }
    assert!(seen[1]
        .head
        .contains("x-amz-expected-bucket-owner: 000000000000\r\n"));
    assert!(seen[1].head.contains(
        "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-expected-bucket-owner,"
    ));
}

#[test]
fn without_the_account_of_the_emulator_no_bucket_is_read() {
    let w = world();
    type Row = (fn() -> Act, &'static str);
    let rows: &[Row] = &[
        (|| account("123456789012"), "not the one of the profile"),
        (|| error(403, "InvalidClientTokenId"), "403"),
        (
            || say(200, "<GetCallerIdentityResponse/>"),
            "does not have the elements",
        ),
        (
            || say(200, r#"{"Account":"000000000000"}"#),
            "not the simple XML",
        ),
    ];
    for (answer, want) in rows {
        let s = plain(move |_, _| answer());
        let (code, t, sent) = check(&w, Phase::Audit, &s);
        assert_eq!((code, sent), (3, 1), "{t}");
        assert!(
            t.contains(want) && t.contains("No resource was read"),
            "{t}"
        );
    }
}

/// The endpoint with TLS: the certificate must be one of `ca_file`.
#[test]
fn an_endpoint_with_tls_must_prove_itself() {
    let w = world();
    let ca = w.config.join("ca.pem");
    write(&ca, &pki().pem("ca"));
    for (cert, with_ca, want) in [
        ("local", true, None),
        ("local", false, Some("not from a trusted CA")),
        ("good", true, Some("for another name")),
    ] {
        let m = mock(
            cert,
            Box::new(|q, _| {
                if q.target == STS {
                    account("000000000000")
                } else {
                    versioning("<Status>Enabled</Status>")
                }
            }),
        );
        let mut p = profile(&format!("https://{}", m.addr));
        if with_ca {
            p.push_str(&format!("ca_file = {:?}\n", ca.display().to_string()));
        }
        w.profile(&p);
        let (r, _) = w.go(Phase::Audit, RECIPE, &mut Fixed(KEYS), None);
        match want {
            None => assert_eq!((r.unwrap().exit_code(), m.count()), (0, 2)),
            Some(t) => {
                let e = r.unwrap_err();
                assert!(e.message.contains(t), "{}", e.message);
                assert_eq!(m.count(), 0, "a request was sent");
            }
        }
    }
}

#[test]
fn a_profile_that_could_mean_aws_is_refused_before_the_credential() {
    let w = world();
    let good = profile("http://127.0.0.1:9");
    let line = "emulator = \"http://127.0.0.1:9\"\n";
    for (from, to, want) in [
        (line, "", "never contacts AWS"),
        (
            "000000000000",
            "123456789012",
            "bind.account must be 000000000000",
        ),
        ("\"aws-sigv4\"", "\"bearer\"", "emulator is only for"),
        (
            "[\"s3.us-west-2.amazonaws.com\"]",
            "[\"s3.eu-central-1.amazonaws.com\"]",
            "hosts must be exactly",
        ),
        ("us-west-2\" }", "us-west-2/x\" }", "bind.region is not"),
    ] {
        assert!(good.contains(from), "{from}");
        w.profile(&good.replacen(from, to, 1));
        w.refuse(RECIPE, want);
    }
    for e in NOT_LOOPBACK {
        w.profile(&profile(e));
        w.refuse(RECIPE, "never contacts AWS itself");
    }
    // Without the emulator and with the other scheme it does not fit the plugin.
    w.profile(&good.replace(line, "").replace("aws-sigv4", "bearer"));
    w.refuse(RECIPE, "does not fit the plugin");
    w.profile(&good);
    let (r, _) = w.go(Phase::Validate, RECIPE, &mut Never, None);
    assert_eq!(r.unwrap().json()["api"]["emulator"], "http://127.0.0.1:9");
}

#[test]
fn a_key_that_is_not_of_an_emulator_is_never_used() {
    let w = world();
    let s = aws(|_| versioning("<Status>Enabled</Status>"));
    w.profile(&profile(&format!("http://{}", s.addr)));
    for bad in [
        "aws_access_key_id = AKIDSYNTHETIC00000001\naws_secret_access_key = SYNTHETIC-canary-0123456789",
        "aws_access_key_id = EMULATORSYNTHETIC0001",
        "aws_access_key_id = EMULATORSYNTHETIC0001\naws_secret_access_key = short",
        "aws_access_key_id = EMULATORSYNTHETIC0001\naws_secret_access_key = SYNTHETIC-canary-0123456789\naws_session_token = SYNTHETIC-canary",
        "aws_access_key_id = EMULATORSYNTHETIC0001\naws_access_key_id = EMULATORSYNTHETIC0002\naws_secret_access_key = SYNTHETIC-canary-0123456789",
        "SYNTHETIC-canary-0123456789",
    ] {
        let e = w
            .go(Phase::Audit, RECIPE, &mut Fixed(bad), None)
            .0
            .unwrap_err();
        assert!(e.message.contains("is not a key of an AWS Emulator"), "{}", e.message);
        assert!(!e.message.contains("SYNTHETIC"), "{}", e.message);
        assert_eq!(e.kind.exit_code(), 2);
    }
    assert_eq!(s.seen.lock().unwrap().len(), 0);
}
