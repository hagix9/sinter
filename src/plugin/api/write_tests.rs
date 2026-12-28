//! `apply --api` against a mock of S3 of our own on loopback. The mock is not
//! the AWS Emulator and not AWS: it keeps buckets and does what a test says.

use super::net::{Client, Endpoint};
use super::run_tests::{world, Fixed, Never, World, S3W_CAT, S3W_PLG, S3_CAT};
use super::sigv4;
use super::write::{apply_with, Done, Plan};
use crate::error::Result;
use crate::plugin::api::run::Phase;
use crate::plugin::protect::sha256_hex;
use crate::risk::approval::Store;
use crate::secret_source::SecretSource;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroizing;

const KEYS: &str = "[default]
aws_access_key_id = EMULATORSYNTHETIC0001
aws_secret_access_key = SYNTHETIC/canary+secret0123456789";

/// What the mock keeps of a bucket.
#[derive(Default, Clone, Debug, PartialEq)]
struct Bucket {
    versioning: Option<&'static str>,
    versions: bool,
    objects: bool,
    uploads: bool,
}

/// What a write does instead of its work.
#[derive(Clone, Copy)]
enum Fault {
    /// Do it and close the connection without an answer.
    DoneAndSilent,
    /// Close without doing it.
    Silent,
    /// Do it and answer this.
    DoneAnd(u16, &'static str),
    /// Do nothing and answer this.
    Say(u16, &'static str),
}

type Buckets = BTreeMap<String, Bucket>;
/// Runs before the answer to request number n (from 1) of all requests.
type Hook = Box<dyn Fn(usize, &str, &mut Buckets) + Send>;

struct S3 {
    addr: SocketAddr,
    buckets: Arc<Mutex<Buckets>>,
    /// method, target, head, body
    seen: Arc<Mutex<Vec<[String; 4]>>>,
    faults: Arc<Mutex<Vec<Fault>>>,
    hook: Arc<Mutex<Option<Hook>>>,
}

fn s3() -> S3 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let s = S3 {
        addr: l.local_addr().unwrap(),
        buckets: Arc::default(),
        seen: Arc::default(),
        faults: Arc::default(),
        hook: Arc::default(),
    };
    let (buckets, seen, faults, hook) = (
        Arc::clone(&s.buckets),
        Arc::clone(&s.seen),
        Arc::clone(&s.faults),
        Arc::clone(&s.hook),
    );
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { continue };
            c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let (mut head, mut b) = (Vec::new(), [0u8; 1]);
            while !head.ends_with(b"\r\n\r\n") && matches!(c.read(&mut b), Ok(1)) {
                head.push(b[0]);
            }
            let head = String::from_utf8(head).unwrap();
            let length = head
                .to_ascii_lowercase()
                .split_once("content-length: ")
                .map_or(0, |(_, r)| r.split_once("\r\n").unwrap().0.parse().unwrap());
            let mut body = vec![0u8; length];
            c.read_exact(&mut body).unwrap();
            let body = String::from_utf8(body).unwrap();
            let mut w = head.split(' ');
            let (method, target) = (
                w.next().unwrap_or_default().to_string(),
                w.next().unwrap_or_default().to_string(),
            );
            let n = {
                let mut l = seen.lock().unwrap();
                l.push([method.clone(), target.clone(), head.clone(), body.clone()]);
                l.len()
            };
            let mut m = buckets.lock().unwrap();
            if let Some(h) = &*hook.lock().unwrap() {
                h(n, &target, &mut m);
            }
            let mut fault = None;
            if method != "GET" {
                let mut f = faults.lock().unwrap();
                fault = (!f.is_empty()).then(|| f.remove(0));
            }
            let answer = match fault {
                None => Some(work(&mut m, &method, &target, &body)),
                Some(Fault::Silent) => None,
                Some(Fault::Say(s, code)) => Some((s, error(code))),
                Some(Fault::DoneAndSilent) => {
                    work(&mut m, &method, &target, &body);
                    None
                }
                Some(Fault::DoneAnd(s, code)) => {
                    work(&mut m, &method, &target, &body);
                    Some((s, error(code)))
                }
            };
            if let Some((status, body)) = answer {
                let _ = write!(
                    c,
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\n\r\n{body}",
                    body.len()
                );
            }
        }
    });
    s
}

fn error(code: &str) -> String {
    format!("<Error><Code>{code}</Code><Message>text of the service</Message></Error>")
}

fn work(m: &mut Buckets, method: &str, target: &str, body: &str) -> (u16, String) {
    if target.starts_with("/?Action=GetCallerIdentity") {
        return (200, "<GetCallerIdentityResponse><GetCallerIdentityResult><Account>000000000000</Account></GetCallerIdentityResult></GetCallerIdentityResponse>".into());
    }
    let (name, query) = target[1..].split_once('?').unwrap_or((&target[1..], ""));
    let missing = (404, error("NoSuchBucket"));
    match (method, query) {
        ("PUT", "") => {
            assert!(body.contains("<LocationConstraint>us-west-2</LocationConstraint>"));
            if m.contains_key(name) {
                return (409, error("BucketAlreadyOwnedByYou"));
            }
            m.insert(name.into(), Bucket::default());
            (200, String::new())
        }
        ("PUT", "versioning=") => {
            let Some(b) = m.get_mut(name) else {
                return missing;
            };
            b.versioning = Some(if body.contains("<Status>Enabled</Status>") {
                "Enabled"
            } else {
                assert!(body.contains("<Status>Suspended</Status>"));
                "Suspended"
            });
            (200, String::new())
        }
        ("DELETE", "") => match m.get(name) {
            None => missing,
            Some(b) if b.versions || b.objects => (409, error("BucketNotEmpty")),
            Some(_) => {
                m.remove(name);
                (204, String::new())
            }
        },
        ("GET", q) => {
            let Some(b) = m.get(name) else {
                return missing;
            };
            let list = |root: &str, some: bool, inside: &str| {
                let inner = if some { inside } else { "" };
                (200, format!("<{root}><Name>{name}</Name>{inner}</{root}>"))
            };
            match q {
                "versioning=" => (
                    200,
                    format!(
                        "<VersioningConfiguration>{}</VersioningConfiguration>",
                        b.versioning
                            .map_or(String::new(), |v| format!("<Status>{v}</Status>"))
                    ),
                ),
                "max-keys=1&versions=" => list(
                    "ListVersionsResult",
                    b.versions,
                    "<DeleteMarker><Key>k</Key></DeleteMarker>",
                ),
                "list-type=2&max-keys=1" => list(
                    "ListBucketResult",
                    b.objects,
                    "<Contents><Key>k</Key></Contents>",
                ),
                "max-uploads=1&uploads=" => list(
                    "ListMultipartUploadsResult",
                    b.uploads,
                    "<Upload><Key>k</Key></Upload>",
                ),
                _ => panic!("asked {target}"),
            }
        }
        _ => panic!("{method} {target}"),
    }
}

impl S3 {
    fn has(&self, name: &str) -> Option<Bucket> {
        self.buckets.lock().unwrap().get(name).cloned()
    }
    fn put(&self, name: &str, b: Bucket) {
        self.buckets.lock().unwrap().insert(name.into(), b);
    }
    fn fault(&self, f: Fault) {
        self.faults.lock().unwrap().push(f);
    }
    fn hook(&self, h: impl Fn(usize, &str, &mut Buckets) + Send + 'static) {
        *self.hook.lock().unwrap() = Some(Box::new(h));
    }
    /// The writes since the last call.
    fn writes(&self) -> Vec<String> {
        let mut s = self.seen.lock().unwrap();
        s.drain(..)
            .filter(|q| q[0] != "GET")
            .map(|q| format!("{} {}", q[0], q[1]))
            .collect()
    }
}

struct Ready {
    w: World,
    s: S3,
    store: Store,
    _dir: tempfile::TempDir,
}

fn text(endpoint: &str) -> String {
    let sha = sha256_hex(S3W_CAT.as_bytes());
    format!(
        "[api.example-zone]\nplugin = \"aws_s3\"\nattest_reads = \"{sha}\"\nattest_writes = \"{sha}\"\nallow_delete = true\nhosts = [\"s3.us-west-2.amazonaws.com\"]\nbind = {{ account = \"000000000000\", region = \"us-west-2\" }}\nauth = {{ kind = \"aws-sigv4\", read = \"secrets/cf.age\" }}\nemulator = \"{endpoint}\"\n"
    )
}

fn ready() -> Ready {
    let (w, s) = (world(), s3());
    w.profile(&text(&format!("http://{}", s.addr)));
    let dir = tempfile::tempdir().unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    Ready {
        w,
        s,
        store: Store::at(&dir.path().join("sinter")),
        _dir: dir,
    }
}

fn recipe(resources: &[(&str, &str)]) -> String {
    let mut t =
        "version: 1\nplugins:\n  - { id: aws_s3, version: 0.1.0 }\nresources:\n".to_string();
    for (n, (kind, with)) in resources.iter().enumerate() {
        t.push_str(&format!(
            "  - id: r{n}\n    type: aws_s3.{kind}\n    with: {{ {with} }}\n"
        ));
    }
    t
}

fn made(name: &str, versioning: &str) -> String {
    recipe(&[(
        "bucket",
        &format!("bucket: {name}, versioning: {versioning}"),
    )])
}

fn gone(name: &str) -> String {
    recipe(&[("bucket_absent", &format!("bucket: {name}"))])
}

impl Ready {
    fn ask(
        &self,
        recipe: &str,
        secrets: &mut dyn SecretSource,
        ask: &mut dyn FnMut(&Plan) -> Result<Option<serde_json::Value>>,
    ) -> Result<Done> {
        let recipe = self.w.recipe(recipe);
        apply_with(
            &self.w.args(Phase::Plan, &recipe),
            secrets,
            &self.store,
            ask,
            &self.w.below(),
            &|ca, at| Client::emulator(ca, at.expect("an emulator")),
            &|_| (),
        )
    }
    /// Apply with a yes. Exit code and everything that is shown.
    fn apply(&self, recipe: &str) -> (u8, String) {
        let mut shown = String::new();
        let r = self.ask(recipe, &mut Fixed(KEYS), &mut |p| {
            shown.push_str(&p.text);
            Ok(Some("test".into()))
        });
        let (code, t) = match r {
            Ok(d) => (d.exit, format!("{}{}", d.text, d.doc)),
            Err(e) => (e.kind.exit_code() as u8, e.message),
        };
        let ledger = format!("{:?}", self.store.ledger_lines().unwrap());
        for hidden in ["canary", "Signature=", "text of the service", "EMULATORSYN"] {
            assert!(!format!("{shown}{t}{ledger}").contains(hidden), "{t}");
        }
        (code, format!("{shown}{t}"))
    }
    /// `event outcome` of each record of this run.
    fn records(&self) -> Vec<String> {
        self.store
            .ledger_lines()
            .unwrap()
            .iter()
            .map(|l| {
                let t = format!(
                    "{} {}",
                    l["event"].as_str().unwrap(),
                    l["outcome"].as_str().unwrap_or_default()
                );
                t.trim().to_string()
            })
            .collect()
    }
}

#[test]
fn a_bucket_is_made_changed_and_deleted_and_a_second_apply_writes_nothing() {
    let r = ready();
    let (code, t) = r.apply(&made("example-logs", "enabled"));
    assert_eq!(code, 0, "{t}");
    assert!(t.contains("summary: 2 applied"), "{t}");
    assert!(
        t.contains("sends: PUT /example-logs (s3_create_bucket"),
        "{t}"
    );
    assert_eq!(
        r.s.writes(),
        ["PUT /example-logs", "PUT /example-logs?versioning="]
    );
    assert_eq!(r.s.has("example-logs").unwrap().versioning, Some("Enabled"));
    assert_eq!(
        r.records(),
        [
            "api_apply_start",
            "api_write_sending",
            "api_write_result applied",
            "api_write_sending",
            "api_write_result applied",
            "api_apply_end"
        ]
    );

    let (code, t) = r.apply(&made("example-logs", "enabled"));
    assert_eq!(code, 0, "{t}");
    assert!(
        t.contains("nothing to change") && t.contains("no_difference"),
        "{t}"
    );
    assert!(!t.contains("approval digest"), "it asked: {t}");
    assert!(r.s.writes().is_empty());
    assert_eq!(r.records().len(), 6, "nothing to record");

    let (code, t) = r.apply(&made("example-logs", "suspended"));
    assert_eq!(code, 0, "{t}");
    assert_eq!(r.s.writes(), ["PUT /example-logs?versioning="]);

    let (code, t) = r.apply(&gone("example-logs"));
    assert_eq!(code, 0, "{t}");
    assert!(t.contains("delete r0"), "{t}");
    assert_eq!(r.s.writes(), ["DELETE /example-logs"]);
    assert_eq!(r.s.has("example-logs"), None);
    let (code, _) = r.apply(&gone("example-logs"));
    assert_eq!((code, r.s.writes().len()), (0, 0));
}

#[test]
fn a_write_is_signed_with_its_body_and_names_the_account() {
    let r = ready();
    assert_eq!(r.apply(&made("example-logs", "enabled")).0, 0);
    let seen = r.s.seen.lock().unwrap().clone();
    let writes: Vec<_> = seen.iter().filter(|q| q[0] != "GET").collect();
    assert_eq!(writes.len(), 2);
    for [_, _, head, body] in writes {
        let h = head.to_ascii_lowercase();
        assert_eq!(h.matches("\r\nhost: ").count(), 1, "{h}");
        assert!(h.contains("host: s3.us-west-2.amazonaws.com\r\n"), "{h}");
        assert!(h.contains(&format!(
            "x-amz-content-sha256: {}\r\n",
            sha256_hex(body.as_bytes())
        )));
        assert!(h.contains(&format!("content-length: {}\r\n", body.len())));
        assert!(
            !h.contains("expect:") && !h.contains("transfer-encoding"),
            "{h}"
        );
        assert_eq!(h.matches("\r\nauthorization: aws4-hmac-sha256 ").count(), 1);
    }
    let h = &seen.iter().rfind(|q| q[0] == "PUT").unwrap()[2];
    assert!(h.contains("x-amz-expected-bucket-owner: 000000000000\r\n"));
    // Printed by `openssl md5 -binary | base64` for this body.
    assert!(h.contains(&format!("content-md5: {}\r\n", MD5)), "{h}");
}

const MD5: &str = "QQFYoy/mRYV9PGZUfFi0Bw==";

/// The PUT example that AWS publishes ("Examples: Signature Calculations" of
/// the S3 documentation), with the example key printed there.
#[test]
fn a_signature_with_a_body_is_that_of_the_published_example() {
    let keys = sigv4::Keys {
        id: "AKIDEXAMPLE".into(),
        secret: Zeroizing::new(["wJalrXUtnFEMI/K7MDENG", "/bPxRfiCYEXAMPLEKEY"].concat()),
    };
    let headers = [
        (
            "Date".to_string(),
            "Fri, 24 May 2013 00:00:00 GMT".to_string(),
        ),
        (
            "x-amz-storage-class".to_string(),
            "REDUCED_REDUNDANCY".to_string(),
        ),
    ];
    let [_, _, (_, auth)] = sigv4::sign(
        &keys,
        &sigv4::Request {
            method: "PUT",
            body: b"Welcome to Amazon S3.",
            region: "us-east-1",
            service: "s3",
            host: "examplebucket.s3.amazonaws.com",
            path: "/test%24file.text",
            headers: &headers,
            secs: 1_369_353_600,
        },
    );
    assert!(
        auth.ends_with(
            "Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
        ),
        "{auth}"
    );
}

#[test]
fn a_bucket_with_anything_in_it_is_never_deleted() {
    let full = |v, o, u| Bucket {
        versioning: Some("Enabled"),
        versions: v,
        objects: o,
        uploads: u,
    };
    for b in [
        full(true, false, false),
        full(false, true, false),
        full(false, false, true),
    ] {
        let r = ready();
        r.s.put("example-logs", b.clone());
        let (code, t) = r.apply(&gone("example-logs"));
        assert_eq!(code, 4, "{t}");
        assert!(t.contains("is not empty"), "{t}");
        assert!(r.s.writes().is_empty());
        assert_eq!(r.s.has("example-logs"), Some(b));
    }
    // It gets an object between the plan and the request.
    let r = ready();
    r.s.put("example-logs", Bucket::default());
    r.s.hook(|n, _, m| {
        // identity, state, three lists: the plan. Then the state again.
        if n == 6 {
            m.get_mut("example-logs").unwrap().objects = true;
        }
    });
    let (code, t) = r.apply(&gone("example-logs"));
    assert_eq!(code, 5, "{t}");
    assert!(t.contains("not sent: the bucket is not empty"), "{t}");
    assert!(r.s.writes().is_empty());
    // And directly before the request, where only S3 itself can tell.
    let r = ready();
    r.s.put("example-logs", Bucket::default());
    r.s.hook(|n, _, m| {
        if n == 10 {
            m.get_mut("example-logs").unwrap().objects = true;
        }
    });
    let (code, t) = r.apply(&gone("example-logs"));
    assert_eq!(code, 5, "{t}");
    assert!(t.contains("409, code BucketNotEmpty"), "{t}");
    assert_eq!(r.s.writes(), ["DELETE /example-logs"]);
    assert!(r.s.has("example-logs").is_some());
}

#[test]
fn a_write_whose_answer_is_lost_is_never_repeated() {
    // Fault, exit code, what is said, whether the bucket is there.
    for (fault, code, want, there) in [
        (Fault::DoneAndSilent, 6, "the state is as declared", true),
        (
            Fault::Silent,
            6,
            "the state is absent, not as declared",
            false,
        ),
        (Fault::DoneAnd(500, "InternalError"), 6, "500", true),
        (Fault::Say(503, "SlowDown"), 6, "503", false),
        (Fault::Say(429, "SlowDown"), 6, "429", false),
        (
            Fault::Say(400, "SomethingNew"),
            6,
            "400, code SomethingNew",
            false,
        ),
        (Fault::Say(301, "PermanentRedirect"), 6, "301", false),
        // The declared success is an empty body.
        (
            Fault::DoneAnd(200, "InternalError"),
            6,
            "does not say success",
            true,
        ),
        (
            Fault::Say(403, "AccessDenied"),
            5,
            "403, code AccessDenied",
            false,
        ),
        (
            Fault::Say(400, "TooManyBuckets"),
            5,
            "TooManyBuckets",
            false,
        ),
    ] {
        let r = ready();
        r.s.fault(fault);
        let (got, t) = r.apply(&made("example-logs", "enabled"));
        assert_eq!(got, code, "{want}: {t}");
        assert!(t.contains(want), "{want}: {t}");
        assert!(t.contains("not_attempted"), "the second write: {t}");
        assert_eq!(r.s.writes(), ["PUT /example-logs"], "{want}");
        assert_eq!(r.s.has("example-logs").is_some(), there, "{want}");
        let last = if code == 6 { "unknown" } else { "failed" };
        assert_eq!(
            r.records(),
            [
                "api_apply_start".to_string(),
                "api_write_sending".into(),
                format!("api_write_result {last}"),
                "api_apply_end".into()
            ]
        );
        // The next run reads and goes on from what is there.
        let (got, t) = r.apply(&made("example-logs", "enabled"));
        assert_eq!(got, 0, "{t}");
        assert_eq!(r.s.writes().len(), if there { 1 } else { 2 });
    }
}

#[test]
fn a_success_that_changes_nothing_is_a_failure() {
    let r = ready();
    r.s.put("example-logs", Bucket::default());
    r.s.hook(|n, _, m| {
        if n == 5 {
            // The read after the write.
            m.get_mut("example-logs").unwrap().versioning = None;
        }
    });
    let (code, t) = r.apply(&made("example-logs", "enabled"));
    assert_eq!(code, 5, "{t}");
    assert!(t.contains("said success, but the state is absent"), "{t}");
}

#[test]
fn a_state_that_changed_after_the_plan_stops_the_run() {
    // Somebody else makes the bucket as declared: nothing is left to do.
    let r = ready();
    let whole = Bucket {
        versioning: Some("Enabled"),
        ..Bucket::default()
    };
    let w = whole.clone();
    r.s.hook(move |n, _, m| {
        if n == 3 {
            m.insert("example-logs".into(), w.clone());
        }
    });
    let (code, t) = r.apply(&made("example-logs", "enabled"));
    assert_eq!(code, 0, "{t}");
    assert!(t.contains("2 already as declared"), "{t}");
    assert!(r.s.writes().is_empty());
    // Another value than in the plan: stop.
    let r = ready();
    r.s.put("example-logs", Bucket::default());
    r.s.hook(|n, _, m| {
        if n == 3 {
            m.get_mut("example-logs").unwrap().versioning = Some("Suspended");
        }
    });
    let (code, t) = r.apply(&made("example-logs", "enabled"));
    assert_eq!(code, 5, "{t}");
    assert!(
        t.contains("it is suspended now and was absent in the plan"),
        "{t}"
    );
    assert!(r.s.writes().is_empty());
}

#[test]
fn nothing_is_written_without_a_clear_plan_and_a_yes() {
    let r = ready();
    // One bucket of two cannot be read.
    let two = recipe(&[
        ("bucket", "bucket: example-one, versioning: enabled"),
        ("bucket", "bucket: example-two, versioning: enabled"),
    ]);
    r.s.hook(|_, target, m| {
        if target.starts_with("/example-two") {
            // The mock answers 200 with a value nobody knows.
            m.insert(
                "example-two".into(),
                Bucket {
                    versioning: Some("Other"),
                    ..Bucket::default()
                },
            );
        }
    });
    let (code, t) = r.apply(&two);
    assert_eq!(code, 4, "{t}");
    assert!(
        t.contains("nothing was written") && t.contains("resource r1"),
        "{t}"
    );
    assert!(r.s.writes().is_empty() && r.records().is_empty());

    let r = ready();
    let e = r
        .ask(
            &made("example-logs", "enabled"),
            &mut Fixed(KEYS),
            &mut |p| {
                assert_eq!(p.digest.len(), 64);
                assert!(!p.deletes);
                Ok(None)
            },
        )
        .unwrap_err();
    assert!(e.message.contains("not approved"), "{}", e.message);
    assert_eq!(e.kind.exit_code(), 4);
    assert!(r.s.writes().is_empty() && r.records().is_empty());
}

#[test]
fn the_digest_is_of_what_is_sent_and_of_what_was_seen() {
    let r = ready();
    let digest = |recipe: &str| {
        let mut d = String::new();
        let mut deletes = false;
        let _ = r.ask(recipe, &mut Fixed(KEYS), &mut |p| {
            d = p.digest.clone();
            deletes = p.deletes;
            Ok(None)
        });
        assert_eq!(d.len(), 64);
        (d, deletes)
    };
    let a = digest(&made("example-logs", "enabled"));
    assert_eq!(a, digest(&made("example-logs", "enabled")));
    assert_ne!(a.0, digest(&made("example-logs", "suspended")).0);
    assert_ne!(a.0, digest(&made("example-log2", "enabled")).0);
    r.s.put("example-logs", Bucket::default());
    let b = digest(&made("example-logs", "enabled"));
    assert_ne!(a.0, b.0);
    assert!(!b.1 && digest(&gone("example-logs")).1);
}

/// Everything that is refused before the credential is opened.
#[test]
fn a_run_that_may_not_write_is_refused_before_the_credential() {
    let r = ready();
    let good = text(&format!("http://{}", r.s.addr));
    let sha = sha256_hex(S3W_CAT.as_bytes());
    let made_one = made("example-logs", "enabled");
    let never = |recipe: &str, want: &str| {
        let e = r
            .ask(recipe, &mut Never, &mut |_| panic!("it asked"))
            .unwrap_err();
        assert!(e.message.contains(want), "{}\n  want {want}", e.message);
        assert_eq!(e.kind.exit_code(), 2, "{}", e.message);
    };
    for (from, to, recipe, want) in [
        (
            format!("attest_writes = \"{sha}\"\n"),
            String::new(),
            &made_one,
            "attest_writes does not admit",
        ),
        (
            format!("attest_writes = \"{sha}\"\n"),
            format!("attest_writes = \"{}\"\n", sha256_hex(b"x")),
            &made_one,
            "attest_writes does not admit",
        ),
        (
            "allow_delete = true\n".into(),
            String::new(),
            &gone("example-logs"),
            "needs allow_delete = true",
        ),
        (
            "allow_delete = true\n".into(),
            "allow_delete = false\n".into(),
            &gone("example-logs"),
            "needs allow_delete = true",
        ),
        // Nothing that is not an emulator on this machine.
        (
            format!("http://{}", r.s.addr),
            "https://s3.us-west-2.amazonaws.com".into(),
            &made_one,
            "never contacts AWS itself",
        ),
        (
            format!("emulator = \"http://{}\"\n", r.s.addr),
            String::new(),
            &made_one,
            "never contacts AWS",
        ),
        (
            "000000000000".into(),
            "123456789012".into(),
            &made_one,
            "bind.account must be",
        ),
    ] {
        assert!(good.contains(&from), "{from}");
        r.w.profile(&good.replacen(&from, &to, 1));
        never(recipe, want);
    }
    r.w.profile(&good);
    let same = "bucket: example-logs, versioning: enabled";
    never(
        &recipe(&[("bucket", same), ("bucket", same)]),
        "two resources are for",
    );
    never(
        &recipe(&[("bucket", same), ("bucket_absent", "bucket: example-logs")]),
        "two resources are for",
    );
    // The package that only reads.
    r.w.profile(
        &good
            .replace("\"aws_s3\"", "\"aws_s3_read\"")
            .replace(&sha, &sha256_hex(S3_CAT.as_bytes())),
    );
    let read = made_one.replace("aws_s3", "aws_s3_read");
    let (code, t) = {
        let mut asked = false;
        let e = r.ask(&read, &mut Fixed(KEYS), &mut |_| {
            asked = true;
            Ok(None)
        });
        let e = e.unwrap_err();
        assert!(!asked);
        (e.kind.exit_code(), e.message)
    };
    assert_ne!(code, 0, "{t}");
    assert!(r.s.writes().is_empty(), "{t}");
    assert!(r.records().is_empty());
}

#[test]
fn names_that_are_not_of_a_bucket_are_not_sent() {
    let r = ready();
    for bad in [
        "Example",
        "ab",
        "-example",
        "example-",
        "ex..ample",
        "ex_ample",
    ] {
        let (code, t) = r.apply(&made(bad, "enabled"));
        assert!(code == 4 || code == 2, "{bad}: {code} {t}");
        assert!(r.s.writes().is_empty(), "{bad}");
    }
}

#[test]
fn only_one_apply_runs_at_a_time() {
    let r = ready();
    let held = r.store.try_lock("api-apply.lock").unwrap().unwrap();
    let e = r
        .ask(&made("example-logs", "enabled"), &mut Never, &mut |_| {
            Ok(None)
        })
        .unwrap_err();
    assert!(
        e.message.contains("another sinter apply --api"),
        "{}",
        e.message
    );
    assert_eq!(e.kind.exit_code(), 3);
    drop(held);
    assert_eq!(r.apply(&made("example-logs", "enabled")).0, 0);
}

/// A write that cannot be recorded is not sent.
#[test]
fn without_a_record_nothing_is_sent() {
    let r = ready();
    let root = r.store.root().to_path_buf();
    let mut asked = false;
    let e = r
        .ask(
            &made("example-logs", "enabled"),
            &mut Fixed(KEYS),
            &mut |_| {
                asked = true;
                std::fs::create_dir(root.join("approval-ledger.jsonl")).unwrap();
                Ok(Some("test".into()))
            },
        )
        .unwrap_err();
    assert!(asked && r.s.writes().is_empty(), "{}", e.message);
}

/// A catalog with another write is refused, whatever the recipe says.
#[test]
fn the_list_of_writes_is_closed() {
    use super::format::ApiCatalogFile;
    let c: ApiCatalogFile = toml::from_str(S3W_CAT).unwrap();
    let writes = |c: &ApiCatalogFile| -> Vec<bool> {
        c.op.iter()
            .filter(|o| o.class == "mutate")
            .map(super::write::sends)
            .collect()
    };
    assert_eq!(writes(&c), [true; 4]);
    for (from, to) in [
        ("method = \"DELETE\"\npath = [\"{bucket}\"]", "method = \"DELETE\"\npath = [\"{bucket}\", \"x\"]"),
        ("method = \"DELETE\"\npath = [\"{bucket}\"]", "method = \"DELETE\"\npath = [\"fixed\"]"),
        ("method = \"DELETE\"\npath = [\"{bucket}\"]", "method = \"DELETE\"\npath = [\"{bind.region}\"]"),
        ("method = \"DELETE\"\npath = [\"{bucket}\"]", "method = \"DELETE\"\npath = [\"{bucket}\"]\nquery = { lifecycle = \"\" }"),
        ("method = \"DELETE\"\npath = [\"{bucket}\"]\nheaders = { \"x-amz-expected-bucket-owner\" = \"{bind.account}\" }", "method = \"DELETE\"\npath = [\"{bucket}\"]"),
        ("method = \"DELETE\"", "method = \"POST\""),
    ] {
        assert_eq!(S3W_CAT.matches(from).count(), 1, "{from}");
        let c: ApiCatalogFile = toml::from_str(&S3W_CAT.replace(from, to)).unwrap();
        assert_eq!(writes(&c), [true, true, true, false], "{to}");
    }
    let c: ApiCatalogFile = toml::from_str(
        &S3W_CAT.replace("query = { versioning = \"\" }", "query = { policy = \"\" }"),
    )
    .unwrap();
    assert_eq!(writes(&c), [true, false, false, true]);
    assert!(S3W_PLG.contains("want = \"absent\""));
}

/// The writer names one way to connect: the agent for a loopback address.
#[test]
fn the_writer_can_only_be_made_from_a_loopback_address() {
    let src = include_str!("write.rs");
    assert_eq!(src.matches("net::local_agent(ca, at)").count(), 1);
    for f in [
        "Agent::",
        "PublicOnly",
        "std::net",
        "TcpStream",
        "https://",
        "danger",
        "process::Command",
    ] {
        assert!(!src.contains(f), "write.rs names {f}");
    }
    assert!(Endpoint::parse("https://192.0.2.1:9297").is_err());
}
