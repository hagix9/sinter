//! Stage 2a against a mock of our own on loopback, with a CA made by this
//! test run (`openssl`). The mock is not Cloudflare and not an emulator of
//! it: it answers what a test tells it to.

use super::answer::{judge, render, Scope, Seen, Values};
use super::net::{public, Client, Endpoint, Get, NetError, TestNet, MAX_BODY_BYTES};
use super::run::{run_with, Args, Done, Phase};
use super::store_tests::{req, run as install, Env, Files};
use super::{ApiFiles, ApiPlugin};
use crate::error::Result;
use crate::plugin::protect::{sha256_hex, Ancestors};
use crate::plugin::tp_testkit::root;
use crate::plugin::PluginContext;
use crate::secret_source::{SecretRef, SecretSource};
use crate::secrets::Secret;
use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const SET_CAT: &str = include_str!("testdata/cloudflare_api-0.2.0.catalog.toml");
const SET_PLG: &str = include_str!("testdata/cloudflare_api-0.2.0.plugin.toml");
const DNS_CAT: &str = include_str!("testdata/cloudflare_dns_read-0.1.0.catalog.toml");
const DNS_PLG: &str = include_str!("testdata/cloudflare_dns_read-0.1.0.plugin.toml");
pub(super) const S3_CAT: &str = include_str!("testdata/aws_s3_read-0.1.0.catalog.toml");
const S3_PLG: &str = include_str!("testdata/aws_s3_read-0.1.0.plugin.toml");
pub(super) const S3W_CAT: &str = include_str!("testdata/aws_s3-0.1.0.catalog.toml");
pub(super) const S3W_PLG: &str = include_str!("testdata/aws_s3-0.1.0.plugin.toml");
const VECTORS: &str = include_str!("testdata/cloudflare_api-0.2.0.vectors.json");
const DNS_VECTORS: &str = include_str!("testdata/cloudflare_dns_read-0.1.0.vectors.json");
const HOST: &str = "api.cloudflare.com";
const ZONE: &str = "00000000000000000000000000000a01";
/// A canary: synthetic, and it must be in no output.
const TOKEN: &str = "SYNTHETIC-canary/token+0123456789";

// ---------------------------------------------------------------------------
// Certificates and the mock
// ---------------------------------------------------------------------------

pub(super) struct Pki {
    dir: tempfile::TempDir,
}

const OPENSSL_CONFIG: &str = "\
[req]
distinguished_name = dn
prompt = no
[dn]
CN = Sinter test
[ca]
default_ca = c
[c]
database = index.txt
serial = serial
new_certs_dir = .
default_md = sha256
policy = p
unique_subject = no
[p]
commonName = supplied
[v3_ca]
basicConstraints = critical,CA:true
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[good]
basicConstraints = CA:false
subjectAltName = DNS:api.cloudflare.com
extendedKeyUsage = serverAuth
[local]
basicConstraints = CA:false
subjectAltName = IP:127.0.0.1
extendedKeyUsage = serverAuth
[other]
basicConstraints = CA:false
subjectAltName = DNS:api.example.com
extendedKeyUsage = serverAuth
";

pub(super) fn pki() -> &'static Pki {
    static P: OnceLock<Pki> = OnceLock::new();
    P.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        std::fs::write(d.join("c.cnf"), OPENSSL_CONFIG).unwrap();
        std::fs::write(d.join("index.txt"), "").unwrap();
        std::fs::write(d.join("serial"), "1000\n").unwrap();
        let ossl = |args: &str| {
            let o = std::process::Command::new("openssl")
                .args(args.split(' '))
                .current_dir(d)
                .stdin(std::process::Stdio::null())
                .output()
                .expect("these tests need the openssl program");
            assert!(
                o.status.success(),
                "openssl {}: {}",
                args,
                String::from_utf8_lossy(&o.stderr)
            );
        };
        for k in ["ca", "ca2", "srv"] {
            ossl(&format!(
                "ecparam -name prime256v1 -genkey -noout -out {k}.ec"
            ));
            ossl(&format!("pkcs8 -topk8 -nocrypt -in {k}.ec -out {k}.key"));
        }
        for k in ["ca", "ca2"] {
            ossl(&format!(
                "req -x509 -new -key {k}.key -config c.cnf -extensions v3_ca -subj /CN=test-{k} -days 30 -out {k}.pem"
            ));
        }
        ossl("req -new -key srv.key -config c.cnf -subj /CN=server -out srv.csr");
        ossl("req -x509 -new -key srv.key -config c.cnf -extensions good -subj /CN=self -days 30 -out self.pem");
        for (out, ca, ext, from, to) in [
            ("good", "ca", "good", "20250101000000Z", "20450101000000Z"),
            ("local", "ca", "local", "20250101000000Z", "20450101000000Z"),
            ("name", "ca", "other", "20250101000000Z", "20450101000000Z"),
            ("old", "ca", "good", "20200101000000Z", "20200201000000Z"),
            ("ca2srv", "ca2", "good", "20250101000000Z", "20450101000000Z"),
        ] {
            ossl(&format!(
                "ca -batch -notext -config c.cnf -cert {ca}.pem -keyfile {ca}.key -in srv.csr -extfile c.cnf -extensions {ext} -startdate {from} -enddate {to} -out {out}.pem"
            ));
        }
        Pki { dir }
    })
}

impl Pki {
    pub(super) fn pem(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.dir.path().join(format!("{name}.pem"))).unwrap()
    }
    fn ders(&self, name: &str) -> Vec<Vec<u8>> {
        super::net::ca_certificates(&self.pem(name)).unwrap()
    }
}

/// What the mock received.
#[derive(Debug, Clone)]
pub(super) struct Seenq {
    pub(super) method: String,
    pub(super) target: String,
    pub(super) head: String,
}

pub(super) enum Act {
    Say(u16, Vec<(&'static str, String)>, Vec<u8>),
    /// These bytes, then close.
    Raw(Vec<u8>),
    Close,
    Hang,
}

pub(super) type Handler = Box<dyn Fn(&Seenq, usize) -> Act + Send + Sync>;

pub(super) struct Mock {
    pub(super) addr: SocketAddr,
    pub(super) seen: Arc<Mutex<Vec<Seenq>>>,
}

/// A TLS server on loopback; one request per connection. The thread ends
/// with the test process.
pub(super) fn mock(cert: &str, handler: Handler) -> Mock {
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    let p = pki();
    let chain = vec![CertificateDer::from_pem_slice(&p.pem(cert)).unwrap()];
    let key = PrivateKeyDer::from_pem_file(p.dir.path().join("srv.key")).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap(),
    );
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(sock) = s else { continue };
            sock.set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let conn = rustls::ServerConnection::new(Arc::clone(&config)).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, sock);
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                match tls.read(&mut b) {
                    Ok(1) => head.push(b[0]),
                    _ => break,
                }
            }
            if !head.ends_with(b"\r\n\r\n") {
                continue; // the client refused the certificate
            }
            let head = String::from_utf8(head).unwrap();
            let mut w = head.split(' ');
            let q = Seenq {
                method: w.next().unwrap().into(),
                target: w.next().unwrap().into(),
                head: head.clone(),
            };
            let n = {
                let mut l = log.lock().unwrap();
                l.push(q.clone());
                l.len()
            };
            let out = match handler(&q, n) {
                Act::Say(status, headers, body) => {
                    let mut t = format!(
                        "HTTP/1.1 {} X\r\ncontent-length: {}\r\n",
                        status,
                        body.len()
                    );
                    for (k, v) in headers {
                        t.push_str(&format!("{k}: {v}\r\n"));
                    }
                    let mut o = (t + "\r\n").into_bytes();
                    o.extend(body);
                    o
                }
                Act::Raw(b) => b,
                Act::Close => Vec::new(),
                Act::Hang => {
                    std::thread::sleep(Duration::from_secs(4));
                    Vec::new()
                }
            };
            let _ = tls.write_all(&out);
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    });
    Mock { addr, seen }
}

impl Mock {
    fn net(&self) -> TestNet {
        TestNet {
            dns: vec!["104.16.0.1".parse().unwrap()],
            server: self.addr,
        }
    }
    pub(super) fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
    /// Only GET was sent, always with the token in its one header.
    fn assert_reads_only(&self) {
        for q in self.seen.lock().unwrap().iter() {
            assert_eq!(q.method, "GET", "{:?}", q.target);
            assert!(!q.target.contains("SYNTHETIC"));
            let h = q.head.to_ascii_lowercase();
            assert_eq!(h.matches("authorization: bearer ").count(), 1);
            assert!(h.contains(&format!("host: {}\r\n", HOST)));
            assert!(!h.contains("content-length") && !h.contains("transfer-encoding"));
        }
    }
}

fn get(path: &str, secs: u64) -> Get {
    Get {
        host: HOST.into(),
        path: path.into(),
        headers: vec![("accept".into(), "application/json".into())],
        service: None,
        timeout: Duration::from_secs(secs),
    }
}

fn token() -> Zeroizing<String> {
    Zeroizing::new(TOKEN.into())
}

pub(super) fn say(status: u16, body: impl Into<String>) -> Act {
    Act::Say(status, vec![], body.into().into_bytes())
}

// ---------------------------------------------------------------------------
// TLS and the address policy
// ---------------------------------------------------------------------------

#[test]
fn tls_accepts_only_a_valid_certificate_of_the_given_ca() {
    let ca = pki().ders("ca");
    for (cert, roots, want) in [
        ("good", Some("ca"), None),
        ("old", Some("ca"), Some("has expired")),
        ("name", Some("ca"), Some("for another name")),
        ("ca2srv", Some("ca"), Some("not from a trusted CA")),
        ("ca2srv", Some("ca2"), None),
        ("self", Some("ca"), Some("TLS:")),
        // Without ca_file the built-in roots count, and with it they do not
        // count beside it (the row "ca2srv" with "ca").
        ("good", None, Some("not from a trusted CA")),
    ] {
        let m = mock(cert, Box::new(|_, _| say(200, "{}")));
        let roots = roots.map(|r| pki().ders(r));
        let c = Client::for_test(roots.as_deref(), m.net());
        match (c.get(&get("/x", 5), &token()), want) {
            (Ok(r), None) => assert_eq!((r.status, m.count()), (200, 1)),
            (Err(NetError::Tls(t)), Some(w)) => {
                assert!(t.contains(w), "{cert}: {t}");
                assert_eq!(m.count(), 0, "{cert}: a request was sent");
            }
            (r, w) => panic!("{cert}: {:?}, wanted {w:?}", r.map(|r| r.status)),
        }
    }
    assert_eq!(ca.len(), 1);
}

/// A server that answers with TLS 1.1.
#[test]
fn an_old_tls_version_is_refused() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = l.local_addr().unwrap();
    let t = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut b = [0u8; 4096];
        let _ = s.read(&mut b);
        let mut hello = vec![0x03, 0x02];
        hello.extend([7u8; 32]);
        hello.extend([0, 0x00, 0x2f, 0]);
        let mut msg = vec![0x16, 0x03, 0x02, 0, hello.len() as u8 + 4];
        msg.extend([0x02, 0, 0, hello.len() as u8]);
        msg.extend(hello);
        s.write_all(&msg).unwrap();
        let mut rest = Vec::new();
        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
        let _ = s.read_to_end(&mut rest);
        rest
    });
    let net = TestNet {
        dns: vec!["104.16.0.1".parse().unwrap()],
        server,
    };
    let c = Client::for_test(Some(&pki().ders("ca")), net);
    let e = c.get(&get("/x", 5), &token()).err().unwrap();
    assert!(matches!(e, NetError::Tls(_)), "{e:?}");
    // An alert at most, never the request.
    assert!(t.join().unwrap().len() < 16);
}

#[test]
fn only_public_addresses_are_admitted() {
    for ok in [
        "104.16.0.1",
        "1.1.1.1",
        "172.15.0.1",
        "172.32.0.1",
        "2606:4700::1",
        "2a00::1",
    ] {
        assert!(public(ok.parse().unwrap()), "{ok}");
    }
    for no in [
        "127.0.0.1",
        "0.0.0.0",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "100.127.0.1",
        "192.0.0.1",
        "192.0.2.1",
        "198.18.0.1",
        "198.19.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "192.88.99.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:104.16.0.1",
        "::127.0.0.1",
        "fc00::1",
        "fd00::1",
        "fe80::1",
        "fec0::1",
        "ff02::1",
        "2001:db8::1",
        "2001::1",
        "2002:7f00:1::",
        "3fff::1",
        "64:ff9b::7f00:1",
        "64:ff9b:1::1",
        "100::1",
        "4000::1",
    ] {
        assert!(!public(no.parse::<IpAddr>().unwrap()), "{no}");
    }
}

#[test]
fn a_name_that_leads_to_one_address_that_is_not_public_is_never_contacted() {
    let m = mock("good", Box::new(|_, _| say(200, "{}")));
    for dns in [
        vec!["127.0.0.1"],
        vec!["169.254.169.254"],
        vec!["10.1.2.3"],
        vec!["::1"],
        vec!["104.16.0.1", "127.0.0.1"],
        vec!["2606:4700::1", "fd00::1"],
        vec![],
    ] {
        let net = TestNet {
            dns: dns.iter().map(|a| a.parse().unwrap()).collect(),
            server: m.addr,
        };
        let c = Client::for_test(Some(&pki().ders("ca")), net);
        let e = c.get(&get("/x", 5), &token()).err().unwrap();
        assert!(
            matches!(&e, NetError::Refused(t) if t.contains("not public")),
            "{dns:?} {e:?}"
        );
    }
    assert_eq!(m.count(), 0);
}

/// The client of every build, without a seam: `localhost` is a name of the
/// system, and the policy refuses where it leads.
#[test]
fn the_real_client_does_not_reach_loopback() {
    let c = Client::new(None);
    let g = Get {
        host: "localhost".into(),
        ..get("/", 5)
    };
    let e = c.get(&g, &token()).err().unwrap();
    assert!(
        matches!(&e, NetError::Refused(t) if t.contains("not public")),
        "{e:?}"
    );
    for host in ["127.0.0.1", "localhost:8443", "user@localhost", "a/b", ""] {
        let g = Get {
            host: host.into(),
            ..get("/", 5)
        };
        assert!(
            matches!(c.get(&g, &token()), Err(NetError::Refused(_))),
            "{host}"
        );
    }
}

// ---------------------------------------------------------------------------
// Limits and faults of one answer
// ---------------------------------------------------------------------------

#[test]
fn a_bad_answer_is_an_error_with_a_text_of_sinter() {
    let big = "x".repeat(MAX_BODY_BYTES as usize + 1);
    let many: String = (0..110).map(|i| format!("h{i}: 1\r\n")).collect();
    let raw = |s: String| Act::Raw(s.into_bytes());
    type Make = Box<dyn Fn() -> Act + Send + Sync>;
    let cases: Vec<(&str, Make)> = vec![
        (
            "larger than the limit",
            Box::new(move || say(200, big.clone())),
        ),
        (
            "larger than the limit",
            Box::new(move || Act::Say(200, vec![("x-big", "y".repeat(70_000))], b"{}".to_vec())),
        ),
        (
            "headers|HTTP",
            Box::new(move || {
                raw(format!(
                    "HTTP/1.1 200 X\r\n{many}content-length: 2\r\n\r\n{{}}"
                ))
            }),
        ),
        (
            "compressed",
            Box::new(|| {
                Act::Say(
                    200,
                    vec![("content-encoding", "gzip".into())],
                    vec![1, 2, 3],
                )
            }),
        ),
        (
            "not valid HTTP|broke",
            Box::new(move || raw(format!("SMTP {TOKEN}\r\n\r\n"))),
        ),
        ("broke before", Box::new(|| Act::Close)),
        (
            "broke before",
            Box::new(move || raw("HTTP/1.1 200 X\r\ncontent-length: 50\r\n\r\n{}".into())),
        ),
        ("time limit", Box::new(|| Act::Hang)),
    ];
    for (want, make) in cases {
        let m = mock("good", Box::new(move |_, _| make()));
        let c = Client::for_test(Some(&pki().ders("ca")), m.net());
        let start = Instant::now();
        let e = c
            .get(&get("/x", 2), &token())
            .err()
            .unwrap_or_else(|| panic!("{want}: accepted"));
        assert!(
            want.split('|').any(|w| e.text().contains(w)),
            "{want}: {e:?}"
        );
        assert!(!format!("{e:?}").contains("SYNTHETIC"));
        assert!(start.elapsed() < Duration::from_secs(4), "{want}");
        assert_eq!(m.count(), 1, "{want}: the library asked again");
    }
}

#[test]
fn a_redirect_is_never_followed_and_nothing_is_kept() {
    let other = mock("good", Box::new(|_, _| say(200, "{}")));
    let to = format!("https://127.0.0.1:{}/", other.addr.port());
    let m = mock(
        "good",
        Box::new(move |_, _| {
            Act::Say(
                307,
                vec![("location", to.clone()), ("set-cookie", "a=b".into())],
                b"{}".to_vec(),
            )
        }),
    );
    let c = Client::for_test(Some(&pki().ders("ca")), m.net());
    for _ in 0..2 {
        assert_eq!(c.get(&get("/x", 5), &token()).unwrap().status, 307);
    }
    assert_eq!((m.count(), other.count()), (2, 0));
    let h = m.seen.lock().unwrap()[1].head.to_ascii_lowercase();
    assert!(!h.contains("cookie"), "{h}");
    assert!(h.contains("accept-encoding: identity") && h.contains("connection: close"));
    m.assert_reads_only();
}

#[test]
fn a_ca_file_must_have_usable_certificates() {
    use super::net::ca_certificates;
    assert!(ca_certificates(b"").unwrap_err().contains("no certificate"));
    assert!(ca_certificates(b"text")
        .unwrap_err()
        .contains("no certificate"));
    let bad = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    assert!(ca_certificates(bad).unwrap_err().contains("cannot be used"));
    let mut two = pki().pem("ca");
    two.extend(pki().pem("ca2"));
    assert_eq!(ca_certificates(&two).unwrap().len(), 2);
}

// ---------------------------------------------------------------------------
// Rendering and judging: the vectors of the plugin
// ---------------------------------------------------------------------------

fn checked(id: &str, version: &str, cat: &str, plg: &str) -> ApiPlugin {
    super::check(&ApiFiles {
        catalog: cat.as_bytes(),
        catalog_shown: "c",
        plugin: plg.as_bytes(),
        plugin_shown: "p",
        id,
        version,
    })
    .unwrap_or_else(|p| panic!("{}", p.message()))
}

fn settings() -> ApiPlugin {
    checked("cloudflare_api", "0.2.0", SET_CAT, SET_PLG)
}

fn dns() -> ApiPlugin {
    checked("cloudflare_dns_read", "0.1.0", DNS_CAT, DNS_PLG)
}

fn values(v: &[(&str, &str)]) -> Values {
    v.iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn binds() -> Values {
    values(&[("zone_id", ZONE), ("zone_name", "example.com")])
}

fn strings(v: &serde_json::Value) -> Values {
    let m = v.as_object().unwrap();
    m.iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
        .collect()
}

#[test]
fn every_vector_of_the_plugin_is_reproduced_and_no_write_can_be_rendered() {
    let p = settings();
    let v: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    let b = strings(&v["bind"]);
    let (mut reads, mut writes) = (0, 0);
    for r in v["requests"].as_array().unwrap() {
        let op = p.catalog.op(r["op"].as_str().unwrap()).unwrap();
        let fields = strings(&r["values"]);
        let s = Scope {
            binds: &b,
            fields: &fields,
        };
        let got = render(&p.catalog, op, &s);
        if r["method"] != "GET" {
            assert!(got.unwrap_err().contains("is not a GET that reads"));
            writes += 1;
            continue;
        }
        let got = got.unwrap();
        assert_eq!(got.host, r["host"].as_str().unwrap());
        assert_eq!(got.path, r["path"].as_str().unwrap());
        assert_eq!(r["query"], serde_json::json!([]));
        let headers: Values = got.headers.into_iter().collect();
        assert_eq!(headers, strings(&r["headers"]));
        reads += 1;
    }
    assert_eq!((reads, writes), (9, 19));

    let mut judged = 0;
    for a in v["answers"].as_array().unwrap() {
        let op = p.catalog.op(a["op"].as_str().unwrap()).unwrap();
        // An answer without a status is a fault of the connection (above);
        // the outcomes of writes are for a Sinter that writes.
        let (Some(status), "observe") = (a["status"].as_u64(), op.class.as_str()) else {
            continue;
        };
        let none = Values::new();
        let s = Scope {
            binds: &b,
            fields: &none,
        };
        let body = a["body"].as_str().unwrap().as_bytes();
        let mut got = judge(op, &s, status as u16, body);
        for i in p.catalog.file.api.identity.iter().filter(|i| i.op == op.id) {
            let same = super::answer::identity_text(body, &i.pointer)
                .is_ok_and(|t| t == s.fill(&i.equals).unwrap());
            if got.is_ok() && !same {
                got = Err("identity".into());
            }
        }
        let got = match got {
            Ok(Seen::State(t)) if t == "ok" => t,
            Ok(Seen::State(t) | Seen::Value(t)) => format!("state:{t}"),
            Err(_) => "error".into(),
        };
        assert_eq!(got, a["outcome"].as_str().unwrap(), "{a}");
        judged += 1;
    }
    assert_eq!(judged, 31);
}

#[test]
fn every_vector_of_the_dns_plugin_is_reproduced() {
    let p = dns();
    let v: serde_json::Value = serde_json::from_str(DNS_VECTORS).unwrap();
    let b = strings(&v["bind"]);
    for r in v["requests"].as_array().unwrap() {
        let fields = strings(&r["values"]);
        let s = Scope {
            binds: &b,
            fields: &fields,
        };
        let op = p.catalog.op(r["op"].as_str().unwrap()).unwrap();
        let query: Vec<String> = r["query"]
            .as_array()
            .unwrap()
            .iter()
            .map(|q| format!("{}={}", q[0].as_str().unwrap(), q[1].as_str().unwrap()))
            .collect();
        assert_eq!(
            render(&p.catalog, op, &s).unwrap().path,
            format!("{}?{}", r["path"].as_str().unwrap(), query.join("&"))
        );
    }
    for a in v["answers"].as_array().unwrap() {
        let fields = strings(&a["values"]);
        let s = Scope {
            binds: &b,
            fields: &fields,
        };
        let op = p.catalog.op(a["op"].as_str().unwrap()).unwrap();
        let body = a["body"].as_str().unwrap().as_bytes();
        let got = match judge(op, &s, a["status"].as_u64().unwrap() as u16, body) {
            Ok(Seen::State(t)) => format!("state:{t}"),
            Ok(Seen::Value(t)) => format!("value:{t}"),
            Err(_) => "error".into(),
        };
        assert_eq!(got, a["outcome"].as_str().unwrap(), "{a}");
    }
}

fn list(items: &[&str], total: u64, pages: u64) -> String {
    format!(
        r#"{{"success":true,"errors":[],"result":[{}],"result_info":{{"total_count":{total},"total_pages":{pages},"page":1}}}}"#,
        items.join(",")
    )
}

const REC: &str = r#"{"id":"1","name":"www.example.com","type":"A","content":"192.0.2.10","ttl":300,"proxied":false}"#;

#[test]
fn a_list_counts_only_as_one_complete_match() {
    let p = dns();
    let f = values(&[("name", "www.example.com"), ("record_type", "A")]);
    let b = binds();
    let s = Scope {
        binds: &b,
        fields: &f,
    };
    let op = p.catalog.op("dns_record_content").unwrap();
    assert_eq!(
        render(&p.catalog, op, &s).unwrap().path,
        format!(
            "/client/v4/zones/{ZONE}/dns_records?name.exact=www.example.com&per_page=100&type=A"
        )
    );
    let j = |body: &str| judge(op, &s, 200, body.as_bytes());
    assert_eq!(j(&list(&[REC], 1, 1)), Ok(Seen::Value("192.0.2.10".into())));
    assert_eq!(j(&list(&[], 0, 0)), Ok(Seen::State("absent".into())));
    assert_eq!(j(&list(&[], 0, 1)), Ok(Seen::State("absent".into())));
    let other = REC.replace("www.", "api.");
    let long = REC.replace("192.0.2.10", &"9".repeat(3000));
    for (body, want) in [
        (list(&[REC, REC], 2, 1), "2 elements match"),
        (list(&[REC], 2, 1), "incomplete"),
        (list(&[REC], 1, 2), "incomplete"),
        (list(&[], 1, 1), "incomplete"),
        (list(&[], 0, 2), "incomplete"),
        (list(&[&other], 1, 1), "not asked for"),
        (list(&["{}"], 1, 1), "not asked for"),
        (list(&[&REC.replace("content", "c")], 1, 1), "no such value"),
        (
            list(&[&REC.replace("\"192.0.2.10\"", "null")], 1, 1),
            "not of the class",
        ),
        (list(&[&long], 1, 1), "not of the class"),
        (
            list(&[REC], 1, 1).replace("total_count", "x"),
            "number of matches",
        ),
        (
            list(&[REC], 1, 1).replace("total_pages\":1", "total_pages\":\"1\""),
            "number of pages",
        ),
        (
            list(&[REC], 1, 1).replace("\"result\":[", "\"r\":["),
            "no list",
        ),
        (
            list(&[REC], 1, 1).replace("true,\"errors", "false,\"errors"),
            "does not say success",
        ),
        ("[".repeat(100) + &"]".repeat(100), "nested too deeply"),
        ("[".repeat(100_000), "not JSON"),
    ] {
        let e = j(&body).unwrap_err();
        assert!(e.contains(want), "{want}: {e}");
    }
    // A number is not a text, a text is not a number, and 300.0 is no TTL.
    let ttl = p.catalog.op("dns_record_ttl").unwrap();
    let t = |v: &str| {
        judge(
            ttl,
            &s,
            200,
            list(&[&REC.replace("300", v)], 1, 1).as_bytes(),
        )
    };
    assert_eq!(t("300"), Ok(Seen::Value("300".into())));
    assert!(t("\"300\"").is_err() && t("300.0").is_err() && t("1e999").is_err());
}

#[test]
fn values_are_encoded_and_cannot_leave_their_place() {
    let p = settings();
    let op = p.catalog.op("ssl_get").unwrap();
    // The class of the binding (hex) would refuse these long before.
    let r = |v: &str| {
        let b = values(&[("zone_id", v)]);
        let none = Values::new();
        let s = Scope {
            binds: &b,
            fields: &none,
        };
        render(&p.catalog, op, &s).map(|g| g.path)
    };
    assert_eq!(
        r("a/../b?c=d#e %\r\né").unwrap(),
        "/client/v4/zones/a%2F..%2Fb%3Fc%3Dd%23e%20%25%0D%0A%C3%A9/settings/ssl"
    );
    for bad in ["..", ".", ""] {
        assert!(r(bad).is_err(), "{bad:?}");
    }
    // A slot takes only its class, whatever the caller checked before.
    let p = dns();
    let op = p.catalog.op("dns_record_ttl").unwrap();
    let b = binds();
    for (name, kind) in [("www.example.com&type=MX", "A"), ("www.example.com", "MX")] {
        let f = values(&[("name", name), ("record_type", kind)]);
        let s = Scope {
            binds: &b,
            fields: &f,
        };
        assert!(render(&p.catalog, op, &s)
            .unwrap_err()
            .contains("does not fit"));
    }
}

// ---------------------------------------------------------------------------
// Whole runs
// ---------------------------------------------------------------------------

pub(super) struct Fixed(pub &'static str);
impl SecretSource for Fixed {
    fn open(&mut self, _: &SecretRef) -> Result<Secret> {
        Ok(Secret::new(format!("{}\n", self.0).into_bytes()))
    }
}

/// A source that must not be asked.
pub(super) struct Never;
impl SecretSource for Never {
    fn open(&mut self, _: &SecretRef) -> Result<Secret> {
        panic!("the credential was opened")
    }
}

/// A real age file; nothing in these tests decrypts it.
fn age_file() -> Vec<u8> {
    let id = crate::secrets::generate_identity();
    crate::secrets::encrypt_to_recipients(b"x", std::slice::from_ref(&id.recipient)).unwrap()
}

pub(super) struct World {
    env: Env,
    pub(super) config: PathBuf,
}

/// The four packages in a development store, and a configuration directory.
pub(super) fn world() -> World {
    let env = Env {
        r: root(),
        work: tempfile::tempdir().unwrap(),
        n: std::cell::Cell::new(0),
    };
    for (id, version, cat, plg) in [
        ("cloudflare_api", "0.2.0", SET_CAT, SET_PLG),
        ("cloudflare_dns_read", "0.1.0", DNS_CAT, DNS_PLG),
        ("aws_s3_read", "0.1.0", S3_CAT, S3_PLG),
        ("aws_s3", "0.1.0", S3W_CAT, S3W_PLG),
    ] {
        let c: toml::Table = toml::from_str(cat).unwrap();
        let ids = |class: &str| {
            let l: Vec<String> = c["op"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|o| o["class"].as_str() == Some(class))
                .map(|o| format!("{:?}", o["id"].as_str().unwrap()))
                .collect();
            l.join(", ")
        };
        let manifest = format!(
            "format = 1\n[package]\nid = \"{id}\"\nversion = \"{version}\"\npublisher = \"example-publisher\"\nsummary = {{ en = \"t\", ja = \"t\" }}\nlicense = \"MIT\"\nhomepage = \"https://example.invalid/\"\n[compat]\nsinter = \">=1.22.0, <2.0.0\"\nplugin_format = 2\nos = []\n[[file]]\npath = \"catalogs/{id}-{version}.catalog.toml\"\nsha256 = \"\"\n[[file]]\npath = \"plugins/{id}-{version}.plugin.toml\"\nsha256 = \"\"\n[permissions]\nobserve = [{}]\nmutate = [{}]\n",
            ids("observe"),
            ids("mutate")
        );
        let f = Files {
            id: id.into(),
            version: version.into(),
            manifest,
            cat: cat.into(),
            plg: plg.into(),
        };
        let mut q = req(&env.pkg(&f, None), false);
        q.unsigned = true;
        install(&env, &q);
    }
    let config = env.r.boundary.join("config");
    mkdir(&config);
    mkdir(&config.join("secrets"));
    write(&config.join("secrets/cf.age"), &age_file());
    let w = World { env, config };
    w.profile(&w.text("cloudflare_api", SET_CAT));
    w
}

fn mkdir(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir(p).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
}

pub(super) fn write(p: &Path, b: &[u8]) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(p, b).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
}

impl World {
    fn text(&self, plugin: &str, cat: &str) -> String {
        format!(
            "[api.example-zone]\nplugin = \"{plugin}\"\nattest_reads = \"{}\"\nhosts = [\"{HOST}\"]\nbind = {{ zone_id = \"{ZONE}\", zone_name = \"example.com\" }}\nauth = {{ kind = \"bearer\", read = \"secrets/cf.age\" }}\n",
            sha256_hex(cat.as_bytes())
        )
    }
    pub(super) fn profile(&self, text: &str) {
        write(&self.config.join("api.toml"), text.as_bytes());
    }
    fn dns(&self) {
        self.profile(&self.text("cloudflare_dns_read", DNS_CAT));
    }
    pub(super) fn recipe(&self, text: &str) -> PathBuf {
        let p = self.env.work.path().join("r.yaml");
        std::fs::write(&p, text).unwrap();
        p
    }
    pub(super) fn args<'a>(&self, phase: Phase, recipe: &'a Path) -> Args<'a> {
        Args {
            phase,
            recipe,
            profile: "example-zone",
            config_dir: self.config.clone(),
            plugins: PluginContext::Test {
                root: self.env.r.root.clone(),
                boundary: self.env.r.boundary.clone(),
                registry: vec![],
            },
        }
    }
    pub(super) fn below(&self) -> Ancestors {
        Ancestors::Below(self.env.r.boundary.clone())
    }
    pub(super) fn go(
        &self,
        phase: Phase,
        recipe: &str,
        secrets: &mut dyn SecretSource,
        m: Option<&Mock>,
    ) -> (Result<Done>, Vec<u64>) {
        let recipe = self.recipe(recipe);
        let waits = RefCell::new(Vec::new());
        let args = self.args(phase, &recipe);
        let client = |ca: Option<&[Vec<u8>]>, emulator: Option<Endpoint>| {
            if let Some(at) = emulator {
                return Client::emulator(ca, at); // no seam: it is loopback
            }
            let m = m.expect("a client was made");
            let own = pki().ders("ca");
            Client::for_test(Some(ca.unwrap_or(&own)), m.net())
        };
        let r = run_with(&args, secrets, &self.below(), &client, &|d| {
            waits.borrow_mut().push(d.as_secs())
        });
        (r, waits.into_inner())
    }
    pub(super) fn refuse(&self, recipe: &str, want: &str) {
        for phase in [Phase::Validate, Phase::Plan, Phase::Audit] {
            let e = self.go(phase, recipe, &mut Never, None).0.unwrap_err();
            assert!(e.message.contains(want), "{}\n  want {}", e.message, want);
            assert_eq!(e.kind.exit_code(), 2, "{}", e.message);
        }
    }
}

const SETTINGS: &str = "version: 1
plugins:
  - { id: cloudflare_api, version: 0.2.0 }
resources:
  - id: tls
    type: cloudflare_api.zone_ssl
    with: { value: strict }
  - id: minimum
    type: cloudflare_api.zone_min_tls_version
    with: { value: tls1_2 }
";

fn dns_recipe(name: &str, more: &str) -> String {
    format!(
        "version: 1
plugins:
  - {{ id: cloudflare_dns_read, version: 0.1.0 }}
resources:
  - id: www
    type: cloudflare_dns_read.record
    with: {{ name: {name}, record_type: A, content: 192.0.2.10, ttl: 300, proxied: false }}
{more}"
    )
}

/// Answers the identity reads; `rest` answers the others.
fn zone(rest: impl Fn(&Seenq, usize) -> Act + Send + Sync + 'static) -> Handler {
    Box::new(move |q, n| {
        if q.target == "/client/v4/user/tokens/verify" {
            say(200, r#"{"success":true,"result":{"status":"active"}}"#)
        } else if q.target == format!("/client/v4/zones/{ZONE}") {
            say(
                200,
                format!(
                    r#"{{"success":true,"result":{{"id":"{ZONE}","name":"example.com","status":"active"}}}}"#
                ),
            )
        } else {
            rest(q, n)
        }
    })
}

fn setting(v: &str) -> Act {
    say(
        200,
        format!(r#"{{"success":true,"result":{{"value":"{v}"}}}}"#),
    )
}

/// Every form of the output, for the canary.
fn outputs(d: &Done) -> String {
    let t = format!("{}{}{}{:?}", d.text(0), d.text(1), d.json(), d);
    assert!(!t.contains("SYNTHETIC"), "{t}");
    assert!(!t.contains("canary"), "{t}");
    t
}

#[test]
fn plan_and_audit_show_the_differences_of_settings() {
    let w = world();
    for (min, codes, words) in [
        ("1.2", (0, 0), ["no_difference minimum", "PASS minimum"]),
        ("1.0", (0, 7), ["different minimum", "DRIFT minimum"]),
        ("9.9", (4, 6), ["not_determined minimum", "ERROR minimum"]),
    ] {
        for (phase, code, word) in [
            (Phase::Plan, codes.0, words[0]),
            (Phase::Audit, codes.1, words[1]),
        ] {
            let m = mock(
                "good",
                zone(move |q, _| {
                    setting(if q.target.ends_with("/ssl") {
                        "strict"
                    } else {
                        min
                    })
                }),
            );
            let (r, waits) = w.go(phase, SETTINGS, &mut Fixed(TOKEN), Some(&m));
            let d = r.unwrap();
            let t = outputs(&d);
            assert_eq!(d.exit_code(), code, "{t}");
            assert!(t.contains(word), "{t}");
            // token, zone, two settings: every address once.
            assert_eq!((m.count(), waits.len()), (4, 0));
            m.assert_reads_only();
            if min == "1.0" {
                assert!(t.contains("value: observed=tls1_0 desired=tls1_2"), "{t}");
            }
        }
    }
    let m = mock("good", zone(|_, _| setting("strict")));
    let d = w.go(Phase::Validate, SETTINGS, &mut Never, None).0.unwrap();
    assert_eq!((d.exit_code(), m.count()), (0, 0));
    assert!(d.text(0).contains("Nothing was contacted"));
    assert_eq!(d.json()["api"]["apply"], "not available");
}

#[test]
fn dns_records_are_compared_with_one_request_and_never_guessed() {
    let w = world();
    w.dns();
    let go = |body: String, code: i64, want: &[&str]| {
        let m = mock("good", zone(move |_, _| say(200, body.clone())));
        let r = w.go(
            Phase::Audit,
            &dns_recipe("www.example.com", ""),
            &mut Fixed(TOKEN),
            Some(&m),
        );
        let d = r.0.unwrap();
        let t = outputs(&d);
        for x in want {
            assert!(t.contains(x), "{x}\n{t}");
        }
        assert_eq!(i64::from(d.exit_code()), code, "{t}");
        assert_eq!(m.count(), 3, "three facets, one request");
        m.assert_reads_only();
    };
    go(
        list(&[REC], 1, 1),
        0,
        &["PASS www", "content=192.0.2.10, ttl=300, proxied=false"],
    );
    let other = REC
        .replace(".10", ".11")
        .replace("300", "1")
        .replace("false", "true");
    go(
        list(&[&other], 1, 1),
        7,
        &[
            "content: observed=192.0.2.11 desired=192.0.2.10",
            "ttl: observed=1 desired=300",
            "proxied: observed=true desired=false",
        ],
    );
    go(
        list(&[], 0, 0),
        7,
        &["content: observed=absent desired=192.0.2.10"],
    );
    // Two records, one of them as declared: not determined.
    go(
        list(&[REC, &other], 2, 1),
        6,
        &["ERROR www", "not determined: content: 2 elements match"],
    );
    go(
        list(&[REC], 101, 2),
        6,
        &["not determined: content: the answer is incomplete"],
    );
    // Only one value is unreadable: no verdict from the other two.
    go(
        list(&[&other.replace(":1,\"p", ":null,\"p")], 1, 1),
        6,
        &["ERROR www", "ttl:"],
    );

    for bad in [
        "www.example.org",
        "badexample.com",
        "example.com.evil.example",
    ] {
        w.refuse(&dns_recipe(bad, ""), "is not example.com or below it");
    }
}

#[test]
fn without_a_confirmed_identity_no_resource_is_read() {
    let w = world();
    let verify = |b: &'static str| {
        move |q: &Seenq, _: usize| {
            if q.target.ends_with("/verify") {
                say(200, b)
            } else {
                say(
                    200,
                    r#"{"success":true,"result":{"id":"0","name":"example.org","status":"active"}}"#,
                )
            }
        }
    };
    let ok = r#"{"success":true,"result":{"status":"active"}}"#;
    let cases: Vec<(Handler, usize, &str)> = vec![
        (
            Box::new(verify(r#"{"success":true,"result":{"status":"expired"}}"#)),
            1,
            "not the expected value",
        ),
        (
            Box::new(verify(ok)),
            2,
            "(zone_details): /result/id is not the expected value",
        ),
        (
            Box::new(|_, _| say(401, "{}")),
            1,
            "answered 401 (the credential was not accepted",
        ),
        (Box::new(|_, _| say(403, "{}")), 1, "answered 403"),
        (Box::new(|_, _| say(200, "<html>")), 1, "not JSON"),
        (
            Box::new(|_, _| say(302, "")),
            1,
            "a redirect, never followed",
        ),
    ];
    for (h, requests, want) in cases {
        let m = mock("good", h);
        let e = w
            .go(Phase::Audit, SETTINGS, &mut Fixed(TOKEN), Some(&m))
            .0
            .unwrap_err();
        assert!(e.message.contains(want), "{}\n  want {want}", e.message);
        assert!(e.message.contains("No resource was read"));
        assert_eq!((m.count(), e.kind.exit_code()), (requests, 3));
    }
}

#[test]
fn rate_limits_and_faults_are_retried_with_bounds() {
    let w = world();
    let limited = |after: Option<&'static str>, times: usize| {
        let n = std::sync::atomic::AtomicUsize::new(0);
        zone(move |q, _| {
            if q.target.ends_with("/ssl")
                && n.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < times
            {
                let h = after.map(|a| ("retry-after", a.to_string()));
                Act::Say(429, h.into_iter().collect(), b"{}".to_vec())
            } else {
                setting(if q.target.ends_with("/ssl") {
                    "strict"
                } else {
                    "1.2"
                })
            }
        })
    };
    for (after, times, want_waits, requests, code) in [
        (None, 2, vec![1, 2], 6, 0),
        (Some("7"), 1, vec![7], 5, 0),
        // The limit holds for the whole account: nothing more is asked.
        (None, 9, vec![1, 2], 5, 6),
        (Some("31"), 9, vec![], 3, 6),
        (Some("Sat, 26 Dec 2026 00:00:00 GMT"), 9, vec![], 3, 6),
    ] {
        let m = mock("good", limited(after, times));
        let (r, waits) = w.go(Phase::Audit, SETTINGS, &mut Fixed(TOKEN), Some(&m));
        let d = r.unwrap();
        let t = outputs(&d);
        assert_eq!(
            (waits, m.count(), d.exit_code()),
            (want_waits, requests, code),
            "{t}"
        );
        if code == 6 {
            assert!(t.contains("the API answered 429"), "{t}");
            assert!(t.contains("not asked, because the API answered 429"), "{t}");
        }
        m.assert_reads_only();
    }
    // No server at all: nothing was sent, three attempts, exit 3.
    let gone = Mock {
        addr: {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        },
        seen: Default::default(),
    };
    let (r, waits) = w.go(Phase::Plan, SETTINGS, &mut Fixed(TOKEN), Some(&gone));
    let e = r.unwrap_err();
    assert!(
        e.message.contains("refused (3 of 3 attempts)"),
        "{}",
        e.message
    );
    assert_eq!((waits, e.kind.exit_code()), (vec![1, 2], 3));
    // A broken connection may have been a received request: not repeated.
    let m = mock("good", zone(|_, _| Act::Close));
    let (r, waits) = w.go(Phase::Audit, SETTINGS, &mut Fixed(TOKEN), Some(&m));
    assert_eq!((r.unwrap().exit_code(), waits.len(), m.count()), (6, 0, 4));
}

#[test]
fn an_answer_that_repeats_the_credential_is_dropped() {
    let w = world();
    let encoded = "synthetic%2Dcanary%2ftoken%2B0123456789";
    for echo in [TOKEN.to_string(), encoded.to_string()] {
        for status in [200, 400] {
            let echo = echo.clone();
            let m = mock(
                "good",
                zone(move |_, _| {
                    say(
                        status,
                        format!(r#"{{"success":true,"result":{{"value":"strict","e":"{echo}"}}}}"#),
                    )
                }),
            );
            let d = w
                .go(Phase::Audit, SETTINGS, &mut Fixed(TOKEN), Some(&m))
                .0
                .unwrap();
            let t = outputs(&d);
            assert!(t.contains("repeats the credential"), "{t}");
            assert_eq!(d.exit_code(), 6);
        }
    }
    for bad in [
        "",
        "short",
        "two words of a token",
        "tok\u{e9}n-0123456789-0123",
    ] {
        let bad: &'static str = bad;
        let e = w
            .go(Phase::Plan, SETTINGS, &mut Fixed(bad), None)
            .0
            .unwrap_err();
        assert!(e.message.contains("is not a token"), "{}", e.message);
        assert!(bad.is_empty() || !e.message.contains(bad));
    }
}

#[test]
fn a_sensitive_resource_shows_no_value() {
    let w = world();
    let m = mock("good", zone(|_, _| setting("flexible")));
    let r = "version: 1\nplugins:\n  - { id: cloudflare_api, version: 0.2.0 }\nresources:\n  - id: tls\n    type: cloudflare_api.zone_ssl\n    sensitive: true\n    with: { value: strict }\n";
    let d = w
        .go(Phase::Audit, r, &mut Fixed(TOKEN), Some(&m))
        .0
        .unwrap();
    let t = outputs(&d);
    assert!(!t.contains("flexible") && !t.contains("strict"), "{t}");
    assert_eq!(d.exit_code(), 7);
}

#[test]
fn a_ca_file_of_the_profile_replaces_the_roots_and_is_named() {
    use std::os::unix::fs::PermissionsExt;
    let w = world();
    let ca = w.config.join("ca.pem");
    write(&ca, &pki().pem("ca2"));
    let with = |p: &str| w.text("cloudflare_api", SET_CAT) + &format!("ca_file = \"{p}\"\n");
    w.profile(&with(ca.to_str().unwrap()));
    let m = mock("ca2srv", zone(|_, _| setting("strict")));
    let d = w
        .go(Phase::Plan, SETTINGS, &mut Fixed(TOKEN), Some(&m))
        .0
        .unwrap();
    assert!(d.text(0).contains(&format!(
        "replaces the built-in roots (sha256 {})",
        sha256_hex(&pki().pem("ca2"))
    )));
    // The same profile does not accept the other CA.
    let m = mock("good", zone(|_, _| setting("strict")));
    let e = w
        .go(Phase::Plan, SETTINGS, &mut Fixed(TOKEN), Some(&m))
        .0
        .unwrap_err();
    assert!(e.message.contains("not from a trusted CA"), "{}", e.message);
    assert_eq!(m.count(), 0);

    std::fs::set_permissions(&ca, std::fs::Permissions::from_mode(0o666)).unwrap();
    w.refuse(SETTINGS, "writable by group or others");
    w.profile(&with("ca.pem"));
    w.refuse(SETTINGS, "an absolute path is needed");
    w.profile(&with(w.config.join("none.pem").to_str().unwrap()));
    w.refuse(SETTINGS, "ca_file: ");
}

#[test]
fn a_profile_that_does_not_fit_is_refused_before_the_credential() {
    use std::os::unix::fs::PermissionsExt;
    let w = world();
    let good = w.text("cloudflare_api", SET_CAT);
    let digest = sha256_hex(SET_CAT.as_bytes());
    for (from, to, want) in [
        ("example-zone", "other", "has no [api.example-zone]"),
        (
            "cloudflare_api",
            "example_api",
            "it is for the plugin example_api",
        ),
        (
            digest.as_str(),
            "00",
            "attest_reads does not admit the reads",
        ),
        ("[\"api.cloudflare.com\"]", "[]", "hosts must be exactly"),
        (
            "[\"api.cloudflare.com\"]",
            "[\"api.cloudflare.com\", \"example.com\"]",
            "hosts must be exactly",
        ),
        (ZONE, "XYZ", "bind.zone_id is not hex"),
        ("zone_name =", "zone =", "bind.zone_name is missing"),
        (
            "zone_name =",
            "more = \"1\", zone_name =",
            "bind.more is not a binding",
        ),
        ("\"bearer\"", "\"basic\"", "auth.kind"),
        ("read = ", "write = \"w.age\", read = ", "only reads"),
        ("secrets/cf.age", "../cf.age", "auth.read"),
        ("secrets/cf.age", "/cf.age", "auth.read"),
        ("secrets/cf.age", "secrets/none.age", "auth.read"),
        (
            "plugin = ",
            "insecure = true\nplugin = ",
            "unknown field `insecure`",
        ),
        (
            "hosts = ",
            "proxy = \"http://127.0.0.1\"\nhosts = ",
            "unknown field `proxy`",
        ),
    ] {
        assert!(good.contains(from), "{from}");
        w.profile(&good.replacen(from, to, 1));
        w.refuse(SETTINGS, want);
    }
    // A token written into the file is not repeated by the message.
    w.profile(&good.replace("bind = {", &format!("bind = \"{TOKEN}\" # {{")));
    let e = w.go(Phase::Plan, SETTINGS, &mut Never, None).0.unwrap_err();
    assert!(!e.message.contains("SYNTHETIC"), "{}", e.message);
    w.profile(&good);
    let f = w.config.join("api.toml");
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o620)).unwrap();
    w.refuse(SETTINGS, "writable by group or others");
    std::fs::remove_file(&f).unwrap();
    w.refuse(SETTINGS, "no such file");
}

#[test]
fn a_recipe_with_anything_else_is_refused() {
    let w = world();
    for (more, want) in [
        ("vars:\n  a: { value: x }\n", "vars cannot be used"),
        ("targets: { hosts: [a] }\n", "targets cannot be used"),
        (
            "  - id: f\n    type: file\n    with: { path: /etc/motd, content: x }\n",
            "type file is not a type of",
        ),
    ] {
        w.refuse(&format!("{SETTINGS}{more}"), want);
    }
    for (from, to, want) in [
        ("value: strict", "value: STRICT", "with.value is not a literal enum"),
        ("value: strict", "value: \"{{ vars.x }}\"", "with.value"),
        ("value: strict", "value: 1", "with.value is not a literal enum"),
        ("value: strict", "value: strict, more: 1", "with.more is not a field"),
        ("value: strict", "", "with.value is missing"),
        ("    with: { value: strict }", "    with: { value: strict }\n    loop: [1, 2]", "loop"),
        ("    with: { value: strict }", "    with: { value: strict }\n    when: \"true\"", "when"),
        ("  - id: minimum", "  - id: tls", "twice"),
        ("cloudflare_api, version: 0.2.0", "cloudflare_api, version: 0.9.0", "is not trusted"),
        ("  - { id: cloudflare_api, version: 0.2.0 }", "  - { id: cloudflare_api, version: 0.2.0 }\n  - { id: cloudflare_dns_read, version: 0.1.0 }", "exactly one plugin"),
    ] {
        assert!(SETTINGS.contains(from), "{from}");
        w.refuse(&SETTINGS.replacen(from, to, 1), want);
    }
}

/// The modules of Stage 2a name no other way to send, and only `net` names
/// one at all.
#[test]
fn only_one_module_contacts_and_it_only_reads() {
    let net = include_str!("net.rs");
    for f in [
        ".post(",
        ".put(",
        ".patch(",
        ".delete(",
        ".head(",
        ".run(",
        "Method::",
        "send(",
        "danger",
        "disable_verification",
        "env::var",
        "std::process",
    ] {
        assert!(!net.contains(f), "net.rs names {f}");
    }
    assert_eq!(net.matches("\n            .get(uri)").count(), 1);
    for (name, src) in [
        ("answer", include_str!("answer.rs")),
        ("sigv4", include_str!("sigv4.rs")),
        ("xml", include_str!("xml.rs")),
        ("profile", include_str!("profile.rs")),
        ("run", include_str!("run.rs")),
        // Only `write.rs` sends anything else, to a loopback address
        // (write_tests.rs).
    ] {
        for f in [
            "ureq",
            "rustls",
            "std::net",
            "TcpStream",
            "std::process",
            "env::var",
        ] {
            assert!(!src.contains(f), "{name}.rs names {f}");
        }
    }
}
