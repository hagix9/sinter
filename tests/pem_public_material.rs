//! v1.21.1 G2-PEM: public certificates and public keys are ordinary
//! configuration; private keys stay protected.
//!
//! Every certificate and key here is synthetic: DER built by this file with
//! the outer shape of an X.509 certificate or a SubjectPublicKeyInfo and
//! filler bytes inside (no real key, no real signature). Private key cases use
//! syntactically valid armour around a garbage body, as the other tests do.
//!
//! The production engine runs against the scripted target (`FakeTarget` with
//! its in-memory filesystem): plan, apply, audit, the pre-apply backup and
//! plain `discover`, and the snapshot reader on the real snapshot writer's
//! output. Real hosts are not part of this file.
#![cfg(unix)]

use sinter::audit::{run_audit, AuditResourceStatus};
use sinter::engine::{AggregateStatus, Engine, Mode, RunOptions, RunReport, TargetSpec};
use sinter::error::SinterError;
use sinter::executor::FakeTarget;
use sinter::fakesys::{FakeFs, FakeKind};
use sinter::model::load_model;
use sinter::result::Change;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// synthetic DER / PEM
// ---------------------------------------------------------------------------

fn tlv(tag: u8, v: &[u8]) -> Vec<u8> {
    let mut o = vec![tag];
    let n = v.len();
    if n < 0x80 {
        o.push(n as u8);
    } else if n < 0x100 {
        o.extend_from_slice(&[0x81, n as u8]);
    } else {
        o.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    }
    o.extend_from_slice(v);
    o
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// OID 1.3.101.112 (Ed25519).
fn oid_ed25519() -> Vec<u8> {
    tlv(0x06, &[0x2b, 0x65, 0x70])
}

fn name(cn: &str) -> Vec<u8> {
    let atv = seq(&[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, cn.as_bytes())]);
    seq(&[tlv(0x31, &atv)])
}

/// SubjectPublicKeyInfo with a filler key.
fn spki(fill: u8) -> Vec<u8> {
    let mut bits = vec![0u8];
    bits.extend_from_slice(&[fill; 32]);
    seq(&[seq(&[oid_ed25519()]), tlv(0x03, &bits)])
}

/// A synthetic certificate: `SEQUENCE { tbs, algorithm, signature }`.
fn cert(serial: u8, cn: &str) -> Vec<u8> {
    let tbs = seq(&[
        tlv(0xa0, &tlv(0x02, &[2])),
        tlv(0x02, &[serial]),
        seq(&[oid_ed25519()]),
        name("sinter-synthetic-test-ca"),
        seq(&[tlv(0x17, b"260101000000Z"), tlv(0x17, b"360101000000Z")]),
        name(cn),
        spki(serial),
    ]);
    let mut sig = vec![0u8];
    sig.extend_from_slice(&[0x5a; 64]);
    seq(&[tbs, seq(&[oid_ed25519()]), tlv(0x03, &sig)])
}

fn b64(data: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in data.chunks(3) {
        let n = c
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, x)| a | ((*x as u32) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= c.len() {
                s.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

fn pem(label: &str, der: &[u8]) -> String {
    let body = b64(der);
    let mut s = format!("-----BEGIN {label}-----\n");
    for chunk in body.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(chunk).unwrap());
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}

fn cert_pem(serial: u8) -> String {
    pem("CERTIFICATE", &cert(serial, "sinter-synthetic-test-server"))
}

fn chain_pem() -> String {
    format!("{}{}", cert_pem(1), cert_pem(2))
}

fn public_key_pem() -> String {
    pem("PUBLIC KEY", &spki(7))
}

fn ssh_public_line() -> String {
    let mut blob = Vec::new();
    for part in [b"ssh-ed25519".as_slice(), &[0x11; 32]] {
        blob.extend_from_slice(&(part.len() as u32).to_be_bytes());
        blob.extend_from_slice(part);
    }
    format!("ssh-ed25519 {} sinter-synthetic-test\n", b64(&blob))
}

/// Armour of a private key around a garbage body (never a real key).
const PRIVATE: &str =
    "-----BEGIN PRIVATE KEY-----\nsinter-synthetic-test\n-----END PRIVATE KEY-----\n";

fn corrupt_cert() -> String {
    // The body of a certificate cut short: base64 still, but not the DER of
    // a certificate.
    let c = cert_pem(3);
    let lines: Vec<&str> = c.lines().collect();
    format!("{}\n{}\n{}\n", lines[0], lines[1], lines[lines.len() - 1])
}

// ---------------------------------------------------------------------------
// harness
// ---------------------------------------------------------------------------

fn target() -> FakeTarget {
    let mut t = FakeTarget::ubuntu2404().with_fake_fs().as_root();
    let fs = t.fs.as_mut().unwrap();
    for (path, mode) in [
        ("/etc", 0o755),
        ("/etc/pki", 0o755),
        ("/etc/pki/tls", 0o755),
        ("/etc/pki/tls/certs", 0o755),
        ("/etc/ssh", 0o755),
        ("/root", 0o700),
    ] {
        fs.mkdir_node(path, mode, 0, 0);
    }
    t
}

fn with_fs(fs: FakeFs) -> FakeTarget {
    let mut t = FakeTarget::ubuntu2404().with_fake_fs().as_root();
    t.fs = Some(fs);
    t
}

fn indent(content: &str) -> String {
    content
        .lines()
        .map(|l| format!("        {l}\n"))
        .collect::<String>()
}

fn file_recipe(dir: &Path, name: &str, path: &str, content: &str, backup: Option<&str>) -> PathBuf {
    let backup = backup
        .map(|b| format!("backup:\n  paths: [{b}]\n"))
        .unwrap_or_default();
    let p = dir.join(name);
    std::fs::write(
        &p,
        format!(
            "version: 1\n{backup}resources:\n  - id: cert\n    type: file\n    with:\n      path: {path}\n      owner: root\n      group: root\n      mode: \"0644\"\n      content: |\n{}",
            indent(content)
        ),
    )
    .unwrap();
    p
}

fn opts(mode: Mode, t: FakeTarget) -> RunOptions {
    RunOptions {
        mode,
        sudo: false,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(t),
    }
}

fn expect_refused(r: Result<RunReport, SinterError>, what: &str) -> SinterError {
    match r {
        Ok(_) => panic!("{what}: not refused"),
        Err(e) => e,
    }
}

fn run(p: &Path, mode: Mode, t: FakeTarget) -> Result<RunReport, SinterError> {
    Engine::new(load_model(p)?, opts(mode, t))?
        .with_backup_run_id("run".to_string())
        .run()
}

fn file_at(fs: &FakeFs, path: &str) -> (Vec<u8>, u32, u32, u32) {
    let n = fs
        .nodes
        .get(path)
        .unwrap_or_else(|| panic!("{path} absent"));
    let FakeKind::File(c) = &n.kind else {
        panic!("{path} is not a file")
    };
    (c.clone(), n.mode & 0o7777, n.uid, n.gid)
}

fn changed(r: &RunReport) -> bool {
    r.resources.iter().any(|x| x.change != Change::None)
}

// ---------------------------------------------------------------------------
// file resource: plan / apply / audit / idempotency / renewal
// ---------------------------------------------------------------------------

/// A `file` resource manages a public certificate, chain, public key or SSH
/// public key under every usual name: plan shows a change, apply writes the
/// exact bytes with the declared owner and mode, a second apply changes
/// nothing, audit finds it compliant, and a renewed certificate is a change.
#[test]
fn file_resource_manages_public_material_plan_apply_audit() {
    let d = tempfile::tempdir().unwrap();
    let cases: Vec<(&str, String)> = vec![
        ("/etc/pki/tls/certs/site.pem", cert_pem(1)),
        ("/etc/pki/tls/certs/site.crt", cert_pem(1)),
        ("/etc/pki/tls/certs/site.cer", cert_pem(1)),
        ("/etc/pki/tls/certs/chain.pem", chain_pem()),
        ("/etc/pki/tls/certs/ca-bundle", chain_pem()),
        ("/etc/pki/tls/certs/verify.pem", public_key_pem()),
        ("/etc/ssh/ssh_host_ed25519_key.pub", ssh_public_line()),
    ];
    for (i, (path, content)) in cases.iter().enumerate() {
        let p = file_recipe(d.path(), &format!("r{i}.yaml"), path, content, None);
        let plan =
            run(&p, Mode::Plan, target()).unwrap_or_else(|e| panic!("{path}: {}", e.message));
        assert!(changed(&plan), "{path}: plan shows the creation");
        let a = run(&p, Mode::Apply, target()).unwrap_or_else(|e| panic!("{path}: {}", e.message));
        assert_eq!(a.status, AggregateStatus::Success, "{path}");
        let fs = a.fake_fs.clone().unwrap();
        let (bytes, mode, uid, gid) = file_at(&fs, path);
        assert_eq!(bytes, content.as_bytes(), "{path}: exact content");
        assert_eq!((mode, uid, gid), (0o644, 0, 0), "{path}: owner and mode");

        // Idempotent: a second apply on the result changes nothing.
        let again = run(&p, Mode::Apply, with_fs(fs.clone())).unwrap();
        assert!(!changed(&again), "{path}: second apply changed something");
        assert_eq!(again.status, AggregateStatus::Success, "{path}");

        // Audit agrees with apply.
        let engine = Engine::new(
            load_model(&p).unwrap(),
            opts(Mode::Plan, with_fs(fs.clone())),
        )
        .unwrap();
        let au = run_audit(engine).unwrap_or_else(|e| panic!("{path}: audit: {}", e.message));
        assert!(
            au.resources
                .iter()
                .all(|r| r.status == AuditResourceStatus::Compliant),
            "{path}: {:?}",
            au.resources.iter().map(|r| &r.status).collect::<Vec<_>>()
        );

        // A renewed certificate (or another key) is a change.
        if content.contains("CERTIFICATE") {
            let renewed = file_recipe(
                d.path(),
                &format!("r{i}-renewed.yaml"),
                path,
                &cert_pem(9),
                None,
            );
            let plan2 = run(&renewed, Mode::Plan, with_fs(fs.clone())).unwrap();
            assert!(changed(&plan2), "{path}: renewal not detected");
            let a2 = run(&renewed, Mode::Apply, with_fs(fs)).unwrap();
            let (bytes2, _, _, _) = file_at(a2.fake_fs.as_ref().unwrap(), path);
            assert_eq!(bytes2, cert_pem(9).as_bytes(), "{path}: renewed content");
        }
    }
}

// ---------------------------------------------------------------------------
// pre-apply backup of a managed certificate
// ---------------------------------------------------------------------------

fn target_with(path: &str, existing: &str) -> FakeTarget {
    let mut t = target();
    t.fs.as_mut()
        .unwrap()
        .put_file(path, existing.as_bytes(), 0o644, 0, 0);
    t
}

const SITE: &str = "/etc/pki/tls/certs/site.pem";

/// The certificate a recipe replaces can be backed up before apply: plan
/// lists it, apply copies the old certificate and then writes the new one.
#[test]
fn backup_of_a_public_certificate_is_allowed() {
    let d = tempfile::tempdir().unwrap();
    for (name, existing) in [
        ("cert", cert_pem(1)),
        ("chain", chain_pem()),
        ("pubkey", public_key_pem()),
    ] {
        let p = file_recipe(
            d.path(),
            &format!("{name}.yaml"),
            SITE,
            &cert_pem(9),
            Some(SITE),
        );
        let plan = run(&p, Mode::Plan, target_with(SITE, &existing))
            .unwrap_or_else(|e| panic!("{name}: plan: {}", e.message));
        assert!(changed(&plan), "{name}");
        let a = run(&p, Mode::Apply, target_with(SITE, &existing))
            .unwrap_or_else(|e| panic!("{name}: apply: {}", e.message));
        assert_eq!(a.status, AggregateStatus::Success, "{name}");
        let b = a.backup.as_ref().unwrap();
        assert_eq!(b.entries[0].status.label(), "backed_up", "{name}");
        let fs = a.fake_fs.as_ref().unwrap();
        let dest = b.entries[0].destination.clone().unwrap();
        assert_eq!(
            file_at(fs, &dest).0,
            existing.as_bytes(),
            "{name}: old copy"
        );
        assert_eq!(file_at(fs, SITE).0, cert_pem(9).as_bytes(), "{name}: new");
    }
    // Absent before the run: nothing to copy, the run goes on.
    let p = file_recipe(d.path(), "absent.yaml", SITE, &cert_pem(9), Some(SITE));
    let a = run(&p, Mode::Apply, target()).unwrap();
    assert_eq!(
        a.backup.as_ref().unwrap().entries[0].status.label(),
        "absent"
    );
}

/// What is not only public material under a `.pem` name is refused by plan
/// and by apply before anything is copied or changed: a private key, a
/// certificate with its private key, a corrupt or unknown block.
#[test]
fn backup_of_pem_with_secret_or_unknown_content_is_refused() {
    let d = tempfile::tempdir().unwrap();
    for (name, existing) in [
        ("private", PRIVATE.to_string()),
        ("cert-and-key", format!("{}{}", cert_pem(1), PRIVATE)),
        ("corrupt", corrupt_cert()),
        (
            "unknown",
            "-----BEGIN SINTER TEST-----\nAAAA\n-----END SINTER TEST-----\n".to_string(),
        ),
        ("text", "not a certificate\n".to_string()),
    ] {
        let p = file_recipe(
            d.path(),
            &format!("{name}.yaml"),
            SITE,
            &cert_pem(9),
            Some(SITE),
        );
        let e = expect_refused(run(&p, Mode::Plan, target_with(SITE, &existing)), name);
        assert!(
            e.message.contains("backup_covers_secret"),
            "{name}: {}",
            e.message
        );
        assert!(
            !e.message.contains("sinter-synthetic-test"),
            "{name}: content shown"
        );
        let e = expect_refused(run(&p, Mode::Apply, target_with(SITE, &existing)), name);
        assert!(
            e.message.contains("backup_covers_secret"),
            "{name}: {}",
            e.message
        );
        let report = e.backup.as_ref().expect("backup report");
        assert!(report.directories.is_empty(), "{name}: a store was made");
        assert!(
            report.entries.iter().all(|x| x.destination.is_none()),
            "{name}: something was copied"
        );
    }
}

/// v1.21.1: a `*.pub` backup path is decided by its content too. Before
/// v1.21.1 the `.pub` name alone let any content through; an SSH public key
/// still passes, a private key saved under a `.pub` name is refused by plan
/// and by apply before a store is made.
#[test]
fn backup_of_pub_names_is_decided_by_content() {
    let d = tempfile::tempdir().unwrap();
    let path = "/etc/pki/tls/certs/user-ca.pub";
    let p = file_recipe(d.path(), "pub.yaml", path, &ssh_public_line(), Some(path));
    let a = run(&p, Mode::Apply, target_with(path, &ssh_public_line()))
        .unwrap_or_else(|e| panic!("{}", e.message));
    assert_eq!(
        a.status,
        AggregateStatus::Success,
        "{:?}",
        a.resources
            .iter()
            .map(|r| r.reason.clone())
            .collect::<Vec<_>>()
    );
    for (name, existing) in [
        ("pem-private", PRIVATE.to_string()),
        (
            "openssh-private",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n"
                .to_string(),
        ),
        ("text", "not a public key\n".to_string()),
    ] {
        let e = expect_refused(run(&p, Mode::Plan, target_with(path, &existing)), name);
        assert!(e.message.contains("backup_covers_secret"), "{name}: {}", e.message);
        let e = expect_refused(run(&p, Mode::Apply, target_with(path, &existing)), name);
        assert!(e.message.contains("backup_covers_secret"), "{name}: {}", e.message);
        let report = e.backup.as_ref().expect("backup report");
        assert!(report.directories.is_empty(), "{name}: a store was made");
    }
}

/// Names that are secret whatever they hold are still refused when the
/// recipe is loaded (no change to that rule).
#[test]
fn backup_of_key_names_is_still_refused_by_name() {
    let d = tempfile::tempdir().unwrap();
    for path in [
        "/etc/pki/tls/private/site.pem",
        "/etc/pki/tls/certs/site.key",
        "/etc/pki/tls/certs/store.p12",
        "/root/.ssh/id_ed25519",
    ] {
        let p = file_recipe(d.path(), "k.yaml", path, &cert_pem(1), Some(path));
        let e = expect_refused(run(&p, Mode::Plan, target()), path);
        assert!(
            e.message.contains("backup_covers_secret"),
            "{path}: {}",
            e.message
        );
    }
}

// ---------------------------------------------------------------------------
// plain discover and the snapshot reader
// ---------------------------------------------------------------------------

fn discover(t: FakeTarget, path: &str) -> sinter::discover::Discovery {
    let cfg = discover_cfg(path);
    let mut e = Engine::new(sinter::discover::empty_model(), opts(Mode::Plan, t)).unwrap();
    e.discover(&cfg).unwrap()
}

fn discover_cfg(path: &str) -> sinter::discover::DiscoverConfig {
    sinter::discover::DiscoverConfig {
        profiles: [sinter::discover::Profile::Files].into_iter().collect(),
        include_paths: vec![path.to_string()],
        host_label: "web01".into(),
        collected_at: "2026-12-21T00:00:00Z".into(),
    }
}

/// Plain discover takes in public certificates and keys under every usual
/// name, and the snapshot reader accepts what the writer wrote.
#[test]
fn discover_takes_in_public_material() {
    for (path, content) in [
        (SITE, cert_pem(1)),
        ("/etc/pki/tls/certs/site.crt", cert_pem(1)),
        ("/etc/pki/tls/certs/chain.pem", chain_pem()),
        ("/etc/pki/tls/certs/verify.pem", public_key_pem()),
        ("/etc/ssh/ssh_host_ed25519_key.pub", ssh_public_line()),
    ] {
        let d = discover(target_with(path, &content), path);
        assert_eq!(d.resources.len(), 1, "{path}: {:?}", d.unsupported);
        let with = &d.resources[0].with;
        assert_eq!(
            with.get("content"),
            Some(&sinter::value::Value::Str(content.clone())),
            "{path}"
        );
        let snap = sinter::discover::snapshot(
            &d,
            &discover_cfg(path),
            &sinter::facts::Facts::empty_for_tests(),
            &[],
        );
        let bytes = serde_json::to_vec_pretty(&snap).unwrap();
        let s = sinter::snapshot_cli::parse(&bytes);
        assert!(s.is_ok(), "{path}: snapshot refused: {:?}", s.err());
    }
}

/// Private keys, mixtures and unknown content stay excluded, under a key
/// name or any other name, and their content is never shown.
#[test]
fn discover_still_excludes_private_and_unknown_material() {
    for (path, content) in [
        (SITE, PRIVATE.to_string()),
        (SITE, format!("{}{}", cert_pem(1), PRIVATE)),
        (SITE, corrupt_cert()),
        (SITE, "x sinter-synthetic-test\n".to_string()),
        ("/etc/pki/tls/certs/site.crt", PRIVATE.to_string()),
        ("/etc/pki/tls/certs/site.crt", corrupt_cert()),
        ("/etc/ssh/ssh_host_ed25519_key.pub", PRIVATE.to_string()),
        ("/etc/ssh/ssh_host_ed25519_key", ssh_public_line()),
        ("/etc/pki/tls/certs/site.key", cert_pem(1)),
    ] {
        let d = discover(target_with(path, &content), path);
        assert!(d.resources.is_empty(), "{path}: taken in: {content}");
        let u = d.unsupported.iter().find(|u| u.key == path).unwrap();
        assert!(u.reason.starts_with("excluded"), "{path}: {u:?}");
        assert!(
            !format!("{d:?}").contains("sinter-synthetic-test"),
            "{path}: shown"
        );
    }
}
