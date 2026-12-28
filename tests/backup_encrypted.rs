//! Encrypted backups (`backup.recipients`, DESIGN §40.13) on a scripted
//! target: which copies are encrypted, what stays refused, and that nothing
//! but ciphertext is written. The real script is in `tests/backup_dedup.rs`
//! (Linux). Every key and secret is made here.
#![cfg(unix)]

use sinter::backup::{BackupReport, BackupStatus};
use sinter::engine::{Engine, Mode, RunOptions, RunReport, TargetSpec};
use sinter::error::SinterError;
use sinter::executor::FakeTarget;
use sinter::fakesys::{FakeFs, FakeKind};
use sinter::model::load_model;
use sinter::secrets;

const SECRET: &str = "SYNTHETIC-SECRET-DO-NOT-PRINT";
const LATEST: &str = "/var/backups/s/web01/latest";

struct Key {
    keys: secrets::Keys,
    public: String,
}

fn key() -> Key {
    let id = secrets::generate_identity();
    let mut keys = secrets::Keys::new();
    keys.add_identity_file(id.identity_file.expose()).unwrap();
    Key {
        public: id.recipient.to_text(),
        keys,
    }
}

fn base() -> FakeTarget {
    let mut t = FakeTarget::ubuntu2404()
        .with_fake_fs()
        .with_group("app", 1001)
        .with_user("app", 1001, 1001, "/home/app", "/bin/bash")
        .as_root();
    let fs = t.fs.as_mut().unwrap();
    for (path, mode, uid) in [
        ("/var", 0o755, 0),
        ("/var/backups", 0o755, 0),
        ("/etc", 0o755, 0),
        ("/etc/app", 0o755, 0),
        ("/etc/app/private", 0o700, 0),
        ("/home", 0o755, 0),
        ("/home/app", 0o700, 1001),
        ("/root", 0o700, 0),
    ] {
        fs.mkdir_node(path, mode, uid, uid);
    }
    let pem = format!("-----BEGIN PRIVATE KEY-----\n{SECRET}\n-----END PRIVATE KEY-----\n");
    for p in ["/etc/app/token", "/etc/app/tls.key", "/etc/app/private/x"] {
        fs.put_file(p, SECRET.as_bytes(), 0o600, 0, 0);
    }
    fs.put_file("/etc/app/both.pem", pem.as_bytes(), 0o600, 0, 0);
    fs.put_file("/etc/app/plain", b"plain", 0o640, 0, 0);
    fs.put_file("/home/app/tls.key", SECRET.as_bytes(), 0o600, 1001, 1001);
    t
}

fn again(fs: FakeFs) -> FakeTarget {
    let mut t = base();
    t.fs = Some(fs);
    t
}

/// A recipe that writes `/etc/app/token` as a secret.
fn run(mode: Mode, id: &str, backup: &str, t: FakeTarget) -> Result<RunReport, SinterError> {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("r.yaml");
    std::fs::write(
        &p,
        format!(
            "version: 1\nbackup:\n  directory: /var/backups/s\n{backup}resources:\n  - {{ id: tok, type: file, sensitive: true, with: {{ path: /etc/app/token, content: NEW-{SECRET}, mode: \"0600\" }} }}\n"
        ),
    )
    .unwrap();
    Engine::new(
        load_model(&p)?,
        RunOptions {
            mode,
            sudo: false,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(t),
        },
    )?
    .with_backup_run_id(id.to_string())
    .with_backup_host("web01".to_string())
    .run()
}

fn apply(id: &str, backup: &str, t: FakeTarget) -> Result<RunReport, SinterError> {
    run(Mode::Apply, id, backup, t)
}

fn report(r: &RunReport) -> &BackupReport {
    r.backup.as_ref().unwrap()
}

fn paths(key: &str, list: &str) -> String {
    format!("  recipients: [{key}]\n  paths: [{list}]\n")
}

/// Nothing readable of the secret in the store or in what the run says.
fn clean(r: &RunReport) {
    for (p, n) in &r.fake_fs.as_ref().unwrap().nodes {
        if let (true, FakeKind::File(b)) = (p.starts_with("/var/backups"), &n.kind) {
            assert!(!String::from_utf8_lossy(b).contains(SECRET), "{p}");
        }
    }
    let said = format!("{:?}{:?}", r.commands, r.backup);
    assert!(!said.contains(SECRET), "{said}");
    use sinter::output::{render_apply, OutputFormat, RenderOptions};
    for format in [OutputFormat::Text, OutputFormat::Json] {
        let ro = RenderOptions {
            verbose: true,
            format,
            color: false,
        };
        let mut out = Vec::new();
        render_apply(r, &ro, &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(!out.contains(SECRET), "{out}");
        assert!(out.contains("encrypted"), "{out}");
    }
}

#[test]
fn a_secret_file_is_kept_as_ciphertext_with_its_attributes() {
    let k = key();
    let list =
        "/etc/app/token, /etc/app/tls.key, /etc/app/both.pem, /etc/app/private/x, /etc/app/plain";
    let r = apply("r1", &paths(&k.public, list), base()).unwrap();
    clean(&r);
    let fs = r.fake_fs.as_ref().unwrap();
    for (i, p) in list.split(", ").enumerate() {
        let e = &report(&r).entries[i];
        assert_eq!(e.status, BackupStatus::BackedUp, "{p}");
        assert_eq!(e.encrypted, p != "/etc/app/plain", "{p}");
        if !e.encrypted {
            assert_eq!(e.destination.as_deref(), Some(&*format!("{LATEST}{p}")));
            continue;
        }
        let at = format!("{LATEST}{p}.age");
        assert_eq!(e.destination.as_deref(), Some(&*at));
        assert_eq!(fs.nodes[&at].mode & 0o777, 0o600);
        let plain = secrets::decrypt(&fs.file_bytes(&at).unwrap(), &k.keys).unwrap();
        assert_eq!(
            plain.expose(),
            base().fs.unwrap().file_bytes(p).unwrap(),
            "{p}"
        );
        assert!(!fs.nodes.contains_key(&format!("{LATEST}{p}")));
    }
}

#[test]
fn an_unchanged_file_keeps_its_copy_and_any_change_makes_another() {
    let k = key();
    let b = paths(&k.public, "/etc/app/tls.key");
    let mut fs = apply("r0", &b, base()).unwrap().fake_fs.unwrap();
    let copy = fs.file_bytes(&format!("{LATEST}/etc/app/tls.key.age"));
    for i in 1..4 {
        let r = apply(&format!("r{i}"), &b, again(fs)).unwrap();
        assert_eq!(report(&r).entries[0].status, BackupStatus::Unchanged);
        assert!(report(&r).entries[0].encrypted);
        fs = r.fake_fs.unwrap();
    }
    assert_eq!(
        fs.file_bytes(&format!("{LATEST}/etc/app/tls.key.age")),
        copy
    );
    // Another content, then another recipient of the same content.
    fs.put_file("/etc/app/tls.key", b"SYNTHETIC-2", 0o600, 0, 0);
    let r = apply("c1", &b, again(fs)).unwrap();
    let e = &report(&r).entries[0];
    assert_eq!(e.status, BackupStatus::Updated);
    let old = e.previous.clone().unwrap();
    assert!(old.starts_with(&format!("{LATEST}/etc/app/tls.key.age.2")));
    let fs = r.fake_fs.unwrap();
    let before = secrets::decrypt(&fs.file_bytes(&old).unwrap(), &k.keys).unwrap();
    assert_eq!(before.expose(), SECRET.as_bytes());
    let other = key();
    let r = apply("c2", &paths(&other.public, "/etc/app/tls.key"), again(fs)).unwrap();
    assert_eq!(report(&r).entries[0].status, BackupStatus::Updated);
    let fs = r.fake_fs.unwrap();
    let now = fs
        .file_bytes(&format!("{LATEST}/etc/app/tls.key.age"))
        .unwrap();
    assert!(secrets::decrypt(&now, &k.keys).is_err());
    assert!(secrets::decrypt(&now, &other.keys).is_ok());
}

#[test]
fn a_run_directory_gets_the_encrypted_copy_too() {
    let k = key();
    let b = format!(
        "  timestamp: true\n{}",
        paths(&k.public, "/etc/app/tls.key")
    );
    let r = apply("r1", &b, base()).unwrap();
    clean(&r);
    assert_eq!(
        report(&r).entries[0].destination.as_deref(),
        Some("/var/backups/s/web01/r1/etc/app/tls.key.age")
    );
}

#[test]
fn encrypt_true_encrypts_an_ordinary_file() {
    let k = key();
    let b = format!(
        "  recipients: [{}]\n  paths: [{{ path: /etc/app/plain, encrypt: true }}]\n",
        k.public
    );
    let r = apply("r1", &b, base()).unwrap();
    assert!(report(&r).entries[0].encrypted);
    // Without recipients it is refused, never kept in plain text.
    let e = apply(
        "r1",
        "  paths: [{ path: /etc/app/plain, encrypt: true }]\n",
        base(),
    )
    .err()
    .unwrap();
    assert!(e.message.contains("backup.recipients"), "{}", e.message);
}

#[test]
fn without_recipients_the_refusal_stays_and_names_the_way() {
    for p in ["/etc/app/token", "/etc/app/tls.key", "/etc/app/both.pem"] {
        for mode in [Mode::Plan, Mode::Apply] {
            let e = run(mode, "r1", &format!("  paths: [{p}]\n"), base())
                .err()
                .unwrap();
            assert!(e.message.contains("backup_covers_secret"), "{}", e.message);
            assert!(e.message.contains("backup.recipients"), "{}", e.message);
            assert!(!e.message.contains(SECRET));
        }
    }
}

#[test]
fn what_no_recipient_makes_acceptable_stays_refused() {
    let k = key();
    for (p, says) in [
        // A directory with a secret in it, key directories.
        ("/etc/app", "declare exactly that file"),
        ("/etc/app/token/x", "covers a file"),
        ("/etc/shadow/x", "shadow password files"),
        ("/etc/ssh", "SSH host private keys"),
        ("/etc/app/private", "private keys by convention"),
        ("/root/.ssh", "private keys by convention"),
        // Another account's tree, where the file could be swapped.
        ("/home/app/tls.key", "the directory tree of uid 1001"),
    ] {
        let e = apply("r1", &paths(&k.public, p), base()).err().unwrap();
        assert!(e.message.contains(says), "{p}: {}", e.message);
    }
    // A link is not read through, and no directory is encrypted.
    let mut t = base();
    let fs = t.fs.as_mut().unwrap();
    fs.put_symlink("/etc/app/ln.key", "/etc/app/token", 0, 0);
    fs.mkdir_node("/etc/app/d.key", 0o755, 0, 0);
    for p in ["/etc/app/ln.key", "/etc/app/d.key"] {
        let e = apply("r1", &paths(&k.public, p), t.clone()).err().unwrap();
        assert!(e.message.contains("only a regular file"), "{}", e.message);
        assert!(e.message.contains("no resource was executed"));
    }
}

#[test]
fn the_name_of_an_encrypted_copy_is_not_shared() {
    let k = key();
    for list in [
        "/etc/app/token, /etc/app/token.age",
        "/etc/app/both.pem, /etc/app/both.pem.age",
    ] {
        for mode in [Mode::Plan, Mode::Apply] {
            let e = run(mode, "r1", &paths(&k.public, list), base())
                .err()
                .unwrap();
            assert!(e.message.contains(".age, which is where"), "{}", e.message);
        }
    }
    // Across runs: an ordinary file of that name was kept first.
    let mut t = base();
    t.fs.as_mut()
        .unwrap()
        .put_file("/etc/app/tls.key.age", b"other", 0o600, 0, 0);
    let plain = "  paths: [/etc/app/tls.key.age]\n";
    let fs = apply("r1", plain, t).unwrap().fake_fs.unwrap();
    let e = apply("r2", &paths(&k.public, "/etc/app/tls.key"), again(fs))
        .err()
        .unwrap();
    assert!(e.message.contains("other kind"), "{}", e.message);
}

#[test]
fn a_bad_recipient_is_refused_and_a_private_key_never_repeated() {
    let made = secrets::generate_identity().identity_file;
    let private = String::from_utf8(made.expose().to_vec()).unwrap();
    let private = private
        .lines()
        .find(|l| l.starts_with("AGE-SECRET-KEY-"))
        .unwrap()
        .to_string();
    for (bad, says) in [
        ("[age1nonsense]".to_string(), "not an age public key"),
        ("[]".to_string(), "non-empty list"),
        ("age1x".to_string(), "non-empty list"),
        ("[3]".to_string(), "not an age public key"),
        (format!("[{private}]"), "is a private key"),
    ] {
        let e = apply(
            "r1",
            &format!("  recipients: {bad}\n  paths: [/etc/app/tls.key]\n"),
            base(),
        )
        .err()
        .unwrap();
        assert!(e.message.contains(says), "{}", e.message);
        assert!(!e.message.contains(&private));
    }
}

#[test]
fn plan_says_encrypted_and_neither_reads_nor_writes() {
    let k = key();
    let b = paths(&k.public, "/etc/app/token, /etc/app/plain");
    let before: Vec<String> = base().fs.unwrap().nodes.keys().cloned().collect();
    let r = run(Mode::Plan, "p", &b, base()).unwrap();
    let e = &report(&r).entries;
    assert!(e[0].encrypted && !e[1].encrypted);
    assert_eq!(
        e[0].destination.as_deref(),
        Some(&*format!("{LATEST}/etc/app/token.age"))
    );
    assert!(!r.commands.iter().any(|c| c.program.ends_with("/dd")));
    let after: Vec<String> = r.fake_fs.unwrap().nodes.keys().cloned().collect();
    assert_eq!(before, after);
}

#[test]
fn an_earlier_plaintext_copy_is_named_and_kept() {
    let k = key();
    let mut fs = base().fs.unwrap();
    fs.mkdir_node("/var/backups/s", 0o700, 0, 0);
    let old = "/var/backups/s/20260101T000000Z-00000000/etc/app/tls.key";
    let mut at = String::from("/var/backups/s");
    for d in ["20260101T000000Z-00000000", "etc", "app"] {
        at = format!("{at}/{d}");
        fs.mkdir_node(&at, 0o700, 0, 0);
    }
    fs.put_file(old, b"earlier", 0o600, 0, 0);
    let r = apply("r1", &paths(&k.public, "/etc/app/tls.key"), again(fs)).unwrap();
    let note = report(&r).entries[0].note.clone().unwrap();
    assert!(
        note.contains("1 earlier plaintext copy is") && note.contains(old),
        "{note}"
    );
    assert!(r.fake_fs.unwrap().nodes.contains_key(old));
}

#[test]
fn the_rules_across_recipes_need_encrypt_true() {
    use sinter::backup::{backup_conflict, Encryption, SecretWrite};
    use std::collections::{BTreeMap, BTreeSet};
    let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let sw = |p: Option<&str>| SecretWrite {
        resource: "r".into(),
        path: p.map(str::to_string),
        area: sinter::backup::Area::Anywhere,
    };
    let to: BTreeMap<String, Vec<String>> = [("/srv/a", "k"), ("/srv/b", "k")]
        .map(|(p, k)| (p.to_string(), vec![k.to_string()]))
        .into();
    let none = BTreeSet::new();
    let one: BTreeSet<String> = ["/srv/a".to_string()].into();
    let both: BTreeSet<String> = v(&["/srv/a", "/srv/b"]).into_iter().collect();
    let enc = |declared| Encryption {
        recipients: &to,
        declared,
        secrets: &[],
    };
    let other = [sw(Some("/srv/a"))];
    let m = backup_conflict(&v(&["/srv/a"]), &other, &enc(&none)).unwrap();
    assert!(m.contains("declare it with encrypt: true"), "{m}");
    assert_eq!(backup_conflict(&v(&["/srv/a"]), &other, &enc(&one)), None);
    // A secret whose place is unknown: only what is encrypted.
    let unknown = [sw(None)];
    let all = v(&["/srv/a", "/srv/b"]);
    let m = backup_conflict(&all, &unknown, &enc(&one)).unwrap();
    assert!(m.contains("backup path /srv/b may cover"), "{m}");
    assert_eq!(backup_conflict(&all, &unknown, &enc(&both)), None);
}

/// A secret whose file is not known is still known to be within the area its
/// resource type writes: sudoers and other paths outside it are backed up.
#[test]
fn a_secret_of_unknown_place_refuses_only_its_area() {
    let plan = |resource: &str, path: &str| {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("r.yaml");
        let to = secrets::generate_identity().recipient;
        let sealed = secrets::encrypt_to_recipients(b"x", &[to]).unwrap();
        std::fs::write(d.path().join("v.age"), sealed).unwrap();
        std::fs::write(
            &p,
            format!("version: 1\nbackup:\n  directory: /srv/s\n  paths: [{path}]\nresources:\n  - {{ id: res, {resource} }}\n"),
        )
        .unwrap();
        load_model(&p).map_err(|e| e.message).and_then(|m| {
            Engine::new(
                m,
                RunOptions {
                    mode: Mode::Plan,
                    sudo: false,
                    target: TargetSpec { ssh: None },
                    verbose: false,
                    fault: None,
                    fake_target: Some(base()),
                },
            )
            .map(|_| ())
            .map_err(|e| e.message)
        })
    };
    for (resource, inside) in [
        ("type: hostname, sensitive: true, with: { name: h1 }", "/etc/hostname"),
        ("type: locale, sensitive: true, with: { lang: C.UTF-8 }", "/etc/default/locale"),
        ("type: timezone, sensitive: true, with: { name: Asia/Tokyo }", "/etc/localtime"),
        ("type: tuned, sensitive: true, with: { profile: balanced }", "/etc/tuned/active_profile"),
        ("type: crypto_policy, sensitive: true, with: { policy: DEFAULT }", "/etc/crypto-policies/config"),
        ("type: nm_connection, sensitive: true, with: { name: lan, zone: public }", "/etc/NetworkManager/system-connections/lan.nmconnection"),
        ("type: dnf_module, sensitive: true, with: { name: nodejs, stream: '20', state: enabled }", "/etc/dnf/modules.d/nodejs.module"),
        ("type: selinux_boolean, sensitive: true, with: { name: httpd_can_network_connect, value: true }", "/etc/selinux/targeted"),
        ("type: selinux_port, sensitive: true, with: { port: 8181, setype: http_port_t }", "/etc/selinux/targeted"),
        ("type: kernel_module, sensitive: true, with: { name: dummy }", "/etc/modules-load.d"),
        ("type: postgresql_role, with: { name: app, password_verifier: { secret: v.age } }", "/etc/postgresql"),
    ] {
        for free in ["/etc/sudoers", "/etc/sudoers.d/admin", "/etc/sudoers.d", "/etc/ssh/sshd_config"] {
            assert_eq!(plan(resource, free), Ok(()), "{resource}: {free}");
        }
        // The files of a kernel_module are known, and none is below /var.
        let known = resource.contains("kernel_module");
        let state: &[&str] = if known { &[] } else { &["/var/lib", "/var"] };
        for hit in [inside, "/", "/etc"].iter().chain(state).copied() {
            let m = plan(resource, hit).expect_err(&format!("{resource}: {hit}"));
            let root = m.contains("the root directory cannot be backed up");
            assert!(m.starts_with("backup_covers_secret: ") || hit == "/" && root, "{m}");
            if hit == inside {
                assert!(m.contains("resource res "), "{m}");
                assert!(m.contains("encrypt") && m.contains("backup.recipients"), "{m}");
            }
        }
    }
    // Outside /etc nothing is known of the data directory of a cluster.
    let role = sinter::backup::SecretWrite {
        resource: "r".into(),
        path: None,
        area: sinter::backup::Area::of_type("postgresql_role"),
    };
    for (p, refused) in [
        ("/srv/x", true),
        ("/opt/db", true),
        ("/data", true),
        ("/etc/pgdata", true),
        ("/etc/app/x", false),
    ] {
        let m =
            sinter::backup::secret_backup_conflict(&[p.to_string()], std::slice::from_ref(&role));
        assert_eq!(m.is_some(), refused, "{p}: {m:?}");
    }
    // A type nobody described can write anywhere.
    assert_eq!(
        sinter::backup::Area::of_type("new_type"),
        sinter::backup::Area::Anywhere
    );
}

/// The old password hashes: judged by what the host has, not by the name.
#[test]
fn old_password_hashes_are_refused_only_where_there_are_any() {
    const OLD: &str = "/etc/security/opasswd";
    let host = |old: Option<&[u8]>| {
        let mut t = base();
        let fs = t.fs.as_mut().unwrap();
        fs.mkdir_node("/etc/security", 0o755, 0, 0);
        fs.put_file("/etc/security/limits.conf", b"# limits", 0o644, 0, 0);
        if let Some(b) = old {
            fs.put_file(OLD, b, 0o600, 0, 0);
        }
        t
    };
    let latest = "/var/backups/s/web01/latest";
    let k = key();
    // `/etc/app/token` is written as a secret by the recipe, not backed up here.
    let plain = |p: &str| format!("  paths: [{p}]\n");
    for old in [None, Some(b"".as_slice())] {
        for p in ["/etc/security", OLD] {
            run(Mode::Plan, "r1", &plain(p), host(old)).unwrap();
            let r = apply("r1", &plain(p), host(old)).unwrap();
            let fs = r.fake_fs.as_ref().unwrap();
            // The fake target copies a directory without its files.
            assert_eq!(
                fs.nodes.contains_key(&format!("{latest}{p}")),
                p != OLD || old.is_some()
            );
        }
    }
    let refused = |p: &str, backup: &str, t: &FakeTarget, says: &str| {
        for mode in [Mode::Plan, Mode::Apply] {
            let m = run(mode, "r1", backup, t.clone()).err().unwrap().message;
            assert!(
                m.contains("backup_covers_secret") && m.contains(OLD),
                "{p}: {m}"
            );
            assert!(
                m.contains(says) && m.contains("backup.recipients"),
                "{p}: {m}"
            );
            assert!(!m.contains(SECRET), "{m}");
        }
    };
    let full = host(Some(SECRET.as_bytes()));
    for p in ["/etc/security", OLD] {
        refused(p, &plain(p), &full, "holds old password hashes");
    }
    // A directory has no encrypted copy; the file has.
    refused(
        "/etc/security",
        &paths(&k.public, "/etc/security"),
        &full,
        "holds old password hashes",
    );
    let r = apply("r1", &paths(&k.public, OLD), full.clone()).unwrap();
    assert!(r
        .fake_fs
        .as_ref()
        .unwrap()
        .nodes
        .contains_key(&format!("{latest}{OLD}.age")));
    clean(&r);
    // The other files are free.
    apply("r1", &plain("/etc/security/limits.conf"), full).unwrap();
    // What cannot be examined is refused.
    let mut link = host(None);
    link.fs
        .as_mut()
        .unwrap()
        .put_symlink(OLD, "/etc/app/plain", 0, 0);
    refused(
        "a link",
        &plain("/etc/security"),
        &link,
        "could not be examined",
    );
    let mut open = host(Some(b""));
    open.fs
        .as_mut()
        .unwrap()
        .mkdir_node("/etc/security", 0o777, 0, 0);
    refused(
        "a writable parent",
        &plain(OLD),
        &open,
        "could not be examined",
    );
}
