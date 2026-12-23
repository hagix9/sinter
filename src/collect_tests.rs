//! Encrypted collection against the scripted target (v1.18.0 MIG-E2/E3).
//! Synthetic data only: keys, identities and hashes are generated or made up
//! at test time and carry the marker `sinter-synthetic-test`.

use super::*;
use crate::collect_format::{ContainerReader, Record, Status};
use crate::engine::{Engine, Mode, RunOptions, TargetSpec};
use crate::executor::{CommandRecord, FakeTarget, FsEventAction};
use crate::secrets::{GeneratedIdentity, Keys};
use std::collections::VecDeque;

/// A synthetic canary that must never leave the encrypted artifact.
const CANARY: &str = "SINTERCANARY-collect-9d1e";

fn hash6() -> String {
    format!("$6$synthsalt${}", "A1./".repeat(21) + "zz")
}

fn hashy() -> String {
    format!("$y$j9T$synthsalt${}", "B2./".repeat(10) + "abc")
}

fn ident() -> GeneratedIdentity {
    crate::secrets::generate_identity()
}

fn keys(g: &GeneratedIdentity) -> Keys {
    let mut k = Keys::new();
    k.add_identity_file(g.identity_file.expose()).unwrap();
    k
}

/// The scripted prompter (the crate-private seam of design §15.3).
struct Answers {
    interactive: bool,
    lines: VecDeque<String>,
    prompts: Vec<String>,
}

impl Answers {
    fn yes(recipients: &[String]) -> Self {
        let mut lines: VecDeque<String> = VecDeque::new();
        lines.push_back("yes".into());
        for r in recipients {
            lines.push_back(r[r.len() - 8..].to_string());
        }
        Answers {
            interactive: true,
            lines,
            prompts: Vec::new(),
        }
    }
}

impl Prompter for Answers {
    fn interactive(&self) -> bool {
        self.interactive
    }
    fn read_secret(&mut self, _prompt: &str) -> std::io::Result<Zeroizing<String>> {
        Err(std::io::Error::other("no secrets are asked"))
    }
    fn read_line(&mut self, prompt: &str) -> std::io::Result<String> {
        self.prompts.push(prompt.to_string());
        self.lines
            .pop_front()
            .ok_or_else(|| std::io::Error::other("no more answers"))
    }
}

const HOST_KEY_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Rocky 10 as root with the shadow family, a host key and an application
/// tree (all synthetic).
fn host() -> FakeTarget {
    let mut t = FakeTarget::rocky10()
        .as_root()
        .with_fake_fs()
        .with_fs_dir("/srv")
        .with_fs_dir("/srv/app")
        .with_fs_dir("/srv/app/conf")
        .with_fs_dir("/srv/app/empty")
        .with_fs_dir("/etc/ssh")
        .with_fs_dir("/etc/security")
        .with_fs_dir("/home")
        .with_group("app", 1001)
        .with_user("alice", 1001, 1001, "/home/alice", "/bin/bash")
        .with_shadow("alice", &format!("!{}", hash6()));
    t.manager.net.host_key_sha256 = Some(HOST_KEY_HEX.to_string());
    // MIG-R1 F-03: the measured environment (Rocky 10 aarch64).
    t.arch = "aarch64".to_string();
    // MIG-R1 F-07: `sshd -T` of a stock configuration (synthetic).
    t.program_outputs.insert(
        "/usr/sbin/sshd".to_string(),
        sshd_t(&["/etc/ssh/ssh_host_ed25519_key"]),
    );
    // V19-MIG-14: the running daemon offers exactly that key.
    serve_host_keys(
        &mut t,
        &["/etc/ssh/ssh_host_ed25519_key"],
        &["/etc/ssh/ssh_host_ed25519_key"],
    );
    let fs = t.fs.as_mut().unwrap();
    fs.put_file("/etc/shadow", b"root:!*:19000::::::\n", 0o000, 0, 0);
    fs.put_file("/etc/gshadow", b"root:::\n", 0o000, 0, 0);
    fs.put_file("/etc/security/opasswd", b"", 0o600, 0, 0);
    fs.put_file(
        "/etc/ssh/ssh_host_ed25519_key",
        b"-----BEGIN OPENSSH PRIVATE KEY-----\nsinter-synthetic-test\n-----END OPENSSH PRIVATE KEY-----\n",
        0o600,
        0,
        0,
    );
    fs.put_file(
        "/etc/ssh/ssh_host_ed25519_key.pub",
        b"ssh-ed25519 AAAA sinter-synthetic-test\n",
        0o644,
        0,
        0,
    );
    fs.put_file(
        "/etc/machine-id",
        b"00112233445566778899aabbccddeeff\n",
        0o444,
        0,
        0,
    );
    fs.put_file(
        "/srv/app/conf/app.conf",
        format!("token = {}\n", CANARY).as_bytes(),
        0o640,
        0,
        1001,
    );
    fs.put_file(
        "/srv/app/日本語 ファイル.txt",
        "こんにちは\n".as_bytes(),
        0o644,
        0,
        0,
    );
    fs.put_file(
        "/srv/app/binary.bin",
        &(0..=255u8).collect::<Vec<u8>>(),
        0o600,
        0,
        0,
    );
    fs.put_file("/srv/app/empty.txt", b"", 0o644, 0, 0);
    fs.put_symlink("/srv/app/rel", "conf/app.conf", 0, 0);
    fs.put_symlink("/srv/app/abs", "/etc/hostname", 0, 0);
    fs.put_symlink("/srv/app/dangling", "nowhere", 0, 0);
    fs.put_symlink("/srv/app/loop", "loop", 0, 0);
    fs.put_symlink("/srv/app/out", "../../etc/shadow", 0, 0);
    t
}

/// The synthetic public key of the HostKey at `path` (sinter-synthetic-test:
/// a made-up blob, unique per path, not a real key).
fn synth_pub(path: &str) -> String {
    let tag: String = path.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    format!("ssh-ed25519 AAAAC3NzaC1sinterSyntheticTest{}", tag)
}

fn ok_out(stdout: String) -> crate::executor::Output {
    crate::executor::Output {
        completion: crate::executor::Completion::Exited(0),
        stdout: stdout.into_bytes(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

/// V19-MIG-14: `ssh-keygen -y` answers the public key of every path in
/// `listed`, and `ssh-keyscan` of the local listener answers the keys of
/// `offered` (the running daemon).
fn serve_host_keys(t: &mut FakeTarget, listed: &[&str], offered: &[&str]) {
    for p in listed {
        t.path_observation_overrides.insert(
            ("ssh-keygen".to_string(), p.to_string()),
            // Twice: once for the check, once more for the re-check before
            // a keyscan retry (MIG14-R1-M01).
            vec![ok_out(format!("{} root@synthetic\n", synth_pub(p))); 2].into(),
        );
    }
    let scan: String = offered
        .iter()
        .map(|p| format!("127.0.0.1 {}\n", synth_pub(p)))
        .collect();
    t.observation_overrides
        .insert("ssh-keyscan".to_string(), vec![ok_out(scan)].into());
}

/// A synthetic `sshd -T` output listing `keys` as HostKey.
fn sshd_t(keys: &[&str]) -> crate::executor::Output {
    let mut out = String::from(
        "port 22\naddressfamily any\nlistenaddress [::]:22\nlistenaddress 0.0.0.0:22\n",
    );
    for k in keys {
        out.push_str(&format!("hostkey {}\n", k));
    }
    out.push_str("permitrootlogin prohibit-password\n");
    crate::executor::Output {
        completion: crate::executor::Completion::Exited(0),
        stdout: out.into_bytes(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

fn config(roots: &[&str], users: &[&str], out: &Path, r: &[String]) -> CollectConfig {
    CollectConfig {
        mode: SecretsMode::Encrypt,
        roots: roots.iter().map(|s| s.to_string()).collect(),
        excludes: vec![],
        users: users.iter().map(|s| s.to_string()).collect(),
        allow_private_keys: false,
        allow_host_keys: false,
        purpose: Purpose::Restore,
        recipients: r.to_vec(),
        output: Some(out.to_path_buf()),
        host_label: "web01".into(),
        host_label_generic: false,
        created_at: "2026-12-06T00:00:00Z".into(),
    }
}

fn opts(t: FakeTarget, sudo: bool) -> RunOptions {
    RunOptions {
        mode: Mode::Plan,
        sudo,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(t),
    }
}

/// A temporary directory with an allow-list listing `r`.
fn allow_list(r: &[String]) -> (tempfile::TempDir, AllowList) {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("discover-recipients");
    std::fs::write(&p, format!("# synthetic\n{}\n", r.join("\n"))).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    let uid = unsafe { libc::geteuid() };
    let a = AllowList::at(&p, d.path(), uid);
    (d, a)
}

fn no_allow_list() -> AllowList {
    AllowList::at(
        Path::new("/nonexistent-sinter-test/discover-recipients"),
        Path::new("/"),
        0,
    )
}

struct Run {
    result: Result<CollectOutcome>,
    log: Vec<CommandRecord>,
    prompts: Vec<String>,
}

fn run_with(t: FakeTarget, sudo: bool, cfg: &CollectConfig, allow: &AllowList, a: Answers) -> Run {
    let v = validate(cfg, allow).expect("valid configuration");
    let mut e = Engine::new(crate::discover::empty_model(), opts(t, sudo)).unwrap();
    let mut a = a;
    let result = e.collect_secrets(cfg, &v, &mut a);
    Run {
        result,
        log: e.fs.log(),
        prompts: a.prompts,
    }
}

fn run(t: FakeTarget, cfg: &CollectConfig) -> Run {
    // Owner #6 D-7: every encrypted collection needs the allow-list.
    let (_d, allow) = allow_list(&cfg.recipients);
    run_with(t, false, cfg, &allow, Answers::yes(&cfg.recipients))
}

/// Everything the artifact holds, decrypted with `g`.
struct Opened {
    header: Header,
    entries: Vec<Entry>,
    data: BTreeMap<String, Vec<u8>>,
    accounts: Vec<Account>,
    hashes: Vec<Vec<u8>>,
    exclusions: Vec<Exclusion>,
    trailer: Trailer,
}

fn open(path: &Path, g: &GeneratedIdentity) -> Opened {
    let ct = std::fs::read(path).unwrap();
    let dec = crate::secrets::decrypt_stream(&ct[..], &keys(g), cf::max_plaintext_bytes()).unwrap();
    let mut r = ContainerReader::new(dec);
    let mut o = Opened {
        header: r.header().cloned().unwrap_or_else(|| {
            // The header is read with the first record.
            Header {
                schema: String::new(),
                artifact_id: String::new(),
                created_at: String::new(),
                sinter_version: String::new(),
                source: Source {
                    host_label: String::new(),
                    host_label_generic: false,
                    ssh_host_key_sha256: None,
                    ssh_host_key_algorithm: None,
                    machine_id: None,
                    os_id: None,
                    os_version: None,
                    arch: None,
                    connected_as_root: false,
                    sudo: false,
                },
                purpose: Purpose::Restore,
                permissions: Permissions {
                    private_keys: false,
                    host_keys: false,
                },
                selections: Selections {
                    roots: vec![],
                    excludes: vec![],
                    users: vec![],
                },
                recipients: vec![],
                limits: Limits::v1(),
            }
        }),
        entries: vec![],
        data: BTreeMap::new(),
        accounts: vec![],
        hashes: vec![],
        exclusions: vec![],
        trailer: Trailer {
            status: Status::Complete,
            failed_count: 0,
            excluded_count: 0,
            counts: Default::default(),
            data_bytes: 0,
            sha256: String::new(),
        },
    };
    let mut last_file = None;
    while let Some(rec) = r.next_record().unwrap() {
        match rec {
            Record::Header(h) => o.header = *h,
            Record::Entry(e) => {
                last_file = Some(e.path.clone());
                o.entries.push(*e);
            }
            Record::Data(d) => {
                o.data.insert(last_file.clone().unwrap(), d.to_vec());
            }
            Record::Account(a) => o.accounts.push(*a),
            Record::Hash(h) => o.hashes.push(h.to_vec()),
            Record::Exclusion(x) => o.exclusions.push(*x),
            Record::Trailer(_) => {}
        }
    }
    o.trailer = r.finish().unwrap();
    o
}

fn reason_of(o: &Opened, path: &str) -> Option<Reason> {
    o.exclusions
        .iter()
        .find(|x| x.path.as_deref() == Some(path))
        .map(|x| x.reason)
}

/// Only the artifact and its sidecar are in `dir` (no temporary file).
fn only_artifact(dir: &Path, out: &Path) {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    let mut want = vec![
        out.file_name().unwrap().to_string_lossy().into_owned(),
        cf::sidecar_path(out)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned(),
    ];
    want.sort();
    assert_eq!(names, want);
}

fn empty_dir(dir: &Path) {
    let names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(
        names.is_empty(),
        "nothing may be left in the output directory: {names:?}"
    );
}

/// No canary in anything the run shows or records outside the artifact.
fn no_leak(r: &Run) {
    let text = format!(
        "{:?} {:?} {:?}",
        r.result.as_ref().map(|o| (&o.notes, &o.preview)),
        r.log,
        r.prompts
    );
    assert!(!text.contains(CANARY), "canary leaked");
    assert!(!text.contains("$6$synthsalt"), "hash leaked");
    assert!(
        !text.contains("sinter-synthetic-test\n-----END"),
        "key leaked"
    );
    for c in &r.log {
        if c.program.contains("dd") || c.args.iter().any(|a| a == "shadow") {
            panic!("a secret read was recorded unredacted: {:?}", c);
        }
    }
}

fn setup() -> (GeneratedIdentity, Vec<String>, tempfile::TempDir, PathBuf) {
    let g = ident();
    let r = vec![g.recipient.to_text()];
    let d = tempfile::tempdir().unwrap();
    let out = d.path().join("web01.age");
    (g, r, d, out)
}

// ---------------------------------------------------------------------------

#[test]
fn a_tree_and_a_user_round_trip_through_the_artifact() {
    let (g, r, d, out) = setup();
    let cfg = config(&["/srv/app"], &["alice"], &out, &r);
    let (_al, allow) = allow_list(&r);
    let res = run_with(host(), false, &cfg, &allow, Answers::yes(&r));
    no_leak(&res);
    let o = res.result.as_ref().unwrap();
    assert_eq!(o.exit, 0, "{:?}", o.notes);
    let info = o.artifact.as_ref().unwrap();
    assert_eq!(info.trailer.status, Status::Complete);
    only_artifact(d.path(), &out);
    // The sidecar matches the ciphertext and names no path.
    let side = std::fs::read(info.sidecar.as_ref().unwrap()).unwrap();
    let sc = Sidecar::parse(&side).unwrap();
    let ct = std::fs::read(&out).unwrap();
    assert_eq!(cf::sha256_reader(&ct[..]).unwrap().0, sc.ciphertext_sha256);
    assert!(!String::from_utf8_lossy(&side).contains("/srv"));
    assert!(!ct.windows(CANARY.len()).any(|w| w == CANARY.as_bytes()));
    let a = open(&out, &g);
    assert_eq!(a.header.source.host_label, "web01");
    assert_eq!(
        a.header.source.ssh_host_key_sha256.as_deref(),
        Some("SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU")
    );
    assert_eq!(
        a.header.source.machine_id.as_deref(),
        Some("00112233445566778899aabbccddeeff")
    );
    assert_eq!(a.header.source.os_id.as_deref(), Some("rocky"));
    assert_eq!(
        a.data["/srv/app/conf/app.conf"],
        format!("token = {}\n", CANARY).into_bytes()
    );
    assert_eq!(
        a.data["/srv/app/日本語 ファイル.txt"],
        "こんにちは\n".as_bytes()
    );
    assert_eq!(
        a.data["/srv/app/binary.bin"],
        (0..=255u8).collect::<Vec<u8>>()
    );
    assert!(a.data["/srv/app/empty.txt"].is_empty());
    let e = |p: &str| {
        a.entries
            .iter()
            .find(|e| e.path == p)
            .unwrap_or_else(|| panic!("{p}"))
    };
    assert_eq!(e("/srv/app/empty").kind, Kind::Dir);
    assert_eq!(e("/srv/app/conf/app.conf").mode, "0640");
    assert_eq!(e("/srv/app/conf/app.conf").group.as_deref(), Some("app"));
    for (p, t) in [
        ("/srv/app/rel", "conf/app.conf"),
        ("/srv/app/abs", "/etc/hostname"),
        ("/srv/app/dangling", "nowhere"),
        ("/srv/app/loop", "loop"),
        ("/srv/app/out", "../../etc/shadow"),
    ] {
        assert_eq!(e(p).kind, Kind::Symlink);
        assert_eq!(e(p).link_target.as_deref(), Some(t));
    }
    // The locked user: the hash without the prefix, `locked: true`.
    assert_eq!(a.accounts.len(), 1);
    assert_eq!(a.accounts[0].state, AccountState::Hash);
    assert!(a.accounts[0].locked);
    assert_eq!(a.accounts[0].format.as_deref(), Some("sha512crypt"));
    assert_eq!(a.accounts[0].shadow_aging.last_change, Some(19000));
    assert_eq!(a.accounts[0].shadow_aging.max_days, Some(99999));
    assert_eq!(a.hashes, vec![hash6().into_bytes()]);
    // The confirmation showed the recipients and the host key.
    assert!(res.prompts[0].contains(&r[0]));
    assert!(res.prompts[0].contains("SHA256:47DEQ"));
    // Every content read went through the sink as a sensitive request.
    assert!(res.log.iter().any(|c| c.sensitive));
    // A wrong identity cannot open it.
    let other = ident();
    assert!(
        crate::secrets::decrypt_stream(&ct[..], &keys(&other), cf::max_plaintext_bytes()).is_err()
    );
}

#[test]
fn shadow_family_is_excluded_by_path_inode_and_content() {
    let (g, r, _d, out) = setup();
    let mut t = host()
        .with_fs_dir("/srv/app/backup")
        .with_fs_dir("/var")
        .with_fs_dir("/var/backups");
    {
        let fs = t.fs.as_mut().unwrap();
        fs.put_file("/srv/app/backup/shadow.rpmsave", b"x", 0o600, 0, 0);
        fs.put_file("/srv/app/backup/nshadow", b"x", 0o600, 0, 0);
        fs.put_file("/srv/app/backup/opasswd.1", b"x", 0o600, 0, 0);
        fs.put_file("/var/backups/gshadow.bak", b"x", 0o600, 0, 0);
        fs.put_hardlink("/etc/shadow", "/srv/app/backup/hard");
        fs.put_hardlink("/var/backups/gshadow.bak", "/srv/app/backup/hard2");
        fs.put_file(
            "/srv/app/backup/renamed",
            format!("alice:{}:19000:0:99999:7:::\n", hash6()).as_bytes(),
            0o600,
            0,
            0,
        );
        fs.put_file(
            "/srv/app/backup/renamed-g",
            b"wheel:!::root\nusers:*::\n",
            0o600,
            0,
            0,
        );
        fs.put_file(
            "/srv/app/htpasswd",
            format!("web:{}\n", hash6()).as_bytes(),
            0o600,
            0,
            0,
        );
    }
    let cfg = config(&["/srv/app"], &[], &out, &r);
    let res = run(t, &cfg);
    no_leak(&res);
    let o = res.result.unwrap();
    assert_eq!(o.exit, 4, "forbidden content is a failure");
    let a = open(&out, &g);
    assert_eq!(a.trailer.status, Status::Partial);
    for (p, why) in [
        ("/srv/app/backup/shadow.rpmsave", Reason::ForbiddenShadow),
        ("/srv/app/backup/nshadow", Reason::ForbiddenShadow),
        ("/srv/app/backup/opasswd.1", Reason::ForbiddenShadow),
        ("/srv/app/backup/hard", Reason::ForbiddenInode),
        ("/srv/app/backup/hard2", Reason::ForbiddenInode),
        ("/srv/app/backup/renamed", Reason::ForbiddenContent),
        ("/srv/app/backup/renamed-g", Reason::ForbiddenContent),
    ] {
        assert_eq!(reason_of(&a, p), Some(why), "{p}");
        assert!(!a.data.contains_key(p));
    }
    // htpasswd (two fields) is not shadow format.
    assert!(a.data.contains_key("/srv/app/htpasswd"));
}

#[test]
fn explicit_forbidden_and_pseudo_roots_refuse_before_contact() {
    let (_g, r, _d, out) = setup();
    for root in [
        "/etc/shadow",
        "/etc/gshadow-",
        "/etc/nshadow",
        "/etc/shadow.rpmsave",
        "/etc/security/opasswd",
        "/var/backups/shadow.bak",
        "/proc/1/environ",
        "/run/secrets",
        "/var/lib/samba/private/passdb.tdb",
    ] {
        let cfg = config(&[root], &[], &out, &r);
        let e = validate(&cfg, &no_allow_list()).unwrap_err();
        assert_eq!(e.kind, ErrorKind::Schema, "{root}");
    }
}

#[test]
fn validation_refusals() {
    let (_g, r, _d, out) = setup();
    let base = config(&["/srv/app"], &[], &out, &r);
    let bad = |f: &dyn Fn(&mut CollectConfig)| {
        let mut c = base.clone();
        f(&mut c);
        validate(&c, &no_allow_list()).map(|_| ()).unwrap_err().kind
    };
    assert_eq!(
        bad(&|c| c.roots = vec!["relative".into()]),
        ErrorKind::Schema
    );
    assert_eq!(
        bad(&|c| c.roots = vec!["/a/../b".into()]),
        ErrorKind::Schema
    );
    assert_eq!(
        bad(&|c| c.roots = vec!["/a\u{7}".into()]),
        ErrorKind::Schema
    );
    assert_eq!(
        bad(&|c| c.roots = vec!["/a".into(), "/a/b".into()]),
        ErrorKind::Schema
    );
    assert_eq!(
        bad(&|c| c.roots = vec!["/a".into(), "/a".into()]),
        ErrorKind::Schema
    );
    assert_eq!(
        bad(&|c| c.roots = vec!["/home/u/.ssh/id_ed25519".into()]),
        ErrorKind::Schema
    );
    assert_eq!(
        bad(&|c| c.roots = vec!["/etc/ssh/ssh_host_rsa_key".into()]),
        ErrorKind::Schema
    );
    assert_eq!(
        bad(&|c| c.excludes = vec!["/abs".into()]),
        ErrorKind::Schema
    );
    assert_eq!(bad(&|c| c.users = vec!["-x".into()]), ErrorKind::Schema);
    assert_eq!(bad(&|c| c.recipients = vec![]), ErrorKind::Schema);
    assert_eq!(
        bad(&|c| c.recipients = vec![c.recipients[0].to_uppercase()]),
        ErrorKind::Schema
    );
    assert_eq!(
        bad(&|c| c.recipients = vec!["age1nope".into()]),
        ErrorKind::Schema
    );
    assert_eq!(
        bad(&|c| c.recipients = vec![c.recipients[0].clone(); 2]),
        ErrorKind::Schema
    );
    assert_eq!(bad(&|c| c.output = None), ErrorKind::Schema);
    assert_eq!(
        bad(&|c| c.output = Some(c.output.clone().unwrap().with_extension("bin"))),
        ErrorKind::Schema
    );
    // Host keys need private keys, purpose restore and a specific label.
    assert_eq!(bad(&|c| c.allow_host_keys = true), ErrorKind::Schema);
    assert_eq!(
        bad(&|c| {
            c.allow_host_keys = true;
            c.allow_private_keys = true;
            c.purpose = Purpose::Deploy;
        }),
        ErrorKind::Schema
    );
    assert_eq!(
        bad(&|c| {
            c.allow_host_keys = true;
            c.allow_private_keys = true;
            c.host_label_generic = true;
        }),
        ErrorKind::Schema
    );
    // Keys or hashes need the allow-list.
    assert_eq!(bad(&|c| c.allow_private_keys = true), ErrorKind::Schema);
    assert_eq!(bad(&|c| c.users = vec!["alice".into()]), ErrorKind::Schema);
    // An existing output is never replaced.
    std::fs::write(&out, b"x").unwrap();
    assert_eq!(
        validate(&base, &no_allow_list()).unwrap_err().kind,
        ErrorKind::Schema
    );
}

#[test]
fn the_allow_list_is_enforced_and_checked() {
    let (_g, r, _d, out) = setup();
    let other = ident().recipient.to_text();
    let mut cfg = config(&["/srv/app"], &["alice"], &out, &r);
    let (_a1, ok) = allow_list(&r);
    assert!(validate(&cfg, &ok).is_ok());
    let (_a2, wrong) = allow_list(std::slice::from_ref(&other));
    assert!(validate(&cfg, &wrong).is_err());
    // Present: enforced also for plain collection.
    cfg.users.clear();
    assert!(validate(&cfg, &wrong).is_err());
    // Owner #6 D-7: required for every encrypted collection, whatever the
    // selection and permissions; refused before contact (validate runs
    // before the engine is built, so nothing is read).
    assert_eq!(
        validate(&cfg, &no_allow_list()).unwrap_err().kind,
        ErrorKind::Schema
    );
    // An empty allow-list (comments only) admits nobody.
    let (_a6, empty) = allow_list(&[]);
    assert!(validate(&cfg, &empty).is_err());
    // Two recipients, one of them not listed.
    let mut two = cfg.clone();
    two.recipients = vec![r[0].clone(), other.clone()];
    assert!(validate(&two, &ok).is_err());
    let (_a7, both) = allow_list(&two.recipients);
    assert!(validate(&two, &both).is_ok());
    // A malformed allow-list (a line that is not an age recipient).
    let (d8, _) = allow_list(&r);
    let p8 = d8.path().join("discover-recipients");
    std::fs::write(&p8, "# x\nnot-a-recipient\n").unwrap();
    let uid8 = unsafe { libc::geteuid() };
    assert!(validate(&cfg, &AllowList::at(&p8, d8.path(), uid8)).is_err());
    // Preview reads no content and needs no recipients.
    let mut pv = cfg.clone();
    pv.mode = SecretsMode::Preview;
    pv.output = None;
    pv.recipients.clear();
    assert!(validate(&pv, &no_allow_list()).is_ok());
    // Group-writable, symbolic link: refused.
    let (d3, _) = allow_list(&r);
    use std::os::unix::fs::PermissionsExt;
    let p = d3.path().join("discover-recipients");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o664)).unwrap();
    let uid = unsafe { libc::geteuid() };
    assert!(AllowList::at(&p, d3.path(), uid).check(&r, true).is_err());
    let (d4, _) = allow_list(&r);
    let l = d4.path().join("link");
    std::os::unix::fs::symlink(d4.path().join("discover-recipients"), &l).unwrap();
    assert!(AllowList::at(&l, d4.path(), uid).check(&r, true).is_err());
    // Another owner (here: a uid that is neither root nor trusted).
    let (d5, _) = allow_list(&r);
    let p5 = d5.path().join("discover-recipients");
    assert!(
        AllowList::at(&p5, d5.path(), uid.wrapping_add(1))
            .check(&r, true)
            .is_err()
            || uid == 0
    );
    // The production allow-list is the fixed path.
    assert!(format!("{:?}", AllowList::system()).contains("etc/sinter/discover-recipients"));
}

#[test]
fn private_keys_need_their_permission() {
    let (g, r, _d, out) = setup();
    let mut t = host()
        .with_fs_dir("/home/alice")
        .with_fs_dir("/home/alice/.ssh");
    {
        let fs = t.fs.as_mut().unwrap();
        for p in ["/home/alice", "/home/alice/.ssh"] {
            let n = fs.nodes.get_mut(p).unwrap();
            n.uid = 1001;
            n.gid = 1001;
            n.mode = 0o700;
        }
        fs.put_file(
            "/home/alice/.ssh/id_ed25519",
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nsinter-synthetic-test\n",
            0o600,
            1001,
            1001,
        );
        fs.put_file(
            "/home/alice/.ssh/authorized_keys",
            b"ssh-ed25519 AAAA sinter-synthetic-test\n",
            0o600,
            1001,
            1001,
        );
        fs.put_file(
            "/home/alice/notes.txt",
            b"AGE-SECRET-KEY-1SYNTHETICSINTERTEST\n",
            0o600,
            1001,
            1001,
        );
    }
    // Without --allow-private-keys: keys are excluded (exit stays 0).
    let cfg = config(&["/home/alice"], &[], &out, &r);
    let res = run(t.clone(), &cfg);
    no_leak(&res);
    let o = res.result.unwrap();
    assert_eq!(o.exit, 0, "{:?}", o.notes);
    let a = open(&out, &g);
    assert_eq!(
        reason_of(&a, "/home/alice/.ssh/id_ed25519"),
        Some(Reason::PermissionMissing)
    );
    assert_eq!(
        reason_of(&a, "/home/alice/notes.txt"),
        Some(Reason::PermissionMissing)
    );
    assert!(a.data.contains_key("/home/alice/.ssh/authorized_keys"));
    // The tree of alice is read as alice (setpriv).
    assert!(res
        .log
        .iter()
        .any(|c| c.program.ends_with("setpriv") || c.args.iter().any(|a| a == "--reuid")));
    // With the permission (and the allow-list): collected, class private_key.
    let out2 = out.with_file_name("web01-keys.age");
    let mut cfg = config(&["/home/alice"], &[], &out2, &r);
    cfg.allow_private_keys = true;
    let (_al, allow) = allow_list(&r);
    let res = run_with(t.clone(), false, &cfg, &allow, Answers::yes(&r));
    assert_eq!(res.result.unwrap().exit, 0);
    let a = open(&out2, &g);
    let e = a
        .entries
        .iter()
        .find(|e| e.path == "/home/alice/notes.txt")
        .unwrap();
    assert_eq!(e.class, Class::PrivateKey);
    assert!(res.prompts[0].contains("/home/alice/.ssh/id_ed25519"));
    // An explicit plain-named file with key content and no permission: a
    // failure of that selection (exit 4).
    let out3 = out.with_file_name("web01-one.age");
    let cfg = config(&["/home/alice/notes.txt"], &[], &out3, &r);
    let res = run(t, &cfg);
    assert_eq!(res.result.unwrap().exit, 4);
}

#[test]
fn host_keys_need_every_condition() {
    let (g, r, _d, out) = setup();
    let mut cfg = config(&["/etc/ssh"], &[], &out, &r);
    // Without the permissions the key is excluded, the public key kept.
    let res = run(host(), &cfg);
    assert_eq!(res.result.unwrap().exit, 0);
    let a = open(&out, &g);
    assert_eq!(
        reason_of(&a, "/etc/ssh/ssh_host_ed25519_key"),
        Some(Reason::PermissionMissing)
    );
    assert!(a.data.contains_key("/etc/ssh/ssh_host_ed25519_key.pub"));
    // With every condition: class host_identity, and a hard link elsewhere
    // is a host identity too (by inode).
    let mut t = host().with_fs_dir("/srv/keys");
    t.fs.as_mut()
        .unwrap()
        .put_hardlink("/etc/ssh/ssh_host_ed25519_key", "/srv/keys/copy");
    let out2 = out.with_file_name("web01-hk.age");
    cfg = config(&["/etc/ssh", "/srv/keys"], &[], &out2, &r);
    cfg.allow_private_keys = true;
    cfg.allow_host_keys = true;
    let (_al, allow) = allow_list(&r);
    let res = run_with(t, false, &cfg, &allow, Answers::yes(&r));
    let o = res.result.unwrap();
    assert_eq!(o.exit, 0, "{:?}", o.notes);
    assert!(res.prompts[0].contains("WARNING: restoring SSH host private keys"));
    let a = open(&out2, &g);
    let class = |p: &str| a.entries.iter().find(|e| e.path == p).map(|e| e.class);
    assert_eq!(
        class("/etc/ssh/ssh_host_ed25519_key"),
        Some(Class::HostIdentity)
    );
    assert_eq!(class("/srv/keys/copy"), Some(Class::HostIdentity));
    assert!(a.header.permissions.host_keys);
}

#[test]
fn changes_during_the_read_discard_the_entry() {
    let (g, r, _d, out) = setup();
    let p = "/srv/app/conf/app.conf";
    // Rewritten in place while it is read: the after-check differs.
    let t = host().with_fs_event(
        "dd",
        &format!("if={}", p),
        0,
        vec![FsEventAction::WriteInPlace {
            path: p.into(),
            data: format!("token = {}x\n", CANARY).into_bytes(),
        }],
    );
    let cfg = config(&["/srv/app"], &[], &out, &r);
    let res = run(t, &cfg);
    no_leak(&res);
    assert_eq!(res.result.unwrap().exit, 4);
    let a = open(&out, &g);
    assert_eq!(reason_of(&a, p), Some(Reason::GrewDuringRead));
    assert!(!a.data.contains_key(p));
    // Same size, other content: changed (mtime/ctime).
    let out2 = out.with_file_name("b.age");
    let t = host().with_fs_event(
        "dd",
        &format!("if={}", p),
        0,
        vec![FsEventAction::WriteInPlace {
            path: p.into(),
            data: format!("token = {}\n", CANARY.to_lowercase()).into_bytes(),
        }],
    );
    let cfg = config(&["/srv/app"], &[], &out2, &r);
    let res = run(t, &cfg);
    assert_eq!(res.result.unwrap().exit, 4);
    let a = open(&out2, &g);
    assert_eq!(reason_of(&a, p), Some(Reason::ChangedDuringRead));
}

#[test]
fn a_forbidden_object_renamed_over_an_entry_is_refused() {
    let (g, r, _d, out) = setup();
    let p = "/srv/app/conf/app.conf";
    // Before the second entry check (after the read), the synthetic shadow
    // file is hard-linked over the entry's name.
    let t = host().with_fs_event(
        "stat",
        p,
        1,
        vec![FsEventAction::PutHardlink {
            src: "/etc/shadow".into(),
            dst: p.into(),
        }],
    );
    let cfg = config(&["/srv/app"], &[], &out, &r);
    let res = run(t, &cfg);
    no_leak(&res);
    // Excluded (a policy exclusion: the swapped-in object is never taken).
    assert_eq!(res.result.unwrap().exit, 0);
    let a = open(&out, &g);
    assert_eq!(reason_of(&a, p), Some(Reason::ForbiddenInode));
    assert!(!a.data.contains_key(p));
}

#[test]
fn size_limits() {
    let (g, r, _d, out) = setup();
    let big = vec![b'a'; cf::MAX_FILE_BYTES as usize + 1];
    let exact = vec![b'b'; cf::MAX_FILE_BYTES as usize];
    let mut t = host();
    t.fs.as_mut()
        .unwrap()
        .put_file("/srv/app/big", &big, 0o644, 0, 0);
    t.fs.as_mut()
        .unwrap()
        .put_file("/srv/app/exact", &exact, 0o644, 0, 0);
    let cfg = config(&["/srv/app"], &[], &out, &r);
    let res = run(t.clone(), &cfg);
    assert_eq!(res.result.unwrap().exit, 4);
    // The big file was never read.
    assert!(!res
        .log
        .iter()
        .any(|c| c.args.iter().any(|a| a == "if=/srv/app/big")));
    let a = open(&out, &g);
    assert_eq!(reason_of(&a, "/srv/app/big"), Some(Reason::OverLimit));
    assert_eq!(a.data["/srv/app/exact"].len(), exact.len());
    // Explicitly named: refused at preflight, nothing published.
    let out2 = out.with_file_name("c.age");
    let cfg = config(&["/srv/app/big"], &[], &out2, &r);
    let res = run(t, &cfg);
    assert_eq!(res.result.unwrap_err().kind, ErrorKind::Plan);
    assert!(!out2.exists());
}

#[test]
fn depth_sixteen_is_accepted_and_seventeen_refuses_the_root() {
    let (g, r, d, out) = setup();
    let mut t = host();
    let mut p = String::from("/srv/deep");
    t.fs.as_mut().unwrap().mkdir_node(&p, 0o755, 0, 0);
    for i in 1..=16 {
        p.push_str(&format!("/d{}", i));
        t.fs.as_mut().unwrap().mkdir_node(&p, 0o755, 0, 0);
    }
    let cfg = config(&["/srv/deep"], &[], &out, &r);
    let res = run(t.clone(), &cfg);
    assert_eq!(res.result.unwrap().exit, 0);
    assert_eq!(open(&out, &g).trailer.counts.entries, 17);
    p.push_str("/f17");
    t.fs.as_mut().unwrap().put_file(&p, b"x", 0o644, 0, 0);
    let out2 = d.path().join("e.age");
    let cfg = config(&["/srv/deep"], &[], &out2, &r);
    let res = run(t, &cfg);
    let e = res.result.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Plan);
    assert!(e.message.contains("depth_exceeded"));
    assert!(!out2.exists());
}

#[test]
fn an_incomplete_walk_refuses_the_root() {
    let (_g, r, d, out) = setup();
    // A tree read as alice with a child directory she cannot enter.
    let mut t = host()
        .with_fs_dir("/home/alice")
        .with_fs_dir("/home/alice/locked");
    {
        let fs = t.fs.as_mut().unwrap();
        for (p, m) in [("/home/alice", 0o700), ("/home/alice/locked", 0o000)] {
            let n = fs.nodes.get_mut(p).unwrap();
            n.uid = 1001;
            n.gid = 1001;
            n.mode = m;
        }
        fs.put_file("/home/alice/locked/x", b"x", 0o600, 1001, 1001);
    }
    let cfg = config(&["/home/alice"], &[], &out, &r);
    let res = run(t, &cfg);
    let e = res.result.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Plan);
    assert!(e.message.contains("walk_incomplete"), "{}", e.message);
    empty_dir(d.path());
    // A find that exits non-zero or writes on stderr: refused too.
    let mut t = host();
    t.observation_overrides.insert(
        "find".into(),
        vec![
            Output {
                completion: Completion::Exited(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
            },
            Output {
                completion: Completion::Exited(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
            },
            Output {
                completion: Completion::Exited(1),
                stdout: b"d\x00".to_vec(),
                stderr: b"find: oops\n".to_vec(),
                stdout_truncated: false,
                stderr_truncated: false,
            },
        ]
        .into(),
    );
    let res = run(t, &cfg);
    assert_eq!(res.result.unwrap_err().kind, ErrorKind::Plan);
}

#[test]
fn special_files_other_filesystems_and_globs() {
    let (g, r, _d, out) = setup();
    let mut t = host()
        .with_fs_dir("/srv/app/mnt")
        .with_fs_dir("/srv/app/cache");
    {
        let fs = t.fs.as_mut().unwrap();
        fs.specials.insert("/srv/app/fifo".into(), 'p');
        fs.specials.insert("/srv/app/sock".into(), 's');
        fs.devices.insert("/srv/app/mnt".into(), 77);
        fs.put_file("/srv/app/mnt/inner", b"x", 0o644, 0, 0);
        fs.put_file("/srv/app/cache/x.tmp", b"x", 0o644, 0, 0);
        fs.put_file("/srv/app/a.log", b"x", 0o644, 0, 0);
        fs.put_file("/srv/app/conf/b.log", b"x", 0o644, 0, 0);
    }
    let mut cfg = config(&["/srv/app"], &[], &out, &r);
    cfg.excludes = vec!["cache".into(), "**/*.log".into()];
    let res = run(t.clone(), &cfg);
    assert_eq!(res.result.unwrap().exit, 0);
    let a = open(&out, &g);
    assert_eq!(reason_of(&a, "/srv/app/fifo"), Some(Reason::SpecialFile));
    assert_eq!(reason_of(&a, "/srv/app/sock"), Some(Reason::SpecialFile));
    assert_eq!(reason_of(&a, "/srv/app/mnt"), Some(Reason::OtherFilesystem));
    assert_eq!(
        reason_of(&a, "/srv/app/cache"),
        Some(Reason::ExcludedByPattern)
    );
    assert_eq!(
        reason_of(&a, "/srv/app/a.log"),
        Some(Reason::ExcludedByPattern)
    );
    assert_eq!(
        reason_of(&a, "/srv/app/conf/b.log"),
        Some(Reason::ExcludedByPattern)
    );
    assert!(!a
        .entries
        .iter()
        .any(|e| e.path.starts_with("/srv/app/mnt/")));
    assert!(!a
        .entries
        .iter()
        .any(|e| e.path.starts_with("/srv/app/cache/")));
    // An explicit special file refuses the run (preflight).
    let out2 = out.with_file_name("f.age");
    let cfg = config(&["/srv/app/fifo"], &[], &out2, &r);
    assert_eq!(run(t, &cfg).result.unwrap_err().kind, ErrorKind::Plan);
}

#[test]
fn reading_identity_refuses_mixed_trees() {
    let (g, r, _d, out) = setup();
    let mut t = host()
        .with_user("bob", 1002, 1002, "/home/bob", "/bin/sh")
        .with_fs_dir("/home/alice")
        .with_fs_dir("/home/alice/shared")
        .with_fs_dir("/srv/app/open");
    {
        let fs = t.fs.as_mut().unwrap();
        for (p, m) in [("/home/alice", 0o755), ("/home/alice/shared", 0o777)] {
            let n = fs.nodes.get_mut(p).unwrap();
            n.uid = 1001;
            n.gid = 1001;
            n.mode = m;
        }
        fs.put_file("/home/alice/own", b"x", 0o600, 1001, 1001);
        fs.put_file("/home/alice/bobs", b"x", 0o600, 1002, 1002);
        fs.put_file("/home/alice/shared/x", b"x", 0o600, 1001, 1001);
        fs.nodes.get_mut("/srv/app/open").unwrap().mode = 0o1777;
        fs.put_file("/srv/app/open/x", b"x", 0o600, 0, 0);
    }
    let cfg = config(&["/home/alice", "/srv/app"], &[], &out, &r);
    let res = run(t, &cfg);
    assert_eq!(res.result.unwrap().exit, 0);
    let a = open(&out, &g);
    assert!(a.data.contains_key("/home/alice/own"));
    assert_eq!(
        reason_of(&a, "/home/alice/bobs"),
        Some(Reason::IdentityMixed)
    );
    assert_eq!(
        reason_of(&a, "/home/alice/shared/x"),
        Some(Reason::IdentityMixed)
    );
    assert_eq!(
        reason_of(&a, "/srv/app/open/x"),
        Some(Reason::IdentityMixed)
    );
    // alice's own file was read as alice.
    let as_alice = res
        .log
        .iter()
        .any(|c| c.sensitive && (c.program.contains("redacted") || c.program.ends_with("setpriv")));
    assert!(as_alice || res.log.iter().any(|c| c.args.iter().any(|a| a == "1001")));
}

#[test]
fn directory_trust_follows_access_attributes_only() {
    // Real host (Rocky 10): restorecon writes `security.sehash` on
    // directories such as /etc/ssh; it grants no access and must not make
    // the children identity_mixed. An ACL still does.
    let (g, r, _d, out) = setup();
    let mut t = host()
        .with_fs_dir("/srv/app/hashed")
        .with_fs_dir("/srv/app/acl");
    {
        let fs = t.fs.as_mut().unwrap();
        fs.put_file("/srv/app/hashed/a", b"a", 0o600, 0, 0);
        fs.put_file("/srv/app/acl/b", b"b", 0o600, 0, 0);
        fs.xattrs.insert(
            "/srv/app/hashed".into(),
            [
                ("security.sehash".to_string(), "0sAAAA".to_string()),
                (
                    "security.selinux".to_string(),
                    "0sc3lzdGVtX3U6b2JqZWN0X3I6ZXRjX3Q6czAA".to_string(),
                ),
            ]
            .into(),
        );
        fs.xattrs.insert(
            "/srv/app/acl".into(),
            [(
                "system.posix_acl_access".to_string(),
                "0sAgAAAA==".to_string(),
            )]
            .into(),
        );
    }
    let cfg = config(&["/srv/app"], &[], &out, &r);
    let res = run(t, &cfg);
    assert_eq!(res.result.unwrap().exit, 0);
    let a = open(&out, &g);
    assert!(a.data.contains_key("/srv/app/hashed/a"));
    assert_eq!(reason_of(&a, "/srv/app/acl/b"), Some(Reason::IdentityMixed));
}

#[test]
fn ancestor_labels_are_accepted_by_collection_and_other_security_attrs_are_not() {
    // R3 F-6 (real host: /etc/ssh carries security.sehash): the ancestor of
    // the root may carry the SELinux label and security.sehash; any other
    // security.* attribute still refuses the root at preflight and still
    // makes a directory inside the selection give its children no trust.
    let (g, r, _d, out) = setup();
    let labels = || -> std::collections::BTreeMap<String, String> {
        [
            ("security.sehash".to_string(), "0sAAAA".to_string()),
            ("security.selinux".to_string(), "0sYQ==".to_string()),
            ("user.note".to_string(), "0sYQ==".to_string()),
        ]
        .into()
    };
    let mut t = host().with_fs_dir("/srv/app/ima");
    {
        let fs = t.fs.as_mut().unwrap();
        fs.put_file("/srv/app/ima/c", b"c", 0o600, 0, 0);
        fs.xattrs.insert("/srv".into(), labels());
        fs.xattrs.insert(
            "/srv/app/ima".into(),
            [("security.ima".to_string(), "0sAAAA".to_string())].into(),
        );
    }
    let cfg = config(&["/srv/app"], &[], &out, &r);
    let res = run(t.clone(), &cfg);
    assert_eq!(res.result.unwrap().exit, 0);
    let a = open(&out, &g);
    assert!(!a.data.is_empty());
    assert_eq!(reason_of(&a, "/srv/app/ima/c"), Some(Reason::IdentityMixed));
    // The same attribute on an ancestor refuses the root at preflight.
    t.fs.as_mut().unwrap().xattrs.insert(
        "/srv".into(),
        [("security.ima".to_string(), "0sAAAA".to_string())].into(),
    );
    let out2 = out.with_file_name("ima.age");
    let cfg = config(&["/srv/app"], &[], &out2, &r);
    let res = run(t, &cfg);
    let e = res.result.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Plan);
    assert!(
        e.message.contains("not safe to read through"),
        "{}",
        e.message
    );
    assert!(!out2.exists());
}

#[test]
fn links_are_never_dereferenced_for_attributes() {
    // Real host: getfattr without -h followed the link (a dangling link
    // failed; a live link got its target's attributes).
    let (g, r, _d, out) = setup();
    let mut t = host();
    t.fs.as_mut().unwrap().xattrs.insert(
        "/etc/hostname".into(),
        [("user.target".to_string(), "0sdA==".to_string())].into(),
    );
    let cfg = config(&["/srv/app"], &[], &out, &r);
    let res = run(t, &cfg);
    assert_eq!(res.result.unwrap().exit, 0);
    let a = open(&out, &g);
    for l in ["/srv/app/dangling", "/srv/app/abs", "/srv/app/loop"] {
        let e = a
            .entries
            .iter()
            .find(|e| e.path == l)
            .unwrap_or_else(|| panic!("{l}"));
        assert!(e.xattrs.is_empty(), "{l}");
    }
    let gf: Vec<_> = res
        .log
        .iter()
        .filter(|c| {
            // Attribute reads of collected entries (below the root).
            c.program.ends_with("getfattr")
                && c.args.last().is_some_and(|a| a.starts_with("/srv/app/"))
        })
        .collect();
    assert!(!gf.is_empty());
    assert!(
        gf.iter()
            .all(|c| c.args.first().map(String::as_str) == Some("-h")),
        "{gf:?}"
    );
}

#[test]
fn hard_links_inside_and_outside_the_selection() {
    let (g, r, _d, out) = setup();
    let mut t = host().with_fs_dir("/srv/other");
    {
        let fs = t.fs.as_mut().unwrap();
        fs.put_file("/srv/app/h1", b"linked", 0o644, 0, 0);
        fs.put_hardlink("/srv/app/h1", "/srv/app/conf/h2");
        fs.put_file("/srv/app/o1", b"outside", 0o644, 0, 0);
        fs.put_hardlink("/srv/app/o1", "/srv/other/o2");
    }
    let cfg = config(&["/srv/app"], &[], &out, &r);
    let res = run(t, &cfg);
    assert_eq!(res.result.unwrap().exit, 0);
    let a = open(&out, &g);
    let h1 = a.entries.iter().find(|e| e.path == "/srv/app/h1").unwrap();
    let h2 = a
        .entries
        .iter()
        .find(|e| e.path == "/srv/app/conf/h2")
        .unwrap();
    assert!(h1.hardlink_of.is_none() ^ h2.hardlink_of.is_none());
    assert_eq!(a.data.len() as u64, a.trailer.counts.data);
    assert_eq!(
        reason_of(&a, "/srv/app/o1"),
        Some(Reason::HardlinkOutsideSelection)
    );
}

#[test]
fn the_recording_check_refuses() {
    let (_g, r, d, out) = setup();
    let cfg = config(&["/srv/app"], &[], &out, &r);
    let sudo_out = |s: &str| Output {
        completion: Completion::Exited(0),
        stdout: s.as_bytes().to_vec(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
    };
    // sudo I/O logging (a non-root login with --sudo).
    let mut t = host();
    t.uid = 1000;
    t.gid = 1000;
    t.home = "/home/u".into();
    let mut t1 = t.clone();
    t1.observation_overrides.insert(
        "sudo".into(),
        vec![
            sudo_out(
                "Matching Defaults entries for u on h:\n    env_reset, log_output\n\nUser u may run the following commands on h:\n    (ALL) ALL\n",
            );
            4
        ]
        .into(),
    );
    let res = run_with(t1, true, &cfg, &allow_list(&r).1, Answers::yes(&r));
    assert!(
        matches!(&res.result, Err(e) if e.kind == ErrorKind::Connect),
        "{:?} {:?}",
        res.result.as_ref().err(),
        res.log
            .iter()
            .map(|c| (c.program.clone(), c.args.clone(), c.sudo))
            .collect::<Vec<_>>()
    );
    let mut t2 = t.clone();
    t2.observation_overrides.insert(
        "sudo".into(),
        vec![
            sudo_out("User u may run the following commands on h:\n    (ALL) LOG_INPUT: ALL\n");
            4
        ]
        .into(),
    );
    assert_eq!(
        run_with(t2, true, &cfg, &allow_list(&r).1, Answers::yes(&r))
            .result
            .unwrap_err()
            .kind,
        ErrorKind::Connect
    );
    let mut t3 = t.clone();
    t3.observation_overrides
        .insert("sudo".into(), vec![sudo_out("something else\n"); 4].into());
    assert_eq!(
        run_with(t3, true, &cfg, &allow_list(&r).1, Answers::yes(&r))
            .result
            .unwrap_err()
            .kind,
        ErrorKind::Connect
    );
    // `!log_output` and NOLOG_OUTPUT are not recording.
    assert_eq!(
        sudo_policy_records(
            "Matching Defaults entries for u on h:\n !log_output\n\n\
             User u may run the following commands on h:\n (ALL) NOLOG_OUTPUT: ALL\n"
        ),
        Ok(false)
    );
    // R3 F-1: runas- and command-specific Defaults count; an output without
    // the measured Defaults section is not understood.
    assert_eq!(
        sudo_policy_records(
            "Matching Defaults entries for u on h:\n env_reset\n\n\
             Runas and Command-specific defaults for u:\n Defaults!/usr/bin/cat log_output\n\n\
             User u may run the following commands on h:\n (ALL) NOPASSWD: ALL\n"
        ),
        Ok(true)
    );
    assert_eq!(
        sudo_policy_records("User u may run the following commands on h:\n (ALL) ALL\n"),
        Err(())
    );
    assert_eq!(
        sudo_conf_plugins(
            "Plugin sudoers_policy sudoers.so\nPlugin sudoers_io sudoers.so\n\
             #Plugin x x.so\nPlugin sudoers_audit sudoers.so\nPlugin approval_x a.so\n"
        ),
        ["approval_x"]
    );
    // R3 F-1: a root login does not go through sudo, so the stock sudo.conf
    // (which loads sudoers_io) does not refuse it, nor does any plugin.
    let stock = "# x\nPlugin sudoers_policy sudoers.so\nPlugin sudoers_io sudoers.so\n";
    let t4 = host().with_fs_file("/etc/sudo.conf", stock);
    let res = run(t4, &cfg);
    assert_eq!(res.result.unwrap().exit, 0);
    assert!(
        !res.log
            .iter()
            .any(|c| c.args.iter().any(|a| a == "/etc/sudo.conf")),
        "sudo.conf is not read without sudo"
    );
    std::fs::remove_file(&out).unwrap();
    std::fs::remove_file(cf::sidecar_path(&out)).unwrap();
    // With --sudo: the stock sudo.conf passes when the policy enables no I/O
    // logging for the invoker; an unknown plugin refuses.
    let t4s = t.clone().with_fs_file("/etc/sudo.conf", stock);
    let res = run_with(t4s, true, &cfg, &allow_list(&r).1, Answers::yes(&r));
    assert_eq!(res.result.unwrap().exit, 0);
    assert!(res
        .log
        .iter()
        .any(|c| c.args.iter().any(|a| a == "/etc/sudo.conf")));
    std::fs::remove_file(&out).unwrap();
    std::fs::remove_file(cf::sidecar_path(&out)).unwrap();
    let t4u = t.clone().with_fs_file(
        "/etc/sudo.conf",
        "Plugin sudoers_policy sudoers.so\nPlugin approval_x approval.so\n",
    );
    assert_eq!(
        run_with(t4u, true, &cfg, &allow_list(&r).1, Answers::yes(&r))
            .result
            .unwrap_err()
            .kind,
        ErrorKind::Connect
    );
    let t4b = host().with_fs_file(
        "/etc/sudo.conf",
        "#Plugin sudoers_io sudoers.so\nSet disable_coredump true\n",
    );
    assert!(run(t4b, &cfg).result.is_ok());
    std::fs::remove_file(&out).unwrap();
    std::fs::remove_file(cf::sidecar_path(&out)).unwrap();
    // A tlog login shell of the connecting account.
    let mut t5 = host().with_user("tlogged", 0, 0, "/root", "/usr/bin/tlog-rec-session");
    t5.manager.net.ssh_user = Some("tlogged".into());
    assert_eq!(run(t5, &cfg).result.unwrap_err().kind, ErrorKind::Connect);
    // SSSD session recording.
    let t6 = host().with_fs_dir("/etc/sssd").with_fs_file(
        "/etc/sssd/sssd.conf",
        "[sssd]\n  [session_recording]\nscope = all\n",
    );
    assert_eq!(run(t6, &cfg).result.unwrap_err().kind, ErrorKind::Connect);
    empty_dir(d.path());
    // Ubuntu 26.04 with --sudo: sudo-rs, whose policy was not measured, is
    // refused by the recording check before any secret read (v1.20.0 NR-12,
    // case SR-03). Where the environment itself is unmeasured, that refusal
    // comes first and not even the policy is listed (MIG-R1 F-03).
    for arch in ["x86_64", "aarch64"] {
        let mut t7 = FakeTarget::ubuntu2604()
            .with_fake_fs()
            .with_fs_dir("/srv")
            .with_fs_dir("/srv/app")
            .with_fs_file("/srv/app/c.conf", "CANARY-NOT-REAL");
        t7.uid = 1000;
        t7.arch = arch.into();
        let res = run_with(t7, true, &cfg, &allow_list(&r).1, Answers::yes(&r));
        let e = res.result.unwrap_err();
        assert!(e.message.contains("has not been measured"), "{}", e.message);
        let measured = arch == "x86_64";
        assert_eq!(e.message.contains("(sudo-rs)"), measured, "{}", e.message);
        if measured {
            assert_eq!(e.kind, ErrorKind::Connect);
        }
        let listed = res.log.iter().any(|c| c.args.iter().any(|a| a == "-l"));
        assert_eq!(listed, measured, "{arch}");
        assert!(
            !res.log
                .iter()
                .any(|c| c.args.iter().any(|a| a.contains("c.conf"))),
            "{arch}"
        );
        empty_dir(d.path());
    }
}

#[test]
fn the_confirmation_is_required() {
    let (_g, r, d, out) = setup();
    let cfg = config(&["/srv/app"], &[], &out, &r);
    let mut no_tty = Answers::yes(&r);
    no_tty.interactive = false;
    let res = run_with(host(), false, &cfg, &allow_list(&r).1, no_tty);
    assert_eq!(res.result.unwrap_err().kind, ErrorKind::Schema);
    let mut wrong = Answers::yes(&r);
    wrong.lines[0] = "y".into();
    assert_eq!(
        run_with(host(), false, &cfg, &allow_list(&r).1, wrong)
            .result
            .unwrap_err()
            .kind,
        ErrorKind::Schema
    );
    let mut wrong = Answers::yes(&r);
    wrong.lines[1] = "00000000".into();
    let res = run_with(host(), false, &cfg, &allow_list(&r).1, wrong);
    assert_eq!(res.result.unwrap_err().kind, ErrorKind::Schema);
    // Nothing was read and nothing written.
    assert!(!res.log.iter().any(|c| c.sensitive));
    empty_dir(d.path());
}

/// A host whose metadata alone spans several 64 KiB age chunks, so a
/// ciphertext write also happens while an ENTRY record is being written.
fn wide_host() -> FakeTarget {
    let mut t = host();
    let fs = t.fs.as_mut().unwrap();
    for i in 0..600 {
        let d = format!("/srv/app/wide-directory-{:04}-with-a-long-name", i);
        fs.mkdir_node(&d, 0o755, 0, 0);
        fs.put_symlink(&format!("{}/link-{:04}", d, i), "../conf/app.conf", 0, 0);
        fs.put_file(&format!("{}/f.txt", d), b"x\n", 0o644, 0, 0);
    }
    t
}

/// P0 audit MEDIUM-1: a write error (ENOSPC) at any point of the run,
/// including inside an ENTRY / DATA / ACCOUNT record, is fatal. It is never
/// classified as over_limit and nothing is published: no artifact, no
/// staging file, no plaintext in the output directory or the error.
#[test]
fn a_write_error_at_any_point_publishes_nothing() {
    let (_g, r, d, out) = setup();
    let cfg = config(&["/srv/app"], &["alice"], &out, &r);
    let (_al, allow) = allow_list(&r);
    // Count the ciphertext writes of a complete run.
    TEST_WRITE_CALLS.with(|c| c.set(0));
    let res = run_with(wide_host(), false, &cfg, &allow, Answers::yes(&r));
    let o = res.result.as_ref().unwrap();
    assert_eq!(o.exit, 0, "{:?}", o.notes);
    let calls = TEST_WRITE_CALLS.with(|c| c.get());
    assert!(calls >= 4, "the run must span several chunks ({calls})");
    for f in std::fs::read_dir(d.path()).unwrap() {
        std::fs::remove_file(f.unwrap().path()).unwrap();
    }
    // The number of ciphertext write calls differs by a few between runs
    // (observed 30 to 40 for the same ~645 KB artifact: how age and the
    // buffered file split the writes varies), so a point beyond the end of a
    // shorter run is simply not reached: that run must then be complete.
    let mut fired = 0;
    for k in 1..=calls + 6 {
        TEST_WRITE_CALLS.with(|c| c.set(0));
        TEST_WRITE_FAIL_CALL.with(|c| c.set(Some(k)));
        let res = run_with(wide_host(), false, &cfg, &allow, Answers::yes(&r));
        TEST_WRITE_FAIL_CALL.with(|c| c.set(None));
        let seen = TEST_WRITE_CALLS.with(|c| c.get());
        match res.result {
            Ok(o) => {
                assert!(seen < k, "write {k}/{seen}: published with exit {}", o.exit);
                assert_eq!(o.exit, 0);
                for f in std::fs::read_dir(d.path()).unwrap() {
                    std::fs::remove_file(f.unwrap().path()).unwrap();
                }
            }
            Err(e) => {
                assert!(seen >= k, "write {k}/{seen}");
                fired += 1;
                assert_eq!(e.kind, ErrorKind::Apply, "write {k}/{seen}");
                assert!(!e.message.contains(CANARY), "write {k}/{seen}");
                assert!(!e.message.contains("over_limit"), "write {k}/{seen}");
                empty_dir(d.path());
            }
        }
    }
    // Every reached point failed closed (checked per run above); most points
    // of the range must have been reached.
    assert!(
        fired >= 20 && fired * 4 >= calls * 3 - 16,
        "most injection points must be reached ({fired}/{calls})"
    );
}

/// V19-MIG-20 F-09 (MIG-E audit B-3): a failure after the last write call,
/// at the flush of the buffered file, the sync before publication or the
/// no-replace rename, is fatal like a write error: exit 5 (Apply), nothing
/// published, no temporary file left, no plaintext in the message.
#[test]
fn a_flush_sync_or_rename_failure_publishes_nothing() {
    use crate::securefile::{PublishStep, FAIL_PUBLISH_STEP};
    let (_g, r, d, out) = setup();
    let cfg = config(&["/srv/app"], &["alice"], &out, &r);
    let (_al, allow) = allow_list(&r);
    TEST_FLUSH_FAIL.with(|c| c.set(true));
    let res = run_with(host(), false, &cfg, &allow, Answers::yes(&r));
    TEST_FLUSH_FAIL.with(|c| c.set(false));
    let e = res.result.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Apply, "{}", e.message);
    assert!(!e.message.contains(CANARY));
    empty_dir(d.path());
    for step in [PublishStep::Sync, PublishStep::Rename] {
        FAIL_PUBLISH_STEP.with(|c| c.set(Some(step)));
        let res = run_with(host(), false, &cfg, &allow, Answers::yes(&r));
        let armed = FAIL_PUBLISH_STEP.with(|c| c.replace(None));
        assert!(
            armed.is_none(),
            "{step:?}: the injection point was not reached"
        );
        let e = res.result.unwrap_err();
        assert_eq!(e.kind, ErrorKind::Apply, "{step:?}: {}", e.message);
        assert!(
            e.message.contains("could not be published"),
            "{step:?}: {}",
            e.message
        );
        assert!(!e.message.contains(CANARY));
        empty_dir(d.path());
    }
    // Without an injection the same run publishes.
    let res = run_with(host(), false, &cfg, &allow, Answers::yes(&r));
    assert_eq!(res.result.unwrap().exit, 0);
}

/// V19-MIG-20 F-10 (MIG-E audit B-4): a stop signal received during the
/// preflight or while the operator is asked ends the run before anything is
/// read or written (it was checked only while the body was written).
#[test]
fn a_signal_before_or_at_the_confirmation_reads_nothing() {
    let (_g, r, d, out) = setup();
    let cfg = config(&["/srv/app"], &["alice"], &out, &r);
    let (_al, allow) = allow_list(&r);
    // Checks: 1 before the preflight, 2 after it, 3 after the confirmation.
    for (at, asked) in [(1u64, false), (2, false), (3, true)] {
        TEST_SIGNAL_CHECKS.with(|c| c.set(0));
        TEST_SIGNAL_AT.with(|c| c.set(Some(at)));
        let res = run_with(host(), false, &cfg, &allow, Answers::yes(&r));
        TEST_SIGNAL_AT.with(|c| c.set(None));
        let e = res.result.as_ref().unwrap_err();
        assert_eq!(e.kind, ErrorKind::Apply, "check {at}: {}", e.message);
        assert!(
            e.message.contains("interrupted by a signal"),
            "{}",
            e.message
        );
        assert_eq!(!res.prompts.is_empty(), asked, "check {at}");
        assert!(
            !res.log.iter().any(|c| c.sensitive),
            "check {at}: a secret was read"
        );
        if at == 1 {
            // Not even the preflight ran.
            assert!(!res.log.iter().any(|c| c.program == "/usr/bin/find"));
        }
        empty_dir(d.path());
    }
    TEST_SIGNAL_CHECKS.with(|c| c.set(0));
}

#[test]
fn disk_full_timeout_and_interrupt_publish_nothing() {
    let (_g, r, d, out) = setup();
    let cfg = config(&["/srv/app"], &["alice"], &out, &r);
    let (_al, allow) = allow_list(&r);
    TEST_WRITE_LIMIT.with(|c| c.set(Some(300)));
    let res = run_with(host(), false, &cfg, &allow, Answers::yes(&r));
    TEST_WRITE_LIMIT.with(|c| c.set(None));
    assert_eq!(res.result.unwrap_err().kind, ErrorKind::Apply);
    empty_dir(d.path());
    // A read that does not complete (connection loss or timeout).
    let mut t = host();
    t.observation_overrides.insert(
        "dd".into(),
        vec![
            // machine-id
            Output {
                completion: Completion::Exited(0),
                stdout: b"00112233445566778899aabbccddeeff\n".to_vec(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
            },
            Output {
                completion: Completion::Indeterminate {
                    started: true,
                    reason: "timed out".into(),
                },
                stdout: Vec::new(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
            },
        ]
        .into(),
    );
    let res = run_with(t, false, &cfg, &allow, Answers::yes(&r));
    assert_eq!(res.result.unwrap_err().kind, ErrorKind::Apply);
    empty_dir(d.path());
    TEST_STOP_AFTER.with(|c| c.set(Some(2)));
    let res = run_with(host(), false, &cfg, &allow, Answers::yes(&r));
    TEST_STOP_AFTER.with(|c| c.set(None));
    let e = res.result.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Apply);
    assert!(!e.message.contains(CANARY));
    empty_dir(d.path());
}

#[test]
fn account_states_and_failures() {
    let (g, r, _d, out) = setup();
    let t = host()
        .with_user("b", 1101, 1001, "/home/b", "/bin/sh")
        .with_shadow("b", &format!("!!{}", hashy()))
        .with_user("c", 1102, 1001, "/home/c", "/bin/sh")
        .with_shadow("c", "*")
        .with_user("d", 1103, 1001, "/home/d", "/bin/sh")
        .with_shadow("d", "")
        .with_user("e", 1104, 1001, "/home/e", "/bin/sh")
        .with_shadow("e", "$1$synth$abcdefghijklmnopqrstuv")
        .with_user("f", 1105, 1001, "/home/f", "/bin/sh")
        .with_shadow("f", &hash6());
    let cfg = config(&[], &["alice", "b", "c", "d", "e", "f"], &out, &r);
    let (_al, allow) = allow_list(&r);
    let res = run_with(t.clone(), false, &cfg, &allow, Answers::yes(&r));
    no_leak(&res);
    assert_eq!(res.result.unwrap().exit, 0);
    let a = open(&out, &g);
    let acc = |n: &str| a.accounts.iter().find(|x| x.name == n).unwrap().clone();
    assert_eq!(
        (acc("b").state, acc("b").locked),
        (AccountState::Hash, true)
    );
    assert_eq!(acc("b").format.as_deref(), Some("yescrypt"));
    assert_eq!(acc("c").state, AccountState::NoPassword);
    assert_eq!(acc("d").state, AccountState::Empty);
    assert_eq!(acc("e").state, AccountState::UnsupportedFormat);
    assert_eq!(acc("e").format.as_deref(), Some("md5crypt"));
    assert_eq!(
        (acc("f").state, acc("f").locked),
        (AccountState::Hash, false)
    );
    assert_eq!(a.hashes.len(), 3);
    assert!(a.hashes.contains(&hashy().into_bytes()));
    assert!(a.hashes.iter().all(|h| h[0] != b'!'));
    // A missing account refuses before any secret read.
    let out2 = out.with_file_name("g.age");
    let cfg = config(&[], &["nobody-here"], &out2, &r);
    let res = run_with(t.clone(), false, &cfg, &allow, Answers::yes(&r));
    assert_eq!(res.result.unwrap_err().kind, ErrorKind::Plan);
    assert!(!res.log.iter().any(|c| c.sensitive));
    // Unparsable aging and a record of another name: the user fails.
    let mut t2 = host();
    t2.accounts.forced_shadow = Some(Output {
        completion: Completion::Exited(0),
        stdout: format!("alice:{}:x::::::\n", hash6()).into_bytes(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
    });
    let out3 = out.with_file_name("h.age");
    let cfg = config(&[], &["alice"], &out3, &r);
    let res = run_with(t2, false, &cfg, &allow, Answers::yes(&r));
    no_leak(&res);
    assert_eq!(res.result.unwrap().exit, 4);
    let a = open(&out3, &g);
    assert!(a.accounts.is_empty() && a.hashes.is_empty());
    assert_eq!(a.exclusions[0].reason, Reason::AgingUnparsable);
    assert_eq!(
        parse_shadow("alice", b"bob:*:1:::::::\n").err(),
        Some(Reason::RecordMismatch)
    );
    let s = parse_shadow("alice", b"alice:*:0::::::5\n").unwrap();
    assert_eq!((s.aging.last_change, s.aging.reserved), (Some(0), Some(5)));
    assert_eq!(
        parse_shadow("alice", b"alice:*:1::::::x\n").err(),
        Some(Reason::AgingUnparsable)
    );
    assert_eq!(
        parse_shadow("alice", b"alice:*:99999999999::::::\n").err(),
        Some(Reason::AgingUnparsable)
    );
}

#[test]
fn preview_reads_no_content() {
    let (_g, r, d, out) = setup();
    let mut cfg = config(&["/srv/app"], &[], &out, &r);
    cfg.mode = SecretsMode::Preview;
    cfg.output = None;
    cfg.recipients.clear();
    let res = run_with(host(), false, &cfg, &no_allow_list(), Answers::yes(&[]));
    let o = res.result.unwrap();
    assert!(o.artifact.is_none());
    assert!(o
        .preview
        .iter()
        .any(|l| l.path == "/srv/app/conf/app.conf" && l.decision == "collect"));
    assert!(!res
        .log
        .iter()
        .any(|c| c.sensitive || c.program.ends_with("dd")));
    empty_dir(d.path());
}

#[test]
fn collection_and_restore_are_not_reachable_from_mcp_serve_or_the_tunnel() {
    for t in crate::mcp::tool_names() {
        assert!(
            !t.contains("discover")
                && !t.contains("collect")
                && !t.contains("secret")
                && !t.contains("restore")
                && !t.contains("recipe"),
            "{t}"
        );
    }
    // Only the CLI path and this module reach the collector.
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut stack = vec![src];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            if p.extension().and_then(|x| x.to_str()) != Some("rs") {
                continue;
            }
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            let text = std::fs::read_to_string(&p).unwrap();
            if text.contains("collect_secrets(")
                || text.contains("collect::validate(")
                || text.contains("SecretsRequest")
                || text.contains("run_all(")
            {
                assert!(
                    matches!(
                        name.as_str(),
                        "collect.rs"
                            | "collect_tests.rs"
                            | "discover.rs"
                            | "discover_e5_tests.rs"
                            | "main.rs"
                    ),
                    "{name} reaches the collector"
                );
            }
            // P0 audit LOW-6: the restore-recipe writer and inspect (both
            // decrypt with an identity) are reached only from the CLI
            // (`sinter secrets inspect` / `restore-recipe`) and their tests;
            // never from MCP, serve, operate or the Tunnel.
            // (Patterns are split so that this file does not match itself.)
            let rr = concat!("restore_", "recipe::");
            if [
                format!("{rr}inspect"),
                format!("{rr}restore_recipe"),
                format!("{rr}{{"),
                concat!("Inspect", "Args").to_string(),
                concat!("Restore", "Args").to_string(),
            ]
            .iter()
            .any(|n| text.contains(n.as_str()))
            {
                assert!(
                    matches!(
                        name.as_str(),
                        "restore_recipe.rs" | "restore_recipe_tests.rs" | "main.rs"
                    ),
                    "{name} reaches restore-recipe or inspect"
                );
            }
        }
    }
}

#[test]
fn excluded_entries_are_summarised_by_reason() {
    // R3 F-7: the per-entry lines stay; a summary counts them by reason.
    let note = |what: &str, reason: Reason, failed: bool| Note {
        what: what.into(),
        reason,
        class: None,
        failed,
    };
    let notes = [
        note("/etc/pki/a.pem", Reason::ForbiddenObject, false),
        note("/etc/pki/b.pem", Reason::ForbiddenObject, false),
        note("/srv/app/x", Reason::IdentityMixed, false),
        note("/srv/app/big", Reason::OverLimit, true),
    ];
    let c = excluded_counts(&notes);
    assert_eq!(c.iter().map(|(_, n)| n).sum::<usize>(), 3, "{c:?}");
    assert!(c.contains(&(Reason::ForbiddenObject.as_str(), 2)));
    assert!(c.contains(&(Reason::IdentityMixed.as_str(), 1)));
    assert!(excluded_counts(&[]).is_empty());
}

/// A synthetic `openssh-key-v1` file whose public half is empty: its
/// fingerprint is that of the fake connection's host key (SHA-256 of the
/// empty string, [`HOST_KEY_HEX`]). No key material.
fn openssh_with_empty_public() -> Vec<u8> {
    let mut raw = b"openssh-key-v1\0".to_vec();
    for s in [&b"none"[..], b"none", b""] {
        raw.extend((s.len() as u32).to_be_bytes());
        raw.extend_from_slice(s);
    }
    raw.extend(1u32.to_be_bytes());
    raw.extend(0u32.to_be_bytes());
    raw.extend(4u32.to_be_bytes());
    raw.extend_from_slice(b"fill");
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b = String::new();
    for c in raw.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        b.push(T[(n >> 18) as usize & 63] as char);
        b.push(T[(n >> 12) as usize & 63] as char);
        b.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        b.push(if c.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
        b
    )
    .into_bytes()
}

/// MIG-R1 CA-1 (F-01 reproduction): key stores under plain names are no
/// longer collected without --allow-private-keys.
#[test]
fn mig_r1_key_stores_under_plain_names_need_the_permission() {
    let (g, r, _d, out) = setup();
    let mut t = host();
    {
        let fs = t.fs.as_mut().unwrap();
        fs.put_file(
            "/srv/app/server.ks",
            &[0xfe, 0xed, 0xfe, 0xed, 0, 0, 0, 2],
            0o600,
            0,
            0,
        );
        let mut key4 = b"SQLite format 3\0".to_vec();
        key4.extend_from_slice(b"CREATE TABLE nssPrivate (id)");
        fs.put_file("/srv/app/key4.db", &key4, 0o600, 0, 0);
        // A PKCS#12 shape under a neutral name.
        let pfx = [
            0x30, 0x80, 0x02, 0x01, 0x03, 0x30, 0x80, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
            0x0d, 0x01, 0x07, 0x01, 0xa0, 0x80, 0, 0,
        ];
        fs.put_file("/srv/app/blob.bin2", &pfx, 0o600, 0, 0);
        fs.put_file(
            "/srv/app/kube.yaml",
            b"users:\n- user:\n    client-key-data: LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQpzaW50ZXItc3ludGhldGljLXRlc3QKLS0tLS1FTkQgUlNBIFBSSVZBVEUgS0VZLS0tLS0K\n",
            0o600,
            0,
            0,
        );
    }
    let cfg = config(&["/srv/app"], &[], &out, &r);
    let res = run(t, &cfg);
    no_leak(&res);
    let o = res.result.unwrap();
    assert_eq!(o.exit, 0, "{:?}", o.notes);
    let a = open(&out, &g);
    for p in [
        "/srv/app/server.ks",
        "/srv/app/key4.db",
        "/srv/app/blob.bin2",
        "/srv/app/kube.yaml",
    ] {
        assert_eq!(reason_of(&a, p), Some(Reason::PermissionMissing), "{}", p);
        assert!(!a.data.contains_key(p), "{}", p);
    }
    assert!(!a.header.permissions.private_keys);
}

/// MIG-R1 recheck R-04: a hard-link member carries no data but gets the
/// head's content rule at its own path, so a key linked under /etc/ssh/ is
/// host identity there whichever root is read first, as restore classifies
/// it (B-02). Without host identity permission the /etc/ssh member is never
/// recorded as Plain.
#[test]
fn mig_r1_hardlink_members_get_the_content_rule_at_collection() {
    for roots in [["/srv/a", "/etc/ssh"], ["/etc/ssh", "/srv/a"]] {
        let (g, r, _d, out) = setup();
        let mut t = host().with_fs_dir("/srv/a");
        t.program_outputs.insert(
            "/usr/sbin/sshd".to_string(),
            sshd_t(&["/etc/ssh/ssh_host_ed25519_key"]),
        );
        {
            let fs = t.fs.as_mut().unwrap();
            fs.put_file(
                "/srv/a/k",
                b"-----BEGIN EC PRIVATE KEY-----\nsinter-synthetic-test\n",
                0o600,
                0,
                0,
            );
            fs.put_hardlink("/srv/a/k", "/etc/ssh/k");
        }
        let mut cfg = config(&roots, &[], &out, &r);
        cfg.allow_private_keys = true;
        let res = run(t, &cfg);
        no_leak(&res);
        let o = res.result.expect("collection runs");
        let a = open(&out, &g);
        if roots[0] == "/srv/a" {
            // The head is a private key at /srv/a/k (permitted); only the
            // /etc/ssh member is excluded, as a not-permitted class.
            assert_eq!(o.exit, 0, "{:?}", roots);
            assert!(a.data.contains_key("/srv/a/k"), "{:?}", roots);
        } else {
            // The head is the /etc/ssh path: the group is excluded.
            assert_eq!(o.exit, 4, "{:?}", roots);
            assert!(!a.data.contains_key("/srv/a/k"), "{:?}", roots);
        }
        assert!(
            !a.entries.iter().any(|e| e.path == "/etc/ssh/k"),
            "{:?}: the /etc/ssh member is not recorded",
            roots
        );
        assert_eq!(
            reason_of(&a, "/etc/ssh/k"),
            Some(Reason::PermissionMissing),
            "{:?}",
            roots
        );
        assert!(!a.data.contains_key("/etc/ssh/k"), "{:?}", roots);
    }
}

/// MIG-R1 F-07: a HostKey outside /etc/ssh (sshd -T), a DER key under
/// /etc/ssh and an OpenSSH key whose public half is the connected host key
/// are host identities: --allow-private-keys alone does not collect them.
/// MIG-R1 audit B-01: a HostKey (from `sshd -T` or `/etc/ssh`) that is a
/// symbolic link would leave its target unbound (the set is keyed by the
/// inode `stat` reports without following links), so the run is refused
/// before any file is read.
#[test]
fn mig_r1_a_symlinked_host_key_refuses_private_keys() {
    for (key, link) in [
        ("/srv/hk/real_key", "/srv/hk/host_link"),
        ("/srv/hk/real_key", "/etc/ssh/ssh_host_ecdsa_key"),
    ] {
        let (_g, r, _d, out) = setup();
        let mut t = host().with_fs_dir("/srv/hk");
        t.program_outputs.insert(
            "/usr/sbin/sshd".to_string(),
            sshd_t(&["/etc/ssh/ssh_host_ed25519_key", link]),
        );
        {
            let fs = t.fs.as_mut().unwrap();
            fs.put_file(
                key,
                b"-----BEGIN EC PRIVATE KEY-----\nsinter-synthetic-test\n",
                0o600,
                0,
                0,
            );
            fs.put_symlink(link, key, 0, 0);
        }
        let mut cfg = config(&["/srv/hk"], &[], &out, &r);
        cfg.allow_private_keys = true;
        let res = run(t, &cfg);
        no_leak(&res);
        let e = res.result.unwrap_err();
        assert!(
            e.to_string().contains("is not a regular file"),
            "{} {}",
            link,
            e
        );
        assert!(!out.exists(), "{}", link);
    }
}

#[test]
fn mig_r1_custom_host_keys_are_host_identities() {
    let (g, r, _d, out) = setup();
    let mut t = host()
        .with_fs_dir("/srv/hk")
        .with_fs_dir("/root")
        .with_fs_dir("/root/backup");
    t.program_outputs.insert(
        "/usr/sbin/sshd".to_string(),
        sshd_t(&["/etc/ssh/ssh_host_ed25519_key", "/srv/hk/custom_host_key"]),
    );
    let both = ["/etc/ssh/ssh_host_ed25519_key", "/srv/hk/custom_host_key"];
    serve_host_keys(&mut t, &both, &both);
    {
        let fs = t.fs.as_mut().unwrap();
        fs.put_file(
            "/srv/hk/custom_host_key",
            b"-----BEGIN EC PRIVATE KEY-----\nsinter-synthetic-test\n",
            0o600,
            0,
            0,
        );
        // SEC1 shape (version 1, octets): DER, no armour.
        let mut der = vec![0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20];
        der.extend_from_slice(&[0x11; 32]);
        fs.put_file("/etc/ssh/hostkey.der", &der, 0o600, 0, 0);
        fs.put_file(
            "/root/backup/ssh_host_old",
            &openssh_with_empty_public(),
            0o600,
            0,
            0,
        );
        fs.put_file(
            "/srv/hk/client_key",
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nsinter-synthetic-test\n",
            0o600,
            0,
            0,
        );
    }
    let mut cfg = config(&["/srv/hk", "/etc/ssh", "/root/backup"], &[], &out, &r);
    cfg.allow_private_keys = true;
    let res = run(t.clone(), &cfg);
    no_leak(&res);
    let o = res.result.unwrap();
    assert_eq!(o.exit, 0, "{:?}", o.notes);
    let a = open(&out, &g);
    for p in [
        "/srv/hk/custom_host_key",
        "/etc/ssh/hostkey.der",
        "/root/backup/ssh_host_old",
    ] {
        assert_eq!(reason_of(&a, p), Some(Reason::PermissionMissing), "{}", p);
        assert!(!a.data.contains_key(p), "{}", p);
    }
    // An ordinary private key is collected with --allow-private-keys.
    assert!(a.data.contains_key("/srv/hk/client_key"));
    assert!(res
        .log
        .iter()
        .any(|c| c.program == "/usr/sbin/sshd" && c.args == ["-T"]));
    // With every host-key condition they are collected as host identities.
    let out2 = out.with_file_name("web01-hk2.age");
    let mut cfg2 = config(&["/srv/hk", "/etc/ssh", "/root/backup"], &[], &out2, &r);
    cfg2.allow_private_keys = true;
    cfg2.allow_host_keys = true;
    let res = run(t, &cfg2);
    assert_eq!(res.result.unwrap().exit, 0);
    let a = open(&out2, &g);
    let class = |p: &str| a.entries.iter().find(|e| e.path == p).map(|e| e.class);
    for p in [
        "/srv/hk/custom_host_key",
        "/etc/ssh/hostkey.der",
        "/root/backup/ssh_host_old",
    ] {
        assert_eq!(class(p), Some(Class::HostIdentity), "{}", p);
    }
    assert_eq!(class("/srv/hk/client_key"), Some(Class::PrivateKey));
}

/// MIG-R1 F-07: the HostKey set is never relaxed: sshd -T failing, its
/// output unusable, or a non-root connection refuse --allow-private-keys.
#[test]
fn mig_r1_an_undeterminable_host_key_set_refuses_private_keys() {
    let (_g, r, _d, out) = setup();
    let mut cfg = config(&["/srv/app"], &[], &out, &r);
    cfg.allow_private_keys = true;
    let bad_outputs = [
        crate::executor::Output {
            completion: crate::executor::Completion::Exited(255),
            stdout: Vec::new(),
            stderr: b"sshd: no hostkeys available -- exiting.\n".to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
        },
        sshd_t(&[]),
        sshd_t(&["relative/key"]),
        crate::executor::Output {
            stdout_truncated: true,
            ..sshd_t(&["/etc/ssh/ssh_host_ed25519_key"])
        },
    ];
    for o in bad_outputs {
        let mut t = host();
        t.program_outputs.insert("/usr/sbin/sshd".to_string(), o);
        let res = run(t, &cfg);
        let e = res.result.unwrap_err();
        assert!(e.message.contains("sshd HostKey set"), "{}", e.message);
        assert!(
            !res.log.iter().any(|c| c.program.ends_with("/dd")),
            "no secret read"
        );
        assert!(!out.exists());
    }
    // A non-root connection without --sudo cannot take the set: refused.
    let mut t = host();
    t.uid = 1001;
    t.gid = 1001;
    t.home = "/home/alice".to_string();
    let res = run(t, &cfg);
    let e = res.result.unwrap_err();
    assert!(
        e.message.contains("needs a root login or --sudo"),
        "{}",
        e.message
    );
    // Without the permission sshd -T is not run at all.
    let cfg0 = config(&["/srv/app"], &[], &out, &r);
    let res = run(host(), &cfg0);
    assert!(res.result.is_ok());
    assert!(!res.log.iter().any(|c| c.program == "/usr/sbin/sshd"));
}

/// V19-MIG-14 (RR-MIG-01, design §23.8 candidate G): with
/// --allow-private-keys the HostKey set of `sshd -T` must be exactly the
/// keys the running sshd offers (ssh-keyscan of its own listener). A key
/// configured but not offered (no reload after a HostKey change), a key
/// offered but not configured (-h / -f, another configuration) or any
/// undeterminable step refuses before any secret is read.
#[test]
fn v19_mig14_a_host_key_set_the_daemon_does_not_serve_refuses_private_keys() {
    let (_g, r, _d, out) = setup();
    let mut cfg = config(&["/srv/app"], &[], &out, &r);
    cfg.allow_private_keys = true;
    let stock = "/etc/ssh/ssh_host_ed25519_key";
    let extra = "/srv/hk/new_host_key";
    let no_secret_read = |res: &Run| {
        assert!(!res.log.iter().any(|c| c.sensitive), "a secret was read");
    };
    // Agreement: collected, and both commands ran with the fixed argv.
    let res = run(host(), &cfg);
    assert_eq!(res.result.as_ref().unwrap().exit, 0);
    assert!(res
        .log
        .iter()
        .any(|c| c.program == "/usr/bin/ssh-keygen" && c.args == ["-y", "-P", "", "-f", stock]));
    assert!(res
        .log
        .iter()
        .any(|c| c.program == "/usr/bin/ssh-keyscan"
            && c.args == ["-T", "10", "-p", "22", "127.0.0.1"]));
    std::fs::remove_file(&out).unwrap();
    std::fs::remove_file(cf::sidecar_path(&out)).unwrap();
    // Configured (a drop-in not yet reloaded) but not offered.
    let mut t = host();
    t.fs.as_mut()
        .unwrap()
        .put_file(extra, b"sinter-synthetic-test private key\n", 0o600, 0, 0);
    t.program_outputs
        .insert("/usr/sbin/sshd".to_string(), sshd_t(&[stock, extra]));
    serve_host_keys(&mut t, &[stock, extra], &[stock]);
    let res = run(t, &cfg);
    let e = res.result.as_ref().unwrap_err();
    assert!(e.message.contains("preflight refused"), "{}", e.message);
    assert!(
        e.message
            .contains("1 configured but not offered, 0 offered but not configured"),
        "{}",
        e.message
    );
    assert!(e.message.contains("private keys are not collected"));
    no_secret_read(&res);
    assert!(!out.exists());
    // Offered but not configured (the daemon runs another HostKey).
    let mut t = host();
    serve_host_keys(&mut t, &[stock], &[stock, extra]);
    let res = run(t, &cfg);
    let e = res.result.as_ref().unwrap_err();
    assert!(
        e.message
            .contains("0 configured but not offered, 1 offered but not configured"),
        "{}",
        e.message
    );
    no_secret_read(&res);
    // Undeterminable: keyscan fails, prints nothing, or keygen fails.
    let fail = crate::executor::Output {
        completion: crate::executor::Completion::Exited(1),
        stdout: Vec::new(),
        stderr: b"synthetic failure\n".to_vec(),
        stdout_truncated: false,
        stderr_truncated: false,
    };
    for case in 0..4 {
        let mut t = host();
        match case {
            0 => {
                // No answer, and none on the one retry either.
                t.observation_overrides.insert(
                    "ssh-keyscan".into(),
                    vec![fail.clone(), fail.clone()].into(),
                );
            }
            1 => {
                let none = ok_out("# 127.0.0.1:22 SSH-2.0-OpenSSH\n".into());
                t.observation_overrides
                    .insert("ssh-keyscan".into(), vec![none.clone(), none].into());
            }
            2 => {
                t.path_observation_overrides.insert(
                    ("ssh-keygen".into(), stock.into()),
                    vec![fail.clone()].into(),
                );
            }
            _ => {
                // No listenaddress: never a guessed listener.
                t.program_outputs.insert(
                    "/usr/sbin/sshd".to_string(),
                    ok_out(format!("port 22\nhostkey {}\n", stock)),
                );
            }
        }
        let res = run(t, &cfg);
        let e = res.result.as_ref().unwrap_err();
        assert!(
            e.message.contains("could not be confirmed"),
            "case {case}: {}",
            e.message
        );
        if case < 2 {
            assert!(
                e.message.contains("also on one retry"),
                "case {case}: {}",
                e.message
            );
            assert!(
                e.message.contains("PerSourcePenalties"),
                "case {case}: {}",
                e.message
            );
        }
        no_secret_read(&res);
        assert!(!out.exists(), "case {case}");
    }
    // PerSourcePenalties (Owner decision 2026-12-15): a keyscan with no
    // answer is retried once after the wait, and the run continues when the
    // retry answers with the configured keys.
    let waits = || TEST_KEYSCAN_WAITS.with(|c| c.get());
    let mut t = host();
    t.observation_overrides.insert(
        "ssh-keyscan".into(),
        vec![
            fail.clone(),
            ok_out(format!("127.0.0.1 {}\n", synth_pub(stock))),
        ]
        .into(),
    );
    let before = waits();
    let res = run(t, &cfg);
    assert_eq!(
        res.result.as_ref().map(|r| r.exit).ok(),
        Some(0),
        "{:?}",
        res.result.as_ref().err()
    );
    assert_eq!(waits(), before + 1);
    let scans = |res: &Run| {
        res.log
            .iter()
            .filter(|c| c.program == "/usr/bin/ssh-keyscan")
            .count()
    };
    assert_eq!(scans(&res), 2);
    std::fs::remove_file(&out).unwrap();
    std::fs::remove_file(cf::sidecar_path(&out)).unwrap();
    // A key set that differs, or a malformed line, is never retried.
    for scan in [
        format!("127.0.0.1 {}\n", synth_pub(extra)),
        "127.0.0.1 not-a-key\n".to_string(),
    ] {
        let mut t = host();
        t.observation_overrides
            .insert("ssh-keyscan".into(), vec![ok_out(scan)].into());
        let before = waits();
        let res = run(t, &cfg);
        assert!(res.result.is_err());
        assert_eq!(waits(), before, "no wait without a retry");
        assert_eq!(scans(&res), 1);
        no_secret_read(&res);
        assert!(!out.exists());
    }
    // A default HostKey path `sshd -T` lists but no file exists for (sshd
    // skips it): not a configured key, collection proceeds; ssh-keygen is
    // never asked for it.
    let missing = "/etc/ssh/ssh_host_rsa_key";
    let mut t = host();
    t.program_outputs
        .insert("/usr/sbin/sshd".to_string(), sshd_t(&[missing, stock]));
    serve_host_keys(&mut t, &[stock], &[stock]);
    let res = run(t, &cfg);
    assert_eq!(
        res.result.as_ref().map(|r| r.exit).ok(),
        Some(0),
        "{:?}",
        res.result.as_ref().err()
    );
    assert!(!res.log.iter().any(|c| c.program == "/usr/bin/ssh-keygen"
        && c.args.last().map(String::as_str) == Some(missing)));
    std::fs::remove_file(&out).unwrap();
    std::fs::remove_file(cf::sidecar_path(&out)).unwrap();
    // Every listed path missing while the daemon offers a key: refused.
    let mut t = host();
    t.program_outputs
        .insert("/usr/sbin/sshd".to_string(), sshd_t(&[missing]));
    serve_host_keys(&mut t, &[], &[stock]);
    let res = run(t, &cfg);
    let e = res.result.as_ref().unwrap_err();
    assert!(
        e.message
            .contains("0 configured but not offered, 1 offered but not configured"),
        "{}",
        e.message
    );
    no_secret_read(&res);
    assert!(!out.exists());
    // Without --allow-private-keys neither command runs.
    let cfg0 = config(&["/srv/app"], &[], &out, &r);
    let res = run(host(), &cfg0);
    assert!(res.result.is_ok());
    assert!(!res
        .log
        .iter()
        .any(|c| c.program == "/usr/bin/ssh-keyscan" || c.program == "/usr/bin/ssh-keygen"));
}

/// V19-MIG-14: the listener and key parsers (pure).
#[test]
fn v19_mig14_listener_and_key_parsers() {
    use std::net::IpAddr;
    let l = |t: &str| parse_sshd_listener(&ok_out(t.to_string()));
    assert_eq!(
        l("listenaddress [::]:22\nlistenaddress 0.0.0.0:22\n").unwrap(),
        ("127.0.0.1".parse::<IpAddr>().unwrap(), 22)
    );
    assert_eq!(
        l("listenaddress [::]:2222\n").unwrap(),
        ("::1".parse::<IpAddr>().unwrap(), 2222)
    );
    assert_eq!(
        l("listenaddress 192.0.2.10:22 rdomain x\n").unwrap(),
        ("192.0.2.10".parse::<IpAddr>().unwrap(), 22)
    );
    assert!(l("port 22\n").is_err());
    assert!(l("listenaddress host.example:22\n").is_err());
    assert!(l("listenaddress 0.0.0.0\n").is_err());
    let k = |t: &str| parse_keygen_public(&ok_out(t.to_string()));
    assert!(k("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIsynthetic comment\n").is_ok());
    assert!(k("").is_err());
    assert!(k("ssh-ed25519\n").is_err());
    assert!(k("ssh-ed25519 AAAA$(x)AAAAAAAAAAAAAA\n").is_err());
    assert!(k("a AAAAAAAAAAAAAAAAAAAA\nb AAAAAAAAAAAAAAAAAAAA\n").is_err());
    let s = |t: &str| parse_keyscan(&ok_out(t.to_string()));
    let got =
        s("# 127.0.0.1:22 SSH-2.0-OpenSSH_9.9\n127.0.0.1 ssh-rsa AAAAB3NzaC1yc2EAAAAsynthetic\n")
            .unwrap();
    assert_eq!(got.len(), 1);
    assert!(s("127.0.0.1 ssh-rsa\n").is_err());
    assert!(s("\n").is_err());
    let a: BTreeSet<String> = ["t AAAAAAAAAAAAAAAAAAAA".to_string()].into();
    assert!(keyscan_decision(&a, &a).is_ok());
    assert!(keyscan_decision(&a, &BTreeSet::new()).is_err());
}

/// MIG-R1 F-08: host identity is collected only with the machine-id.
#[test]
fn mig_r1_host_identity_needs_the_machine_id() {
    let (_g, r, _d, out) = setup();
    let mut t = host();
    t.fs.as_mut().unwrap().nodes.remove("/etc/machine-id");
    let mut cfg = config(&["/etc/ssh"], &[], &out, &r);
    cfg.allow_private_keys = true;
    cfg.allow_host_keys = true;
    let res = run(t, &cfg);
    let e = res.result.unwrap_err();
    assert!(
        e.message.contains("/etc/machine-id could not be read"),
        "{}",
        e.message
    );
    assert!(!res.log.iter().any(|c| c
        .args
        .iter()
        .any(|a| a == "if=/etc/ssh/ssh_host_ed25519_key")));
    assert!(!out.exists());
}

/// MIG-R1 F-03 (Owner #6 D-2): no collection argv on an unmeasured
/// environment, an unmeasured architecture of a measured OS, or
/// undeterminable facts; preview too.
#[test]
fn mig_r1_unmeasured_environments_are_refused() {
    use super::{measured_env, COLLECT_MEASURED};
    assert!(measured_env(COLLECT_MEASURED, "rocky", "10.2", "aarch64").is_ok());
    assert!(measured_env(COLLECT_MEASURED, "rocky", "10", "aarch64").is_ok());
    // v1.20.0 NR-12 and v1.21.1 R1 (EL 8): each x86_64 tuple was measured on
    // its own; the collection list is exactly these, and the expiry fence has
    // RHEL 9 and 10 besides (v1.22.0): collection was not measured there.
    const X86: &[(&str, &str)] = &[
        ("rocky", "10"),
        ("ubuntu", "26.04"),
        ("ubuntu", "24.04"),
        ("almalinux", "10"),
        ("rocky", "9"),
        ("almalinux", "9"),
        ("rocky", "8"),
        ("almalinux", "8"),
    ];
    let all: Vec<_> = std::iter::once(("rocky", "10", "aarch64"))
        .chain(X86.iter().map(|(i, v)| (*i, *v, "x86_64")))
        .collect();
    assert_eq!(COLLECT_MEASURED, all);
    let fence: Vec<_> = all
        .iter()
        .copied()
        .chain([("rhel", "9", "x86_64"), ("rhel", "10", "x86_64")])
        .collect();
    assert_eq!(crate::accounts::FENCE_MEASURED_OS, fence);
    for (v, a, fence_ok) in [
        ("9.9", "x86_64", true),
        ("10.3", "x86_64", true),
        ("8.10", "x86_64", false),
        ("9.9", "aarch64", false),
        ("10.3", "aarch64", false),
        ("11.0", "x86_64", false),
    ] {
        assert_eq!(
            measured_env(crate::accounts::FENCE_MEASURED_OS, "rhel", v, a).is_ok(),
            fence_ok,
            "rhel {v} {a}"
        );
        assert!(
            measured_env(COLLECT_MEASURED, "rhel", v, a).is_err(),
            "rhel {v} {a}"
        );
    }
    assert!(measured_env(COLLECT_MEASURED, "rocky", "10.3", "x86_64").is_ok());
    // v1.21.1 R1: Rocky Linux 8.10 and AlmaLinux 8.10 on x86_64 were measured
    for (id, v) in [("rocky", "8.10"), ("almalinux", "8.10")] {
        assert!(
            measured_env(COLLECT_MEASURED, id, v, "x86_64").is_ok(),
            "{id} {v}"
        );
        assert!(
            measured_env(crate::accounts::FENCE_MEASURED_OS, id, v, "x86_64").is_ok(),
            "{id} {v}"
        );
    }
    for (id, v, a) in [
        ("rocky", "10.2", "ppc64le"),
        ("rhel", "8.10", "x86_64"),
        ("rocky", "8.10", "aarch64"),
        ("almalinux", "8.10", "aarch64"),
        ("rocky", "7.9", "x86_64"),
        ("rhel", "10.3", "x86_64"),
        ("debian", "13", "x86_64"),
        ("rocky", "9.6", "aarch64"),
        ("almalinux", "10.0", "aarch64"),
        ("ubuntu", "24.04", "aarch64"),
        ("", "10.2", "aarch64"),
        ("rocky", "", "aarch64"),
        ("rocky", "10.2", ""),
        ("Rocky", "10.2", "aarch64"),
        ("rocky", "10.x", "aarch64"),
        ("rocky", "10..2", "aarch64"),
        ("rocky\n", "10", "aarch64"),
    ] {
        assert!(
            measured_env(COLLECT_MEASURED, id, v, a).is_err(),
            "{id:?} {v:?} {a:?}"
        );
    }
    let (_g, r, _d, out) = setup();
    for mode in [SecretsMode::Encrypt, SecretsMode::Preview] {
        let mut t = host();
        t.arch = "ppc64le".to_string();
        let mut cfg = config(&["/srv/app"], &[], &out, &r);
        cfg.mode = mode;
        if mode == SecretsMode::Preview {
            cfg.output = None;
        }
        let res = run(t, &cfg);
        let e = res.result.unwrap_err();
        assert!(e.message.contains("has not been measured"), "{}", e.message);
        assert!(
            !res.log.iter().any(|c| c.program.ends_with("/find")
                || c.program.ends_with("/dd")
                || c.program.ends_with("/stat")
                || c.program.ends_with("/sudo")),
            "{:?}",
            res.log
                .iter()
                .map(|c| c.program.clone())
                .collect::<Vec<_>>()
        );
        assert!(!out.exists());
    }
}

/// v1.20.0: an entry with a dot admits that release and its point releases,
/// nothing else of the same major version.
#[test]
fn a_full_version_entry_admits_that_release_only() {
    use super::measured_env;
    let l: &[(&str, &str, &str)] = &[("ubuntu", "24.04", "x86_64"), ("rocky", "10", "x86_64")];
    for v in ["24.04", "24.04.5"] {
        assert!(measured_env(l, "ubuntu", v, "x86_64").is_ok(), "{v}");
    }
    for v in ["24", "24.10", "24.0", "24.040", "26.04", "4.04"] {
        assert!(measured_env(l, "ubuntu", v, "x86_64").is_err(), "{v}");
    }
    assert!(measured_env(l, "ubuntu", "24.04", "aarch64").is_err());
    assert!(measured_env(l, "rocky", "10.9", "x86_64").is_ok());
    assert!(measured_env(l, "ubuntu", "24.10", "x86_64")
        .unwrap_err()
        .starts_with("ubuntu 24.10 on x86_64"));
}

/// Approved condition 5: the measured-environment wording is derived from
/// the list; the current lists give the text the refusals showed before, and
/// a further tuple would appear without a wording change.
#[test]
fn measured_env_text_is_derived_from_the_list() {
    assert_eq!(
        measured_env_text(COLLECT_MEASURED),
        "Rocky Linux 10 aarch64, Rocky Linux 10 x86_64, Ubuntu 26.04 x86_64, Ubuntu 24.04 x86_64, AlmaLinux 10 x86_64, Rocky Linux 9 x86_64, AlmaLinux 9 x86_64, Rocky Linux 8 x86_64, AlmaLinux 8 x86_64"
    );
    assert_eq!(
        measured_env_text(crate::accounts::FENCE_MEASURED_OS),
        "Rocky Linux 10 aarch64, Rocky Linux 10 x86_64, Ubuntu 26.04 x86_64, Ubuntu 24.04 x86_64, AlmaLinux 10 x86_64, Rocky Linux 9 x86_64, AlmaLinux 9 x86_64, Rocky Linux 8 x86_64, AlmaLinux 8 x86_64, Red Hat Enterprise Linux 9 x86_64, Red Hat Enterprise Linux 10 x86_64"
    );
    assert_eq!(
        measured_env_text(&[("rocky", "10", "aarch64"), ("rocky", "9", "x86_64")]),
        "Rocky Linux 10 aarch64, Rocky Linux 9 x86_64"
    );
    assert_eq!(
        measured_env_text(&[("ubuntu", "24", "x86_64"), ("someos", "1", "riscv64")]),
        "Ubuntu 24 x86_64, someos 1 riscv64"
    );
    assert_eq!(measured_env_text(&[]), "none");
}

/// MIG14-R1 (independent re-audit of the V19-MIG-14 retry): which keyscan
/// outputs are retried (M02), the re-check of everything taken before the
/// wait (M01), a stop request during the wait (L01) and the one-retry limit.
/// No failure reads a secret or writes an artifact.
#[test]
fn mig14_r1_keyscan_retry_is_narrow_rechecked_and_stoppable() {
    let (_g, r, _d, out) = setup();
    let mut cfg = config(&["/srv/app"], &[], &out, &r);
    cfg.allow_private_keys = true;
    let stock = "/etc/ssh/ssh_host_ed25519_key";
    let out_with = |code: i32, stdout: &str, trunc: (bool, bool)| crate::executor::Output {
        completion: crate::executor::Completion::Exited(code),
        stdout: stdout.as_bytes().to_vec(),
        stderr: b"synthetic\n".to_vec(),
        stdout_truncated: trunc.0,
        stderr_truncated: trunc.1,
    };
    let good = format!("127.0.0.1 {}\n", synth_pub(stock));
    let other = format!("127.0.0.1 {}\n", synth_pub("/srv/hk/other"));
    let none = out_with(1, "", (false, false));
    let waits = || TEST_KEYSCAN_WAITS.with(|c| c.get());
    let count = |res: &Run, prog: &str| res.log.iter().filter(|c| c.program == prog).count();
    let refused_clean = |res: &Run, what: &str| {
        let e = res
            .result
            .as_ref()
            .err()
            .unwrap_or_else(|| panic!("{what}: not refused"));
        assert!(
            !res.log.iter().any(|c| c.sensitive),
            "{what}: a secret was read"
        );
        assert!(!out.exists(), "{what}: an artifact was written");
        assert!(
            !cf::sidecar_path(&out).exists(),
            "{what}: a sidecar was written"
        );
        e.message.clone()
    };

    // M02: classification. The content is inspected whatever the status.
    use super::KeyscanOutcome as K;
    let cls = |o: &crate::executor::Output| super::keyscan_outcome(o);
    assert_eq!(cls(&out_with(0, &good, (false, false))), K::Keys);
    assert_eq!(cls(&out_with(0, "", (false, false))), K::NoAnswer);
    assert_eq!(
        cls(&out_with(1, "# 127.0.0.1:22 SSH-2.0-x\n\n", (false, false))),
        K::NoAnswer
    );
    assert_eq!(cls(&out_with(255, "", (false, false))), K::NoAnswer);
    assert_eq!(
        cls(&out_with(1, "127.0.0.1 not-a-key\n", (false, false))),
        K::Anomalous
    );
    assert_eq!(cls(&out_with(1, &good, (false, false))), K::Anomalous);
    assert_eq!(cls(&out_with(1, &other, (false, false))), K::Anomalous);
    assert_eq!(cls(&out_with(0, "", (true, false))), K::Anomalous);
    assert_eq!(cls(&out_with(1, "", (false, true))), K::Anomalous);
    let mut bad_utf8 = out_with(1, "", (false, false));
    bad_utf8.stdout = vec![0xff, 0xfe];
    assert_eq!(cls(&bad_utf8), K::Anomalous);
    let mut sig = out_with(0, "", (false, false));
    sig.completion = crate::executor::Completion::Signaled(15);
    assert_eq!(cls(&sig), K::Anomalous);

    // M02 end to end: a failure combined with a malformed line, a differing
    // key set or the very keys, and a truncated output, refuse at once.
    for (what, first) in [
        (
            "failure + malformed",
            out_with(1, "127.0.0.1 not-a-key\n", (false, false)),
        ),
        (
            "failure + key mismatch",
            out_with(1, &other, (false, false)),
        ),
        (
            "failure + matching keys",
            out_with(1, &good, (false, false)),
        ),
        ("truncated, no line", out_with(0, "", (true, false))),
        ("truncated keys", out_with(0, &good, (true, false))),
    ] {
        let mut t = host();
        t.observation_overrides.insert(
            "ssh-keyscan".into(),
            vec![first, out_with(0, &good, (false, false))].into(),
        );
        let before = waits();
        let res = run(t, &cfg);
        let m = refused_clean(&res, what);
        assert!(m.contains("could not be confirmed"), "{what}: {m}");
        assert_eq!(waits(), before, "{what}: waited");
        assert_eq!(count(&res, "/usr/bin/ssh-keyscan"), 1, "{what}: retried");
    }

    // Recovery: no answer, then the configured keys: collected after one
    // wait, two keyscans, and the re-check asked sshd -T and ssh-keygen again.
    let mut t = host();
    t.observation_overrides.insert(
        "ssh-keyscan".into(),
        vec![none.clone(), out_with(0, &good, (false, false))].into(),
    );
    let before = waits();
    let res = run(t, &cfg);
    assert_eq!(
        res.result.as_ref().map(|r| r.exit).ok(),
        Some(0),
        "{:?}",
        res.result.as_ref().err()
    );
    assert_eq!(waits(), before + 1);
    assert_eq!(count(&res, "/usr/bin/ssh-keyscan"), 2);
    assert_eq!(count(&res, "/usr/bin/ssh-keygen"), 2);
    std::fs::remove_file(&out).unwrap();
    std::fs::remove_file(cf::sidecar_path(&out)).unwrap();

    // Two answers missing, and the retry limit: never a third keyscan.
    let mut t = host();
    t.observation_overrides.insert(
        "ssh-keyscan".into(),
        vec![
            none.clone(),
            none.clone(),
            out_with(0, &good, (false, false)),
        ]
        .into(),
    );
    let before = waits();
    let res = run(t, &cfg);
    let m = refused_clean(&res, "two missing answers");
    assert!(m.contains("also on one retry 30 s later"), "{m}");
    assert!(m.contains("PerSourcePenalties"), "{m}");
    assert_eq!(waits(), before + 1);
    assert_eq!(count(&res, "/usr/bin/ssh-keyscan"), 2);
    // A retry that is anomalous is refused as such.
    let mut t = host();
    t.observation_overrides.insert(
        "ssh-keyscan".into(),
        vec![none.clone(), out_with(1, &good, (false, false))].into(),
    );
    let m = refused_clean(&run(t, &cfg), "anomalous retry");
    assert!(m.contains("not retried"), "{m}");

    // M01: anything taken before the wait that changed refuses before the
    // retry keyscan.
    let changed = |what: &str, t: FakeTarget, expect: &str| {
        let res = run(t, &cfg);
        let m = refused_clean(&res, what);
        assert!(m.contains(expect), "{what}: {m}");
        assert_eq!(
            count(&res, "/usr/bin/ssh-keyscan"),
            1,
            "{what}: the retry ran"
        );
    };
    let scan_none = |t: &mut FakeTarget| {
        t.observation_overrides.insert(
            "ssh-keyscan".into(),
            vec![none.clone(), out_with(0, &good, (false, false))].into(),
        );
    };
    // sshd -T: another HostKey path (a configuration reloaded meanwhile).
    let mut t = host();
    scan_none(&mut t);
    t.observation_overrides.insert(
        "sshd".into(),
        vec![
            sshd_t(&[stock]),
            sshd_t(&[stock, "/etc/ssh/ssh_host_rsa_key"]),
        ]
        .into(),
    );
    changed("sshd -T paths", t, "changed during the wait");
    // sshd -T: another listener (address or port).
    let mut t = host();
    scan_none(&mut t);
    let mut moved = sshd_t(&[stock]);
    moved.stdout = String::from_utf8(moved.stdout)
        .unwrap()
        .replace("0.0.0.0:22", "0.0.0.0:2222")
        .replace("[::]:22", "[::]:2222")
        .replace("port 22", "port 2222")
        .into_bytes();
    t.observation_overrides
        .insert("sshd".into(), vec![sshd_t(&[stock]), moved].into());
    changed("listener", t, "changed during the wait");
    // sshd -T: any other change of its output.
    let mut t = host();
    scan_none(&mut t);
    let mut other_t = sshd_t(&[stock]);
    other_t.stdout.extend_from_slice(b"maxauthtries 3\n");
    t.observation_overrides
        .insert("sshd".into(), vec![sshd_t(&[stock]), other_t].into());
    changed("sshd -T output", t, "changed during the wait");
    // The public key of the HostKey file.
    let mut t = host();
    scan_none(&mut t);
    t.path_observation_overrides.insert(
        ("ssh-keygen".into(), stock.into()),
        vec![
            ok_out(format!("{} root@synthetic\n", synth_pub(stock))),
            ok_out(format!("{} root@synthetic\n", synth_pub("/srv/hk/other"))),
        ]
        .into(),
    );
    changed("public key", t, "changed during the wait");
    // The file rewritten in place (same inode, other content and times).
    // Fired before the third `stat` of the path (the forbidden set, the
    // first state, then the re-check after the wait).
    let mut t = host().with_fs_event(
        "stat",
        stock,
        2,
        vec![FsEventAction::WriteInPlace {
            path: stock.into(),
            data: b"-----BEGIN OPENSSH PRIVATE KEY-----\nsinter-synthetic-rewritten\n-----END OPENSSH PRIVATE KEY-----\n".to_vec(),
        }],
    );
    scan_none(&mut t);
    changed("file rewritten", t, "changed during the wait");
    // The file replaced (another inode): no longer the classified host key.
    // Fired before the third `stat` of the path (the forbidden set, the
    // first state, then the re-check after the wait).
    let mut t = host().with_fs_event(
        "stat",
        stock,
        2,
        vec![
            FsEventAction::Remove { path: stock.into() },
            FsEventAction::PutFile {
                path: stock.into(),
                data: b"-----BEGIN OPENSSH PRIVATE KEY-----\nsinter-synthetic-test\n-----END OPENSSH PRIVATE KEY-----\n".to_vec(),
                mode: 0o600,
                uid: 0,
                gid: 0,
            },
        ],
    );
    scan_none(&mut t);
    changed("file replaced", t, "not the file classified as a host key");
    // A listed path that was absent appears during the wait.
    let missing = "/etc/ssh/ssh_host_rsa_key";
    // Fired before the third `stat` of the path (the forbidden set, the
    // first state, then the re-check after the wait).
    let mut t = host().with_fs_event(
        "stat",
        missing,
        2,
        vec![FsEventAction::PutFile {
            path: missing.into(),
            data: b"sinter-synthetic-test private key\n".to_vec(),
            mode: 0o600,
            uid: 0,
            gid: 0,
        }],
    );
    t.program_outputs
        .insert("/usr/sbin/sshd".to_string(), sshd_t(&[missing, stock]));
    scan_none(&mut t);
    changed(
        "absent path appears",
        t,
        "not the file classified as a host key",
    );

    // L01: a stop request during the wait (first and last step): no
    // re-check, no retry, nothing read or written.
    for step in [0u64, super::KEYSCAN_RETRY_WAIT_SECS - 1] {
        let mut t = host();
        scan_none(&mut t);
        TEST_KEYSCAN_WAIT_SIGNAL_AT_STEP.with(|c| c.set(Some(step)));
        let res = run(t, &cfg);
        TEST_KEYSCAN_WAIT_SIGNAL_AT_STEP.with(|c| c.set(None));
        TEST_SIGNAL_AT.with(|c| c.set(None));
        TEST_SIGNAL_CHECKS.with(|c| c.set(0));
        let m = refused_clean(&res, "stop during the wait");
        assert!(m.contains("interrupted by a signal"), "step {step}: {m}");
        assert_eq!(
            count(&res, "/usr/bin/ssh-keyscan"),
            1,
            "step {step}: retried"
        );
        assert_eq!(
            count(&res, "/usr/bin/ssh-keygen"),
            1,
            "step {step}: re-checked"
        );
    }
}

// ---------------------------------------------------------------------------
// F-B2-1 (batch 2 audit B2-A-M02): the entry check stats the entry under its
// reading identity and re-checks the forbidden set under the connection's.

/// Every collection `stat` of the log: (run through `setpriv`, operands).
fn collection_stats(res: &Run) -> Vec<(bool, Vec<String>)> {
    let fmt = crate::targetfs::COLLECT_STAT_FORMAT;
    res.log
        .iter()
        .filter_map(|c| {
            let i = c.args.iter().position(|a| a == fmt)?;
            if c.args.get(i + 1).map(String::as_str) != Some("--") {
                return None;
            }
            Some((c.program.ends_with("setpriv"), c.args[i + 2..].to_vec()))
        })
        .collect()
}

/// A custom HostKey in a root-only (0700) directory, and the home of an
/// ordinary user read as that user (`setpriv`).
fn root_only_host_key_host() -> FakeTarget {
    let hk = "/srv/hk/custom_host_key";
    let mut t = host().with_fs_dir("/srv/hk").with_fs_dir("/home/alice");
    t.program_outputs.insert(
        "/usr/sbin/sshd".to_string(),
        sshd_t(&["/etc/ssh/ssh_host_ed25519_key", hk]),
    );
    let both = ["/etc/ssh/ssh_host_ed25519_key", hk];
    serve_host_keys(&mut t, &both, &both);
    let fs = t.fs.as_mut().unwrap();
    {
        let n = fs.nodes.get_mut("/srv/hk").unwrap();
        n.mode = 0o700;
        n.uid = 0;
        n.gid = 0;
    }
    {
        let n = fs.nodes.get_mut("/home/alice").unwrap();
        n.mode = 0o700;
        n.uid = 1001;
        n.gid = 1001;
    }
    fs.put_file(
        hk,
        b"-----BEGIN OPENSSH PRIVATE KEY-----\nsinter-synthetic-test\n-----END OPENSSH PRIVATE KEY-----\n",
        0o600,
        0,
        0,
    );
    fs.put_file(
        "/home/alice/notes.txt",
        format!("note = {}\n", CANARY).as_bytes(),
        0o600,
        1001,
        1001,
    );
    t
}

#[test]
fn f_b2_1_a_root_only_host_key_does_not_make_user_files_unreadable() {
    let (g, r, _d, out) = setup();
    let hk = "/srv/hk/custom_host_key";
    let mut cfg = config(&["/home/alice"], &[], &out, &r);
    cfg.allow_private_keys = true;
    let res = run(root_only_host_key_host(), &cfg);
    no_leak(&res);
    let o = res.result.as_ref().unwrap();
    assert_eq!(o.exit, 0, "{:?}", o.notes);
    let a = open(&out, &g);
    assert_eq!(
        a.data["/home/alice/notes.txt"],
        format!("note = {}\n", CANARY).into_bytes()
    );
    assert!(a.exclusions.is_empty(), "{:?}", a.exclusions);
    // The identity of every check: the reading account stats only its own
    // entry, one operand per call; the forbidden set (the root-only HostKey
    // included) is stat'ed only as the connection.
    let stats = collection_stats(&res);
    let forbidden = [
        "/etc/shadow",
        "/etc/gshadow",
        hk,
        "/etc/ssh/ssh_host_ed25519_key",
    ];
    let as_user: Vec<&Vec<String>> = stats.iter().filter(|s| s.0).map(|s| &s.1).collect();
    assert!(!as_user.is_empty(), "nothing was stat'ed as alice");
    for ops in &as_user {
        assert_eq!(ops.len(), 1, "{ops:?}");
        assert!(ops[0].starts_with("/home/alice/"), "{ops:?}");
        assert!(!forbidden.iter().any(|f| ops.contains(&f.to_string())));
    }
    // Before and after the read of notes.txt: two entry stats as alice, and
    // each is followed by a re-check of the forbidden set as the connection.
    let first_user = stats.iter().position(|s| s.0).unwrap();
    let rechecks = stats[first_user..]
        .iter()
        .filter(|s| !s.0 && forbidden.iter().all(|f| s.1.contains(&f.to_string())))
        .count();
    assert!(rechecks >= 2, "{stats:?}");
    for w in stats.windows(2) {
        if w[0].0 && w[0].1 == ["/home/alice/notes.txt"] {
            assert!(!w[1].0 && w[1].1.contains(&hk.to_string()), "{w:?}");
        }
    }
}

#[test]
fn f_b2_1_a_failed_or_incomplete_forbidden_recheck_publishes_nothing() {
    let p = "/srv/app/conf/app.conf";
    let mut reads: Vec<(usize, usize)> = Vec::new();
    // `/etc/shadow` is in the preflight's forbidden set stat (0), the re-check
    // before the read (1) and the re-check after it (2).
    for (what, nth, code, stderr) in [
        (
            "denied before the read",
            1usize,
            1,
            "stat: cannot statx '/etc/shadow': Permission denied\n",
        ),
        ("incomplete before the read", 1, 0, ""),
        (
            "denied after the read",
            2,
            1,
            "stat: cannot statx '/etc/shadow': Permission denied\n",
        ),
        ("incomplete after the read", 2, 0, ""),
    ] {
        let (_g, r, d, out) = setup();
        let t = host().with_fs_event(
            "stat",
            "/etc/shadow",
            nth,
            vec![FsEventAction::FailCommand {
                code,
                stderr: stderr.to_string(),
            }],
        );
        let cfg = config(&[p], &[], &out, &r);
        let res = run(t, &cfg);
        no_leak(&res);
        let e = res
            .result
            .as_ref()
            .err()
            .unwrap_or_else(|| panic!("{what}: not refused"));
        assert_eq!(e.kind, ErrorKind::Apply, "{what}");
        assert!(
            e.message
                .contains("the forbidden set could not be checked again"),
            "{what}: {}",
            e.message
        );
        assert!(e.message.contains("nothing was published"), "{what}");
        assert!(!e.message.contains(CANARY), "{what}");
        empty_dir(d.path());
        // Secret reads are recorded redacted: count them (the machine-id
        // read and, after the read, the entry's).
        reads.push((nth, res.log.iter().filter(|c| c.sensitive).count()));
    }
    // Refused before the read: the entry was never read; after the read:
    // exactly one read more, and its bytes were discarded with the run.
    assert_eq!(reads[0].1, reads[1].1);
    assert_eq!(reads[2].1, reads[3].1);
    assert_eq!(reads[2].1, reads[0].1 + 1, "{reads:?}");
}

#[test]
fn f_b2_1_forbidden_objects_replaced_around_the_split_check_are_refused() {
    let p = "/srv/app/conf/app.conf";
    let new_shadow = |extra: Vec<FsEventAction>| {
        let mut v = vec![
            FsEventAction::Remove {
                path: "/etc/shadow".into(),
            },
            FsEventAction::PutFile {
                path: "/etc/shadow".into(),
                data: b"root:!*:19001::::::\n".to_vec(),
                mode: 0o000,
                uid: 0,
                gid: 0,
            },
        ];
        v.extend(extra);
        v
    };
    let link = || FsEventAction::PutHardlink {
        src: "/etc/shadow".into(),
        dst: p.into(),
    };
    for (what, t) in [
        // Between the entry's `stat` and the re-check before the read: the
        // shadow file is replaced (a new inode) and linked over the entry;
        // the read takes the new object.
        (
            "between the entry stat and the re-check",
            host().with_fs_event("stat", "/etc/shadow", 1, new_shadow(vec![link()])),
        ),
        // After the re-check, right before the read.
        (
            "right before the read",
            host().with_fs_event("dd", &format!("if={}", p), 0, new_shadow(vec![link()])),
        ),
        // After the read, before the entry's second `stat`: the new inode is
        // known only from the re-check that follows that `stat`.
        (
            "after the read",
            host().with_fs_event("stat", p, 1, new_shadow(vec![link()])),
        ),
    ] {
        // One explicit entry, so that every counted call is its own; the
        // refusal of an explicit entry is a failure (exit 4).
        let (g, r, _d, out) = setup();
        let cfg = config(&[p], &[], &out, &r);
        let res = run(t, &cfg);
        no_leak(&res);
        let o = res.result.as_ref().unwrap();
        assert_eq!(o.exit, 4, "{what}: {:?}", o.notes);
        let a = open(&out, &g);
        assert_eq!(reason_of(&a, p), Some(Reason::ForbiddenInode), "{what}");
        assert!(!a.data.contains_key(p), "{what}");
        assert!(
            !a.data.values().any(|d| d.starts_with(b"root:")),
            "{what}: shadow content collected"
        );
    }
    // A replaced forbidden object alone (not linked anywhere) does not
    // refuse an unrelated entry, and a host key's inode is never forbidden.
    let (g, r, _d, out) = setup();
    let t = host().with_fs_event("stat", "/etc/shadow", 1, new_shadow(vec![]));
    let mut cfg = config(&["/srv/app", "/etc/ssh"], &[], &out, &r);
    cfg.allow_private_keys = true;
    cfg.allow_host_keys = true;
    let (_al, allow) = allow_list(&r);
    let res = run_with(t, false, &cfg, &allow, Answers::yes(&r));
    let o = res.result.as_ref().unwrap();
    assert_eq!(o.exit, 0, "{:?}", o.notes);
    let a = open(&out, &g);
    assert!(a.data.contains_key(p));
    assert!(a.data.contains_key("/etc/ssh/ssh_host_ed25519_key"));
}

/// v1.21.1 G2-PEM: in encrypted collection a `.pem` / `.der` name is decided
/// by its content. A public certificate (PEM, CRLF PEM, binary DER) is plain
/// without `--allow-private-keys`; a private key, a certificate with its key,
/// an empty or unknown content keeps the private-key class and is excluded;
/// a `private` directory keeps the name rule. No key body reaches an output.
#[test]
fn pem_and_der_names_are_classed_by_content() {
    use crate::collect_class::pem_fixtures::{cert, pem};
    let (g, r, _d, out) = setup();
    let c = pem("CERTIFICATE", &cert(1));
    let key = "-----BEGIN PRIVATE KEY-----\nsinter-synthetic-test\n-----END PRIVATE KEY-----\n";
    let mut t = host()
        .with_fs_dir("/etc/pki")
        .with_fs_dir("/etc/pki/certs")
        .with_fs_dir("/etc/pki/private");
    {
        let fs = t.fs.as_mut().unwrap();
        fs.put_file("/etc/pki/certs/site.pem", c.as_bytes(), 0o644, 0, 0);
        fs.put_file(
            "/etc/pki/certs/crlf.pem",
            c.replace('\n', "\r\n").as_bytes(),
            0o644,
            0,
            0,
        );
        fs.put_file("/etc/pki/certs/site.der", &cert(2), 0o644, 0, 0);
        fs.put_file("/etc/pki/certs/key.pem", key.as_bytes(), 0o600, 0, 0);
        fs.put_file(
            "/etc/pki/certs/mixed.pem",
            format!("{c}{key}").as_bytes(),
            0o600,
            0,
            0,
        );
        fs.put_file("/etc/pki/certs/empty.pem", b"", 0o644, 0, 0);
        fs.put_file(
            "/etc/pki/certs/junk.der",
            b"\x30\x03\x02\x01\x00",
            0o644,
            0,
            0,
        );
        fs.put_file("/etc/pki/private/ca.pem", c.as_bytes(), 0o644, 0, 0);
    }
    let cfg = config(&["/etc/pki"], &[], &out, &r);
    let res = run(t.clone(), &cfg);
    no_leak(&res);
    let o = res.result.unwrap();
    assert_eq!(o.exit, 0, "{:?}", o.notes);
    let a = open(&out, &g);
    for p in [
        "/etc/pki/certs/site.pem",
        "/etc/pki/certs/crlf.pem",
        "/etc/pki/certs/site.der",
    ] {
        assert!(a.data.contains_key(p), "{p} not collected");
        let e = a.entries.iter().find(|e| e.path == p).unwrap();
        assert_eq!(e.class, Class::Plain, "{p}");
    }
    for p in [
        "/etc/pki/certs/key.pem",
        "/etc/pki/certs/mixed.pem",
        "/etc/pki/certs/empty.pem",
        "/etc/pki/certs/junk.der",
        "/etc/pki/private/ca.pem",
    ] {
        assert_eq!(reason_of(&a, p), Some(Reason::PermissionMissing), "{p}");
        assert!(!a.data.contains_key(p), "{p} collected");
    }
    // An explicit private `.pem` root is no longer refused before contact; it
    // is excluded after the read and the selection fails (exit 4).
    let out2 = out.with_file_name("web01-pem-key.age");
    let res = run(
        t.clone(),
        &config(&["/etc/pki/certs/key.pem"], &[], &out2, &r),
    );
    no_leak(&res);
    assert_eq!(res.result.unwrap().exit, 4);
    // An explicit public `.pem` root is collected without the permission.
    let out3 = out.with_file_name("web01-pem-cert.age");
    let res = run(t, &config(&["/etc/pki/certs/site.pem"], &[], &out3, &r));
    assert_eq!(res.result.unwrap().exit, 0);
    assert!(open(&out3, &g).data.contains_key("/etc/pki/certs/site.pem"));
}
