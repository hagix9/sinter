//! Tests of `sinter secrets inspect` / `restore-recipe` (v1.18.0 MIG-E4).
//! Synthetic data only: artifacts are built in the test with the
//! `collect_format` writer and identities generated at test time; no real
//! key, hash, identity, `~/.ssh` or `/etc/shadow` is read.

use super::*;
use crate::collect_format::{
    Account, ContainerWriter, Exclusion, ExclusionKind, Limits, Mtime, Permissions, Reason,
    Selections, ShadowAging, Source,
};
use crate::secrets::GeneratedIdentity;
use crate::secrets_cli::{Env, Prompter};
use std::io::Write as _;

const CANARY: &[u8] = b"SYNTHETIC-RESTORE-CANARY-7f3a91";
const SRC_FP_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const MACHINE: &str = "00112233445566778899aabbccddeeff";

struct NoTty;

impl Prompter for NoTty {
    fn interactive(&self) -> bool {
        false
    }
    fn read_secret(&mut self, _p: &str) -> std::io::Result<Zeroizing<String>> {
        Err(std::io::ErrorKind::UnexpectedEof.into())
    }
    fn read_line(&mut self, _p: &str) -> std::io::Result<String> {
        Err(std::io::ErrorKind::UnexpectedEof.into())
    }
}

fn src_fp() -> String {
    cf::ssh_fingerprint_from_hex(SRC_FP_HEX).unwrap()
}

/// A synthetic sha512crypt-shaped hash (not derived from any password).
fn synthetic_hash() -> String {
    let b: String = "A1./".chars().cycle().take(86).collect();
    format!("$6$synthsalt${}", b)
}

struct Fx {
    dir: tempfile::TempDir,
    id: GeneratedIdentity,
    re: GeneratedIdentity,
    key: PathBuf,
    env: Env,
}

fn fx() -> Fx {
    let dir = tempfile::Builder::new().prefix("rr-").tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let id = secrets::generate_identity();
    let re = secrets::generate_identity();
    let key = dir.path().join("id.txt");
    crate::securefile::create_exclusive(&key, id.identity_file.expose(), 0o600).unwrap();
    let env = Env {
        identity_env: None,
        xdg_config_home: None,
        home: Some(dir.path().join("home")),
        cwd: dir.path().to_path_buf(),
        euid: unsafe { libc::geteuid() },
    };
    Fx {
        dir,
        id,
        re,
        key,
        env,
    }
}

fn header(fx: &Fx, roots: &[&str]) -> Header {
    Header {
        schema: cf::FORMAT.to_string(),
        artifact_id: "0123456789abcdef0123456789abcdef".to_string(),
        created_at: "2026-12-06T00:00:00Z".to_string(),
        sinter_version: "1.18.0".to_string(),
        source: Source {
            host_label: "web1".to_string(),
            host_label_generic: false,
            ssh_host_key_sha256: Some(src_fp()),
            ssh_host_key_algorithm: Some("ssh-ed25519".to_string()),
            machine_id: Some(MACHINE.to_string()),
            os_id: Some("rocky".to_string()),
            os_version: Some("10".to_string()),
            arch: Some("aarch64".to_string()),
            connected_as_root: true,
            sudo: false,
        },
        purpose: Purpose::Restore,
        permissions: Permissions {
            private_keys: false,
            host_keys: false,
        },
        selections: Selections {
            roots: roots.iter().map(|s| s.to_string()).collect(),
            excludes: vec![],
            users: vec![],
        },
        recipients: vec![fx.id.recipient.to_text()],
        limits: Limits::v1(),
    }
}

fn entry(index: u64, path: &str, kind: Kind, size: Option<u64>) -> Entry {
    Entry {
        index,
        root: 0,
        path: path.to_string(),
        kind,
        mode: match kind {
            Kind::Dir => "0755".to_string(),
            Kind::File => "0600".to_string(),
            Kind::Symlink => "0777".to_string(),
        },
        uid: 1000,
        gid: 1000,
        owner: Some("alice".to_string()),
        group: Some("alice".to_string()),
        size,
        mtime: Mtime { sec: 1, nsec: 2 },
        link_target: (kind == Kind::Symlink).then(|| "target".to_string()),
        hardlink_of: None,
        class: Class::Plain,
        acl_access: None,
        acl_default: None,
        xattrs: BTreeMap::new(),
        selinux: None,
        capability_present: false,
    }
}

fn account(name: &str, uid: u32, state: AccountState) -> Account {
    Account {
        name: name.to_string(),
        uid,
        gid: uid,
        group: Some(name.to_string()),
        home: format!("/home/{}", name),
        shell: "/bin/bash".to_string(),
        state,
        format: (state == AccountState::Hash).then(|| "sha512crypt".to_string()),
        locked: false,
        shadow_aging: ShadowAging {
            last_change: Some(20000),
            min_days: Some(0),
            max_days: Some(99999),
            warn_days: Some(7),
            inactive_days: None,
            expire_date: None,
            reserved: None,
        },
    }
}

/// Write an artifact (`name`) whose container is built by `build`; returns
/// its path and ciphertext digest.
fn artifact(
    fx: &Fx,
    name: &str,
    h: &Header,
    build: impl FnOnce(&mut ContainerWriter<Vec<u8>>),
) -> (PathBuf, String) {
    let mut w = ContainerWriter::new(Vec::new(), h).unwrap();
    build(&mut w);
    let (plain, _) = w.finish().unwrap();
    write_ct(fx, name, &plain)
}

fn write_ct(fx: &Fx, name: &str, plain: &[u8]) -> (PathBuf, String) {
    let mut enc =
        secrets::encrypt_stream_to_recipients(std::slice::from_ref(&fx.id.recipient), Vec::new())
            .unwrap();
    enc.write_all(plain).unwrap();
    let ct = enc.finish().unwrap();
    let p = fx.dir.path().join(name);
    crate::securefile::create_exclusive(&p, &ct, 0o600).unwrap();
    let (d, _) = cf::sha256_reader(&ct[..]).unwrap();
    (p, d)
}

/// The basic tree: /srv/app (dir), conf (file with the canary), sub (dir),
/// sub/link (symlink), sub/hard (hard link of conf), 日本語 name.
fn basic(fx: &Fx) -> (PathBuf, String) {
    let h = header(fx, &["/srv/app"]);
    artifact(fx, "a.age", &h, |w| {
        w.entry(&entry(0, "/srv/app", Kind::Dir, None)).unwrap();
        w.entry(&entry(
            1,
            "/srv/app/conf",
            Kind::File,
            Some(CANARY.len() as u64),
        ))
        .unwrap();
        w.data(CANARY).unwrap();
        w.entry(&entry(2, "/srv/app/sub", Kind::Dir, None)).unwrap();
        w.entry(&entry(3, "/srv/app/sub/link", Kind::Symlink, None))
            .unwrap();
        let mut hl = entry(
            4,
            "/srv/app/sub/hard",
            Kind::File,
            Some(CANARY.len() as u64),
        );
        hl.hardlink_of = Some(1);
        w.entry(&hl).unwrap();
        w.entry(&entry(5, "/srv/app/設定 file", Kind::File, Some(3)))
            .unwrap();
        w.data(b"abc").unwrap();
    })
}

struct Run {
    code: std::result::Result<u8, SinterError>,
    stdout: String,
    stderr: String,
}

fn args(fx: &Fx, file: &Path, sha: Option<&str>) -> RestoreArgs {
    RestoreArgs {
        file: file.to_path_buf(),
        identity: fx.key.clone(),
        target_host: "web1".to_string(),
        output_dir: fx.dir.path().join("out"),
        recipients: vec![fx.re.recipient.to_text()],
        expect_sha256: sha.map(str::to_string),
        ..Default::default()
    }
}

fn no_allow(fx: &Fx) -> AllowListSource {
    AllowListSource::at(
        &fx.dir.path().join("no-allow-list"),
        fx.env.euid,
        fx.dir.path(),
    )
}

fn allow_with(fx: &Fx, recipients: &[&Recipient]) -> AllowListSource {
    let p = fx.dir.path().join("allow");
    let _ = std::fs::remove_file(&p);
    let text: String = recipients
        .iter()
        .map(|r| format!("{}\n", r.to_text()))
        .collect();
    crate::securefile::create_exclusive(&p, format!("# synthetic\n{}", text).as_bytes(), 0o600)
        .unwrap();
    AllowListSource::at(&p, fx.env.euid, fx.dir.path())
}

fn run_with(fx: &Fx, a: &RestoreArgs, allow: &AllowListSource) -> Run {
    let mut stdin: &[u8] = b"";
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut p = NoTty;
    let mut io = Io {
        stdin: &mut stdin,
        stdin_is_tty: false,
        stdout: &mut out,
        stdout_is_tty: false,
        stderr: &mut err,
        prompter: &mut p,
        env: &fx.env,
    };
    let code = restore_recipe_with(a, &mut io, allow);
    Run {
        code,
        stdout: String::from_utf8_lossy(&out).to_string(),
        stderr: String::from_utf8_lossy(&err).to_string(),
    }
}

/// Owner #6 D-7: every re-encryption needs the allow-list; the default
/// run lists the re-encryption recipient.
fn run(fx: &Fx, a: &RestoreArgs) -> Run {
    run_with(fx, a, &allow_with(fx, &[&fx.re.recipient]))
}

fn inspect_run(fx: &Fx, file: &Path, identity: bool, json: bool) -> Run {
    let mut stdin: &[u8] = b"";
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut p = NoTty;
    let mut io = Io {
        stdin: &mut stdin,
        stdin_is_tty: false,
        stdout: &mut out,
        stdout_is_tty: false,
        stderr: &mut err,
        prompter: &mut p,
        env: &fx.env,
    };
    let code = inspect(
        &InspectArgs {
            file: file.to_path_buf(),
            identity: identity.then(|| fx.key.clone()),
            json,
        },
        &mut io,
    );
    Run {
        code,
        stdout: String::from_utf8_lossy(&out).to_string(),
        stderr: String::from_utf8_lossy(&err).to_string(),
    }
}

fn exit(r: &Run) -> i32 {
    match &r.code {
        Ok(c) => *c as i32,
        Err(e) => e.kind.exit_code(),
    }
}

fn err_msg(r: &Run) -> String {
    match &r.code {
        Ok(_) => String::new(),
        Err(e) => e.message.clone(),
    }
}

fn recipe(fx: &Fx) -> String {
    std::fs::read_to_string(fx.dir.path().join("out").join(RECIPE_FILE)).unwrap()
}

fn report(fx: &Fx) -> serde_json::Value {
    serde_json::from_str(
        &std::fs::read_to_string(fx.dir.path().join("out").join(REPORT_FILE)).unwrap(),
    )
    .unwrap()
}

fn re_keys(fx: &Fx) -> Keys {
    let mut k = Keys::new();
    k.add_identity_file(fx.re.identity_file.expose()).unwrap();
    k
}

fn staging_left(fx: &Fx) -> Vec<String> {
    std::fs::read_dir(fx.dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with(STAGING_PREFIX))
        .collect()
}

/// Every file below `dir` (recursively), read raw.
fn all_bytes(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            v.extend(all_bytes(&p));
        } else {
            v.push((p.clone(), std::fs::read(&p).unwrap()));
        }
    }
    v
}

fn contains(h: &[u8], n: &[u8]) -> bool {
    h.windows(n.len()).any(|w| w == n)
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

#[test]
fn helpers_backup_cover_ct_eq_and_fingerprint() {
    assert!(ct_eq(b"abc", b"abc"));
    assert!(!ct_eq(b"abc", b"abd"));
    assert!(!ct_eq(b"abc", b"ab"));
    assert!(valid_fingerprint(&src_fp()));
    assert!(!valid_fingerprint("SHA256:short"));
    assert!(!valid_fingerprint("MD5:aa"));
}

#[test]
fn forbidden_shadow_and_privileged_paths() {
    for p in [
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/shadow-",
        "/etc/gshadow-",
        "/etc/nshadow",
        "/etc/shadow.rpmsave",
        "/etc/security/opasswd",
        "/tmp/x/shadow.bak",
        "/var/backups/my-shadow-copy",
        "/x/shadow.3",
        "/x/gshadow.gz",
    ] {
        assert!(forbidden_shadow_path(p), "{}", p);
    }
    for p in ["/etc/shadowsocks.json", "/etc/passwd", "/srv/shadowed"] {
        assert!(!forbidden_shadow_path(p), "{}", p);
    }
    for p in [
        "/root/.bashrc",
        "/etc/sudoers",
        "/etc/sudoers.d/x",
        "/home/a/.ssh/authorized_keys",
        "/etc/ssh/sshd_config",
        "/etc/pam.d/sshd",
        "/etc/security/limits.conf",
        "/etc/systemd/system/x.service",
        "/usr/lib/systemd/system/x",
        "/etc/cron.d/job",
        "/etc/crontab",
        "/var/spool/cron/root",
        "/etc/profile.d/x.sh",
        "/etc/ld.so.preload",
        "/etc/ld.so.conf.d/x",
    ] {
        assert!(privileged_path(p), "{}", p);
    }
    assert!(!privileged_path("/srv/app/conf"));
    assert!(!privileged_path("/etc/hosts"));
}

#[test]
fn source_host_field_rules() {
    let ok = |extra: &str| {
        let src = format!(
            "{{ content: {{ secret: s.age }}, source_host: {{ ssh_host_key_sha256: \"{}\", machine_id: {} }} }}",
            src_fp(),
            extra
        );
        let v = crate::yaml::parse_yaml(&src).unwrap();
        let Value::Map(m) = v else { panic!() };
        validate_source_host(&m, "r")
    };
    // MIG-R1 F-04/F-08: the same-host path needs the machine-id binding.
    assert!(ok("null").is_err());
    assert!(ok("secrets/m.age").is_ok());
    let rebuilt = cf::ssh_fingerprint_from_hex(&"cd".repeat(32)).unwrap();
    assert!(ok(&format!(
        "null, recovery: {{ target_ssh_host_key_sha256: \"{}\" }}",
        rebuilt
    ))
    .is_ok());
    assert!(ok(&format!(
        "secrets/m.age, recovery: {{ target_ssh_host_key_sha256: \"{}\" }}",
        rebuilt
    ))
    .is_err());
    assert!(ok(&format!(
        "null, recovery: {{ target_ssh_host_key_sha256: \"{}\" }}",
        src_fp()
    ))
    .is_err());
    assert!(ok("null, recovery: { target_ssh_host_key_sha256: \"SHA256:x\" }").is_err());
    assert!(ok("null, recovery: {}").is_err());
    assert!(ok("null, other: 1").is_err());
    assert!(ok("../m.age").is_err());
    assert!(ok("\"{{ vars.x }}\"").is_err());
    assert!(ok("5").is_err());
    let v = crate::yaml::parse_yaml(
        "{ content: plain, source_host: { ssh_host_key_sha256: \"SHA256:x\", machine_id: null } }",
    )
    .unwrap();
    let Value::Map(m) = v else { panic!() };
    assert!(validate_source_host(&m, "r").is_err());
}

// ---------------------------------------------------------------------------
// restore-recipe: round trip
// ---------------------------------------------------------------------------

#[test]
fn round_trip_writes_a_loadable_candidate_with_re_encrypted_secrets() {
    let fx = fx();
    let (a, sha) = basic(&fx);
    let r = run(&fx, &args(&fx, &a, Some(&sha)));
    assert_eq!(exit(&r), 0, "{} {}", err_msg(&r), r.stderr);
    let y = recipe(&fx);
    assert!(y.contains("targets:\n  hosts: [\"web1\"]"));
    assert!(y.contains("type: directory"));
    assert!(y.contains("type: link"));
    assert!(y.contains("\"/srv/app/設定 file\""));
    assert!(y.contains("on_conflict: refuse"));
    assert!(!y.contains("on_conflict: replace"));
    assert!(!y.contains("backup"));
    // The recipe loads (validate) as it stands.
    let m = crate::model::load_model(&fx.dir.path().join("out").join(RECIPE_FILE)).unwrap();
    assert!(m.resources.len() >= 6);
    // The secret decrypts with the re-encryption identity to the content;
    // the hard link member reuses its head's secret.
    let ct = std::fs::read(fx.dir.path().join("out/secrets/1.age")).unwrap();
    assert_eq!(
        secrets::decrypt(&ct, &re_keys(&fx)).unwrap().expose(),
        CANARY
    );
    assert!(y.contains("secret: \"secrets/1.age\" }") && y.matches("secrets/1.age").count() >= 3);
    // The original identity does not open it (only explicit recipients).
    let mut k = Keys::new();
    k.add_identity_file(fx.id.identity_file.expose()).unwrap();
    assert!(secrets::decrypt(&ct, &k).is_err());
    // No plaintext anywhere in the output, stdout or stderr.
    for (p, b) in all_bytes(&fx.dir.path().join("out")) {
        assert!(!contains(&b, CANARY), "canary in {:?}", p);
        assert!(!contains(&b, b"AGE-SECRET-KEY-"), "identity in {:?}", p);
    }
    assert!(!r.stderr.contains("SYNTHETIC-RESTORE-CANARY"));
    assert!(!r.stdout.contains("SYNTHETIC-RESTORE-CANARY"));
    // Modes: private output.
    let md = std::fs::metadata(fx.dir.path().join("out")).unwrap();
    assert_eq!(md.mode() & 0o777, 0o700);
    let md = std::fs::metadata(fx.dir.path().join("out").join(REPORT_FILE)).unwrap();
    assert_eq!(md.mode() & 0o777, 0o600);
    // Report.
    let rep = report(&fx);
    assert_eq!(rep["schema"], "sinter-restore-report/1");
    assert_eq!(rep["artifact_status"], "complete");
    assert_eq!(rep["pin"], "expect_sha256");
    let hard = rep["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["index"] == 4)
        .unwrap();
    assert!(hard["not_preserved"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("hardlink")));
    assert!(staging_left(&fx).is_empty());
    assert!(r.stderr.contains("SIGKILL"), "residue statement");
    // Re-running into the same output never replaces it.
    let r2 = run(&fx, &args(&fx, &a, Some(&sha)));
    assert_eq!(exit(&r2), 2);
    assert!(err_msg(&r2).contains("already exists"));
}

#[test]
fn a_pin_is_mandatory_and_the_digest_pin_refuses_a_substituted_artifact() {
    let fx = fx();
    let (a, sha) = basic(&fx);
    let r = run(&fx, &args(&fx, &a, None));
    assert_eq!(exit(&r), 2);
    assert!(err_msg(&r).contains("requires --expect-sha256"));
    assert!(staging_left(&fx).is_empty());
    // Another valid artifact to the same recipient.
    let h = header(&fx, &["/srv/other"]);
    let (b, _) = artifact(&fx, "b.age", &h, |w| {
        w.entry(&entry(0, "/srv/other", Kind::Dir, None)).unwrap();
    });
    let r = run(&fx, &args(&fx, &b, Some(&sha)));
    assert_eq!(exit(&r), 2);
    assert!(err_msg(&r).contains("does not match --expect-sha256"));
    assert!(!fx.dir.path().join("out").exists());
    assert!(staging_left(&fx).is_empty());
    // Malformed pins.
    let r = run(&fx, &args(&fx, &a, Some("abc")));
    assert_eq!(exit(&r), 2);
    let mut x = args(&fx, &a, None);
    x.expect_artifact_id = Some("zz".into());
    assert_eq!(exit(&run(&fx, &x)), 2);
}

#[test]
fn a_forged_artifact_with_a_copied_id_passes_the_id_pin_with_the_notice() {
    let fx = fx();
    // The forger knows the recipient and copies the artifact id.
    let (a, _) = basic(&fx);
    let mut x = args(&fx, &a, None);
    x.expect_artifact_id = Some("0123456789abcdef0123456789abcdef".into());
    let r = run(&fx, &x);
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    assert!(r.stderr.contains(AUTHENTICITY_NOT_CHECKED));
    assert!(recipe(&fx).contains(AUTHENTICITY_NOT_CHECKED));
    assert_eq!(report(&fx)["authenticity"], AUTHENTICITY_NOT_CHECKED);
    assert_eq!(report(&fx)["pin"], "expect_artifact_id");
    // A different id refuses.
    let fx2 = self::fx();
    let (a2, _) = basic(&fx2);
    let mut x = args(&fx2, &a2, None);
    x.expect_artifact_id = Some("ffffffffffffffffffffffffffffffff".into());
    let r = run(&fx2, &x);
    assert_eq!(exit(&r), 2);
    assert!(err_msg(&r).contains("--expect-artifact-id"));
    assert!(staging_left(&fx2).is_empty());
}

#[test]
fn a_sidecar_that_does_not_match_refuses() {
    let fx = fx();
    let (a, sha) = basic(&fx);
    let side = cf::sidecar_path(&a);
    let mut s = Sidecar::new(&header(&fx, &["/srv/app"]), "00".repeat(32), 1);
    crate::securefile::create_exclusive(&side, s.to_text().as_bytes(), 0o600).unwrap();
    let r = run(&fx, &args(&fx, &a, Some(&sha)));
    assert_eq!(exit(&r), 2);
    assert!(err_msg(&r).contains("sidecar"));
    // A matching sidecar with another artifact id refuses after decryption.
    std::fs::remove_file(&side).unwrap();
    let len = std::fs::metadata(&a).unwrap().len();
    s = Sidecar::new(&header(&fx, &["/srv/app"]), sha.clone(), len);
    s.artifact_id = "ffffffffffffffffffffffffffffffff".into();
    crate::securefile::create_exclusive(&side, s.to_text().as_bytes(), 0o600).unwrap();
    let r = run(&fx, &args(&fx, &a, Some(&sha)));
    assert_eq!(exit(&r), 2);
    assert!(err_msg(&r).contains("artifact_id"));
    assert!(staging_left(&fx).is_empty());
}

#[test]
fn wrong_identity_truncation_and_bit_flips_refuse_and_leave_nothing() {
    let fx = fx();
    let (a, _) = basic(&fx);
    let ct = std::fs::read(&a).unwrap();
    for (i, cut) in [ct.len() - 1, ct.len() - 17, ct.len() / 2]
        .iter()
        .enumerate()
    {
        let p = fx.dir.path().join(format!("t{}.age", i));
        crate::securefile::create_exclusive(&p, &ct[..*cut], 0o600).unwrap();
        let (d, _) = cf::sha256_reader(&ct[..*cut]).unwrap();
        let r = run(&fx, &args(&fx, &p, Some(&d)));
        assert_eq!(exit(&r), 2, "cut {}: {}", cut, err_msg(&r));
        assert!(!fx.dir.path().join("out").exists());
        assert!(staging_left(&fx).is_empty());
    }
    let mut flipped = ct.clone();
    let n = flipped.len();
    flipped[n - 40] ^= 1;
    let p = fx.dir.path().join("flip.age");
    crate::securefile::create_exclusive(&p, &flipped, 0o600).unwrap();
    let (d, _) = cf::sha256_reader(&flipped[..]).unwrap();
    let r = run(&fx, &args(&fx, &p, Some(&d)));
    assert_eq!(exit(&r), 2);
    assert!(staging_left(&fx).is_empty());
    // Wrong identity.
    let other = secrets::generate_identity();
    let k2 = fx.dir.path().join("other.txt");
    crate::securefile::create_exclusive(&k2, other.identity_file.expose(), 0o600).unwrap();
    let (_, sha) = cf::sha256_reader(&ct[..]).map(|(d, n)| (n, d)).unwrap();
    let mut x = args(&fx, &a, Some(&sha));
    x.identity = k2;
    let r = run(&fx, &x);
    assert_eq!(exit(&r), 2);
    assert!(staging_left(&fx).is_empty());
}

#[test]
fn trailing_bytes_and_crafted_containers_are_refused() {
    let fx = fx();
    let h = header(&fx, &["/srv/app"]);
    let mut w = ContainerWriter::new(Vec::new(), &h).unwrap();
    w.entry(&entry(0, "/srv/app", Kind::Dir, None)).unwrap();
    let (mut plain, _) = w.finish().unwrap();
    plain.push(0);
    let (p, d) = write_ct(&fx, "trail.age", &plain);
    let r = run(&fx, &args(&fx, &p, Some(&d)));
    assert_eq!(exit(&r), 2);
    assert!(err_msg(&r).contains("invalid"), "{}", err_msg(&r));
    // Garbage plaintext (not a container).
    let (p, d) = write_ct(&fx, "junk.age", b"not a container at all");
    let r = run(&fx, &args(&fx, &p, Some(&d)));
    assert_eq!(exit(&r), 2);
    assert!(staging_left(&fx).is_empty());
    assert!(!fx.dir.path().join("out").exists());
}

#[test]
fn the_artifact_file_itself_is_checked() {
    let fx = fx();
    let (a, sha) = basic(&fx);
    std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o622)).unwrap();
    assert_eq!(exit(&run(&fx, &args(&fx, &a, Some(&sha)))), 2);
    std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o600)).unwrap();
    let l = fx.dir.path().join("link.age");
    std::os::unix::fs::symlink(&a, &l).unwrap();
    let r = run(&fx, &args(&fx, &l, Some(&sha)));
    assert_eq!(exit(&r), 2);
    assert!(err_msg(&r).contains("symbolic link"));
    let h2 = fx.dir.path().join("hard.age");
    std::fs::hard_link(&a, &h2).unwrap();
    let r = run(&fx, &args(&fx, &a, Some(&sha)));
    assert_eq!(exit(&r), 2);
    assert!(err_msg(&r).contains("hard link"));
}

#[test]
fn a_partial_artifact_prints_the_banner_first_everywhere() {
    let fx = fx();
    let h = header(&fx, &["/srv/app"]);
    let (a, sha) = artifact(&fx, "p.age", &h, |w| {
        w.entry(&entry(0, "/srv/app", Kind::Dir, None)).unwrap();
        w.exclusion(&Exclusion {
            kind: ExclusionKind::Path,
            path: Some("/srv/app/big".into()),
            user: None,
            class: None,
            reason: Reason::OverLimit,
            failed: true,
        })
        .unwrap();
    });
    let r = run(&fx, &args(&fx, &a, Some(&sha)));
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    let banner = "PARTIAL ARTIFACT: 1 entries failed at collection";
    assert!(r.stderr.starts_with(banner), "{}", r.stderr);
    assert!(recipe(&fx).starts_with(&format!("# {}", banner)));
    let rep = report(&fx);
    assert_eq!(rep["artifact_status"], "partial");
    assert_eq!(rep["failed_count"], 1);
    // Failure paths never reach the JSON report (stderr only).
    assert!(!serde_json::to_string(&rep)
        .unwrap()
        .contains("/srv/app/big"));
    assert!(r.stderr.contains("/srv/app/big"));
    let i = inspect_run(&fx, &a, true, false);
    assert_eq!(exit(&i), 0, "{}", err_msg(&i));
    assert!(i.stderr.starts_with(banner));
    assert!(i.stdout.starts_with(banner));
    let j = inspect_run(&fx, &a, true, true);
    assert!(!j.stdout.contains("/srv/app/big"));
    assert!(j.stdout.contains("\"partial\""));
}

#[test]
fn privileged_paths_and_uid0_users_are_listed_first() {
    let fx = fx();
    let mut h = header(&fx, &["/root/.ssh"]);
    h.selections.users = vec!["root".into()];
    let (a, sha) = artifact(&fx, "priv.age", &h, |w| {
        let mut d = entry(0, "/root/.ssh", Kind::Dir, None);
        d.mode = "0700".into();
        d.owner = Some("root".into());
        d.group = Some("root".into());
        w.entry(&d).unwrap();
        let mut f = entry(1, "/root/.ssh/authorized_keys", Kind::File, Some(3));
        f.owner = Some("root".into());
        f.group = Some("root".into());
        w.entry(&f).unwrap();
        w.data(b"k1\n").unwrap();
        let mut acc = account("root", 0, AccountState::Hash);
        acc.home = "/root".into();
        w.account(&acc).unwrap();
        w.hash(synthetic_hash().as_bytes()).unwrap();
    });
    let allow = allow_with(&fx, &[&fx.re.recipient]);
    let r = run_with(&fx, &args(&fx, &a, Some(&sha)), &allow);
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    let y = recipe(&fx);
    let first: Vec<&str> = y.lines().take(4).collect();
    assert_eq!(first[0], "# NEW PRIVILEGED PATHS:");
    assert!(y
        .lines()
        .take(6)
        .any(|l| l.contains("/root/.ssh/authorized_keys")));
    assert!(y.lines().take(6).any(|l| l.contains("user root (uid 0)")));
    let rep = report(&fx);
    let pp: Vec<String> = rep["privileged_paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(pp.contains(&"/root/.ssh/authorized_keys".to_string()));
    assert!(pp.iter().any(|p| p.contains("uid 0")));
    assert!(r.stderr.contains("NEW PRIVILEGED PATHS:"));
    // The hash never appears in plaintext anywhere.
    for (p, b) in all_bytes(&fx.dir.path().join("out")) {
        assert!(!contains(&b, b"$6$"), "hash in {:?}", p);
    }
    assert!(y.contains("password_locked: false"));
    assert!(y.contains("password_aging: { last_change: 20000"));
}

/// V19-MIG-20 F-12 (MIG-E audit C L-3): a uid 0 account under a name other
/// than root is neither emitted as an ordinary account nor carries its hash;
/// it is flagged in the recipe header, the report and stderr. root itself and
/// ordinary accounts are unchanged, and the report's `user_N` ids match the
/// recipe's.
#[test]
fn a_uid0_alias_account_is_not_emitted_as_an_ordinary_account() {
    let fx = fx();
    let mut h = header(&fx, &["/srv/app"]);
    h.selections.users = vec!["root".into(), "toor".into(), "alice".into()];
    let (a, sha) = artifact(&fx, "alias.age", &h, |w| {
        w.entry(&entry(0, "/srv/app", Kind::Dir, None)).unwrap();
        let mut root = account("root", 0, AccountState::Hash);
        root.home = "/root".into();
        w.account(&root).unwrap();
        w.hash(synthetic_hash().as_bytes()).unwrap();
        // sinter-synthetic-test: an alias of uid 0 with its own hash.
        let mut toor = account("toor", 0, AccountState::Hash);
        toor.home = "/root".into();
        w.account(&toor).unwrap();
        w.hash(synthetic_hash().as_bytes()).unwrap();
        w.account(&account("alice", 1000, AccountState::Hash))
            .unwrap();
        w.hash(synthetic_hash().as_bytes()).unwrap();
    });
    let allow = allow_with(&fx, &[&fx.re.recipient]);
    let r = run_with(&fx, &args(&fx, &a, Some(&sha)), &allow);
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    let y = recipe(&fx);
    let names: Vec<&str> = y
        .lines()
        .filter(|l| l.trim_start().starts_with("name:"))
        .collect();
    assert!(names.iter().any(|l| l.contains("root")), "{y}");
    assert!(!names.iter().any(|l| l.contains("toor")), "{y}");
    assert!(y.contains("# ACCOUNTS NOT RESTORED ("), "{y}");
    assert!(y.contains("#   user toor (uid 0)"), "{y}");
    // Only two accounts are emitted, numbered user_0 and user_1.
    assert!(y.contains("id: user_0") && y.contains("id: user_1") && !y.contains("id: user_2"));
    let rep = report(&fx);
    let users = rep["users"].as_array().unwrap();
    let by = |n: &str| users.iter().find(|u| u["name"] == n).unwrap().clone();
    assert_eq!(by("toor")["refused"], UID0_ALIAS_REFUSAL);
    assert!(by("toor")["resource"].is_null());
    assert_eq!(by("toor")["password"], "hash not restored");
    assert!(by("root")["refused"].is_null());
    assert_eq!(by("root")["resource"], "user_0");
    assert_eq!(by("alice")["resource"], "user_1");
    assert!(r
        .stderr
        .contains("not restored account toor: uid0_alias_not_restored"));
    // The alias's hash was not re-encrypted: two hash secrets only.
    let n = rep["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["file"].as_str().unwrap().starts_with("secrets/user-"))
        .count();
    assert_eq!(n, 2);
    for (p, b) in all_bytes(&fx.dir.path().join("out")) {
        assert!(!contains(&b, b"$6$"), "hash in {:?}", p);
    }
}

#[test]
fn the_allow_list_gates_keys_and_hashes() {
    let fx = fx();
    let mut h = header(&fx, &["/home/alice/.ssh"]);
    h.permissions.private_keys = true;
    let (a, sha) = artifact(&fx, "k.age", &h, |w| {
        let mut d = entry(0, "/home/alice/.ssh", Kind::Dir, None);
        d.mode = "0700".into();
        w.entry(&d).unwrap();
        let mut k = entry(1, "/home/alice/.ssh/id_ed25519", Kind::File, Some(5));
        k.class = Class::PrivateKey;
        w.entry(&k).unwrap();
        w.data(b"synth").unwrap();
    });
    let mut x = args(&fx, &a, Some(&sha));
    x.allow_private_keys = true;
    // Mandatory: absent → refused.
    let r = run_with(&fx, &x, &no_allow(&fx));
    assert_eq!(exit(&r), 2);
    assert!(err_msg(&r).contains("allow-list"));
    assert!(staging_left(&fx).is_empty());
    // Owner #6 D-7: mandatory for a plain artifact too, before decryption.
    let (pa, psha) = basic(&fx);
    let r = run_with(&fx, &args(&fx, &pa, Some(&psha)), &no_allow(&fx));
    assert_eq!(exit(&r), 2);
    assert!(
        err_msg(&r).contains("nothing was decrypted"),
        "{}",
        err_msg(&r)
    );
    assert!(!fx.dir.path().join("out").exists());
    // Present but without the recipient → refused before decryption.
    let other = secrets::generate_identity();
    let r = run_with(&fx, &x, &allow_with(&fx, &[&other.recipient]));
    assert_eq!(exit(&r), 2);
    assert!(err_msg(&r).contains("not in the recipient allow-list"));
    // Present with the recipient → written.
    let r = run_with(&fx, &x, &allow_with(&fx, &[&fx.re.recipient]));
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    assert!(recipe(&fx).contains("id_ed25519"));
}

/// Owner #71 section 8.1 (09c / A12-RR limited confirmation): with an
/// identity file that does not exist, the refusal is still the allow-list
/// one - so the allow-list check runs before any key is read, let alone
/// before decryption. (This observes the order; it does not count
/// decryptions.)
#[test]
fn allow_list_refusal_precedes_any_key_load() {
    let fx = fx();
    let (a, sha) = basic(&fx);
    let mut x = args(&fx, &a, Some(&sha));
    x.identity = fx.dir.path().join("identity-that-does-not-exist");
    let other = secrets::generate_identity();
    let r = run_with(&fx, &x, &allow_with(&fx, &[&other.recipient]));
    assert_eq!(exit(&r), 2);
    let m = err_msg(&r);
    assert!(m.contains("not in the recipient allow-list"), "{m}");
    assert!(
        !m.to_lowercase().contains("identity"),
        "no key-load error: {m}"
    );
    assert!(staging_left(&fx).is_empty());
    assert!(!fx.dir.path().join("out").exists());
}

/// MIG-R1 audit C-07: restore-recipe refuses an empty allow-list, one that
/// lists only some of the recipients, and a malformed line, before anything
/// is decrypted.
#[test]
fn mig_r1_restore_recipe_allow_list_variants() {
    let fx = fx();
    let (a, sha) = basic(&fx);
    let p = fx.dir.path().join("allow-v");
    let at = |body: &[u8]| {
        let _ = std::fs::remove_file(&p);
        crate::securefile::create_exclusive(&p, body, 0o600).unwrap();
        AllowListSource::at(&p, fx.env.euid, fx.dir.path())
    };
    let other = secrets::generate_identity();
    let mut both = args(&fx, &a, Some(&sha));
    both.recipients.push(other.recipient.to_text());
    let only_one = format!("# synthetic\n{}\n", fx.re.recipient.to_text());
    for (name, body, x) in [
        ("empty", b"".to_vec(), args(&fx, &a, Some(&sha))),
        (
            "comments only",
            b"# synthetic\n".to_vec(),
            args(&fx, &a, Some(&sha)),
        ),
        ("partial", only_one.clone().into_bytes(), both.clone()),
        (
            "malformed",
            format!("{}not-a-recipient\n", only_one).into_bytes(),
            args(&fx, &a, Some(&sha)),
        ),
    ] {
        let _ = std::fs::remove_dir_all(fx.dir.path().join("out"));
        let r = run_with(&fx, &x, &at(&body));
        assert_eq!(exit(&r), 2, "{}: {}", name, err_msg(&r));
        assert!(!fx.dir.path().join("out").exists(), "{}", name);
        assert!(staging_left(&fx).is_empty(), "{}", name);
    }
    // Every recipient listed: written.
    let mut body = only_one.clone();
    body.push_str(&format!("{}\n", other.recipient.to_text()));
    let r = run_with(&fx, &both, &at(body.as_bytes()));
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
}

#[test]
fn an_unsafe_allow_list_is_refused() {
    let fx = fx();
    let (a, sha) = basic(&fx);
    let allow = allow_with(&fx, &[&fx.re.recipient]);
    let p = fx.dir.path().join("allow");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o622)).unwrap();
    let r = run_with(&fx, &args(&fx, &a, Some(&sha)), &allow);
    assert_eq!(exit(&r), 2);
    assert!(err_msg(&r).contains("allow-list") && err_msg(&r).contains("cannot be used"));
    // Wrong owner (the seam asks for another uid).
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    let wrong = AllowListSource::at(&p, fx.env.euid + 1, fx.dir.path());
    let r = run_with(&fx, &args(&fx, &a, Some(&sha)), &wrong);
    assert_eq!(exit(&r), 2);
    // A symlinked allow-list is refused.
    let l = fx.dir.path().join("allow-link");
    std::os::unix::fs::symlink(&p, &l).unwrap();
    let viae = AllowListSource::at(&l, fx.env.euid, fx.dir.path());
    // Integration (unified loader, stricter rule): the literal path is
    // checked and a symbolic link component refuses.
    let r = run_with(&fx, &args(&fx, &a, Some(&sha)), &viae);
    assert_eq!(exit(&r), 2, "{}", err_msg(&r));
    assert!(err_msg(&r).contains("symbolic link"), "{}", err_msg(&r));
    // Integration (stricter rules of both loaders): a second hard link
    // and an oversized file refuse.
    std::fs::remove_file(&l).unwrap();
    let h = fx.dir.path().join("allow-hard");
    std::fs::hard_link(&p, &h).unwrap();
    let r = run_with(&fx, &args(&fx, &a, Some(&sha)), &allow);
    assert_eq!(exit(&r), 2, "{}", err_msg(&r));
    assert!(err_msg(&r).contains("hard link"), "{}", err_msg(&r));
    std::fs::remove_file(&h).unwrap();
    let big = fx.dir.path().join("allow-big");
    crate::securefile::create_exclusive(&big, &vec![b'#'; 64 * 1024 + 1], 0o600).unwrap();
    let r = run_with(
        &fx,
        &args(&fx, &a, Some(&sha)),
        &AllowListSource::at(&big, fx.env.euid, fx.dir.path()),
    );
    assert_eq!(exit(&r), 2, "{}", err_msg(&r));
    // A plain artifact with an allow-list present that lists the recipient
    // (through its literal path).
    let ok = AllowListSource::at(&p, fx.env.euid, fx.dir.path());
    let r = run_with(&fx, &args(&fx, &a, Some(&sha)), &ok);
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    assert!(recipe(&fx).contains("conf"));
}

#[test]
fn private_keys_need_the_permission_and_content_detection_fails_closed() {
    let fx = fx();
    let mut h = header(&fx, &["/srv/k"]);
    h.permissions.private_keys = true;
    let (a, sha) = artifact(&fx, "c.age", &h, |w| {
        w.entry(&entry(0, "/srv/k", Kind::Dir, None)).unwrap();
        // Labelled plain by a (forged or buggy) artifact; the content says key.
        let body =
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic\n-----END OPENSSH PRIVATE KEY-----\n";
        w.entry(&entry(
            1,
            "/srv/k/blob",
            Kind::File,
            Some(body.len() as u64),
        ))
        .unwrap();
        w.data(body).unwrap();
        w.entry(&entry(2, "/srv/k/tls.key", Kind::File, Some(1)))
            .unwrap();
        w.data(b"x").unwrap();
    });
    let r = run(&fx, &args(&fx, &a, Some(&sha)));
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    let y = recipe(&fx);
    assert!(!y.contains("/srv/k/blob"));
    assert!(!y.contains("/srv/k/tls.key"));
    assert!(!fx.dir.path().join("out/secrets/1.age").exists());
    let rep = report(&fx);
    let refused: Vec<&str> = rep["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["refused"].as_str())
        .collect();
    assert_eq!(
        refused,
        ["private_key_not_permitted", "private_key_not_permitted"]
    );
}

#[test]
fn setid_modes_are_refused_by_default_and_capabilities_never_restored() {
    let fx = fx();
    let h = header(&fx, &["/srv/b"]);
    let (a, sha) = artifact(&fx, "s.age", &h, |w| {
        w.entry(&entry(0, "/srv/b", Kind::Dir, None)).unwrap();
        let mut f = entry(1, "/srv/b/tool", Kind::File, Some(1));
        f.mode = "4755".into();
        w.entry(&f).unwrap();
        w.data(b"x").unwrap();
        let mut c = entry(2, "/srv/b/cap", Kind::File, Some(1));
        c.capability_present = true;
        c.xattrs.insert("security.capability".into(), "AA==".into());
        w.entry(&c).unwrap();
        w.data(b"y").unwrap();
    });
    let r = run(&fx, &args(&fx, &a, Some(&sha)));
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    let y = recipe(&fx);
    assert!(!y.contains("/srv/b/tool"));
    assert!(y.contains("/srv/b/cap"));
    let rep = report(&fx);
    let cap = rep["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["index"] == 2)
        .unwrap()
        .clone();
    assert!(cap["not_preserved"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("capability")));
    // --allow-setid emits the mode as collected.
    let fx2 = self::fx();
    let (a2, sha2) = artifact(&fx2, "s.age", &header(&fx2, &["/srv/b"]), |w| {
        w.entry(&entry(0, "/srv/b", Kind::Dir, None)).unwrap();
        let mut f = entry(1, "/srv/b/tool", Kind::File, Some(1));
        f.mode = "4755".into();
        w.entry(&f).unwrap();
        w.data(b"x").unwrap();
    });
    let mut x = args(&fx2, &a2, Some(&sha2));
    x.allow_setid = true;
    let r = run(&fx2, &x);
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    assert!(recipe(&fx2).contains("mode: \"4755\""));
}

#[test]
fn mapping_alternate_root_owner_and_refusals_after_mapping() {
    let fx = fx();
    let (a, sha) = basic(&fx);
    let mut x = args(&fx, &a, Some(&sha));
    x.map_path = vec!["/srv/app=/srv/restored".into()];
    x.map_owner = vec!["alice=bob".into()];
    x.map_group = vec!["alice=staff".into()];
    let r = run(&fx, &x);
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    let y = recipe(&fx);
    assert!(y.contains("path: \"/srv/restored/conf\""));
    assert!(!y.contains("path: \"/srv/app"));
    assert!(y.contains("owner: \"bob\"") && y.contains("group: \"staff\""));
    assert_eq!(report(&fx)["entries"][0]["mapping_applied"], true);
    // Mapping into a pseudo filesystem or onto a shadow-family name refuses.
    for (m, why) in [
        ("/srv/app=/proc/x", "pseudo_filesystem"),
        ("/srv/app/conf=/etc/shadow", "forbidden_shadow"),
        ("/srv/app/conf=/srv/app/sub", "duplicate_target_path"),
    ] {
        let fx = self::fx();
        let (a, sha) = basic(&fx);
        let mut x = args(&fx, &a, Some(&sha));
        x.map_path = vec![m.into()];
        let r = run(&fx, &x);
        assert_eq!(exit(&r), 0, "{}", err_msg(&r));
        let rep = report(&fx);
        assert!(
            rep["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["refused"] == why),
            "{} {}",
            m,
            rep
        );
    }
    // Bad mapping syntax.
    let mut x = args(&fx, &a, Some(&sha));
    x.map_path = vec!["/srv/../x=/y".into()];
    assert_eq!(exit(&run(&fx, &x)), 2);
    x.map_path = vec!["relative=/y".into()];
    assert_eq!(exit(&run(&fx, &x)), 2);
    x.map_path = vec!["/a={{ vars.x }}".into()];
    assert_eq!(exit(&run(&fx, &x)), 2);
}

#[test]
fn owner_names_unknown_without_owner_by_id() {
    let fx = fx();
    let h = header(&fx, &["/srv/n"]);
    let build = |w: &mut ContainerWriter<Vec<u8>>| {
        w.entry(&entry(0, "/srv/n", Kind::Dir, None)).unwrap();
        let mut f = entry(1, "/srv/n/f", Kind::File, Some(1));
        f.owner = None;
        f.uid = 4242;
        w.entry(&f).unwrap();
        w.data(b"x").unwrap();
    };
    let (a, sha) = artifact(&fx, "n.age", &h, build);
    let r = run(&fx, &args(&fx, &a, Some(&sha)));
    assert_eq!(exit(&r), 0);
    assert!(!recipe(&fx).contains("/srv/n/f"));
    assert!(serde_json::to_string(&report(&fx))
        .unwrap()
        .contains("owner_name_unknown"));
    let fx2 = self::fx();
    let (a2, sha2) = artifact(&fx2, "n.age", &header(&fx2, &["/srv/n"]), build);
    let mut x = args(&fx2, &a2, Some(&sha2));
    x.owner_by_id = true;
    let r = run(&fx2, &x);
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    assert!(recipe(&fx2).contains("owner: \"4242\""));
}

#[test]
fn ssh_permission_and_owner_rules() {
    let fx = fx();
    let h = header(&fx, &["/home/alice"]);
    let (a, sha) = artifact(&fx, "ssh.age", &h, |w| {
        w.entry(&entry(0, "/home/alice", Kind::Dir, None)).unwrap();
        let mut d = entry(1, "/home/alice/.ssh", Kind::Dir, None);
        d.mode = "0700".into();
        w.entry(&d).unwrap();
        let mut ak = entry(2, "/home/alice/.ssh/authorized_keys", Kind::File, Some(1));
        ak.mode = "0664".into();
        w.entry(&ak).unwrap();
        w.data(b"a").unwrap();
        let mut cfg = entry(3, "/home/alice/.ssh/config", Kind::File, Some(1));
        cfg.mode = "0644".into();
        cfg.owner = Some("mallory".into());
        w.entry(&cfg).unwrap();
        w.data(b"c").unwrap();
        let mut kh = entry(4, "/home/alice/.ssh/known_hosts", Kind::File, Some(1));
        kh.mode = "0644".into();
        w.entry(&kh).unwrap();
        w.data(b"k").unwrap();
    });
    let r = run(&fx, &args(&fx, &a, Some(&sha)));
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    let rep = report(&fx);
    let refused = |i: u64| {
        rep["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["index"] == i)
            .unwrap()["refused"]
            .clone()
    };
    assert_eq!(refused(2), "ssh_file_group_or_other_writable");
    assert_eq!(refused(3), "ssh_owner_not_home_owner");
    assert_eq!(refused(4), serde_json::Value::Null);
    // A writable .ssh directory refuses it and everything below.
    let fx2 = self::fx();
    let (a2, sha2) = artifact(
        &fx2,
        "ssh2.age",
        &header(&fx2, &["/home/alice/.ssh"]),
        |w| {
            let mut d = entry(0, "/home/alice/.ssh", Kind::Dir, None);
            d.mode = "0777".into();
            w.entry(&d).unwrap();
            let mut kh = entry(1, "/home/alice/.ssh/known_hosts", Kind::File, Some(1));
            kh.mode = "0644".into();
            w.entry(&kh).unwrap();
            w.data(b"k").unwrap();
        },
    );
    let r = run(&fx2, &args(&fx2, &a2, Some(&sha2)));
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    let s = serde_json::to_string(&report(&fx2)).unwrap();
    assert!(s.contains("ssh_dir_writable") && s.contains("parent_not_restored"));
}

#[test]
fn host_identity_needs_every_binding() {
    let mk = |fx: &Fx, generic: bool, purpose: Purpose| {
        let mut h = header(fx, &["/etc/ssh"]);
        h.permissions = Permissions {
            private_keys: true,
            host_keys: true,
        };
        h.source.host_label_generic = generic;
        h.purpose = purpose;
        artifact(fx, "hk.age", &h, |w| {
            let mut d = entry(0, "/etc/ssh", Kind::Dir, None);
            d.owner = Some("root".into());
            d.group = Some("root".into());
            w.entry(&d).unwrap();
            let mut k = entry(1, "/etc/ssh/ssh_host_ed25519_key", Kind::File, Some(5));
            k.class = Class::HostIdentity;
            k.owner = Some("root".into());
            k.group = Some("root".into());
            w.entry(&k).unwrap();
            w.data(b"synth").unwrap();
        })
    };
    let full = |fx: &Fx, a: &Path, sha: &str| {
        let mut x = args(fx, a, Some(sha));
        x.allow_private_keys = true;
        x.allow_host_keys = true;
        x.confirm_source_host_key = Some(src_fp());
        x
    };
    // Accepted with every binding; source_host and machine-id secret emitted.
    let fx = fx();
    let (a, sha) = mk(&fx, false, Purpose::Restore);
    let allow = allow_with(&fx, &[&fx.re.recipient]);
    let r = run_with(&fx, &full(&fx, &a, &sha), &allow);
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    let y = recipe(&fx);
    assert!(y.contains(&format!(
        "source_host: {{ ssh_host_key_sha256: \"{}\", machine_id: \"secrets/source-machine-id.age\" }}",
        src_fp()
    )));
    let m = std::fs::read(fx.dir.path().join("out/secrets/source-machine-id.age")).unwrap();
    assert_eq!(
        secrets::decrypt(&m, &re_keys(&fx)).unwrap().expose(),
        format!("{}\n", MACHINE).as_bytes()
    );
    // The machine id never appears in plaintext in the output.
    for (p, b) in all_bytes(&fx.dir.path().join("out")) {
        assert!(!contains(&b, MACHINE.as_bytes()), "machine id in {:?}", p);
    }
    assert!(!r.stderr.contains(MACHINE));
    // Without the confirmation / with another key / another label → 2.
    for change in 0..4 {
        let fx = self::fx();
        let (a, sha) = mk(&fx, false, Purpose::Restore);
        let allow = allow_with(&fx, &[&fx.re.recipient]);
        let mut x = full(&fx, &a, &sha);
        match change {
            0 => x.confirm_source_host_key = None,
            1 => {
                x.confirm_source_host_key =
                    Some(cf::ssh_fingerprint_from_hex(&"ab".repeat(32)).unwrap())
            }
            2 => x.target_host = "web2".into(),
            _ => {}
        }
        let r = run_with(&fx, &x, &allow);
        if change == 3 {
            assert_eq!(exit(&r), 0);
        } else {
            assert_eq!(exit(&r), 2, "change {}", change);
            assert!(!fx.dir.path().join("out").exists());
            assert!(staging_left(&fx).is_empty());
        }
    }
    // Generic label → refused.
    let fx = self::fx();
    let (a, sha) = mk(&fx, true, Purpose::Restore);
    let allow = allow_with(&fx, &[&fx.re.recipient]);
    assert_eq!(exit(&run_with(&fx, &full(&fx, &a, &sha), &allow)), 2);
    // Without --allow-host-keys, or narrowed to deploy → dropped.
    for (deploy, allow_hk) in [(false, false), (true, true)] {
        let fx = self::fx();
        let (a, sha) = mk(&fx, false, Purpose::Restore);
        let allow = allow_with(&fx, &[&fx.re.recipient]);
        let mut x = full(&fx, &a, &sha);
        x.allow_host_keys = allow_hk;
        if deploy {
            x.secret_purpose = Some("deploy".into());
        }
        let r = run_with(&fx, &x, &allow);
        assert_eq!(exit(&r), 0, "{}", err_msg(&r));
        assert!(!recipe(&fx).contains("ssh_host_ed25519_key"));
    }
    // Remapped host identity → dropped.
    let fx = self::fx();
    let (a, sha) = mk(&fx, false, Purpose::Restore);
    let allow = allow_with(&fx, &[&fx.re.recipient]);
    let mut x = full(&fx, &a, &sha);
    x.map_path = vec!["/etc/ssh=/srv/ssh".into()];
    let r = run_with(&fx, &x, &allow);
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    assert!(serde_json::to_string(&report(&fx))
        .unwrap()
        .contains("host_identity_remapped"));
    // A deploy artifact never widens to restore.
    let fx = self::fx();
    let mut h = header(&fx, &["/srv/d"]);
    h.purpose = Purpose::Deploy;
    let (a, sha) = artifact(&fx, "d.age", &h, |w| {
        w.entry(&entry(0, "/srv/d", Kind::Dir, None)).unwrap();
    });
    let mut x = args(&fx, &a, Some(&sha));
    x.secret_purpose = Some("restore".into());
    let r = run(&fx, &x);
    assert_eq!(exit(&r), 2);
    assert!(err_msg(&r).contains("cannot widen"));
}

#[test]
fn users_hash_lock_aging_existing_only_and_deploy() {
    let build = |w: &mut ContainerWriter<Vec<u8>>| {
        w.entry(&entry(0, "/srv/u", Kind::Dir, None)).unwrap();
        let mut a = account("alice", 1001, AccountState::Hash);
        a.locked = true;
        a.shadow_aging.expire_date = Some(1);
        w.account(&a).unwrap();
        w.hash(synthetic_hash().as_bytes()).unwrap();
        w.account(&account("bob", 1002, AccountState::NoPassword))
            .unwrap();
        w.account(&account("carol", 1003, AccountState::Empty))
            .unwrap();
    };
    let fx = fx();
    let mut h = header(&fx, &["/srv/u"]);
    h.selections.users = vec!["alice".into(), "bob".into(), "carol".into()];
    let (a, sha) = artifact(&fx, "u.age", &h, build);
    let allow = allow_with(&fx, &[&fx.re.recipient]);
    let r = run_with(&fx, &args(&fx, &a, Some(&sha)), &allow);
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    let y = recipe(&fx);
    assert!(y.contains("type: group") && y.contains("gid: 1001"));
    assert!(y.contains("password_hash: { secret: \"secrets/user-0.age\" }"));
    assert!(y.contains("password_locked: true"));
    // Expired on the source: the form apply accepts for that.
    assert!(
        y.contains("inactive_days: null }\n      expires: expired\n"),
        "{y}"
    );
    // bob and carol: users without password fields.
    assert_eq!(y.matches("password_hash").count(), 1);
    let ct = std::fs::read(fx.dir.path().join("out/secrets/user-0.age")).unwrap();
    assert_eq!(
        secrets::decrypt(&ct, &re_keys(&fx)).unwrap().expose(),
        synthetic_hash().as_bytes()
    );
    let rep = report(&fx);
    assert!(rep["users"][2]["password"]
        .as_str()
        .unwrap()
        .contains("empty password not carried"));
    // existing-only: no user/group resource, nothing re-encrypted.
    let fx2 = self::fx();
    let mut h2 = header(&fx2, &["/srv/u"]);
    h2.selections.users = vec!["alice".into(), "bob".into(), "carol".into()];
    let (a2, sha2) = artifact(&fx2, "u.age", &h2, build);
    let mut x = args(&fx2, &a2, Some(&sha2));
    x.users = Some("existing-only".into());
    let r = run(&fx2, &x);
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    let y = recipe(&fx2);
    assert!(!y.contains("type: user") && !y.contains("type: group"));
    assert!(!fx2.dir.path().join("out/secrets/user-0.age").exists());
    // deploy: no users either.
    let fx3 = self::fx();
    let mut h3 = header(&fx3, &["/srv/u"]);
    h3.selections.users = vec!["alice".into(), "bob".into(), "carol".into()];
    let (a3, sha3) = artifact(&fx3, "u.age", &h3, build);
    let mut x = args(&fx3, &a3, Some(&sha3));
    x.secret_purpose = Some("deploy".into());
    let r = run(&fx3, &x);
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    assert!(!recipe(&fx3).contains("type: user"));
}

/// v1.19.0: collected accounts with upper-case names (and one that differs
/// only in case) come out of restore-recipe as written, and the generated
/// recipe passes the recipe loader (it refused upper case before).
#[test]
fn upper_case_accounts_round_trip_to_a_recipe_that_loads() {
    let build = |w: &mut ContainerWriter<Vec<u8>>| {
        w.entry(&entry(0, "/srv/u", Kind::Dir, None)).unwrap();
        let mut a = account("OpsAdmin", 2100, AccountState::NoPassword);
        a.group = Some("OpsTeam".into());
        w.account(&a).unwrap();
        w.account(&account("opsadmin", 2101, AccountState::NoPassword))
            .unwrap();
    };
    let fx = fx();
    let mut h = header(&fx, &["/srv/u"]);
    h.selections.users = vec!["OpsAdmin".into(), "opsadmin".into()];
    let (a, sha) = artifact(&fx, "u.age", &h, build);
    let mut x = args(&fx, &a, Some(&sha));
    x.map_owner = vec!["alice=OpsAdmin".into()];
    let r = run(&fx, &x);
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    let y = recipe(&fx);
    assert!(y.contains("OpsAdmin") && y.contains("opsadmin"), "{y}");
    assert!(y.contains("OpsTeam"), "{y}");
    let m = crate::model::load_model(&fx.dir.path().join("out").join(RECIPE_FILE))
        .expect("the generated recipe loads with upper-case names");
    let names: Vec<String> = m
        .resources
        .iter()
        .filter(|r| r.type_ == "user")
        .filter_map(|r| match r.with.get("name") {
            Some(crate::value::Value::Str(n)) => Some(n.clone()),
            _ => None,
        })
        .collect();
    assert!(names.iter().any(|n| n == "OpsAdmin"), "{names:?}");
    assert!(names.iter().any(|n| n == "opsadmin"), "{names:?}");
}

#[test]
fn select_overwrite_relabel_and_usage_errors() {
    let fx = fx();
    let (a, sha) = basic(&fx);
    let mut x = args(&fx, &a, Some(&sha));
    x.select = vec!["/srv/app/sub".into()];
    x.allow_overwrite = true;
    x.selinux_relabel = true;
    x.map_path = vec![];
    let r = run(&fx, &x);
    // The selected subtree's parent (/srv/app) is not restored, so sub is a
    // restored root; the hard link's head (conf) is not selected.
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    let y = recipe(&fx);
    assert!(y.contains("on_conflict: replace"));
    assert!(y.contains("/usr/sbin/restorecon"));
    assert!(!y.contains("\"/srv/app/conf\""));
    // Owner #73 (MEDIUM-03): the generated relabel names its managed
    // operands explicitly and never recurses over the root.
    assert!(y.contains("args: [\"-v\", \"--\", "), "operand form: {y}");
    assert!(!y.contains("\"-R\""), "no recursive relabel: {y}");
    // Owner #72 (§10.1): with --selinux-relabel the restored file/directory
    // resources are marked for the audit label comparison; without the
    // flag (the plain generation above in other tests) they are not.
    assert!(y.contains("selinux_relabel: true"), "marked: {y}");
    let rep = report(&fx);
    assert!(!rep["may_replace_paths"].as_array().unwrap().is_empty());
    assert!(serde_json::to_string(&rep)
        .unwrap()
        .contains("hardlink_head_not_restored"));
    // A --select that matches nothing refuses.
    let fx2 = self::fx();
    let (a2, sha2) = basic(&fx2);
    let mut x = args(&fx2, &a2, Some(&sha2));
    x.select = vec!["/nowhere".into()];
    assert_eq!(exit(&run(&fx2, &x)), 2);
    assert!(staging_left(&fx2).is_empty());
    // Usage errors.
    let mut x = args(&fx2, &a2, Some(&sha2));
    x.target_host = "bad label!".into();
    assert_eq!(exit(&run(&fx2, &x)), 2);
    let mut x = args(&fx2, &a2, Some(&sha2));
    x.recipients = vec![];
    assert_eq!(exit(&run(&fx2, &x)), 2);
    let mut x = args(&fx2, &a2, Some(&sha2));
    x.recipients = vec!["age1notvalid".into()];
    assert_eq!(exit(&run(&fx2, &x)), 2);
    let mut x = args(&fx2, &a2, Some(&sha2));
    x.users = Some("all".into());
    assert_eq!(exit(&run(&fx2, &x)), 2);
    let mut x = args(&fx2, &a2, Some(&sha2));
    x.confirm_source_host_key = Some("SHA256:nope".into());
    assert_eq!(exit(&run(&fx2, &x)), 2);
}

#[test]
fn template_markers_in_paths_and_link_targets_are_refused() {
    let fx = fx();
    let h = header(&fx, &["/srv/t"]);
    let (a, sha) = artifact(&fx, "t.age", &h, |w| {
        w.entry(&entry(0, "/srv/t", Kind::Dir, None)).unwrap();
        w.entry(&entry(1, "/srv/t/{{ x }}", Kind::File, Some(1)))
            .unwrap();
        w.data(b"x").unwrap();
        let mut l = entry(2, "/srv/t/l", Kind::Symlink, None);
        l.link_target = Some("{{ facts.x }}".into());
        w.entry(&l).unwrap();
    });
    let r = run(&fx, &args(&fx, &a, Some(&sha)));
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    let y = recipe(&fx);
    assert!(!y.contains("{{"));
    let s = serde_json::to_string(&report(&fx)).unwrap();
    assert!(s.contains("path_refused") && s.contains("link_target_refused"));
}

// ---------------------------------------------------------------------------
// inspect
// ---------------------------------------------------------------------------

#[test]
fn inspect_without_and_with_identity_never_shows_content_or_hashes() {
    let fx = fx();
    let mut h = header(&fx, &["/srv/app"]);
    h.selections.users = vec!["alice".into()];
    let (a, sha) = artifact(&fx, "i.age", &h, |w| {
        w.entry(&entry(0, "/srv/app", Kind::Dir, None)).unwrap();
        w.entry(&entry(
            1,
            "/srv/app/conf",
            Kind::File,
            Some(CANARY.len() as u64),
        ))
        .unwrap();
        w.data(CANARY).unwrap();
        w.account(&account("alice", 1001, AccountState::Hash))
            .unwrap();
        w.hash(synthetic_hash().as_bytes()).unwrap();
    });
    let r = inspect_run(&fx, &a, false, false);
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    assert!(r.stdout.contains(&sha));
    assert!(r.stdout.contains("content not decrypted"));
    assert!(!r.stdout.contains("/srv/app"));
    let r = inspect_run(&fx, &a, false, true);
    let v: serde_json::Value = serde_json::from_str(r.stdout.trim()).unwrap();
    assert_eq!(v["decrypted"], false);
    for json in [false, true] {
        let r = inspect_run(&fx, &a, true, json);
        assert_eq!(exit(&r), 0, "{}", err_msg(&r));
        assert!(r.stdout.contains("/srv/app/conf"));
        assert!(r.stdout.contains("alice"));
        assert!(!r.stdout.contains("SYNTHETIC-RESTORE-CANARY"));
        assert!(!r.stdout.contains("$6$"));
        assert!(!r.stderr.contains("$6$"));
        // machine_id: recorded/absent only.
        assert!(!r.stdout.contains(MACHINE));
        assert!(r.stdout.contains("recorded"));
    }
    // A corrupted artifact is refused with an identity.
    let ct = std::fs::read(&a).unwrap();
    let p = fx.dir.path().join("cut.age");
    crate::securefile::create_exclusive(&p, &ct[..ct.len() - 5], 0o600).unwrap();
    assert_eq!(exit(&inspect_run(&fx, &p, true, false)), 2);
}

// ---------------------------------------------------------------------------
// boundary: no route from MCP / serve / tunnel
// ---------------------------------------------------------------------------

#[test]
fn restore_commands_are_not_reachable_through_mcp() {
    let src = include_str!("mcp.rs");
    for word in ["restore-recipe", "restore_recipe", "secrets inspect"] {
        assert!(!src.contains(word), "mcp.rs mentions {}", word);
    }
    let src = include_str!("serve.rs");
    assert!(!src.contains("restore_recipe") && !src.contains("restore-recipe"));
    let src = include_str!("operate/policy.rs");
    assert!(!src.contains("restore_recipe::"));
}

/// P0 audit LOW-3: a forged account whose home or shell carries template
/// braces is refused like a path with braces; nothing is written.
#[test]
fn template_braces_in_an_account_home_or_shell_are_refused() {
    for (home, shell) in [
        ("/home/{{ facts.x }}", "/bin/bash"),
        ("/home/alice", "/bin/{% x %}"),
        ("/home/alice}}", "/bin/bash"),
    ] {
        let build = |w: &mut ContainerWriter<Vec<u8>>| {
            w.entry(&entry(0, "/srv/u", Kind::Dir, None)).unwrap();
            let mut a = account("alice", 1001, AccountState::NoPassword);
            a.home = home.to_string();
            a.shell = shell.to_string();
            w.account(&a).unwrap();
        };
        let fx = fx();
        let mut h = header(&fx, &["/srv/u"]);
        h.selections.users = vec!["alice".into()];
        let (a, sha) = artifact(&fx, "u.age", &h, build);
        let r = run(&fx, &args(&fx, &a, Some(&sha)));
        assert_ne!(exit(&r), 0, "{home} {shell}");
        assert!(err_msg(&r).contains("template braces"), "{}", err_msg(&r));
        assert!(!fx.dir.path().join("out").join(RECIPE_FILE).exists());
        assert!(staging_left(&fx).is_empty());
    }
}

// ---------------------------------------------------------------------------
// MIG-R1: CA-1 / CA-2 / F-04 on restore-recipe
// ---------------------------------------------------------------------------

/// An artifact holding one file `path` (class `class`, content `body`)
/// below the root `root`, collected with the given permissions.
fn one_file(
    fx: &Fx,
    root: &str,
    path: &str,
    class: Class,
    body: &[u8],
    perm: (bool, bool),
) -> (PathBuf, String) {
    let mut h = header(fx, &[root]);
    h.permissions = Permissions {
        private_keys: perm.0,
        host_keys: perm.1,
    };
    artifact(fx, "m.age", &h, |w| {
        let mut d = entry(0, root, Kind::Dir, None);
        d.owner = Some("root".into());
        d.group = Some("root".into());
        w.entry(&d).unwrap();
        let mut e = entry(1, path, Kind::File, Some(body.len() as u64));
        e.class = class;
        e.owner = Some("root".into());
        e.group = Some("root".into());
        w.entry(&e).unwrap();
        w.data(body).unwrap();
    })
}

fn refusal_of(fx: &Fx, path: &str) -> Option<String> {
    report(fx)["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["source_path"].as_str() == Some(path) || e["path"].as_str() == Some(path))
        .and_then(|e| e["refused"].as_str().map(str::to_string))
}

const PEM_KEY: &[u8] =
    b"-----BEGIN OPENSSH PRIVATE KEY-----\nsinter-synthetic-test\n-----END OPENSSH PRIVATE KEY-----\n";

/// MIG-R1 CA-2 (F-02 reproduction): a private key mapped into /etc/ssh
/// under a host key name, or onto /etc/krb5.keytab, is a host identity at
/// the target and is never written, whatever the permissions or purpose.
#[test]
fn mig_r1_mapping_into_a_host_identity_path_is_refused() {
    let cases: [(&str, &str, &str, &str); 3] = [
        (
            "/root/backup",
            "/root/backup/ssh_host_ed25519_key",
            "/root/backup=/etc/ssh",
            "/etc/ssh/ssh_host_ed25519_key",
        ),
        (
            "/srv/k",
            "/srv/k/backup.keytab",
            "/srv/k/backup.keytab=/etc/krb5.keytab",
            "/etc/krb5.keytab",
        ),
        // A neutral name under /etc/ssh: the content rule decides.
        ("/srv/k", "/srv/k/blob", "/srv/k=/etc/ssh", "/etc/ssh/blob"),
    ];
    for (root, path, map, target) in cases {
        for (perm_hk, allow_hk, deploy) in [
            (false, false, false),
            (true, true, false),
            (true, true, true),
        ] {
            let fx = fx();
            let class = if path.ends_with("blob") {
                Class::Plain
            } else {
                Class::PrivateKey
            };
            let (a, sha) = one_file(&fx, root, path, class, PEM_KEY, (true, perm_hk));
            let mut x = args(&fx, &a, Some(&sha));
            x.allow_private_keys = true;
            x.allow_host_keys = allow_hk;
            x.confirm_source_host_key = Some(src_fp());
            x.map_path = vec![map.to_string()];
            if deploy {
                x.secret_purpose = Some("deploy".into());
            }
            let r = run(&fx, &x);
            assert_eq!(exit(&r), 0, "{} {}", path, err_msg(&r));
            let y = recipe(&fx);
            assert!(
                !y.contains(target),
                "{} written to {}:\n{}",
                path,
                target,
                y
            );
            assert!(
                !fx.dir.path().join("out/secrets/1.age").exists(),
                "{}",
                path
            );
            let why = refusal_of(&fx, path).unwrap_or_default();
            assert!(
                matches!(
                    why.as_str(),
                    "not_permitted_at_collection"
                        | "host_identity_remapped"
                        | "purpose_deploy"
                        | "host_identity_not_permitted"
                ),
                "{} {:?}",
                path,
                why
            );
        }
    }
}

/// MIG-R1 CA-2: entries that carry no data (a symlink, a directory) are
/// never re-classified by content, so the mapped target path alone must
/// make them a host identity: a link or a directory is never placed on a
/// host-identity path (MIG-R1 mutation M1).
#[test]
fn mig_r1_dataless_entries_mapped_onto_a_host_identity_path_are_refused() {
    for (path, kind, map, target) in [
        (
            "/srv/k/lnk",
            Kind::Symlink,
            "/srv/k/lnk=/etc/ssh/ssh_host_ed25519_key",
            "/etc/ssh/ssh_host_ed25519_key",
        ),
        (
            "/srv/k/d",
            Kind::Dir,
            "/srv/k/d=/etc/krb5.keytab",
            "/etc/krb5.keytab",
        ),
    ] {
        for allow_hk in [false, true] {
            let fx = fx();
            let mut h = header(&fx, &["/srv/k"]);
            h.permissions = Permissions {
                private_keys: true,
                host_keys: allow_hk,
            };
            let (a, sha) = artifact(&fx, "l.age", &h, |w| {
                let mut d = entry(0, "/srv/k", Kind::Dir, None);
                d.owner = Some("root".into());
                d.group = Some("root".into());
                w.entry(&d).unwrap();
                let mut e = entry(1, path, kind, None);
                e.owner = Some("root".into());
                e.group = Some("root".into());
                w.entry(&e).unwrap();
            });
            let mut x = args(&fx, &a, Some(&sha));
            x.allow_private_keys = true;
            x.allow_host_keys = allow_hk;
            x.confirm_source_host_key = Some(src_fp());
            x.map_path = vec![map.to_string()];
            let r = run(&fx, &x);
            assert_eq!(exit(&r), 0, "{} {}", path, err_msg(&r));
            let y = recipe(&fx);
            assert!(
                !y.contains(target),
                "{} written to {}:\n{}",
                path,
                target,
                y
            );
            let why = refusal_of(&fx, path).unwrap_or_default();
            assert!(
                matches!(
                    why.as_str(),
                    "host_identity_remapped"
                        | "host_identity_not_permitted"
                        | "not_permitted_at_collection"
                ),
                "{} {:?}",
                path,
                why
            );
        }
    }
}

/// MIG-R1 audit B-02: a hard-link member carries no data; it is classified
/// by its head's content on its own target, so a member mapped under
/// /etc/ssh is a host identity and is not written there.
#[test]
fn mig_r1_hardlink_members_get_the_head_content_rule() {
    for allow_hk in [false, true] {
        let fx = fx();
        let mut h = header(&fx, &["/srv/k"]);
        h.permissions = Permissions {
            private_keys: true,
            host_keys: allow_hk,
        };
        let (a, sha) = artifact(&fx, "h.age", &h, |w| {
            let mut d = entry(0, "/srv/k", Kind::Dir, None);
            d.owner = Some("root".into());
            d.group = Some("root".into());
            w.entry(&d).unwrap();
            let mut e = entry(1, "/srv/k/a", Kind::File, Some(PEM_KEY.len() as u64));
            e.class = Class::PrivateKey;
            e.owner = Some("root".into());
            e.group = Some("root".into());
            w.entry(&e).unwrap();
            w.data(PEM_KEY).unwrap();
            let mut m = entry(2, "/srv/k/b", Kind::File, Some(PEM_KEY.len() as u64));
            m.hardlink_of = Some(1);
            m.owner = Some("root".into());
            m.group = Some("root".into());
            w.entry(&m).unwrap();
        });
        let mut x = args(&fx, &a, Some(&sha));
        x.allow_private_keys = true;
        x.allow_host_keys = allow_hk;
        x.confirm_source_host_key = Some(src_fp());
        x.map_path = vec!["/srv/k/b=/etc/ssh/blob".to_string()];
        let r = run(&fx, &x);
        assert_eq!(exit(&r), 0, "{}", err_msg(&r));
        let y = recipe(&fx);
        assert!(!y.contains("/etc/ssh/blob"), "member written:\n{}", y);
        let why = refusal_of(&fx, "/srv/k/b").unwrap_or_default();
        assert!(
            matches!(
                why.as_str(),
                "host_identity_remapped"
                    | "host_identity_not_permitted"
                    | "not_permitted_at_collection"
            ),
            "{:?}",
            why
        );
        // The head, an ordinary private key at its own path, is kept.
        assert!(y.contains("/srv/k/a"), "{}", y);
    }
}

/// MIG-R1 CA-2: mapping a host identity out of /etc/ssh stays refused, and
/// an unmapped host identity is still restored with every binding.
#[test]
fn mig_r1_host_identity_out_of_etc_ssh_and_unmapped() {
    let fx = fx();
    let (a, sha) = one_file(
        &fx,
        "/etc/ssh",
        "/etc/ssh/ssh_host_ed25519_key",
        Class::HostIdentity,
        PEM_KEY,
        (true, true),
    );
    let mut x = args(&fx, &a, Some(&sha));
    x.allow_private_keys = true;
    x.allow_host_keys = true;
    x.confirm_source_host_key = Some(src_fp());
    x.map_path = vec!["/etc/ssh=/srv/ssh".into()];
    assert_eq!(exit(&run(&fx, &x)), 0);
    assert_eq!(
        refusal_of(&fx, "/etc/ssh/ssh_host_ed25519_key").as_deref(),
        Some("host_identity_remapped")
    );
    let fx = self::fx();
    let (a, sha) = one_file(
        &fx,
        "/etc/ssh",
        "/etc/ssh/ssh_host_ed25519_key",
        Class::HostIdentity,
        PEM_KEY,
        (true, true),
    );
    let mut x = args(&fx, &a, Some(&sha));
    x.allow_private_keys = true;
    x.allow_host_keys = true;
    x.confirm_source_host_key = Some(src_fp());
    let r = run(&fx, &x);
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    assert!(recipe(&fx).contains("/etc/ssh/ssh_host_ed25519_key"));
    assert_eq!(report(&fx)["host_identity_path"], "same_host");
}

/// A synthetic openssh-key-v1 file whose public half is empty (its
/// fingerprint is the source key of [`header`], SHA-256 of nothing).
fn openssh_empty_public() -> Vec<u8> {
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

/// MIG-R1 CA-1/F-07 on restore: the same content rule as collection — a key
/// store under a plain name needs --allow-private-keys, and the source host
/// key (by fingerprint) is a host identity wherever it was found.
#[test]
fn mig_r1_restore_uses_the_collection_content_rule() {
    let fx = fx();
    let (a, sha) = one_file(
        &fx,
        "/srv/k",
        "/srv/k/server.bin",
        Class::Plain,
        &[0xfe, 0xed, 0xfe, 0xed, 0, 0, 0, 2],
        (false, false),
    );
    assert_eq!(exit(&run(&fx, &args(&fx, &a, Some(&sha)))), 0);
    assert_eq!(
        refusal_of(&fx, "/srv/k/server.bin").as_deref(),
        Some("not_permitted_at_collection")
    );
    let fx = self::fx();
    let (a, sha) = one_file(
        &fx,
        "/srv/k",
        "/srv/k/old_host",
        Class::PrivateKey,
        &openssh_empty_public(),
        (true, false),
    );
    let mut x = args(&fx, &a, Some(&sha));
    x.allow_private_keys = true;
    assert_eq!(exit(&run(&fx, &x)), 0);
    assert_eq!(
        refusal_of(&fx, "/srv/k/old_host").as_deref(),
        Some("not_permitted_at_collection")
    );
    assert!(!recipe(&fx).contains("/srv/k/old_host"));
}

/// MIG-R1 F-04: the rebuilt-host recovery recipe is pinned to the target's
/// key and carries no machine-id; it is refused when it names the source
/// key or when no host identity is restored; the same-host path needs the
/// recorded machine-id.
#[test]
fn mig_r1_rebuilt_host_recovery_recipe() {
    let rebuilt = cf::ssh_fingerprint_from_hex(&"cd".repeat(32)).unwrap();
    let hk = |fx: &Fx| {
        one_file(
            fx,
            "/etc/ssh",
            "/etc/ssh/ssh_host_ed25519_key",
            Class::HostIdentity,
            PEM_KEY,
            (true, true),
        )
    };
    let full = |fx: &Fx, a: &Path, sha: &str| {
        let mut x = args(fx, a, Some(sha));
        x.allow_private_keys = true;
        x.allow_host_keys = true;
        x.confirm_source_host_key = Some(src_fp());
        x
    };
    let fx = fx();
    let (a, sha) = hk(&fx);
    let mut x = full(&fx, &a, &sha);
    x.rebuilt_host_recovery = Some(rebuilt.clone());
    let r = run(&fx, &x);
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    let y = recipe(&fx);
    assert!(y.contains(&format!(
        "source_host: {{ ssh_host_key_sha256: \"{}\", machine_id: null, recovery: {{ target_ssh_host_key_sha256: \"{}\" }} }}",
        src_fp(),
        rebuilt
    )), "{}", y);
    assert!(y.contains("# REBUILT-HOST RECOVERY"));
    assert!(!fx
        .dir
        .path()
        .join("out/secrets/source-machine-id.age")
        .exists());
    assert_eq!(report(&fx)["host_identity_path"], "rebuilt_host_recovery");
    // The generated recipe loads.
    assert!(crate::model::load_model(&fx.dir.path().join("out/restore.yaml")).is_ok());
    // Naming the source key: refused.
    let fx = self::fx();
    let (a, sha) = hk(&fx);
    let mut x = full(&fx, &a, &sha);
    x.rebuilt_host_recovery = Some(src_fp());
    let r = run(&fx, &x);
    assert_eq!(exit(&r), 2);
    assert!(err_msg(&r).contains("same-host path"));
    // Not a fingerprint: refused before decryption.
    let fx = self::fx();
    let (a, sha) = hk(&fx);
    let mut x = full(&fx, &a, &sha);
    x.rebuilt_host_recovery = Some("ab".into());
    assert_eq!(exit(&run(&fx, &x)), 2);
    // Without host identity entries: refused.
    let fx = self::fx();
    let (a, sha) = basic(&fx);
    let mut x = args(&fx, &a, Some(&sha));
    x.rebuilt_host_recovery = Some(rebuilt.clone());
    let r = run(&fx, &x);
    assert_eq!(exit(&r), 2);
    assert!(err_msg(&r).contains("only when host identity entries are restored"));
    // Same host without a recorded machine-id: refused (F-08).
    let fx = self::fx();
    let mut h = header(&fx, &["/etc/ssh"]);
    h.permissions = Permissions {
        private_keys: true,
        host_keys: true,
    };
    h.source.machine_id = None;
    let (a, sha) = artifact(&fx, "nm.age", &h, |w| {
        let mut d = entry(0, "/etc/ssh", Kind::Dir, None);
        d.owner = Some("root".into());
        d.group = Some("root".into());
        w.entry(&d).unwrap();
        let mut k = entry(
            1,
            "/etc/ssh/ssh_host_ed25519_key",
            Kind::File,
            Some(PEM_KEY.len() as u64),
        );
        k.class = Class::HostIdentity;
        k.owner = Some("root".into());
        k.group = Some("root".into());
        w.entry(&k).unwrap();
        w.data(PEM_KEY).unwrap();
    });
    let r = run(&fx, &full(&fx, &a, &sha));
    assert_eq!(exit(&r), 2);
    assert!(err_msg(&r).contains("machine-id"), "{}", err_msg(&r));
}

/// C-20 (Owner #83): a staging directory that cannot be removed after a
/// failed restore is reported with the failure, not silently left.
#[test]
fn c20_a_staging_directory_that_cannot_be_removed_is_reported() {
    let fx = fx();
    let (a, _) = basic(&fx);
    let ct = std::fs::read(&a).unwrap();
    // A truncated artifact fails after the staging directory was made.
    let p = fx.dir.path().join("t.age");
    crate::securefile::create_exclusive(&p, &ct[..ct.len() - 1], 0o600).unwrap();
    let (d, _) = cf::sha256_reader(&ct[..ct.len() - 1]).unwrap();
    super::FAIL_STAGING_REMOVE.with(|f| f.set(true));
    let r = run(&fx, &args(&fx, &p, Some(&d)));
    super::FAIL_STAGING_REMOVE.with(|f| f.set(false));
    assert_eq!(exit(&r), 2);
    let m = err_msg(&r);
    assert!(
        m.contains("could not be removed"),
        "the cleanup failure is reported: {m}"
    );
    assert!(m.contains("remove it by hand"), "{m}");
    let left = staging_left(&fx);
    assert_eq!(left.len(), 1, "the report matches what is left: {left:?}");
    for n in left {
        std::fs::remove_dir_all(fx.dir.path().join(n)).unwrap();
    }
    assert!(!fx.dir.path().join("out").exists());
    // Without the failure: removed and not mentioned.
    let r2 = run(&fx, &args(&fx, &p, Some(&d)));
    assert_eq!(exit(&r2), 2);
    assert!(!err_msg(&r2).contains("could not be removed"));
    assert!(staging_left(&fx).is_empty());
}

/// v1.21.1 G2-PEM: at restore-recipe a `.pem` / `.der` file is classed by
/// its content. A public certificate recorded as plain is restored without
/// the private-key permission; a private key, mixed or unknown content under
/// the same name labelled plain is refused (content and name together).
#[test]
fn pem_names_are_classed_by_content_at_restore() {
    use crate::collect_class::pem_fixtures::{cert, pem};
    let fx = fx();
    let h = header(&fx, &["/etc/pki"]);
    let c = pem("CERTIFICATE", &cert(1));
    let key = "-----BEGIN PRIVATE KEY-----\nsynthetic\n-----END PRIVATE KEY-----\n".to_string();
    let files: Vec<(&str, Vec<u8>)> = vec![
        ("/etc/pki/site.pem", c.as_bytes().to_vec()),
        ("/etc/pki/site.der", cert(2)),
        ("/etc/pki/key.pem", key.as_bytes().to_vec()),
        ("/etc/pki/mixed.pem", format!("{c}{key}").into_bytes()),
        ("/etc/pki/junk.pem", b"not a certificate\n".to_vec()),
    ];
    let (a, sha) = artifact(&fx, "p.age", &h, |w| {
        w.entry(&entry(0, "/etc/pki", Kind::Dir, None)).unwrap();
        for (i, (p, b)) in files.iter().enumerate() {
            w.entry(&entry(i as u64 + 1, p, Kind::File, Some(b.len() as u64)))
                .unwrap();
            w.data(b).unwrap();
        }
    });
    let r = run(&fx, &args(&fx, &a, Some(&sha)));
    assert_eq!(exit(&r), 0, "{}", err_msg(&r));
    let y = recipe(&fx);
    assert!(y.contains("/etc/pki/site.pem"), "{y}");
    assert!(y.contains("/etc/pki/site.der"), "{y}");
    for p in [
        "/etc/pki/key.pem",
        "/etc/pki/mixed.pem",
        "/etc/pki/junk.pem",
    ] {
        assert!(!y.contains(p), "{p} in the recipe");
    }
    let rep = report(&fx);
    let refused: Vec<&str> = rep["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["refused"].as_str())
        .collect();
    assert_eq!(refused, ["not_permitted_at_collection"; 3], "{rep}");
}
