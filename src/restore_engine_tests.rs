//! Engine-level tests of the restore side (v1.18.0 MIG-E3/E4): `on_conflict`
//! on `file`/`directory`/`link`, the `user` expiry fence with
//! `password_locked`/`password_aging` and its plan-time refusals (R2 RH-1),
//! the `source_host` binding with the machine-id read through the secret
//! sink (R1 M-4, R2 RL-3) and the backup warning (R1 L-4). Synthetic data
//! only; the scripted target models shadow-utils (no real `/etc/shadow`).

use crate::audit::AuditResourceStatus;
use crate::engine::{Engine, Mode, RunOptions, RunReport, TargetSpec};
use crate::error::SinterError;
use crate::executor::FakeTarget;
use crate::model::{load_model, Model};
use crate::result::{Change, Execution};
use crate::secret_source::{ProcessSecrets, SharedSecrets};
use crate::secrets::{self, GeneratedIdentity};
use crate::secrets_cli::{Env, Prompter};
use std::cell::RefCell;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use zeroize::Zeroizing;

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

fn b64(n: usize, seed: usize) -> String {
    const A: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    (0..n)
        .map(|i| A[(i * 7 + seed) % A.len()] as char)
        .collect()
}

/// A synthetic sha512crypt-shaped hash (no password behind it).
fn sha(seed: usize) -> String {
    format!("$6${}${}", b64(8, seed), b64(86, seed + 3))
}

struct Fx {
    dir: tempfile::TempDir,
    id: GeneratedIdentity,
    key: PathBuf,
}

fn fx() -> Fx {
    let dir = tempfile::Builder::new().prefix("re-").tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::create_dir(dir.path().join("secrets")).unwrap();
    let id = secrets::generate_identity();
    let key = dir.path().join("id.txt");
    crate::securefile::create_exclusive(&key, id.identity_file.expose(), 0o600).unwrap();
    Fx { dir, id, key }
}

impl Fx {
    fn put(&self, name: &str, plain: &[u8]) {
        let ct = secrets::encrypt_to_recipients(plain, std::slice::from_ref(&self.id.recipient))
            .unwrap();
        std::fs::write(self.dir.path().join("secrets").join(name), ct).unwrap();
    }

    fn recipe(&self, body: &str) -> PathBuf {
        let p = self.dir.path().join("r.yaml");
        std::fs::write(&p, format!("version: 1\n{}", body)).unwrap();
        p
    }

    fn secrets(&self) -> SharedSecrets {
        let env = Env {
            identity_env: Some(self.key.clone().into_os_string()),
            xdg_config_home: None,
            home: Some(self.dir.path().join("home")),
            cwd: self.dir.path().to_path_buf(),
            euid: unsafe { libc::geteuid() },
        };
        Rc::new(RefCell::new(ProcessSecrets::new(
            env,
            Box::new(NoTty),
            Box::new(std::io::sink()),
        )))
    }
}

fn engine(fx: &Fx, r: &Path, mode: Mode, t: &FakeTarget) -> Result<Engine, SinterError> {
    let model = load_model(r)?;
    let opts = RunOptions {
        mode,
        sudo: true,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(t.clone()),
    };
    Ok(Engine::new(model, opts)?.with_secrets(fx.secrets()))
}

/// An engine built for `model` without its backups, which are then put back:
/// a model that reaches the run unchecked, to test the run's own check.
fn engine_unchecked(fx: &Fx, model: Model, mode: Mode, t: &FakeTarget) -> Engine {
    let mut bare = model.clone();
    bare.backups.clear();
    let opts = RunOptions {
        mode,
        sudo: true,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(t.clone()),
    };
    let mut e = Engine::new(bare, opts).unwrap().with_secrets(fx.secrets());
    e.model.backups = model.backups;
    e
}

fn run(fx: &Fx, r: &Path, mode: Mode, t: &FakeTarget) -> RunReport {
    engine(fx, r, mode, t).unwrap().run().unwrap()
}

/// The run refused the resource before any change: plan stops with the
/// error; apply reports the resource not run or failed with no change.
fn refused(fx: &Fx, r: &Path, mode: Mode, t: &FakeTarget, needle: &str) -> Option<RunReport> {
    match engine(fx, r, mode, t).and_then(|e| e.run()) {
        Err(e) => {
            assert!(e.message.contains(needle), "{}", e.message);
            None
        }
        Ok(rep) => {
            let x = rep
                .resources
                .iter()
                .find(|x| x.reason.as_deref().unwrap_or("").contains(needle))
                .unwrap_or_else(|| panic!("no refusal {:?}: {}", needle, text(&rep)));
            assert_ne!(x.execution, Execution::Succeeded, "{}", text(&rep));
            assert_eq!(x.change, Change::None, "{}", text(&rep));
            Some(rep)
        }
    }
}

fn res<'a>(rep: &'a RunReport, id: &str) -> &'a crate::result::ResourceResult {
    rep.resources.iter().find(|x| x.id == id).unwrap()
}

fn text(rep: &RunReport) -> String {
    rep.resources
        .iter()
        .map(|r| format!("{} {:?} {:?} {:?}\n", r.id, r.reason, r.notes, r.diff))
        .collect()
}

fn render(rep: &RunReport, format: crate::output::OutputFormat, verbose: bool) -> String {
    let mut out = Vec::new();
    crate::output::render_plan(
        rep,
        &crate::output::RenderOptions {
            verbose,
            format,
            color: false,
        },
        &mut out,
    )
    .unwrap();
    String::from_utf8(out).unwrap()
}

fn calls(t: &FakeTarget) -> Vec<String> {
    t.accounts
        .calls
        .lock()
        .unwrap()
        .iter()
        .map(|(p, a, _)| format!("{} {}", p, a.join(" ")).trim().to_string())
        .collect()
}

// ---------------------------------------------------------------------------
// on_conflict
// ---------------------------------------------------------------------------

fn file_res(content: &str, extra: &str) -> String {
    format!(
        "resources:\n  - id: f\n    type: file\n    with:\n      path: /etc/app.conf\n      content: \"{}\"\n      owner: root\n      group: root\n      mode: \"0644\"\n{}",
        content, extra
    )
}

/// V19-MIG-20 F-13 (design §8.4 "plan repeats the list", MIG-E audit C L-4):
/// plan names every changing entry below a privileged location with a typed
/// warning (fixed root label, never the path), shown without --verbose and
/// also for a sensitive resource; an unchanged or ordinary entry has none.
#[test]
fn plan_repeats_the_privileged_entries_as_typed_warnings() {
    use crate::result::PublicWarning;
    let fx = fx();
    fx.put("k.age", b"sinter-synthetic-test key\n");
    let t = FakeTarget::rocky10()
        .with_fake_fs()
        .with_fs_dir("/etc")
        .with_fs_dir("/etc/sudoers.d")
        .with_fs_dir("/srv")
        .with_fs_file("/etc/cron.d/same", "x\n");
    let r = fx.recipe(
        "resources:\n  - id: s\n    type: file\n    sensitive: true\n    with:\n      path: /etc/sudoers.d/90-secretname\n      content: { secret: secrets/k.age }\n      owner: root\n      group: root\n      mode: \"0440\"\n  - id: d\n    type: directory\n    with:\n      path: /etc/cron.d\n      owner: root\n      group: root\n      mode: \"0755\"\n  - id: o\n    type: file\n    with:\n      path: /srv/app.conf\n      content: \"x\\n\"\n      owner: root\n      group: root\n      mode: \"0644\"\n",
    );
    let rep = run(&fx, &r, Mode::Plan, &t);
    assert_ne!(res(&rep, "s").change, Change::None, "{}", text(&rep));
    assert_eq!(
        res(&rep, "s").warnings,
        vec![PublicWarning::PrivilegedPath {
            root: "/etc/sudoers.d"
        }]
    );
    assert!(res(&rep, "o").warnings.is_empty());
    let out = render(&rep, crate::output::OutputFormat::Text, false);
    assert!(
        out.contains("WARNING: privileged path: this resource creates, replaces or removes a path below /etc/sudoers.d"),
        "{out}"
    );
    assert!(!out.contains("90-secretname"), "{out}");
    let j = render(&rep, crate::output::OutputFormat::Json, false);
    assert!(
        j.contains("\"privileged_root\": \"/etc/sudoers.d\"")
            || j.contains("\"privileged_root\":\"/etc/sudoers.d\""),
        "{j}"
    );
    assert!(!j.contains("90-secretname"), "{j}");
    // A user with a membership-relevant group.
    let r = fx.recipe(
        "resources:\n  - id: u\n    type: user\n    with:\n      name: newadm\n      uid: 1600\n      groups: [wheel]\n",
    );
    let t = t.with_group("wheel", 10);
    let rep = run(&fx, &r, Mode::Plan, &t);
    assert_ne!(res(&rep, "u").change, Change::None, "{}", text(&rep));
    assert_eq!(
        res(&rep, "u").warnings,
        vec![PublicWarning::PrivilegedAccount { group: "wheel" }],
        "{}",
        text(&rep)
    );
}

/// v1.19.0 C: removing a privileged supplementary group repeats a typed
/// warning in plan and apply (fixed label only, text and JSON), also for a
/// sensitive resource, whose user name never shows; an ordinary group or an
/// unchanged user has none.
#[test]
fn removing_a_privileged_group_is_a_typed_warning() {
    use crate::result::PublicWarning;
    let fx = fx();
    let t = FakeTarget::rocky10()
        .with_fake_fs()
        .with_executable("/usr/bin/gpasswd")
        .with_group("wheel", 10)
        .with_group("legacy", 30)
        .with_user("secretadm", 1600, 1600, "/h", "/bin/sh")
        .with_membership("wheel", "secretadm")
        .with_membership("legacy", "secretadm");
    let r = fx.recipe(
        "resources:\n  - id: u\n    type: user\n    sensitive: true\n    with:\n      name: secretadm\n      groups_absent: [wheel, legacy]\n",
    );
    let w = vec![PublicWarning::PrivilegedMembershipRemoved { group: "wheel" }];
    for mode in [Mode::Plan, Mode::Apply] {
        let rep = run(&fx, &r, mode, &t);
        assert_eq!(res(&rep, "u").change, Change::Changed, "{}", text(&rep));
        assert_eq!(res(&rep, "u").warnings, w, "{}", text(&rep));
    }
    assert_eq!(w[0].kind(), "privileged_membership_removed");
    let rep = run(&fx, &r, Mode::Plan, &t);
    let out = render(&rep, crate::output::OutputFormat::Text, false);
    assert!(
        out.contains("WARNING: privileged membership removal: this user is changed and its groups_absent removes membership of the group wheel"),
        "{out}"
    );
    assert!(
        !out.contains("secretadm") && !out.contains("legacy"),
        "{out}"
    );
    let j = render(&rep, crate::output::OutputFormat::Json, false);
    assert!(
        j.contains("\"kind\": \"privileged_membership_removed\"")
            || j.contains("\"kind\":\"privileged_membership_removed\""),
        "{j}"
    );
    assert!(
        j.contains("\"group\": \"wheel\"") || j.contains("\"group\":\"wheel\""),
        "{j}"
    );
    assert!(!j.contains("secretadm") && !j.contains("legacy"), "{j}");
    let v = w[0].to_json();
    assert_eq!(v["kind"], "privileged_membership_removed");
    assert_eq!(v["group"], "wheel");
    assert_eq!(v["text"], w[0].text());
    // Byte-exact: `Wheel` is not the privileged `wheel`; an ordinary group
    // has no warning.
    let t2 = t
        .clone()
        .with_group("Wheel", 11)
        .with_membership("Wheel", "secretadm");
    let r = fx.recipe(
        "resources:\n  - id: u\n    type: user\n    with:\n      name: secretadm\n      groups_absent: [Wheel, legacy]\n",
    );
    let rep = run(&fx, &r, Mode::Plan, &t2);
    assert_eq!(res(&rep, "u").change, Change::Changed);
    assert!(res(&rep, "u").warnings.is_empty(), "{}", text(&rep));
    // Not a member: no change, no warning.
    let r = fx.recipe(
        "resources:\n  - id: u\n    type: user\n    with:\n      name: secretadm\n      groups_absent: [sudo]\n",
    );
    let rep = run(&fx, &r, Mode::Plan, &t);
    assert_eq!(res(&rep, "u").change, Change::None);
    assert!(res(&rep, "u").warnings.is_empty());
}

#[test]
fn on_conflict_refuse_fails_before_any_change_and_equal_is_unchanged() {
    let fx = fx();
    let t = FakeTarget::rocky10()
        .with_fake_fs()
        .with_fs_dir("/etc")
        .with_fs_file("/etc/app.conf", "old\n");
    let r = fx.recipe(&file_res("new\\n", "      on_conflict: refuse\n"));
    for mode in [Mode::Plan, Mode::Apply] {
        if let Some(rep) = refused(&fx, &r, mode, &t, "conflict") {
            let fs = rep.fake_fs.as_ref().unwrap();
            assert_eq!(fs.file_bytes("/etc/app.conf").unwrap(), b"old\n");
        }
    }
    // Equal content and metadata: unchanged (re-application is idempotent).
    let r = fx.recipe(&file_res("old\\n", "      on_conflict: refuse\n"));
    let rep = run(&fx, &r, Mode::Apply, &t);
    assert_eq!(res(&rep, "f").change, Change::None, "{}", text(&rep));
    assert_ne!(res(&rep, "f").execution, Execution::Failed);
    // Absent: created.
    let t2 = rocky10_measured().with_fake_fs().with_fs_dir("/etc");
    let r = fx.recipe(&file_res("new\\n", "      on_conflict: refuse\n"));
    let rep = run(&fx, &r, Mode::Apply, &t2);
    assert_eq!(res(&rep, "f").change, Change::Changed, "{}", text(&rep));
    // Default (replace): today's behaviour.
    let r = fx.recipe(&file_res("new\\n", ""));
    let rep = run(&fx, &r, Mode::Apply, &t);
    assert_eq!(res(&rep, "f").change, Change::Changed, "{}", text(&rep));
    assert_eq!(
        rep.fake_fs
            .as_ref()
            .unwrap()
            .file_bytes("/etc/app.conf")
            .unwrap(),
        b"new\n"
    );
    // Audit reports drift, never a change.
    let r = fx.recipe(&file_res("new\\n", "      on_conflict: refuse\n"));
    let a = crate::audit::run_audit(engine(&fx, &r, Mode::Plan, &t).unwrap()).unwrap();
    assert_eq!(a.resources[0].status, AuditResourceStatus::Drift);
}

#[test]
fn on_conflict_refuse_on_directory_and_link() {
    let fx = fx();
    let mut t = rocky10_measured().with_fake_fs().with_fs_dir("/srv");
    {
        let fs = t.fs.as_mut().unwrap();
        fs.mkdir_node("/srv/d", 0o700, 0, 0);
        fs.put_symlink("/srv/l", "/elsewhere", 0, 0);
    }
    let r = fx.recipe(
        "resources:\n  - id: d\n    type: directory\n    with:\n      path: /srv/d\n      owner: root\n      group: root\n      mode: \"0755\"\n      on_conflict: refuse\n",
    );
    for mode in [Mode::Plan, Mode::Apply] {
        refused(&fx, &r, mode, &t, "d: conflict");
    }
    let r = fx.recipe(
        "resources:\n  - id: l\n    type: link\n    with:\n      path: /srv/l\n      target: /srv/d\n      on_conflict: refuse\n",
    );
    for mode in [Mode::Plan, Mode::Apply] {
        refused(&fx, &r, mode, &t, "l: conflict");
    }
    // A link that already points to the target is unchanged.
    let r = fx.recipe(
        "resources:\n  - id: l\n    type: link\n    with:\n      path: /srv/l\n      target: /elsewhere\n      on_conflict: refuse\n",
    );
    let rep = run(&fx, &r, Mode::Apply, &t);
    assert_eq!(res(&rep, "l").change, Change::None, "{}", text(&rep));
    assert_ne!(res(&rep, "l").execution, Execution::Failed);
}

#[test]
fn on_conflict_accepts_only_the_literals() {
    let fx = fx();
    for v in ["maybe", "\"{{ vars.x }}\"", "true", "[refuse]"] {
        let r = fx.recipe(&file_res("x", &format!("      on_conflict: {}\n", v)));
        let Err(e) = load_model(&r) else {
            panic!("accepted {}", v)
        };
        assert!(e.message.contains("on_conflict"), "{}", e.message);
    }
    let r = fx.recipe(
        "resources:\n  - id: s\n    type: service\n    with:\n      name: x\n      on_conflict: refuse\n",
    );
    assert!(load_model(&r).is_err());
}

/// MIG-BACKUP-SAFETY: the engine refuses, in plan and apply, a declared
/// backup that covers a file a resource writes as a secret, before it runs a
/// single command (no backup store, copy, secret read, observation or
/// change). Returns the refusal message.
fn refused_before_anything(fx: &Fx, r: &Path, mode: Mode, t: &FakeTarget) -> String {
    // Refused when the engine is built, before it connects or gathers facts
    // (audit A-06): no command can have run.
    let model = load_model(r).unwrap();
    let opts = RunOptions {
        mode,
        sudo: true,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(t.clone()),
    };
    match Engine::new(model.clone(), opts) {
        Err(err) => {
            assert!(
                err.message.contains("backup_covers_secret"),
                "{}",
                err.message
            );
        }
        Ok(_) => panic!("{:?}: the engine was built", mode),
    }
    // The run's own check (a model changed after the engine was built, as an
    // approval apply's) also refuses before any command.
    let e = engine_unchecked(fx, model, mode, t);
    let stats = e.exec_stats();
    let before = stats.snapshot().total();
    let err = match e.run() {
        Err(err) => err,
        Ok(rep) => panic!("{:?}: not refused: {}", mode, text(&rep)),
    };
    assert!(
        err.message.contains("backup_covers_secret"),
        "{}",
        err.message
    );
    assert!(
        err.message.contains("nothing was backed up or changed"),
        "{}",
        err.message
    );
    assert_eq!(
        stats.snapshot().total(),
        before,
        "{:?}: a command ran before the refusal: {:?}",
        mode,
        stats.snapshot().by_program()
    );
    err.message
}

fn secret_target(existing: Option<&[u8]>) -> FakeTarget {
    let mut t = FakeTarget::rocky10()
        .with_fake_fs()
        .with_fs_dir("/etc")
        .with_fs_dir("/etc/app")
        .with_fs_dir("/var")
        .with_fs_dir("/var/lib");
    if let Some(b) = existing {
        t.fs.as_mut()
            .unwrap()
            .put_file("/etc/app/k", b, 0o600, 0, 0);
    }
    t
}

/// PRE-02 / OD-PRE-02: first apply with an existing secret, first apply with
/// none yet, a re-apply (same content: no change), the file named directly,
/// its parent, a grandparent, and `state: absent`: all refused before any
/// command, in plan and in apply. The secret's path and the canary are never
/// in the message.
#[test]
fn backup_covering_a_secret_file_is_refused_before_anything_runs() {
    let fx = fx();
    fx.put("k.age", b"sinter-canary-secret-BS01\n");
    let res_k = |extra: &str| {
        format!(
            "resources:\n  - id: k\n    type: file\n{extra}    with:\n      path: /etc/app/k\n      content: {{ secret: secrets/k.age }}\n      mode: \"0600\"\n"
        )
    };
    for backup in ["/etc/app/k", "/etc/app", "/etc"] {
        for extra in ["", "    sensitive: true\n"] {
            let r = fx.recipe(&format!("backup:\n  paths: [{backup}]\n{}", res_k(extra)));
            for existing in [
                None,
                Some(&b"old plaintext\n"[..]),
                Some(&b"sinter-canary-secret-BS01\n"[..]),
            ] {
                for mode in [Mode::Plan, Mode::Apply] {
                    let m = refused_before_anything(&fx, &r, mode, &secret_target(existing));
                    assert!(m.contains(&format!("backup path {backup} ")), "{m}");
                    assert!(m.contains("resource k "), "{m}");
                    assert!(!m.contains("sinter-canary"), "{m}");
                    if backup != "/etc/app/k" {
                        assert!(!m.contains("/etc/app/k"), "{m}");
                    }
                }
            }
        }
    }
    // A sensitive file with `state: absent`: the backup would copy it before
    // the removal (RR-MIG-09 D-1).
    let r = fx.recipe(
        "backup:\n  paths: [/etc/app]\nresources:\n  - id: k\n    type: file\n    sensitive: true\n    with:\n      path: /etc/app/k\n      state: absent\n",
    );
    for mode in [Mode::Plan, Mode::Apply] {
        refused_before_anything(&fx, &r, mode, &secret_target(Some(b"old plaintext\n")));
    }
    // A sensitive template.
    fx.put("unused.age", b"x\n");
    std::fs::write(fx.dir.path().join("t.tmpl"), "sinter-canary-template\n").unwrap();
    let r = fx.recipe(
        "backup:\n  paths: [/etc/app]\nresources:\n  - id: k\n    type: template\n    sensitive: true\n    with:\n      path: /etc/app/k\n      source: t.tmpl\n",
    );
    for mode in [Mode::Plan, Mode::Apply] {
        refused_before_anything(&fx, &r, mode, &secret_target(None));
    }
}

/// RR-MIG-09 D-2..D-5: the files of a sensitive `sysctl`, `kernel_module` and
/// `systemd_timer`, and the shadow file of a `user` with `password_hash`,
/// are secrets for the backup check too.
#[test]
fn backups_covering_generated_secret_files_are_refused() {
    let fx = fx();
    fx.put("h.age", b"$6$sinter-canary-hash$abc\n");
    for (backup, resource) in [
        ("/etc/sysctl.d", "  - id: s\n    type: sysctl\n    sensitive: true\n    with: { name: net.ipv4.ip_forward, value: \"1\" }\n"),
        ("/etc/sysctl.d/90-sinter-net.ipv4.ip_forward.conf", "  - id: s\n    type: sysctl\n    sensitive: true\n    with: { name: net.ipv4.ip_forward, value: \"1\" }\n"),
        ("/etc/modules-load.d", "  - id: m\n    type: kernel_module\n    sensitive: true\n    with: { name: br-netfilter }\n"),
        ("/etc/modprobe.d", "  - id: m\n    type: kernel_module\n    sensitive: true\n    with: { name: br-netfilter }\n"),
        ("/etc/systemd/system", "  - id: t\n    type: systemd_timer\n    sensitive: true\n    with: { name: backup, on_calendar: daily }\n"),
        ("/etc/shadow", "  - id: u\n    type: user\n    with:\n      name: snbs\n      password_hash: { secret: secrets/h.age }\n"),
        ("/etc", "  - id: u\n    type: user\n    with:\n      name: snbs\n      password_hash: { secret: secrets/h.age }\n"),
    ] {
        let r = fx.recipe(&format!("backup:\n  paths: [{backup}]\nresources:\n{resource}"));
        let m = load_model(&r).unwrap_or_else(|e| panic!("{backup}: {}", e.message));
        assert!(
            m.warnings.iter().any(|w| w.contains("plan and apply refuse this recipe")
                && w.contains("backup_covers_secret")),
            "{backup}: {:?}",
            m.warnings
        );
        for mode in [Mode::Plan, Mode::Apply] {
            let msg = refused_before_anything(&fx, &r, mode, &secret_target(None));
            assert!(!msg.contains("sinter-canary"), "{msg}");
        }
    }
    // A role verifier lives in the data directory, whose location is not
    // known: any backup of the recipe is refused (fail closed).
    fx.put("v.age", b"SCRAM-SHA-256$4096:c2lu$sinter-canary-verifier\n");
    let r = fx.recipe(
        "backup:\n  paths: [/srv/unrelated]\nresources:\n  - id: role\n    type: postgresql_role\n    with:\n      name: snbs\n      login: true\n      password_verifier: { secret: secrets/v.age }\n",
    );
    let m = load_model(&r).unwrap();
    assert_eq!(m.secret_writes.len(), 1);
    assert!(m.secret_writes[0].path.is_none());
    for mode in [Mode::Plan, Mode::Apply] {
        let msg = refused_before_anything(&fx, &r, mode, &secret_target(None));
        assert!(
            msg.contains("not known before the run") && !msg.contains("sinter-canary"),
            "{msg}"
        );
    }
    // A sensitive system configuration resource: its files are unresolved.
    let r = fx.recipe(
        "backup:\n  paths: [/etc/unrelated]\nresources:\n  - id: h\n    type: hostname\n    sensitive: true\n    with: { name: snbs-host }\n",
    );
    let m = load_model(&r).unwrap();
    assert!(m.secret_writes.len() == 1 && m.secret_writes[0].path.is_none());
    // Not sensitive: the generated files are not secrets; a user without
    // password_hash writes no hash.
    for (backup, resource) in [
        (
            "/etc/sysctl.d",
            "  - id: s\n    type: sysctl\n    with: { name: net.ipv4.ip_forward, value: \"1\" }\n",
        ),
        (
            "/etc/passwd",
            "  - id: u\n    type: user\n    with: { name: snbs }\n",
        ),
    ] {
        let r = fx.recipe(&format!(
            "backup:\n  paths: [{backup}]\nresources:\n{resource}"
        ));
        let m = load_model(&r).unwrap();
        assert!(
            m.secret_writes.is_empty(),
            "{backup}: {:?}",
            m.secret_writes
        );
        assert!(!m
            .warnings
            .iter()
            .any(|w| w.contains("backup_covers_secret")));
    }
}

/// Audit A-01: a resource that writes a value read from a sensitive
/// resource's register or result (directly, through a template body, or
/// through another resource that read it) is a secret writer too, as the
/// engine treats such values as secrets at run time.
#[test]
fn values_derived_from_a_sensitive_resource_are_secret_writes() {
    let fx = fx();
    std::fs::write(fx.dir.path().join("t.tmpl"), "{{ registers.g.stdout }}\n").unwrap();
    let gen = "  - id: gen\n    type: command\n    sensitive: true\n    with: { program: /usr/bin/synthetic-gen, register: g }\n";
    for (case, resource) in [
        ("register", "  - id: k\n    type: file\n    depends_on: [gen]\n    with:\n      path: /etc/app/k\n      content: \"{{ registers.g.stdout }}\"\n"),
        ("result", "  - id: k\n    type: file\n    depends_on: [gen]\n    with:\n      path: /etc/app/k\n      content: \"{{ resources.gen.changed }}\"\n"),
        ("template body", "  - id: k\n    type: template\n    depends_on: [gen]\n    with: { path: /etc/app/k, source: t.tmpl, syntax: 2 }\n"),
        ("transitive", "  - id: mid\n    type: command\n    depends_on: [gen]\n    with: { program: /usr/bin/synthetic-mid, args: [\"{{ registers.g.stdout }}\"], register: m }\n  - id: k\n    type: file\n    depends_on: [mid]\n    with:\n      path: /etc/app/k\n      content: \"{{ registers.m.stdout }}\"\n"),
    ] {
        let r = fx.recipe(&format!("backup:\n  paths: [/etc/app]\nresources:\n{gen}{resource}"));
        let m = load_model(&r).unwrap_or_else(|e| panic!("{case}: {}", e.message));
        assert!(
            m.secret_writes.iter().any(|w| w.resource == "k" && w.path.as_deref() == Some("/etc/app/k")),
            "{case}: {:?}",
            m.secret_writes
        );
        assert!(m.warnings.iter().any(|w| w.contains("backup_covers_secret")), "{case}");
        for mode in [Mode::Plan, Mode::Apply] {
            let msg = refused_before_anything(&fx, &r, mode, &secret_target(None));
            assert!(msg.contains("resource k "), "{case}: {msg}");
        }
    }
    // The same producer not sensitive: no secret, the backup runs as before.
    let r = fx.recipe(
        "backup:\n  paths: [/etc/app]\nresources:\n  - id: gen\n    type: command\n    with: { program: /usr/bin/synthetic-gen, register: g }\n  - id: k\n    type: file\n    depends_on: [gen]\n    with:\n      path: /etc/app/k\n      content: \"{{ registers.g.stdout }}\"\n",
    );
    assert!(load_model(&r).unwrap().secret_writes.is_empty());
}

/// Audit A-07: a secret path from a variable or a loop item is the frozen
/// path; every instance of a loop counts.
#[test]
fn secret_paths_from_variables_and_loops_are_checked() {
    let fx = fx();
    fx.put("k.age", b"sinter-canary-secret-BS06\n");
    for (case, body) in [
        ("variable", "vars:\n  dir: { value: /etc/app }\nbackup:\n  paths: [/etc/app]\nresources:\n  - id: k\n    type: file\n    with:\n      path: \"{{ vars.dir }}/k\"\n      content: { secret: secrets/k.age }\n"),
        ("loop", "backup:\n  paths: [/etc/app/b]\nresources:\n  - id: k\n    type: file\n    sensitive: true\n    loop: [a, b]\n    with:\n      path: \"/etc/app/{{ item }}\"\n      content: x\n"),
    ] {
        let r = fx.recipe(body);
        let m = load_model(&r).unwrap_or_else(|e| panic!("{case}: {}", e.message));
        assert!(m.warnings.iter().any(|w| w.contains("backup_covers_secret")), "{case}: {:?}", m.secret_writes);
        for mode in [Mode::Plan, Mode::Apply] {
            refused_before_anything(&fx, &r, mode, &secret_target(None));
        }
    }
}

/// Audit A-02: the host's own secrets (shadow files, SSH host private keys)
/// are refused with no resource that writes them, before anything runs.
#[test]
fn backups_of_the_hosts_own_secrets_are_refused_before_anything_runs() {
    let fx = fx();
    for backup in [
        "/etc/ssh",
        "/etc",
        "/etc/shadow",
        "/etc/ssh/ssh_host_rsa_key",
    ] {
        let r = fx.recipe(&format!(
            "backup:\n  paths: [{backup}]\nresources:\n  - id: c\n    type: file\n    with: {{ path: /etc/app/c.conf, content: x }}\n"
        ));
        let m = load_model(&r).unwrap();
        assert!(
            m.warnings
                .iter()
                .any(|w| w.contains("backup_covers_secret")),
            "{backup}"
        );
        for mode in [Mode::Plan, Mode::Apply] {
            let msg = refused_before_anything(&fx, &r, mode, &secret_target(None));
            assert!(msg.contains(&format!("backup path {backup} ")), "{msg}");
        }
    }
}

/// The resource that writes the secret left out of the run (a partial run, or
/// a `when` that is false) does not lift the refusal: an earlier run may have
/// written the secret, and the backup would copy it.
#[test]
fn a_secret_left_out_of_the_run_still_refuses_the_backup() {
    let fx = fx();
    fx.put("k.age", b"sinter-canary-secret-BS03\n");
    let r = fx.recipe(
        "backup:\n  paths: [/etc/app]\nresources:\n  - id: k\n    type: file\n    when: \"false\"\n    with:\n      path: /etc/app/k\n      content: { secret: secrets/k.age }\n  - id: other\n    type: file\n    with:\n      path: /etc/app/other\n      content: \"x\\n\"\n",
    );
    let mut model = load_model(&r).unwrap();
    assert_eq!(model.secret_writes.len(), 1);
    // As a partial run leaves it (crate::skips::Skips::filter).
    model.resources.retain(|x| x.id != "k");
    for mode in [Mode::Plan, Mode::Apply] {
        let opts = RunOptions {
            mode,
            sudo: true,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(secret_target(Some(b"sinter-canary-secret-BS03\n"))),
        };
        let built = Engine::new(model.clone(), opts);
        assert!(
            built
                .as_ref()
                .err()
                .is_some_and(|e| e.message.contains("backup_covers_secret")),
            "{:?}: the engine was built",
            mode
        );
        let e = engine_unchecked(
            &fx,
            model.clone(),
            mode,
            &secret_target(Some(b"sinter-canary-secret-BS03\n")),
        );
        let stats = e.exec_stats();
        let before = stats.snapshot().total();
        let err = match e.run() {
            Err(err) => err,
            Ok(rep) => panic!("{:?}: not refused: {}", mode, text(&rep)),
        };
        assert!(
            err.message.contains("backup_covers_secret"),
            "{}",
            err.message
        );
        assert_eq!(stats.snapshot().total(), before);
    }
}

/// Compatibility: a backup that does not cover the secret (a sibling, a path
/// with the same prefix but another name) and a run without backups work as
/// before; the unrelated backup is taken, the secret written, and a re-apply
/// changes nothing. The secret never reaches the backup store.
#[test]
fn backups_that_leave_the_secret_out_work_as_before() {
    let fx = fx();
    fx.put("k.age", b"sinter-canary-secret-BS04\n");
    for backup in [
        Some("/etc/other"),
        Some("/etc/ap"),
        Some("/etc/app/kk"),
        None,
    ] {
        let decl = backup.map_or(String::new(), |b| format!("backup:\n  paths: [{b}]\n"));
        let r = fx.recipe(&format!(
            "{decl}resources:\n  - id: k\n    type: file\n    sensitive: true\n    with:\n      path: /etc/app/k\n      content: {{ secret: secrets/k.age }}\n      mode: \"0600\"\n"
        ));
        let m = load_model(&r).unwrap();
        assert!(
            !m.warnings
                .iter()
                .any(|w| w.contains("backup_covers_secret")),
            "{:?}",
            m.warnings
        );
        let t = secret_target(Some(b"old plaintext\n"))
            .with_fs_dir("/etc/other")
            .with_fs_file("/etc/other/conf", "plain\n");
        let rep = run(&fx, &r, Mode::Apply, &t);
        assert_eq!(
            res(&rep, "k").change,
            Change::Changed,
            "{:?}: {}",
            backup,
            text(&rep)
        );
        if let Some(b) = backup {
            let bk = rep.backup.as_ref().expect("backup report");
            assert_eq!(bk.entries.len(), 1, "{b}");
            assert_eq!(bk.entries[0].path, b);
        } else {
            assert!(rep.backup.is_none());
        }
        // Re-apply on a target that already has the secret: no change.
        let t2 = secret_target(Some(b"sinter-canary-secret-BS04\n"))
            .with_fs_dir("/etc/other")
            .with_fs_file("/etc/other/conf", "plain\n");
        let rep = run(&fx, &r, Mode::Apply, &t2);
        assert_eq!(
            res(&rep, "k").change,
            Change::None,
            "{:?}: {}",
            backup,
            text(&rep)
        );
        for format in [
            crate::output::OutputFormat::Text,
            crate::output::OutputFormat::Json,
        ] {
            let out = render(&rep, format, true);
            assert!(!out.contains("sinter-canary"), "{out}");
        }
    }
}

/// MIG-R1-FINAL R3-01: free-form notes of a sensitive resource stay redacted
/// whatever they look like; only typed warnings are shown. A note copying a
/// warning's prefix, a line break or control characters cannot reveal a
/// canary in text (with or without --verbose) or JSON.
#[test]
fn public_warnings_cannot_be_forged_through_notes() {
    let fx = fx();
    fx.put("k.age", b"sinter-canary-secret-R301\n");
    let r = fx.recipe(
        "resources:\n  - id: k\n    type: file\n    sensitive: true\n    with:\n      path: /etc/app/k\n      content: { secret: secrets/k.age }\n",
    );
    let t = FakeTarget::rocky10()
        .with_fake_fs()
        .with_fs_dir("/etc")
        .with_fs_dir("/etc/app")
        .with_fs_file("/etc/app/k", "old\n");
    let mut rep = run(&fx, &r, Mode::Plan, &t);
    let i = rep.resources.iter().position(|x| x.id == "k").unwrap();
    assert!(rep.resources[i].sensitive);
    rep.resources[i].notes.extend([
        "WARNING: rebuilt-host recovery: sinter-canary-forged-1".to_string(),
        "WARNING: backup copies the current target file sinter-canary-forged-2".to_string(),
        "x\nWARNING: rebuilt-host recovery: sinter-canary-forged-3".to_string(),
        "\u{1b}[2J\rsinter-canary-forged-4".to_string(),
        "needs root:sinter-canary-forged-5".to_string(),
    ]);
    for verbose in [false, true] {
        for format in [
            crate::output::OutputFormat::Text,
            crate::output::OutputFormat::Json,
        ] {
            let out = render(&rep, format, verbose);
            for c in [
                "sinter-canary-forged-1",
                "sinter-canary-forged-2",
                "sinter-canary-forged-3",
                "sinter-canary-forged-4",
                "sinter-canary-forged-5",
                "sinter-canary-secret-R301",
            ] {
                assert!(
                    !out.contains(c),
                    "{:?} verbose={}: {} in {}",
                    format,
                    verbose,
                    c,
                    out
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// source_host
// ---------------------------------------------------------------------------

fn host_target(key: Option<&str>, machine: Option<&str>) -> FakeTarget {
    let mut t = FakeTarget::rocky10()
        .with_fake_fs()
        .with_fs_dir("/etc")
        .with_fs_dir("/etc/ssh");
    if let Some(m) = machine {
        t = t.with_fs_file("/etc/machine-id", m);
    }
    t.manager.net.host_key_sha256 = key.map(str::to_string);
    t
}

fn host_recipe(fx: &Fx, machine_ref: &str) -> PathBuf {
    fx.put("k.age", b"synthetic host key\n");
    fx.put("source-machine-id.age", format!("{}\n", MACHINE).as_bytes());
    let fp = crate::collect_format::ssh_fingerprint_from_hex(SRC_FP_HEX).unwrap();
    fx.recipe(&format!(
        "resources:\n  - id: hk\n    type: file\n    sensitive: true\n    with:\n      path: /etc/ssh/ssh_host_ed25519_key\n      content: {{ secret: secrets/k.age }}\n      owner: root\n      group: root\n      mode: \"0600\"\n      source_host: {{ ssh_host_key_sha256: \"{}\", machine_id: {} }}\n      on_conflict: refuse\n",
        fp, machine_ref
    ))
}

#[test]
fn source_host_binds_the_machine_id_without_showing_it() {
    let fx = fx();
    let r = host_recipe(&fx, "secrets/source-machine-id.age");
    // Same key, same machine id: match.
    let rep = run(
        &fx,
        &r,
        Mode::Plan,
        &host_target(Some(SRC_FP_HEX), Some(&format!("{}\n", MACHINE))),
    );
    let x = res(&rep, "hk");
    assert_ne!(x.execution, Execution::Failed, "{}", text(&rep));
    assert!(
        x.notes.iter().any(|n| n.contains("machine_id: match")),
        "{}",
        text(&rep)
    );
    assert!(!text(&rep).contains(MACHINE));
    // Same key, other machine id: refused before any change, in plan and apply.
    let other = "ffeeddccbbaa99887766554433221100\n";
    for mode in [Mode::Plan, Mode::Apply] {
        let t = host_target(Some(SRC_FP_HEX), Some(other));
        if let Some(rep) = refused(&fx, &r, mode, &t, "machine_id: mismatch") {
            assert!(!text(&rep).contains(MACHINE) && !text(&rep).contains("ffeeddcc"));
            assert!(rep
                .fake_fs
                .as_ref()
                .unwrap()
                .file_bytes("/etc/ssh/ssh_host_ed25519_key")
                .is_none());
        }
    }
    // MIG-R1 F-04: unreadable / malformed target machine id: refused (the
    // same-host binding cannot be checked).
    for mode in [Mode::Plan, Mode::Apply] {
        refused(
            &fx,
            &r,
            mode,
            &host_target(Some(SRC_FP_HEX), None),
            "machine_id is unavailable",
        );
    }
    // MIG-R1 F-04: another host key on the same-host path: refused (no
    // silent "not compared"); the message names the recovery path.
    for mode in [Mode::Plan, Mode::Apply] {
        refused(
            &fx,
            &r,
            mode,
            &host_target(Some(&"ab".repeat(32)), Some(other)),
            "--rebuilt-host-recovery",
        );
    }
    // No SSH host key (local target): refused.
    for mode in [Mode::Plan, Mode::Apply] {
        refused(
            &fx,
            &r,
            mode,
            &host_target(None, Some(other)),
            "only over SSH",
        );
    }
}

// ---------------------------------------------------------------------------
// user: password_locked / password_aging and the expiry fence
// ---------------------------------------------------------------------------

const AGING: &str = "{ last_change: 20000, min_days: 0, max_days: 99999, warn_days: 7, inactive_days: null, expire_date: null }";

fn user_recipe(fx: &Fx, name: &str, extra: &str) -> PathBuf {
    fx.recipe(&format!(
        "resources:\n  - id: u\n    type: user\n    with:\n      name: {}\n      password_hash: {{ secret: secrets/pw.age }}\n{}",
        name, extra
    ))
}

/// Rocky 10 on aarch64: the environment where the fence forms were
/// measured (MIG-R1 F-36; the fake's default architecture is x86_64).
fn rocky10_measured() -> FakeTarget {
    let mut t = FakeTarget::rocky10();
    t.arch = "aarch64".to_string();
    t
}

fn app_target() -> FakeTarget {
    rocky10_measured()
        .with_fake_fs()
        .with_group("app", 990)
        .with_user("app", 990, 990, "/home/app", "/usr/sbin/nologin")
        .with_executable("/usr/bin/chage")
        .with_executable("/usr/sbin/usermod")
}

/// v1.25.0: the fence ends with the declared `expires`, in one command; a
/// drift of the expiry alone needs no fence.
#[test]
fn the_fence_ends_with_the_declared_account_expiry() {
    let fx = fx();
    fx.put("pw.age", sha(1).as_bytes());
    let with = "      password_locked: true\n      expires: 2027-04-01\n";
    let r = user_recipe(&fx, "app", with);
    let t = app_target().with_shadow("app", &sha(2));
    let rep = run(&fx, &r, Mode::Apply, &t);
    assert_eq!(
        res(&rep, "u").verification,
        crate::result::Verification::Verified,
        "{}",
        text(&rep)
    );
    assert_eq!(
        calls(&t),
        [
            "chage -E 1 -- app",
            "chpasswd -e",
            "usermod -L -- app",
            "chage -E 20909 -- app",
        ]
    );
    let t = app_target().with_shadow("app", &format!("!{}", sha(1)));
    run(&fx, &r, Mode::Apply, &t);
    assert_eq!(calls(&t), ["chage -E 20909 -- app"]);
    // A hash alone, without a fence: the expiry follows the password.
    let r = user_recipe(&fx, "app", "      expires: 2027-04-01\n");
    let t = app_target().with_shadow("app", &sha(2));
    let rep = run(&fx, &r, Mode::Apply, &t);
    assert!(!text(&rep).contains("$6$"));
    assert_eq!(calls(&t), ["chpasswd -e", "chage -E 20909 -- app"]);
}

#[test]
fn the_fence_runs_in_order_and_never_leaves_a_loginable_state() {
    let fx = fx();
    fx.put("pw.age", sha(1).as_bytes());
    let r = user_recipe(
        &fx,
        "app",
        &format!(
            "      password_locked: false\n      password_aging: {}\n",
            AGING
        ),
    );
    let t = app_target().with_shadow("app", &sha(2));
    let plan = run(&fx, &r, Mode::Plan, &t);
    let u = res(&plan, "u");
    assert_eq!(u.change, Change::Changed, "{}", text(&plan));
    assert!(text(&plan).contains("expiry fence"));
    assert!(!text(&plan).contains("$6$"), "the hash is never shown");
    let t = app_target().with_shadow("app", &sha(2));
    let rep = run(&fx, &r, Mode::Apply, &t);
    assert_eq!(
        res(&rep, "u").execution,
        Execution::Succeeded,
        "{}",
        text(&rep)
    );
    assert_eq!(
        calls(&t),
        [
            "chage -E 1 -- app",
            "chpasswd -e",
            "chage -d 20000 -m 0 -M 99999 -W 7 -I -1 -- app",
            "chage -E -1 -- app",
        ]
    );
    // locked: true → usermod -L after chpasswd.
    let r = user_recipe(
        &fx,
        "app",
        &format!(
            "      password_locked: true\n      password_aging: {}\n",
            AGING
        ),
    );
    let t = app_target().with_shadow("app", &sha(2));
    let rep = run(&fx, &r, Mode::Apply, &t);
    assert_eq!(
        res(&rep, "u").execution,
        Execution::Succeeded,
        "{}",
        text(&rep)
    );
    let c = calls(&t);
    assert_eq!(c[0], "chage -E 1 -- app");
    assert_eq!(c[1], "chpasswd -e");
    assert_eq!(c[2], "usermod -L -- app");
    assert!(c[3].starts_with("chage -d"));
    assert_eq!(c[4], "chage -E -1 -- app");
    // A recorded expiry is restored last.
    let aging_exp = AGING.replace("expire_date: null", "expire_date: 20909");
    let r = user_recipe(
        &fx,
        "app",
        &format!(
            "      password_locked: false\n      password_aging: {}\n",
            aging_exp
        ),
    );
    let t = app_target().with_shadow("app", &sha(2));
    let rep = run(&fx, &r, Mode::Apply, &t);
    assert_eq!(
        res(&rep, "u").execution,
        Execution::Succeeded,
        "{}",
        text(&rep)
    );
    assert_eq!(calls(&t).last().unwrap(), "chage -E 20909 -- app");
    // An expired account stays expired: `expires` in the place of
    // `expire_date` (a past day in it is refused, tests/user_expires.rs).
    let aging = AGING.replace(", expire_date: null", "");
    let r = user_recipe(
        &fx,
        "app",
        &format!(
            "      password_locked: false\n      password_aging: {aging}\n      expires: expired\n"
        ),
    );
    let t = app_target().with_shadow("app", &sha(2));
    let rep = run(&fx, &r, Mode::Apply, &t);
    assert_eq!(
        res(&rep, "u").verification,
        crate::result::Verification::Verified,
        "{}",
        text(&rep)
    );
    assert_eq!(
        calls(&t)[2..],
        [
            "chage -d 20000 -m 0 -M 99999 -W 7 -I -1 -- app",
            "chage -E 1 -- app"
        ]
    );
}

#[test]
fn a_failed_fence_step_leaves_the_account_expired_and_the_user_failed() {
    let fx = fx();
    fx.put("pw.age", sha(1).as_bytes());
    let r = user_recipe(
        &fx,
        "app",
        &format!(
            "      password_locked: true\n      password_aging: {}\n",
            AGING
        ),
    );
    for (prog, nth, step) in [
        ("chage", 1, 1),
        ("chpasswd", 1, 2),
        ("usermod", 1, 3),
        ("chage", 2, 4),
        ("chage", 3, 5),
    ] {
        let mut t = app_target().with_shadow("app", &sha(2));
        t.accounts.fail_nth.insert(prog.to_string(), nth);
        let rep = run(&fx, &r, Mode::Apply, &t);
        let u = res(&rep, "u");
        assert_eq!(
            u.execution,
            Execution::Failed,
            "step {}: {}",
            step,
            text(&rep)
        );
        let why = u.reason.as_deref().unwrap_or("");
        assert!(why.contains(&format!("fence step {}", step)), "{}", why);
        let c = calls(&t);
        if step == 1 {
            assert!(!c.iter().any(|x| x.starts_with("chpasswd")), "{:?}", c);
            assert!(why.contains("were not changed"));
        } else {
            assert!(why.contains("left expired"), "{}", why);
            // The fence was raised and never lowered by a successful step 5.
            assert_eq!(c[0], "chage -E 1 -- app");
            assert!(!c[1..]
                .iter()
                .any(|x| x.starts_with("chage -E ") && step < 5));
        }
    }
}

/// V19-MIG-20 F-11 (MIG-E audit C L-2): without `password_aging` a re-run
/// would restore the fence's own expiry, so the failure note does not claim
/// that running apply again recovers; it names the declared aging instead.
#[test]
fn a_failed_fence_step_without_aging_does_not_promise_recovery_by_rerun() {
    let fx = fx();
    fx.put("pw.age", sha(1).as_bytes());
    let r = user_recipe(&fx, "app", "      password_locked: true\n");
    let mut t = app_target().with_shadow("app", &sha(2));
    t.accounts.fail_nth.insert("usermod".to_string(), 1);
    let rep = run(&fx, &r, Mode::Apply, &t);
    let u = res(&rep, "u");
    assert_eq!(u.execution, Execution::Failed, "{}", text(&rep));
    let why = u.reason.as_deref().unwrap_or("");
    assert!(why.contains("fence step 3"), "{}", why);
    assert!(why.contains("left expired"), "{}", why);
    assert!(why.contains("declares no password_aging"), "{}", why);
    assert!(
        !why.contains("ends with the recorded lock and expiry"),
        "{}",
        why
    );
    // With the aging declared the note keeps the re-run procedure.
    let r = user_recipe(
        &fx,
        "app",
        &format!(
            "      password_locked: true\n      password_aging: {}\n",
            AGING
        ),
    );
    let mut t = app_target().with_shadow("app", &sha(2));
    t.accounts.fail_nth.insert("usermod".to_string(), 1);
    let rep = run(&fx, &r, Mode::Apply, &t);
    let why = res(&rep, "u").reason.clone().unwrap_or_default();
    assert!(
        why.contains("ends with the recorded lock and expiry"),
        "{}",
        why
    );
}

#[test]
fn a_new_account_is_always_fenced() {
    let fx = fx();
    fx.put("pw.age", sha(1).as_bytes());
    let r = fx.recipe(&format!(
        "resources:\n  - id: g\n    type: group\n    with:\n      name: newu\n      gid: 1500\n  - id: u\n    type: user\n    depends_on: [g]\n    with:\n      name: newu\n      uid: 1500\n      group: newu\n      password_hash: {{ secret: secrets/pw.age }}\n      password_locked: false\n      password_aging: {}\n",
        AGING
    ));
    let t = rocky10_measured()
        .with_fake_fs()
        .with_executable("/usr/bin/chage")
        .with_executable("/usr/sbin/usermod");
    let rep = run(&fx, &r, Mode::Apply, &t);
    assert_eq!(
        res(&rep, "u").execution,
        Execution::Succeeded,
        "{}",
        text(&rep)
    );
    let c = calls(&t);
    let ua = c.iter().position(|x| x.starts_with("useradd")).unwrap();
    assert_eq!(c[ua + 1], "chage -E 1 -- newu");
    assert_eq!(c[ua + 2], "chpasswd -e");
    assert!(c[ua + 3].starts_with("chage -d"));
    assert_eq!(c[ua + 4], "chage -E -1 -- newu");
    // A failure right after creation leaves the account unusable (created
    // without a password, fence not lowered).
    let mut t = rocky10_measured()
        .with_fake_fs()
        .with_executable("/usr/bin/chage")
        .with_executable("/usr/sbin/usermod");
    t.accounts.fail_nth.insert("chpasswd".into(), 1);
    let rep = run(&fx, &r, Mode::Apply, &t);
    assert_eq!(res(&rep, "u").execution, Execution::Failed);
    assert!(res(&rep, "u")
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("fence step 2"));
}

#[test]
fn equal_values_run_no_fence_and_rl4_never_unlocks() {
    let fx = fx();
    fx.put("pw.age", sha(1).as_bytes());
    let r = user_recipe(
        &fx,
        "app",
        &format!(
            "      password_locked: false\n      password_aging: {}\n",
            AGING
        ),
    );
    let mut t = app_target().with_shadow("app", &sha(1));
    t.accounts
        .shadow_tail
        .insert("app".into(), "20000:0:99999:7:::".into());
    let rep = run(&fx, &r, Mode::Apply, &t);
    assert_eq!(res(&rep, "u").change, Change::None, "{}", text(&rep));
    assert!(calls(&t).is_empty(), "{:?}", calls(&t));
    // RL-4: locked target, same hash, desired false → no change, a note, and
    // audit drift on password_locked.
    let mut t = app_target().with_shadow("app", &format!("!{}", sha(1)));
    t.accounts
        .shadow_tail
        .insert("app".into(), "20000:0:99999:7:::".into());
    let rep = run(&fx, &r, Mode::Plan, &t);
    let u = res(&rep, "u");
    assert_eq!(u.change, Change::None, "{}", text(&rep));
    assert!(u.notes.iter().any(|n| n.contains("Sinter never unlocks")));
    let a = crate::audit::run_audit(engine(&fx, &r, Mode::Plan, &t).unwrap()).unwrap();
    assert_eq!(a.resources[0].status, AuditResourceStatus::Drift);
    assert!(a.resources[0]
        .details
        .iter()
        .any(|d| d.dimension == "password_locked"));
    // A locked target with another hash and desired false is refused.
    let t = app_target().with_shadow("app", &format!("!{}", sha(2)));
    for mode in [Mode::Plan, Mode::Apply] {
        refused(&fx, &r, mode, &t, "locked with a different password hash");
    }
    assert!(calls(&t).is_empty());
}

#[test]
fn rh1_fence_refusals_have_no_override_and_change_nothing() {
    let fx = fx();
    fx.put("pw.age", sha(1).as_bytes());
    let extra = format!(
        "      password_locked: false\n      password_aging: {}\n",
        AGING
    );
    // (c) uid 0 by name, and a second uid 0 name.
    let t = app_target()
        .with_shadow("root", &sha(2))
        .with_user("toor", 0, 0, "/root", "/bin/sh")
        .with_shadow("toor", &sha(2));
    for name in ["root", "toor"] {
        let r = user_recipe(&fx, name, &extra);
        for mode in [Mode::Plan, Mode::Apply] {
            refused(&fx, &r, mode, &t, "expiry fence cannot be applied");
        }
    }
    assert!(calls(&t).is_empty(), "{:?}", calls(&t));
    // (a)/(b) the connection account (the scripted login uid, by uid).
    let login = rocky10_measured().uid;
    let t = app_target()
        .with_user("ops", login, login, "/home/ops", "/bin/bash")
        .with_user("ops2", login, login, "/home/ops2", "/bin/bash")
        .with_shadow("ops", &sha(2))
        .with_shadow("ops2", &sha(2));
    for name in ["ops", "ops2"] {
        let r = user_recipe(&fx, name, &extra);
        for mode in [Mode::Plan, Mode::Apply] {
            refused(&fx, &r, mode, &t, "connection account");
        }
    }
    assert!(calls(&t).is_empty());
    // A desired uid 0 is refused at load (never declared).
    let r = user_recipe(&fx, "x0", &format!("      uid: 0\n{}", extra));
    assert!(load_model(&r).is_err());
}

#[test]
fn unmeasured_os_and_missing_tools_refuse_without_applying_the_hash() {
    let fx = fx();
    fx.put("pw.age", sha(1).as_bytes());
    let r = user_recipe(
        &fx,
        "app",
        &format!(
            "      password_locked: true\n      password_aging: {}\n",
            AGING
        ),
    );
    let mut t = FakeTarget::ubuntu2404()
        .with_fake_fs()
        .with_group("app", 990)
        .with_user("app", 990, 990, "/home/app", "/usr/sbin/nologin")
        .with_executable("/usr/bin/chage")
        .with_executable("/usr/sbin/usermod")
        .with_shadow("app", &sha(2));
    t.arch = "aarch64".into();
    refused(&fx, &r, Mode::Plan, &t, "not measured");
    refused(&fx, &r, Mode::Apply, &t, "not measured");
    // The measured list in the refusal is derived from FENCE_MEASURED_OS;
    // collect_tests pins the text of the current list.
    refused(
        &fx,
        &r,
        Mode::Plan,
        &t,
        &format!("password_locked/password_aging are supported only where the chage and usermod -L forms were measured ({}); this platform is not measured: ubuntu 24.04 on aarch64 has not been measured for this feature", crate::collect::measured_env_text(crate::accounts::FENCE_MEASURED_OS)),
    );
    assert!(calls(&t).is_empty());
    // MIG-R1 F-36: Rocky 10 on an unmeasured architecture.
    let mut t = FakeTarget::rocky10()
        .with_fake_fs()
        .with_group("app", 990)
        .with_user("app", 990, 990, "/home/app", "/usr/sbin/nologin")
        .with_executable("/usr/bin/chage")
        .with_executable("/usr/sbin/usermod")
        .with_shadow("app", &sha(2));
    t.arch = "ppc64le".into();
    refused(
        &fx,
        &r,
        Mode::Plan,
        &t,
        "rocky 10 on ppc64le has not been measured",
    );
    refused(&fx, &r, Mode::Apply, &t, "not measured");
    assert!(calls(&t).is_empty());
    let t = rocky10_measured()
        .with_fake_fs()
        .with_group("app", 990)
        .with_user("app", 990, 990, "/home/app", "/usr/sbin/nologin")
        .with_executable("/usr/sbin/usermod")
        .with_shadow("app", &sha(2));
    refused(&fx, &r, Mode::Apply, &t, "/usr/bin/chage is not present");
    assert!(calls(&t).is_empty());
    let t = rocky10_measured()
        .with_fake_fs()
        .with_group("app", 990)
        .with_user("app", 990, 990, "/home/app", "/usr/sbin/nologin")
        .with_executable("/usr/bin/chage")
        .with_shadow("app", &sha(2));
    refused(&fx, &r, Mode::Apply, &t, "/usr/sbin/usermod is not present");
    assert!(calls(&t).is_empty());
}

#[test]
fn password_fence_fields_are_validated_at_load() {
    let fx = fx();
    fx.put("pw.age", sha(1).as_bytes());
    let bad = [
        "      password_locked: \"yes\"\n".to_string(),
        "      password_locked: \"{{ vars.x }}\"\n".to_string(),
        "      password_aging: { last_change: 1 }\n".to_string(),
        format!(
            "      password_aging: {}\n",
            AGING.replace("min_days: 0", "min_days: x")
        ),
        format!(
            "      password_aging: {}\n",
            AGING.replace("min_days: 0", "min_days: -2")
        ),
        format!(
            "      password_aging: {}\n",
            AGING.replace("min_days: 0", "min_days: 4294967296")
        ),
        format!(
            "      password_aging: {}\n",
            AGING.replace(" }", ", extra: 1 }")
        ),
    ];
    for b in &bad {
        let r = user_recipe(&fx, "app", b);
        assert!(load_model(&r).is_err(), "accepted {}", b);
    }
    // Without password_hash (v1.22.0 P2A-04): the lock and a subset of the
    // aging load (applied without the fence, tests/user_comment_lock.rs);
    // the six-field form, last_change, an empty map and state: absent do not.
    let hashless = |extra: &str| {
        fx.recipe(&format!(
            "resources:\n  - id: u\n    type: user\n    with:\n      name: app\n{}",
            extra
        ))
    };
    assert!(load_model(&hashless("      password_locked: true\n")).is_ok());
    assert!(load_model(&hashless("      password_aging: { max_days: 90 }\n")).is_ok());
    for b in [
        format!("      password_aging: {}\n", AGING),
        "      password_aging: { last_change: 1 }\n".to_string(),
        "      password_aging: {}\n".to_string(),
        "      password_locked: \"yes\"\n".to_string(),
        "      state: absent\n      password_locked: true\n".to_string(),
    ] {
        assert!(load_model(&hashless(&b)).is_err(), "accepted {}", b);
    }
    // A `!` secret is refused (the lock travels as password_locked).
    fx.put("pw.age", format!("!{}", sha(1)).as_bytes());
    let r = user_recipe(&fx, "app", "      password_locked: true\n");
    let t = app_target().with_shadow("app", &sha(2));
    refused(&fx, &r, Mode::Plan, &t, "not an accepted password hash");
    assert!(calls(&t).is_empty());
}

/// MIG-R1 F-04/F-08: a same-host recipe without the machine-id binding is
/// refused at load; the rebuilt-host recovery path is bound to the pinned
/// target key, never compares machine-id and warns in plan.
#[test]
fn source_host_same_host_and_rebuilt_host_paths_are_separate() {
    let fx = fx();
    let r = host_recipe(&fx, "null");
    assert!(load_model(&r).is_err(), "same host without machine_id");
    let src = crate::collect_format::ssh_fingerprint_from_hex(SRC_FP_HEX).unwrap();
    let rebuilt_hex = "cd".repeat(32);
    let rebuilt = crate::collect_format::ssh_fingerprint_from_hex(&rebuilt_hex).unwrap();
    fx.put("k.age", b"synthetic host key\n");
    let rr = fx.recipe(&format!(
        "resources:\n  - id: hk\n    type: file\n    sensitive: true\n    with:\n      path: /etc/ssh/ssh_host_ed25519_key\n      content: {{ secret: secrets/k.age }}\n      owner: root\n      group: root\n      mode: \"0600\"\n      source_host: {{ ssh_host_key_sha256: \"{}\", machine_id: null, recovery: {{ target_ssh_host_key_sha256: \"{}\" }} }}\n      on_conflict: refuse\n",
        src, rebuilt
    ));
    // The pinned rebuilt key (another machine id): accepted with a warning.
    let other = "ffeeddccbbaa99887766554433221100\n";
    let rep = run(
        &fx,
        &rr,
        Mode::Plan,
        &host_target(Some(&rebuilt_hex), Some(other)),
    );
    let x = res(&rep, "hk");
    assert_ne!(x.execution, Execution::Failed, "{}", text(&rep));
    // MIG-R1-FINAL R3-01 / W-01: a typed warning naming the key the target
    // presents (the pinned rebuilt key), not a free-form note.
    assert!(
        x.warnings.iter().any(|w| matches!(
            w,
            crate::result::PublicWarning::RebuiltHostRecovery {
                pinned, current, state: crate::result::RecoveryKeyState::PinnedRebuiltKey
            } if pinned.as_str() == rebuilt && current.as_str() == rebuilt
        )),
        "{:?}",
        x.warnings
    );
    assert!(!x.notes.iter().any(|n| n.contains("rebuilt-host")));
    // Shown in the rendered plan without --verbose and not redacted for the
    // sensitive host key file; the file's content stays out of the output.
    for format in [
        crate::output::OutputFormat::Text,
        crate::output::OutputFormat::Json,
    ] {
        let out = render(&rep, format, false);
        assert!(
            out.contains("WARNING: rebuilt-host recovery:")
                && out.contains("machine_id: not compared")
                && out.contains(&format!(
                    "current SSH host key {} is the key pinned",
                    rebuilt
                )),
            "{:?}: {}",
            format,
            out
        );
        assert!(!out.contains("synthetic host key"), "{:?}: {}", format, out);
    }
    let json = render(&rep, crate::output::OutputFormat::Json, false);
    assert!(
        json.contains("\"kind\": \"rebuilt_host_recovery\"")
            || json.contains("\"kind\":\"rebuilt_host_recovery\""),
        "{}",
        json
    );
    assert!(json.contains("pinned_rebuilt_key"), "{}", json);
    // The source key already in place (re-run after restore): accepted, and
    // the warning says so, showing the current (source) key as current and
    // the pinned key separately (W-01).
    let rep = run(
        &fx,
        &rr,
        Mode::Plan,
        &host_target(Some(SRC_FP_HEX), Some(other)),
    );
    let x = res(&rep, "hk");
    assert_ne!(x.execution, Execution::Failed, "{}", text(&rep));
    assert!(
        x.warnings.iter().any(|w| matches!(
            w,
            crate::result::PublicWarning::RebuiltHostRecovery {
                pinned, current, state: crate::result::RecoveryKeyState::SourceKeyInPlace
            } if pinned.as_str() == rebuilt && current.as_str() == src
        )),
        "{:?}",
        x.warnings
    );
    let out = render(&rep, crate::output::OutputFormat::Text, false);
    assert!(
        out.contains(&format!(
            "current SSH host key {} is the recorded source key",
            src
        )) && out.contains(&format!("pinned in the recipe is {}", rebuilt)),
        "{}",
        out
    );
    // Any third host: refused in plan and apply, nothing written.
    for mode in [Mode::Plan, Mode::Apply] {
        if let Some(rep) = refused(
            &fx,
            &rr,
            mode,
            &host_target(Some(&"ab".repeat(32)), Some(other)),
            "bound to another host",
        ) {
            assert!(rep
                .fake_fs
                .as_ref()
                .unwrap()
                .file_bytes("/etc/ssh/ssh_host_ed25519_key")
                .is_none());
        }
    }
    // Local target: refused.
    refused(
        &fx,
        &rr,
        Mode::Plan,
        &host_target(None, Some(other)),
        "only over SSH",
    );
    // Malformed recovery forms are refused at load.
    for bad in [
        format!("{{ ssh_host_key_sha256: \"{}\", machine_id: secrets/m.age, recovery: {{ target_ssh_host_key_sha256: \"{}\" }} }}", src, rebuilt),
        format!("{{ ssh_host_key_sha256: \"{}\", machine_id: null, recovery: {{ target_ssh_host_key_sha256: \"{}\" }} }}", src, src),
        format!("{{ ssh_host_key_sha256: \"{}\", machine_id: null, recovery: {{}} }}", src),
        format!("{{ ssh_host_key_sha256: \"{}\", machine_id: null, recovery: yes }}", src),
    ] {
        let r = fx.recipe(&format!(
            "resources:\n  - id: hk\n    type: file\n    with:\n      path: /etc/ssh/ssh_host_ed25519_key\n      content: {{ secret: secrets/k.age }}\n      source_host: {}\n",
            bad
        ));
        assert!(load_model(&r).is_err(), "{}", bad);
    }
}

// ---------------------------------------------------------------------------
// v1.19.0 OD-4 (c): name-service answer under another name
// ---------------------------------------------------------------------------

fn getent_seen(a: &crate::audit::AuditReport) -> Vec<String> {
    a.commands
        .iter()
        .map(|c| format!("{:?}", c))
        .filter(|c| c.contains("getent"))
        .collect()
}

fn getent_rec(line: &str) -> crate::executor::Output {
    crate::executor::Output {
        completion: crate::executor::Completion::Exited(0),
        stdout: format!("{}\n", line).into_bytes(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

/// A file owner `App` that the name service answers with the record `app`:
/// plan, apply and audit use the id of that record unchanged, plan and apply
/// carry the typed warning (no name in it) and a note with both names; a
/// sensitive resource withholds the names; the exit-relevant fields (change,
/// execution) are those of the same recipe with the exact name.
#[test]
fn account_name_mismatch_is_warned_in_plan_apply_and_audit_with_the_id_unchanged() {
    use crate::result::PublicWarning;
    let fx = fx();
    let base = || {
        FakeTarget::rocky10()
            .with_fake_fs()
            .with_fs_dir("/srv")
            .with_group("app", 990)
            .with_user("app", 990, 990, "/h", "/bin/sh")
    };
    let mismatched =
        || base().with_observations("getent", vec![getent_rec("app:x:990:990::/h:/bin/sh")]);
    let body = |owner: &str, sensitive: &str| {
        format!(
            "resources:\n  - id: f\n    type: file\n{}    with:\n      path: /srv/app.conf\n      content: \"x\\n\"\n      owner: {}\n      group: \"990\"\n      mode: \"0644\"\n",
            sensitive, owner
        )
    };
    let warn = PublicWarning::AccountNameMismatch {
        kind: "user",
        case_only: true,
    };
    // Reference: the exact lower-case name.
    let exact = fx.recipe(&body("app", ""));
    let ref_plan = run(&fx, &exact, Mode::Plan, &base());
    assert!(
        res(&ref_plan, "f").warnings.is_empty(),
        "{}",
        text(&ref_plan)
    );
    // Plan.
    let r = fx.recipe(&body("App", ""));
    let plan = run(&fx, &r, Mode::Plan, &mismatched());
    let f = res(&plan, "f");
    assert_eq!(f.warnings, vec![warn.clone()], "{}", text(&plan));
    assert_eq!(f.change, res(&ref_plan, "f").change);
    assert!(
        f.notes.iter().any(|n| n.contains("\"App\"")
            && n.contains("\"app\"")
            && n.contains("letter case only")),
        "{}",
        text(&plan)
    );
    let out = render(&plan, crate::output::OutputFormat::Text, false);
    assert!(out.contains("WARNING: account name mismatch"), "{out}");
    let j = render(&plan, crate::output::OutputFormat::Json, false);
    assert!(j.contains("account_name_mismatch"), "{j}");
    assert!(
        j.contains("\"case_only\": true") || j.contains("\"case_only\":true"),
        "{j}"
    );
    // Apply: the file is owned by the id of the record (990).
    let t = mismatched();
    let ap = run(&fx, &r, Mode::Apply, &t);
    let f = res(&ap, "f");
    assert_eq!(f.execution, Execution::Succeeded, "{}", text(&ap));
    assert_eq!(f.warnings, vec![warn.clone()], "{}", text(&ap));
    assert!(ap
        .fake_fs
        .as_ref()
        .unwrap()
        .file_bytes("/srv/app.conf")
        .is_some());
    // Audit: the same wording in the reason; the id compared is 990.
    let mut present = mismatched();
    present.fs.get_or_insert_with(Default::default).put_file(
        "/srv/app.conf",
        b"x\n",
        0o644,
        990,
        990,
    );
    let a = crate::audit::run_audit(engine(&fx, &r, Mode::Plan, &present).unwrap()).unwrap();
    assert_eq!(
        a.resources[0].status,
        AuditResourceStatus::Compliant,
        "id 990 matches the file owner: {:?}",
        a.resources[0].reason
    );
    let reason = a.resources[0].reason.clone().unwrap_or_default();
    assert!(
        reason.contains("account name mismatch"),
        "{reason} {:?} {:?}",
        a.resources[0].status,
        getent_seen(&a)
    );
    // Sensitive: warning kept, names withheld everywhere.
    let rs = fx.recipe(&body("App", "    sensitive: true\n"));
    let plan = run(&fx, &rs, Mode::Plan, &mismatched());
    let f = res(&plan, "f");
    assert_eq!(f.warnings, vec![warn], "{}", text(&plan));
    let all = format!(
        "{}{}{}",
        text(&plan),
        render(&plan, crate::output::OutputFormat::Text, true),
        render(&plan, crate::output::OutputFormat::Json, true)
    );
    assert!(!all.contains("\"App\""), "{all}");
    assert!(all.contains("names withheld"), "{all}");
}

// ---------------------------------------------------------------------------
// v1.19.0 C (M-03 R2): groups_absent removals before a failed expiry fence
// ---------------------------------------------------------------------------

fn ga_fence_target() -> FakeTarget {
    app_target()
        .with_shadow("app", &sha(2))
        .with_executable("/usr/bin/gpasswd")
        .with_group("legacy", 30)
        .with_membership("legacy", "app")
}

/// A failed fence after a removal: the removal counts as a change only where
/// it is re-observed, the fence-step reason does not claim the account was
/// changed for a removal alone, nothing is retried or re-added.
#[test]
fn a_failed_fence_after_a_removal_claims_only_the_observed_change() {
    use crate::result::{ObservedMembership, RemovalCommand, Verification};
    let fx = fx();
    fx.put("pw.age", sha(1).as_bytes());
    let r = user_recipe(
        &fx,
        "app",
        &format!(
            "      groups_absent: [legacy]\n      password_locked: true\n      password_aging: {}\n",
            AGING
        ),
    );
    let not_base = "the account itself was created or changed";
    // Step 1 fails after a removal that is observed: changed.
    let mut t = ga_fence_target();
    t.accounts.fail_nth.insert("chage".into(), 1);
    let rep = run(&fx, &r, Mode::Apply, &t);
    let u = res(&rep, "u");
    assert_eq!(calls(&t), ["gpasswd -d app legacy", "chage -E 1 -- app"]);
    assert_eq!(u.execution, Execution::Failed, "{}", text(&rep));
    assert_eq!(u.change, Change::Changed);
    let why = u.reason.clone().unwrap_or_default();
    assert!(
        why.contains("fence step 1") && !why.contains(not_base),
        "{}",
        why
    );
    assert_eq!(u.membership_removals.len(), 1);
    assert_eq!(u.membership_removals[0].command, RemovalCommand::Succeeded);
    assert_eq!(
        u.membership_removals[0].observed,
        ObservedMembership::NotMember
    );
    // Step 1 fails after a gpasswd that exited 0 without effect: possible,
    // the membership is observed still there.
    let mut t = ga_fence_target();
    t.accounts.fail_nth.insert("chage".into(), 1);
    t.accounts.forced.insert(
        "gpasswd".into(),
        crate::executor::Output {
            completion: crate::executor::Completion::Exited(0),
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        },
    );
    let rep = run(&fx, &r, Mode::Apply, &t);
    let u = res(&rep, "u");
    assert_eq!(u.execution, Execution::Failed, "{}", text(&rep));
    assert_eq!(u.change, Change::Possible, "{}", text(&rep));
    assert!(!u.reason.clone().unwrap_or_default().contains(not_base));
    assert_eq!(
        u.membership_removals[0].observed,
        ObservedMembership::Member
    );
    // Step 1 fails and the re-observation fails: unknown, possible.
    let mut t = ga_fence_target();
    t.accounts.fail_nth.insert("chage".into(), 1);
    t.accounts.lookups_fail_after = Some("chage".into());
    let rep = run(&fx, &r, Mode::Apply, &t);
    let u = res(&rep, "u");
    assert_eq!(u.change, Change::Possible, "{}", text(&rep));
    assert_ne!(u.verification, Verification::Verified);
    assert_eq!(
        u.membership_removals[0].observed,
        ObservedMembership::Unknown
    );
    // A later fence step (the fence was raised): changed, and the removal
    // is still reported as observed; no retry, no re-add.
    let mut t = ga_fence_target();
    t.accounts.fail_nth.insert("chpasswd".into(), 1);
    let rep = run(&fx, &r, Mode::Apply, &t);
    let u = res(&rep, "u");
    assert_eq!(u.change, Change::Changed);
    assert!(u
        .reason
        .clone()
        .unwrap_or_default()
        .contains("fence step 2"));
    assert_eq!(
        calls(&t),
        ["gpasswd -d app legacy", "chage -E 1 -- app", "chpasswd -e"]
    );
    assert_eq!(
        u.membership_removals[0].observed,
        ObservedMembership::NotMember
    );
}
