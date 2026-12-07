//! v1.18.0 MIG-E5 (design §13): RPM measured form, snapshot, procedure and
//! the combined run, against the scripted target. Synthetic data only.

use super::*;
use crate::collect::{CollectConfig, SecretsMode};
use crate::collect_format::Purpose;
use crate::engine::{Engine, Mode, RunOptions, TargetSpec};
use crate::executor::{FakeTarget, Output};
use crate::secrets_cli::{AllowList, Prompter};
use std::collections::VecDeque;
use zeroize::Zeroizing;

/// A canary inside the encrypted selection: must never reach the snapshot,
/// the procedure, the recipe or stdout-bound values.
const CANARY: &str = "SINTERCANARY-e5-4c2a";
const SECRET_DIR: &str = "/srv/e5-secret-dir";

fn out(code: i32, stdout: &str) -> Output {
    Output {
        completion: Completion::Exited(code),
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

fn opts(t: FakeTarget) -> RunOptions {
    RunOptions {
        mode: Mode::Plan,
        sudo: false,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(t),
    }
}

fn cfg(profiles: &[Profile]) -> DiscoverConfig {
    DiscoverConfig {
        profiles: profiles.iter().copied().collect(),
        include_paths: vec![],
        host_label: "web01".into(),
        collected_at: "2026-12-06T00:00:00Z".into(),
    }
}

fn rocky() -> FakeTarget {
    let mut t = FakeTarget::rocky10().as_root().with_fake_fs();
    t.packages.insert("httpd".into());
    // The fake's full-output override of `dnf ... repoquery`.
    t.dnf_probe_output = Some(out(0, "httpd\nvim-enhanced\nhttpd\nbad name\n"));
    t
}

struct Measured;
impl Measured {
    fn on() -> Self {
        TEST_RPM_MEASURED.with(|c| c.set(true));
        Measured
    }
}
impl Drop for Measured {
    fn drop(&mut self) {
        TEST_RPM_MEASURED.with(|c| c.set(false));
    }
}

#[test]
fn rpm_form_is_unsupported_unless_measured() {
    // The measured list is empty until a measurement is recorded.
    assert!(RPM_FORM_MEASURED.is_empty());
    let mut e = Engine::new(empty_model(), opts(rocky())).unwrap();
    let d = e.discover(&cfg(&[Profile::Packages])).unwrap();
    assert!(d.resources.is_empty());
    assert!(d
        .unsupported
        .iter()
        .any(|u| u.key == "packages" && u.reason.contains("not measured")));
    assert!(!e
        .fs
        .log()
        .iter()
        .any(|c| c.program.ends_with("dnf") || c.program.ends_with("rpm")));
}

#[test]
fn rpm_form_when_measured_runs_the_cache_only_query() {
    let _m = Measured::on();
    let mut e = Engine::new(empty_model(), opts(rocky())).unwrap();
    let d = e.discover(&cfg(&[Profile::Packages])).unwrap();
    let names: Vec<_> = d.resources.iter().map(|r| r.id.clone()).collect();
    assert_eq!(
        names,
        ["pkg-httpd", "pkg-vim-enhanced"],
        "{:?} {:?}",
        d.unsupported,
        e.fs.log()
    );
    assert!(d.unsupported.iter().any(|u| u.kind == "package"));
    let log = e.fs.log();
    let dnf: Vec<_> = log.iter().filter(|c| c.program.ends_with("dnf")).collect();
    assert_eq!(dnf.len(), 1);
    assert_eq!(
        dnf[0].args,
        [
            "-C",
            "-q",
            "repoquery",
            "--userinstalled",
            "--qf",
            "%{name}\\n"
        ]
    );
    // Never the full list.
    assert!(!log.iter().any(|c| c.program.ends_with("rpm")));
    assert_eq!(
        d.collectors[d.collectors.len() - 1].id,
        "packages.dnf-userinstalled"
    );
}

#[test]
fn rpm_form_failure_is_unsupported() {
    let _m = Measured::on();
    let mut t = rocky();
    t.dnf_probe_output = Some(out(1, ""));
    let mut e = Engine::new(empty_model(), opts(t)).unwrap();
    let d = e.discover(&cfg(&[Profile::Packages])).unwrap();
    assert!(d.resources.is_empty());
    assert!(d
        .unsupported
        .iter()
        .any(|u| u.key == "packages" && u.reason.contains("did not answer")));
}

struct Yes(VecDeque<String>);
impl Prompter for Yes {
    fn interactive(&self) -> bool {
        true
    }
    fn read_secret(&mut self, _p: &str) -> std::io::Result<Zeroizing<String>> {
        Err(std::io::Error::other("no secrets are asked"))
    }
    fn read_line(&mut self, _p: &str) -> std::io::Result<String> {
        self.0
            .pop_front()
            .ok_or_else(|| std::io::Error::other("no more answers"))
    }
}

fn secret_host() -> FakeTarget {
    let mut t = FakeTarget::rocky10()
        .as_root()
        .with_fake_fs()
        .with_fs_dir("/srv")
        .with_fs_dir(SECRET_DIR);
    t.manager.net.host_key_sha256 =
        Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into());
    // MIG-R1 F-03: the measured environment.
    t.arch = "aarch64".to_string();
    let fs = t.fs.as_mut().unwrap();
    fs.put_file(
        &format!("{}/token.conf", SECRET_DIR),
        format!("token = {}\n", CANARY).as_bytes(),
        0o600,
        0,
        0,
    );
    t
}

fn secrets_cfg(out: &Path, r: &[String]) -> CollectConfig {
    CollectConfig {
        mode: SecretsMode::Encrypt,
        roots: vec![SECRET_DIR.into()],
        excludes: vec![],
        users: vec![],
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

/// Owner #6 D-7: an allow-list listing `r` (the temporary directory must
/// outlive the validation).
fn allow_for(r: &[String]) -> (tempfile::TempDir, AllowList) {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("discover-recipients");
    std::fs::write(&p, format!("# synthetic\n{}\n", r.join("\n"))).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    let uid = unsafe { libc::geteuid() };
    let a = AllowList::at(&p, d.path(), uid);
    (d, a)
}

fn private_dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    d
}

#[test]
fn one_run_writes_recipe_artifact_snapshot_and_procedure() {
    let g = crate::secrets::generate_identity();
    let r = vec![g.recipient.to_text()];
    let dir = private_dir();
    let recipe = dir.path().join("web01.yaml");
    let art = dir.path().join("web01.age");
    let snap = dir.path().join("web01.snapshot.json");
    let proc_ = dir.path().join("web01.procedure.txt");
    let c = secrets_cfg(&art, &r);
    let v = crate::collect::validate(&c, &allow_for(&r).1).unwrap();
    let mut answers = Yes(VecDeque::from(vec![
        "yes".to_string(),
        r[0][r[0].len() - 8..].to_string(),
    ]));
    let all = run_all(
        opts(secret_host()),
        &cfg(&[Profile::Accounts]),
        Some(&recipe),
        Some(SecretsRequest {
            cfg: c,
            validated: v,
            prompter: &mut answers,
        }),
        Some(&snap),
        Some(&proc_),
    )
    .unwrap();
    let a = all.secrets.as_ref().unwrap().artifact.clone().unwrap();
    assert_eq!(all.secrets.as_ref().unwrap().exit, 0);
    assert!(all.published.is_some());
    use std::os::unix::fs::MetadataExt;
    for p in [&recipe, &art, &snap, &proc_] {
        let m = std::fs::metadata(p).unwrap();
        assert_eq!(m.mode() & 0o777, 0o600, "{}", p.display());
    }
    // Snapshot: one JSON document linking the artifact by id, name, digest.
    let doc: J = serde_json::from_slice(&std::fs::read(&snap).unwrap()).unwrap();
    assert_eq!(doc["schema"], SNAPSHOT_SCHEMA);
    assert_eq!(doc["applied"], false);
    assert_eq!(
        doc["artifacts"][0]["artifact_id"],
        J::String(a.artifact_id.clone())
    );
    assert_eq!(doc["artifacts"][0]["file_name"], "web01.age");
    assert_eq!(
        doc["artifacts"][0]["ciphertext_sha256"],
        J::String(a.ciphertext_sha256.clone())
    );
    assert_eq!(doc["facts"]["os_id"], "rocky");
    // Procedure: fixed template with the pin and the host key warning.
    let text = std::fs::read_to_string(&proc_).unwrap();
    assert!(text.contains(&format!("--expect-sha256 {}", a.ciphertext_sha256)));
    assert!(text.contains("indistinguishable"));
    assert!(text.contains("## 日本語"));
    assert!(text.contains("not a snapshot"));
    // No entry path, content or digest of plaintext anywhere outside the
    // encryption.
    for p in [
        &recipe,
        &snap,
        &proc_,
        &recipe.with_extension("provenance.json"),
    ] {
        let Ok(b) = std::fs::read(p) else { continue };
        let s = String::from_utf8_lossy(&b);
        assert!(!s.contains(CANARY), "{}", p.display());
        assert!(!s.contains(SECRET_DIR), "{}", p.display());
        assert!(!s.contains("token.conf"), "{}", p.display());
    }
    let raw = std::fs::read(&art).unwrap();
    assert!(!String::from_utf8_lossy(&raw).contains(CANARY));
}

#[test]
fn a_refused_collection_publishes_nothing() {
    let g = crate::secrets::generate_identity();
    let r = vec![g.recipient.to_text()];
    let dir = private_dir();
    let recipe = dir.path().join("web01.yaml");
    let art = dir.path().join("web01.age");
    let snap = dir.path().join("web01.snapshot.json");
    let proc_ = dir.path().join("web01.procedure.txt");
    let c = secrets_cfg(&art, &r);
    let v = crate::collect::validate(&c, &allow_for(&r).1).unwrap();
    // The operator answers "no".
    let mut answers = Yes(VecDeque::from(vec!["no".to_string()]));
    let e = run_all(
        opts(secret_host()),
        &cfg(&[Profile::Accounts]),
        Some(&recipe),
        Some(SecretsRequest {
            cfg: c,
            validated: v,
            prompter: &mut answers,
        }),
        Some(&snap),
        Some(&proc_),
    )
    .unwrap_err();
    assert_eq!(e.kind, crate::error::ErrorKind::Schema);
    let left: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn snapshot_and_procedure_without_secrets_and_existing_outputs_refused() {
    let dir = private_dir();
    let snap = dir.path().join("s.json");
    let proc_ = dir.path().join("p.txt");
    let all = run_all(
        opts(rocky()),
        &cfg(&[Profile::Packages]),
        None,
        None,
        Some(&snap),
        Some(&proc_),
    )
    .unwrap();
    assert!(all.published.is_none());
    let doc: J = serde_json::from_slice(&std::fs::read(&snap).unwrap()).unwrap();
    assert_eq!(doc["artifacts"], json!([]));
    assert!(std::fs::read_to_string(&proc_)
        .unwrap()
        .contains("<ciphertext sha256>"));
    // Never overwritten.
    let e = run_all(
        opts(rocky()),
        &cfg(&[Profile::Packages]),
        None,
        None,
        Some(&snap),
        None,
    )
    .unwrap_err();
    assert_eq!(e.kind, crate::error::ErrorKind::Schema);
    // A group-writable directory is refused.
    use std::os::unix::fs::PermissionsExt;
    let open_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(open_dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(check_new_output(&open_dir.path().join("s.json"), "--snapshot").is_err());
    assert!(check_new_output(&dir.path().join(".hidden"), "--snapshot").is_err());
}

#[test]
fn default_discover_is_unchanged_by_the_combined_run() {
    // Without secrets, snapshot or procedure, run_all over the recipe
    // equals run: same recipe bytes.
    let dir = private_dir();
    let a = dir.path().join("a.yaml");
    let b = dir.path().join("b.yaml");
    run(opts(rocky()), &cfg(&[Profile::Packages]), &a).unwrap();
    run_all(
        opts(rocky()),
        &cfg(&[Profile::Packages]),
        Some(&b),
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(std::fs::read(&a).unwrap(), std::fs::read(&b).unwrap());
}
