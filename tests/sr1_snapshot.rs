//! v1.18.0 SR1: the snapshot an approval path hands from its re-plan to its
//! apply (design `vars-facts-when-register-template.md` §11.8,
//! `low3-approval-binding.md` §3.2 S2-4, S2-5, S2-6, S2-10, S2-11).
//!
//! These drive the very constructors the CLI (`apply --approval`) and the
//! operate runner use: `Engine::new_approval_replan` and
//! `Engine::new_approved_apply`. The scripted targets of the re-plan and of
//! the apply are independent, so a target "changing" between the two runs is
//! a different target for the apply.
#![cfg(unix)]

mod common;

use common::mutation_command_count;
use sinter::engine::{Engine, Mode, RunOptions, RunReport, TargetSpec};
use sinter::executor::{Completion, FakeTarget, Output};
use sinter::facts::FactQuery;
use sinter::model::{load_model, Model};
use sinter::progress::NoopSink;
use sinter::result::{DiffBody, Execution};
use std::path::Path;
use std::sync::Arc;

const BODY_CANARY: &str = "SR1_BODY_CANARY_5c2e";

fn opts(mode: Mode, t: FakeTarget) -> RunOptions {
    RunOptions {
        mode,
        sudo: true,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(t),
    }
}

fn target() -> FakeTarget {
    FakeTarget::ubuntu2404()
        .with_fake_fs()
        .with_fs_dir("/etc/app")
}

fn out(code: i32, stdout: &str) -> Output {
    Output {
        completion: Completion::Exited(code),
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

/// A synthetic controller key for these tests (never a real key).
const TEST_KEY: &[u8] = b"sr1-test-key-not-a-secret-000000";

/// What an approval path hands from its re-plan to its apply: the snapshot
/// (SR1) and the approved plan (v1.18.0 AB1, here the re-plan's own keyed
/// plan, as a local request and record bind it).
struct Approved {
    snap: sinter::approval_snapshot::ApprovalSnapshot,
    plan: sinter::approved_plan::ApprovedPlan,
}

impl std::ops::Deref for Approved {
    type Target = sinter::approval_snapshot::ApprovalSnapshot;
    fn deref(&self) -> &Self::Target {
        &self.snap
    }
}

fn plan_of(rep: &RunReport) -> sinter::approved_plan::ApprovedPlan {
    let inputs: std::collections::BTreeMap<String, String> = rep
        .resource_inputs
        .iter()
        .map(|(id, i)| (id.clone(), i.keyed_digest(TEST_KEY)))
        .collect();
    let rec = serde_json::json!({
        "plan_schema": sinter::approved_plan::PLAN_SCHEMA,
        "plan": sinter::approved_plan::plan_entries(rep, &inputs, sinter::approved_plan::BindingKind::Keyed),
        "handlers_pending": rep.handlers_pending,
    });
    sinter::approved_plan::ApprovedPlan::from_local_record(
        &rec,
        zeroize::Zeroizing::new(TEST_KEY.to_vec()),
    )
    .unwrap_or_else(|e| panic!("{}", e.message))
}

fn replan(model: &Model, t: FakeTarget) -> (RunReport, Approved) {
    let mut rep = Engine::new_approval_replan(model.clone(), opts(Mode::Plan, t))
        .unwrap_or_else(|e| panic!("{}", e.message))
        .with_observation_batching(false)
        .with_approval_binding(sinter::approved_plan::Binding::Keyed(
            zeroize::Zeroizing::new(TEST_KEY.to_vec()),
        ))
        .run()
        .unwrap_or_else(|e| panic!("{}", e.message));
    let snap = rep.approval_snapshot.take().expect("a snapshot");
    let plan = plan_of(&rep);
    (rep, Approved { snap, plan })
}

fn apply(model: Model, t: FakeTarget, a: Approved) -> sinter::error::Result<RunReport> {
    Engine::new_approved_apply(
        model,
        opts(Mode::Apply, t),
        Arc::new(NoopSink),
        a.snap,
        a.plan,
    )?
    .run()
}

fn file_on(r: &RunReport, path: &str) -> Option<Vec<u8>> {
    r.fake_fs.as_ref().and_then(|f| f.file_bytes(path))
}

/// A recipe with a template (a sensitive one too) and a `file` `source`.
fn controller_recipe(dir: &Path) -> std::path::PathBuf {
    std::fs::write(dir.join("app.tmpl"), "port={{ template.port }}\n").unwrap();
    std::fs::write(
        dir.join("secret.tmpl"),
        format!("password={{{{ vars.pw }}}} {}\n", BODY_CANARY),
    )
    .unwrap();
    std::fs::write(dir.join("blob.bin"), [0xffu8, 0xfe, 0x00, 0x01, b'\n']).unwrap();
    let r = dir.join("r.yaml");
    std::fs::write(
        &r,
        "version: 1\nvars:\n  pw:\n    value: fake-sr1-not-a-secret\n    sensitive: true\nresources:\n  - id: t\n    type: template\n    with:\n      path: /etc/app/app.conf\n      source: app.tmpl\n      vars:\n        port: 8080\n  - id: s\n    type: template\n    with:\n      path: /etc/app/secret.conf\n      source: secret.tmpl\n  - id: b\n    type: file\n    with:\n      path: /etc/app/blob.bin\n      source: blob.bin\n",
    )
    .unwrap();
    r
}

/// S2-4 / S2-5: what the files on the controller become between the re-plan
/// and the apply (rewritten, made non-UTF-8, grown past the limit, swapped
/// for a symbolic link, removed) does not reach the apply: it writes the
/// bytes the re-plan read, and nothing reads the controller files again.
#[test]
fn the_apply_writes_the_controller_bytes_the_replan_read() {
    let d = tempfile::tempdir().unwrap();
    let r = controller_recipe(d.path());
    let model = load_model(&r).unwrap();
    let (rep, snap) = replan(&model, target());
    assert_eq!(rep.status, sinter::engine::AggregateStatus::Success);
    assert_eq!(snap.file_count(), 3);
    // Between the re-plan and the apply: every file changes.
    std::fs::write(d.path().join("app.tmpl"), "{% if x %}changed{% endif %}\n").unwrap();
    std::fs::remove_file(d.path().join("secret.tmpl")).unwrap();
    std::os::unix::fs::symlink("/etc/hosts", d.path().join("secret.tmpl")).unwrap();
    std::fs::write(d.path().join("blob.bin"), vec![b'z'; 17 * 1024 * 1024]).unwrap();
    let a = apply(model, target(), snap).unwrap_or_else(|e| panic!("{}", e.message));
    assert_eq!(
        a.status,
        sinter::engine::AggregateStatus::Success,
        "{:?}",
        a.resources
    );
    assert_eq!(file_on(&a, "/etc/app/app.conf").unwrap(), b"port=8080\n");
    assert_eq!(
        file_on(&a, "/etc/app/secret.conf").unwrap(),
        format!("password=fake-sr1-not-a-secret {}\n", BODY_CANARY).as_bytes()
    );
    assert_eq!(
        file_on(&a, "/etc/app/blob.bin").unwrap(),
        [0xffu8, 0xfe, 0x00, 0x01, b'\n']
    );
}

/// S2-4: one load reads each controller file once; a second load of the
/// same recipe is another snapshot, and an apply cannot be given one.
#[test]
fn the_apply_model_must_read_the_files_of_the_replan() {
    let d = tempfile::tempdir().unwrap();
    let r = controller_recipe(d.path());
    let model = load_model(&r).unwrap();
    let (_, snap) = replan(&model, target());
    let other = load_model(&r).unwrap();
    let t = target();
    let e = Engine::new_approved_apply(
        other,
        opts(Mode::Apply, t),
        Arc::new(NoopSink),
        snap.snap,
        snap.plan,
    )
    .err()
    .expect("another load is refused");
    assert!(
        e.message.starts_with("snapshot_mismatch: "),
        "{}",
        e.message
    );
    assert!(e.message.contains("nothing was changed"), "{}", e.message);
    assert!(!e.message.contains(BODY_CANARY));
}

/// S2-5 / S2-6: the apply reads no fact (only `hostname` and `boot.id`) and
/// evaluates with the re-plan's facts, the required ones included.
#[test]
fn the_apply_uses_the_replan_facts_and_collects_none() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path().join("r.yaml");
    std::fs::write(
        &r,
        "version: 1\nresources:\n  - id: f\n    type: file\n    when: facts.kernel.release != \"\"\n    with:\n      path: /etc/app/k\n      content: \"{{ facts.kernel.release }} {{ facts.os.version }} {{ facts.boot.id }}\\n\"\n",
    )
    .unwrap();
    let model = load_model(&r).unwrap();
    let before = target().with_fact_answers([(FactQuery::KernelOsRelease, out(0, "6.1.0-sr1\n"))]);
    let (rep, snap) = replan(&model, before);
    assert!(rep.commands.iter().any(|c| c
        .args
        .iter()
        .any(|a| a == "/proc/sys/kernel/random/boot_id")));
    // The apply's target answers other facts (another kernel, another OS
    // version) on the same host and boot.
    let mut after =
        target().with_fact_answers([(FactQuery::KernelOsRelease, out(0, "6.9.9-other\n"))]);
    after.os_release = after.os_release.replace("24.04", "24.10");
    let a = apply(model, after, snap).unwrap_or_else(|e| panic!("{}", e.message));
    let want = format!("6.1.0-sr1 24.04 {}\n", sinter::executor::FAKE_BOOT_ID);
    assert_eq!(
        String::from_utf8(file_on(&a, "/etc/app/k").unwrap()).unwrap(),
        want
    );
    let progs: Vec<String> = a
        .commands
        .iter()
        .map(|c| format!("{} {}", c.program, c.args.join(" ")))
        .collect();
    for never in ["/etc/os-release", "uname", "/proc/sys/kernel/osrelease"] {
        assert!(
            !progs
                .iter()
                .any(|p| p.contains(never) && !p.starts_with("/usr/bin/test -r")),
            "{never}: {progs:?}"
        );
    }
    assert!(
        progs.iter().any(|p| p.trim_end().ends_with("hostname")),
        "{progs:?}"
    );
    assert!(
        progs
            .iter()
            .any(|p| p.contains("/proc/sys/kernel/random/boot_id")),
        "{progs:?}"
    );
}

/// S2-6 (design §11.8): another boot, another hostname, or a boot id the
/// apply cannot read stops it before anything is changed.
#[test]
fn another_boot_or_hostname_stops_the_apply_before_any_change() {
    let d = tempfile::tempdir().unwrap();
    let r = controller_recipe(d.path());
    let model = load_model(&r).unwrap();
    let rebooted = target().with_fact_answers([(
        FactQuery::BootId,
        out(0, "11111111-2222-4333-8444-555555555555\n"),
    )]);
    let mut renamed = target();
    renamed.hostname = "other.test".into();
    let unreadable = target().with_fact_answers([(FactQuery::BootId, out(127, ""))]);
    for (t, want) in [
        (rebooted, "snapshot_host_changed: the target rebooted"),
        (
            renamed,
            "snapshot_host_changed: the target's hostname differs",
        ),
        (unreadable, "snapshot_host_unproven: "),
    ] {
        let (_, snap) = replan(&model, target());
        let e = apply(model.clone(), t, snap).err().expect("refused");
        assert!(e.message.starts_with(want), "{}", e.message);
        assert!(e.message.contains("nothing was changed"), "{}", e.message);
        assert!(!e.message.contains("other.test"), "{}", e.message);
    }
}

/// The apply of an approval takes the lock of the host once the host is
/// known to be that of the re-plan, and before it changes anything.
#[test]
fn an_approved_apply_takes_the_lock_of_the_right_host_only() {
    use sinter::applylock::{Request, BUSY};
    let d = tempfile::tempdir().unwrap();
    let model = load_model(&controller_recipe(d.path())).unwrap();
    let locked = |t: &FakeTarget, a: Approved| {
        Engine::new_approved_apply_locked(
            model.clone(),
            opts(Mode::Apply, t.clone()),
            Arc::new(NoopSink),
            a.snap,
            a.plan,
            Request::new("run-a"),
        )?
        .run()
    };
    let mut renamed = target();
    renamed.hostname = "other.test".into();
    let e = locked(&renamed, replan(&model, target()).1).err().unwrap();
    assert!(
        e.message.starts_with("snapshot_host_changed"),
        "{}",
        e.message
    );
    assert!(renamed.host_lock.state().marks.is_empty());
    assert_eq!(renamed.host_lock.state().taken, 0);
    let t = target();
    t.host_lock.state().holder = Some("run-x".into());
    let e = locked(&t, replan(&model, t.clone()).1).err().unwrap();
    assert_eq!(e.code, Some(BUSY));
    t.host_lock.state().holder = None;
    let r = locked(&t, replan(&model, t.clone()).1).unwrap();
    assert!(file_on(&r, "/etc/app/app.conf").is_some());
    assert_eq!(t.host_lock.state().taken, 1);
}

/// AUDIT-F1F4 D-2: the re-plan of an approval path always reads `boot.id`
/// (whatever the recipe references) and fails closed without it.
#[test]
fn a_replan_without_a_boot_id_fails_closed() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path().join("r.yaml");
    std::fs::write(
        &r,
        "version: 1\nresources:\n  - id: f\n    type: file\n    with: { path: /etc/app/x, content: x }\n",
    )
    .unwrap();
    let model = load_model(&r).unwrap();
    for answer in [out(127, ""), out(0, "not-a-boot-id\n"), out(1, "")] {
        let t = target().with_fact_answers([(FactQuery::BootId, answer)]);
        let e = Engine::new_approval_replan(model.clone(), opts(Mode::Plan, t))
            .err()
            .expect("refused");
        assert!(
            e.message.starts_with("snapshot_host_unproven: "),
            "{}",
            e.message
        );
    }
    // An ordinary plan of the same recipe does not read boot.id at all.
    let rep = Engine::new(model, opts(Mode::Plan, target()))
        .unwrap()
        .run()
        .unwrap();
    assert!(!rep
        .commands
        .iter()
        .any(|c| c.args.iter().any(|a| a.contains("boot_id"))));
    assert!(rep.approval_snapshot.is_none());
}

/// S2-5: there is no approval-path apply without the snapshot: an apply
/// with an approval (local) or a pinned host key (runner) built any other
/// way refuses before anything, and the constructors keep their modes.
#[test]
fn an_approval_path_apply_cannot_run_without_the_snapshot() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path().join("r.yaml");
    std::fs::write(
        &r,
        "version: 1\nresources:\n  - id: f\n    type: file\n    with: { path: /etc/app/x, content: x }\n",
    )
    .unwrap();
    let model = load_model(&r).unwrap();
    for ctx in [
        sinter::risk::engine::RiskContext {
            host: "web01".into(),
            approval: Some(serde_json::json!({"approval_id": "x"})),
            ..Default::default()
        },
        sinter::risk::engine::RiskContext {
            host: "web01".into(),
            expect_host_key: Some("00".repeat(32)),
            ..Default::default()
        },
    ] {
        let e = Engine::new(model.clone(), opts(Mode::Apply, target()))
            .unwrap()
            .with_risk(ctx)
            .run()
            .err()
            .expect("refused");
        assert!(
            e.message.starts_with("snapshot_required: "),
            "{}",
            e.message
        );
    }
    assert!(Engine::new_approval_replan(model.clone(), opts(Mode::Apply, target())).is_err());
    let (_, snap) = replan(&model, target());
    assert!(Engine::new_approved_apply(
        model.clone(),
        opts(Mode::Plan, target()),
        Arc::new(NoopSink),
        snap.snap,
        snap.plan
    )
    .is_err());
    // Without an approval context an apply is the ordinary CLI apply.
    let a = Engine::new(model, opts(Mode::Apply, target()))
        .unwrap()
        .run()
        .unwrap();
    assert_eq!(file_on(&a, "/etc/app/x").unwrap(), b"x");
}

/// F4 §11.3 on the snapshot: a fact made stale by an earlier change of the
/// apply is Unknown there, never the snapshot's value (AUDIT-F1F4 INFO-4).
#[test]
fn a_fact_made_stale_during_the_apply_is_not_read_from_the_snapshot() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path().join("r.yaml");
    std::fs::write(
        &r,
        "version: 1\nresources:\n  - id: h\n    type: hostname\n    with: { name: web01 }\n  - id: f\n    type: file\n    depends_on: [h]\n    with:\n      path: /etc/app/name\n      content: \"{{ facts.hostname }}\\n\"\n",
    )
    .unwrap();
    let model = load_model(&r).unwrap();
    let t = || {
        target()
            .as_root()
            .with_hostnamectl("ubuntu2404.test", "ubuntu2404.test")
    };
    let (_, snap) = replan(&model, t());
    let a = apply(model, t(), snap).unwrap_or_else(|e| panic!("{}", e.message));
    let f = a.resources.iter().find(|x| x.id == "f").unwrap();
    assert_eq!(f.execution, Execution::Failed, "{:?}", f);
    assert!(file_on(&a, "/etc/app/name").is_none());
}

/// S2-11: a controller file over the per-file limit is refused on an
/// approval path before any contact (never truncated); an ordinary plan
/// reports the resource failed. Neither shows the path or a byte.
#[test]
fn a_file_over_the_limit_is_refused_without_truncation() {
    let d = tempfile::tempdir().unwrap();
    let big = d.path().join("big-secret-name.bin");
    let mut bytes = vec![b'q'; sinter::ctlfile::MAX_FILE_BYTES + 1];
    bytes[..BODY_CANARY.len()].copy_from_slice(BODY_CANARY.as_bytes());
    std::fs::write(&big, &bytes).unwrap();
    let r = d.path().join("r.yaml");
    std::fs::write(
        &r,
        "version: 1\nresources:\n  - id: f\n    type: file\n    with: { path: /etc/app/big, source: big-secret-name.bin }\n",
    )
    .unwrap();
    let model = load_model(&r).unwrap();
    let e = Engine::new_approval_replan(model.clone(), opts(Mode::Plan, target()))
        .err()
        .expect("refused");
    assert!(
        e.message.starts_with(&format!(
            "refused_controller_file: f: the source file larger than the {} byte limit",
            sinter::ctlfile::MAX_FILE_BYTES
        )),
        "{}",
        e.message
    );
    assert!(e.message.contains("no host was contacted"), "{}", e.message);
    for leak in [BODY_CANARY, "big-secret-name"] {
        assert!(!e.message.contains(leak), "{}", e.message);
    }
    // Outside an approval path the file is refused when the run needs it,
    // as an unreadable `source` was before SR1 (the run stops; a file over
    // 16 MiB used to be read whole): never truncated, no byte shown.
    for mode in [Mode::Plan, Mode::Apply] {
        let why = match Engine::new(model.clone(), opts(mode, target()))
            .unwrap()
            .run()
        {
            Err(e) => {
                assert!(
                    matches!(e.mutation, sinter::error::MutationState::None),
                    "{:?}",
                    e.mutation
                );
                e.message
            }
            Ok(rep) => {
                let f = &rep.resources[0];
                assert_eq!(f.execution, Execution::Failed, "{:?}", f);
                assert_eq!(mutation_command_count(&rep), 0);
                assert!(file_on(&rep, "/etc/app/big").is_none());
                f.reason.clone().unwrap_or_default()
            }
        };
        assert!(why.contains("larger than the 16777216 byte limit"), "{why}");
        assert!(!why.contains(BODY_CANARY), "{why}");
    }
}

/// S2-4: a symbolic link as the last component is refused on an approval
/// path; outside one it is followed as before SR1.
#[test]
fn a_symbolic_link_is_refused_on_an_approval_path_only() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("real.conf"), "linked\n").unwrap();
    std::os::unix::fs::symlink(d.path().join("real.conf"), d.path().join("link.conf")).unwrap();
    let r = d.path().join("r.yaml");
    std::fs::write(
        &r,
        "version: 1\nresources:\n  - id: f\n    type: file\n    with: { path: /etc/app/l, source: link.conf }\n",
    )
    .unwrap();
    let model = load_model(&r).unwrap();
    let e = Engine::new_approval_replan(model.clone(), opts(Mode::Plan, target()))
        .err()
        .expect("refused");
    assert!(
        e.message
            .starts_with("refused_controller_file: f: the source file it is a symbolic link"),
        "{}",
        e.message
    );
    let a = Engine::new(model, opts(Mode::Apply, target()))
        .unwrap()
        .run()
        .unwrap();
    assert_eq!(file_on(&a, "/etc/app/l").unwrap(), b"linked\n");
}

/// S2-10 (the part SR1 owns): the content read from a `source` is as
/// sensitive as its resource. A `source` built from a sensitive variable is
/// refused at load (as before SR1); a resource made sensitive by another
/// field (here `owner` from a sensitive variable, `derived_sensitive`) now
/// makes the content sensitive too: the plan shows no diff of it. Before SR1
/// `ContentSpec.sensitive` was always false for a `source`, and the diff
/// showed the file.
#[test]
fn the_content_of_a_source_is_as_sensitive_as_its_resource() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("a.conf"), format!("{}\n", BODY_CANARY)).unwrap();
    let r = d.path().join("r.yaml");
    std::fs::write(
        &r,
        "version: 1\nvars:\n  pick:\n    value: a\n    sensitive: true\nresources:\n  - id: f\n    type: file\n    with: { path: /etc/app/s.conf, source: \"{{ vars.pick }}.conf\" }\n",
    )
    .unwrap();
    let e = load_model(&r).expect_err("a sensitive source is refused at load");
    assert!(
        e.message.contains("may not be built from sensitive values"),
        "{}",
        e.message
    );
    std::fs::write(
        &r,
        "version: 1\nvars:\n  o:\n    value: root\n    sensitive: true\nresources:\n  - id: f\n    type: file\n    with: { path: /etc/app/s.conf, source: a.conf, owner: \"{{ vars.o }}\" }\n",
    )
    .unwrap();
    let model = load_model(&r).unwrap();
    assert!(model.resources[0].derived_sensitive && !model.resources[0].sensitive);
    // An existing file with other text: a text diff would show both.
    let t = target().with_fs_file("/etc/app/s.conf", "old\n");
    let rep = Engine::new(model, opts(Mode::Plan, t))
        .unwrap()
        .run()
        .unwrap();
    let f = &rep.resources[0];
    assert!(f.sensitive, "{:?}", f);
    assert!(
        matches!(f.diff.as_ref().map(|x| &x.body), Some(DiffBody::Redacted)),
        "{:?}",
        f.diff
    );
    let doc = sinter::output::run_report_json(&rep, "plan").to_string();
    assert!(!doc.contains(BODY_CANARY), "{doc}");
}

/// L-4 (AUDIT-F1F4): the facts a template references are taken from the
/// bytes that are rendered (one read), so a body changed after the load
/// cannot add a fact the run did not collect.
#[test]
fn the_template_facts_come_from_the_rendered_body() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("t.tmpl"), "{{ facts.boot.id }}\n").unwrap();
    let r = d.path().join("r.yaml");
    std::fs::write(
        &r,
        "version: 1\nresources:\n  - id: t\n    type: template\n    with: { path: /etc/app/t, source: t.tmpl }\n",
    )
    .unwrap();
    let model = load_model(&r).unwrap();
    assert!(model.resources[0].fact_refs.bound.contains("boot.id"));
    // Changed after the load to read another fact: the run renders the
    // loaded body (boot.id), not the new one.
    std::fs::write(d.path().join("t.tmpl"), "{{ facts.kernel.release }}\n").unwrap();
    let a = Engine::new(model, opts(Mode::Apply, target()))
        .unwrap()
        .run()
        .unwrap();
    assert_eq!(
        String::from_utf8(file_on(&a, "/etc/app/t").unwrap()).unwrap(),
        format!("{}\n", sinter::executor::FAKE_BOOT_ID)
    );
}

/// Plan and audit read the controller files (once) and change nothing on
/// the controller or the target.
#[test]
fn plan_and_audit_change_nothing() {
    let d = tempfile::tempdir().unwrap();
    let r = controller_recipe(d.path());
    let list = || {
        let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(d.path())
            .unwrap()
            .map(|e| {
                let p = e.unwrap().path();
                let b = std::fs::read(&p).unwrap();
                (p.display().to_string(), b)
            })
            .collect();
        v.sort();
        v
    };
    let before = list();
    let model = load_model(&r).unwrap();
    let rep = Engine::new(model.clone(), opts(Mode::Plan, target()))
        .unwrap()
        .run()
        .unwrap();
    assert_eq!(mutation_command_count(&rep), 0);
    let (rep, _) = replan(&model, target());
    assert_eq!(mutation_command_count(&rep), 0);
    let audit =
        sinter::audit::run_audit(Engine::new(model, opts(Mode::Plan, target())).unwrap()).unwrap();
    assert_eq!(audit.resources.len(), 3);
    assert_eq!(list(), before);
}

/// A secret source for these tests that hands out fixed synthetic bytes
/// (the file must still be a well-formed age file inside the recipe's
/// directory; nothing is decrypted).
struct FixedSecret(Vec<u8>);

impl sinter::secret_source::SecretSource for FixedSecret {
    fn open(
        &mut self,
        _r: &sinter::secret_source::SecretRef,
    ) -> sinter::error::Result<sinter::secrets::Secret> {
        Ok(sinter::secrets::Secret::new(self.0.clone()))
    }
}

/// AB1-M2 (a) (independent audit AUDIT-AB1-STAGE2, mutant MI): the bytes of
/// a secret are bound by the applied digest. Two secrets of the same length
/// (the diff of a sensitive resource is redacted and the change is the same)
/// give different digests, the same secret the same digest, and an apply
/// approved with one secret whose re-plan read another is refused before
/// anything is written.
#[test]
fn ab1_m2_the_bytes_of_a_secret_are_bound_by_the_applied_digest() {
    let dir = common::trusted_root("ab1m2secret");
    let id = sinter::secrets::generate_identity();
    let ct = sinter::secrets::encrypt_to_recipients(
        b"synthetic-placeholder",
        std::slice::from_ref(&id.recipient),
    )
    .unwrap();
    std::fs::write(dir.join("s.age"), ct).unwrap();
    let r = dir.join("r.yaml");
    std::fs::write(
        &r,
        "version: 1\nresources:\n  - id: f\n    type: file\n    with:\n      path: /etc/app/s.conf\n      content: { secret: s.age }\n",
    )
    .unwrap();
    let model = load_model(&r).unwrap_or_else(|e| panic!("{}", e.message));
    let replan_with = |plain: &[u8]| {
        let src: sinter::secret_source::SharedSecrets =
            std::rc::Rc::new(std::cell::RefCell::new(FixedSecret(plain.to_vec())));
        let mut rep = Engine::new_approval_replan(model.clone(), opts(Mode::Plan, target()))
            .unwrap_or_else(|e| panic!("{}", e.message))
            .with_observation_batching(false)
            .with_secrets(src)
            .with_approval_binding(sinter::approved_plan::Binding::Keyed(
                zeroize::Zeroizing::new(TEST_KEY.to_vec()),
            ))
            .run()
            .unwrap_or_else(|e| panic!("{}", e.message));
        let snap = rep.approval_snapshot.take().expect("a snapshot");
        let plan = plan_of(&rep);
        let d = rep.applied_digests.as_ref().unwrap()["f"]
            .clone()
            .expect("an applied digest");
        (d, Approved { snap, plan })
    };
    let (da, approved_a) = replan_with(b"fake-secret-AAAA");
    let (da2, _) = replan_with(b"fake-secret-AAAA");
    let (db, approved_b) = replan_with(b"fake-secret-BBBB");
    assert_eq!(da, da2, "the same secret, the same digest");
    assert_ne!(da, db, "a secret of the same length with other bytes");
    // Approved with A; the re-plan (and so the apply's snapshot) read B.
    let run = apply(
        model,
        target(),
        Approved {
            snap: approved_b.snap,
            plan: approved_a.plan,
        },
    );
    let refused = match &run {
        Err(e) => e.message.clone(),
        Ok(rep) => {
            assert!(file_on(rep, "/etc/app/s.conf").is_none(), "nothing written");
            rep.resources
                .iter()
                .find(|x| x.id == "f")
                .map(|x| format!("{:?}", x))
                .unwrap_or_default()
        }
    };
    assert!(
        refused.contains("approved_plan_mismatch: f: content_differs"),
        "{refused}"
    );
    assert!(
        !refused.contains("AAAA") && !refused.contains("BBBB"),
        "{refused}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// v1.18.0 R0 (Owner decision OD-2, regression of AB1 / SR1 audit LOW-1):
/// the `boot.id` an approval path reads only to prove the host is held by
/// the re-plan and the apply (SR1 compares it) but never listed: not in
/// `fact_records` and not in the CLI documents of either run.
#[test]
fn an_unreferenced_boot_id_of_an_approval_path_is_never_output() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path().join("r.yaml");
    std::fs::write(
        &r,
        "version: 1\nresources:\n  - id: f\n    type: file\n    with: { path: /etc/app/x, content: x }\n",
    )
    .unwrap();
    let model = load_model(&r).unwrap();
    let (rep, snap) = replan(&model, target());
    assert!(
        rep.facts
            .records
            .contains_key(&sinter::facts::FactName::BootId),
        "the re-plan reads boot.id for SR1"
    );
    let a = apply(model, target(), snap).unwrap_or_else(|e| panic!("{}", e.message));
    assert!(a
        .facts
        .records
        .contains_key(&sinter::facts::FactName::BootId));
    for (label, report, mode) in [("re-plan", &rep, "plan"), ("apply", &a, "apply")] {
        let recs = report.facts.records_json();
        assert!(
            !recs
                .as_array()
                .unwrap()
                .iter()
                .any(|x| x["name"] == "boot.id"),
            "{label}: {recs}"
        );
        let doc = sinter::output::run_report_json(report, mode).to_string();
        assert!(!doc.contains("\"boot.id\""), "{label}: {doc}");
        assert!(
            !doc.contains(sinter::executor::FAKE_BOOT_ID),
            "{label}: {doc}"
        );
    }
}
