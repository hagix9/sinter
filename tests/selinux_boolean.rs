//! `selinux_boolean` against the scripted in-process target.
//!
//! These run the production loader, engine, audit and output code against
//! [`FakeTarget`], whose `getsebool -a` lists scripted booleans and whose
//! `setsebool [-P]` changes them and (with `-P`) rewrites the store's
//! `booleans.local` on the scripted filesystem. They prove Sinter's own
//! decisions, argv and order. What only a real host can show (the real
//! tools' output and exit codes, the store file libsemanage writes, the
//! time a policy rebuild takes, the permissions of the store) is NOT
//! verified here.
#![cfg(unix)]

mod common;

use common::*;
use sinter::audit::{AuditReport, AuditResourceStatus};
use sinter::engine::{AggregateStatus, Mode, RunReport};
use sinter::executor::{Completion, FakeTarget, Output};
use sinter::fake_el::FakeChange;
use sinter::fake_host::FakeRead;
use sinter::result::{Change, DiffBody, Execution, Verification};
use std::path::{Path, PathBuf};

const SET: &str = "/usr/sbin/setsebool";
const LOCAL: &str = "/var/lib/selinux/targeted/active/booleans.local";
const B: &str = "httpd_can_network_connect";

fn sb(name: &str, value: bool, persist: Option<bool>) -> String {
    let p = match persist {
        Some(p) => format!("      persist: {p}\n"),
        None => String::new(),
    };
    format!(
        "version: 1\nresources:\n  - id: b\n    type: selinux_boolean\n    with:\n      name: {name}\n      value: {value}\n{p}"
    )
}

fn recipe(label: &str, yaml: &str) -> PathBuf {
    write_recipe(&trusted_root(label), "r.yaml", yaml)
}

/// A Rocky Linux 9 target as root, SELinux enforcing, `B` off and
/// `virt_use_nfs` on at runtime, and `local` as `booleans.local`.
fn fake(current: bool, local: Option<&str>) -> FakeTarget {
    FakeTarget::rocky9()
        .with_fake_fs()
        .as_root()
        .with_selinux_booleans("Enforcing", &[(B, current), ("virt_use_nfs", true)], local)
}

fn sets(t: &FakeTarget) -> Vec<String> {
    t.el()
        .lock()
        .unwrap()
        .osbase
        .setsebool_calls
        .iter()
        .map(|a| a.join(" "))
        .collect()
}

fn local_after(rep: &RunReport) -> Option<String> {
    rep.fake_fs
        .as_ref()
        .unwrap()
        .file_bytes(LOCAL)
        .map(|b| String::from_utf8_lossy(&b).to_string())
}

fn nodes(t: &FakeTarget) -> String {
    format!("{:?}", t.fs.as_ref().unwrap().nodes)
}

fn nodes_after(rep: &RunReport) -> String {
    format!("{:?}", rep.fake_fs.as_ref().unwrap().nodes)
}

fn apply(r: &Path, t: FakeTarget) -> RunReport {
    run_recipe_fake(r, Mode::Apply, false, t)
}

fn plan(r: &Path, t: FakeTarget) -> RunReport {
    run_recipe_fake(r, Mode::Plan, false, t)
}

fn audit(r: &Path, t: FakeTarget) -> AuditReport {
    let model = sinter::model::load_model(r).unwrap();
    let opts = sinter::engine::RunOptions {
        mode: Mode::Plan,
        sudo: false,
        target: sinter::engine::TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(t),
    };
    let engine = sinter::engine::Engine::new(model, opts).unwrap();
    sinter::audit::run_audit(engine).unwrap()
}

fn load_err(label: &str, yaml: &str) -> String {
    let p = recipe(label, yaml);
    match sinter::model::load_model(&p) {
        Ok(_) => panic!("{label}: recipe was accepted"),
        Err(e) => {
            assert_eq!(e.kind, sinter::error::ErrorKind::Schema, "{label}");
            e.message
        }
    }
}

/// A run that must not succeed and must not have run `setsebool`: why.
fn refused(r: &Path, mode: Mode, t: FakeTarget) -> String {
    let fs_before = nodes(&t);
    let why = match try_run_recipe_fake(r, mode, false, t.clone()) {
        Ok(rep) => {
            assert_ne!(rep.status, AggregateStatus::Success, "{:?}", rep.resources);
            assert_eq!(find(&rep, "b").change, Change::None, "{:?}", rep.resources);
            assert_eq!(nodes_after(&rep), fs_before);
            assert!(!rep.commands.iter().any(|c| c.program == SET));
            find(&rep, "b").reason.clone().unwrap_or_default()
        }
        Err(e) => e.message,
    };
    assert!(sets(&t).is_empty(), "setsebool ran: {:?}", sets(&t));
    why
}

fn exited(code: i32, stdout: &str) -> Output {
    Output {
        completion: Completion::Exited(code),
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

// ---------------------------------------------------------------------------
// load
// ---------------------------------------------------------------------------

#[test]
fn invalid_declarations_are_rejected_at_load() {
    for (label, yaml, want) in [
        ("sb-l1", sb("-P", true, None), "not a boolean name"),
        ("sb-l2", sb("x.y", true, None), "not a boolean name"),
        ("sb-l3", sb("_x", true, None), "not a boolean name"),
        (
            "sb-l4",
            "version: 1\nresources:\n  - id: b\n    type: selinux_boolean\n    with:\n      name: x\n".to_string(),
            "value is required",
        ),
        (
            "sb-l5",
            "version: 1\nresources:\n  - id: b\n    type: selinux_boolean\n    with:\n      name: x\n      value: \"on\"\n".to_string(),
            "literal boolean",
        ),
        (
            "sb-l6",
            "version: 1\nvars:\n  v: { value: true }\nresources:\n  - id: b\n    type: selinux_boolean\n    with:\n      name: x\n      value: \"{{ vars.v }}\"\n".to_string(),
            "literal boolean",
        ),
        (
            "sb-l7",
            "version: 1\nresources:\n  - id: b\n    type: selinux_boolean\n    with:\n      name: x\n      value: true\n      persist: \"yes\"\n".to_string(),
            "persist must be a literal boolean",
        ),
        (
            "sb-l8",
            "version: 1\nresources:\n  - id: b\n    type: selinux_boolean\n    with:\n      name: x\n      value: true\n      state: present\n".to_string(),
            "state",
        ),
        (
            "sb-l9",
            "version: 1\nvars:\n  n: { value: \"bad-name\" }\nresources:\n  - id: b\n    type: selinux_boolean\n    with:\n      name: \"{{ vars.n }}\"\n      value: true\n".to_string(),
            "not a boolean name",
        ),
        (
            "sb-l10",
            "version: 1\nresources:\n  - id: b\n    type: selinux_boolean\n    with:\n      name: \"{{ facts.hostname }}\"\n      value: true\n".to_string(),
            "name",
        ),
    ] {
        let e = load_err(label, &yaml);
        assert!(e.contains(want), "{label}: {e}");
    }
    let two = format!(
        "version: 1\nresources:\n  - id: first\n    type: selinux_boolean\n    with: {{ name: {B}, value: true }}\n  - id: second\n    type: selinux_boolean\n    with: {{ name: {B}, value: false, persist: false }}\n"
    );
    let e = load_err("sb-two", &two);
    assert!(
        e.contains("conflicting ownership of SELinux boolean") && e.contains("second"),
        "{e}"
    );
    sinter::model::load_model(&recipe("sb-ok", &sb(B, true, Some(false)))).unwrap();
    sinter::model::load_model(&recipe(
        "sb-var",
        &format!("version: 1\nvars:\n  n: {{ value: {B} }}\nresources:\n  - id: b\n    type: selinux_boolean\n    with:\n      name: \"{{{{ vars.n }}}}\"\n      value: true\n"),
    ))
    .unwrap();
}

// ---------------------------------------------------------------------------
// plan and apply
// ---------------------------------------------------------------------------

#[test]
fn plan_reports_the_change_and_does_not_mutate() {
    let r = recipe("sb-p", &sb(B, true, None));
    let t = fake(false, None);
    let before = nodes(&t);
    let rep = plan(&r, t.clone());
    assert_eq!(rep.status, AggregateStatus::Success, "{:?}", rep.resources);
    let b = find(&rep, "b");
    assert_eq!(b.change, Change::Changed, "{b:?}");
    assert_eq!(
        b.diff.as_ref().map(|d| d.body.clone()),
        Some(DiffBody::Summary {
            current: "runtime: off, persistent: no local setting (the policy default is not read)"
                .into(),
            desired: "runtime: on, persistent: on (local setting)".into(),
        })
    );
    assert!(
        b.notes.iter().any(|n| n.contains("setsebool -P")),
        "{:?}",
        b.notes
    );
    assert!(sets(&t).is_empty());
    assert_eq!(mutation_command_count(&rep), 0);
    assert!(!rep.commands.iter().any(|c| c.program == SET));
    assert_eq!(nodes_after(&rep), before);
}

#[test]
fn apply_persistent_sets_both_values_and_verifies_them() {
    let r = recipe("sb-a", &sb(B, true, None));
    let t = fake(false, Some("virt_use_nfs=1\n"));
    let rep = apply(&r, t.clone());
    assert_success(&rep);
    let b = find(&rep, "b");
    assert_eq!(
        (b.execution, b.change, b.verification),
        (
            Execution::Succeeded,
            Change::Changed,
            Verification::Verified
        ),
        "{b:?}"
    );
    assert_eq!(sets(&t), [format!("-P {B} on")]);
    let argv: Vec<String> = rep
        .commands
        .iter()
        .filter(|c| c.program == SET)
        .map(|c| c.args.join(" "))
        .collect();
    assert_eq!(argv, [format!("-P {B} on")]);
    // The other local customization is kept.
    assert_eq!(
        local_after(&rep).unwrap(),
        format!("{B}=1\nvirt_use_nfs=1\n")
    );
    // A second run changes nothing.
    let mut t2 = t.clone();
    t2.fs = rep.fake_fs.clone();
    let second = apply(&r, t2.clone());
    assert_success(&second);
    assert_eq!(find(&second, "b").change, Change::None);
    assert_eq!(sets(&t2), [format!("-P {B} on")]);
    let mut t3 = t2.clone();
    t3.fs = second.fake_fs.clone();
    let a = audit(&r, t3);
    assert_eq!(
        a.resources[0].status,
        AuditResourceStatus::Compliant,
        "{:?}",
        a.resources
    );
}

#[test]
fn runtime_only_runs_setsebool_without_p_and_never_reads_the_store() {
    let r = recipe("sb-rt", &sb(B, true, Some(false)));
    let mut t = fake(false, None);
    // A store that would be refused if it were read.
    t.fs.as_mut()
        .unwrap()
        .put_file(LOCAL, b"garbage line\n", 0o600, 0, 0);
    let rep = apply(&r, t.clone());
    assert_success(&rep);
    let b = find(&rep, "b");
    assert_eq!(b.verification, Verification::Verified, "{b:?}");
    assert!(
        b.notes.iter().any(|n| n.contains("persist: false")),
        "{:?}",
        b.notes
    );
    assert_eq!(sets(&t), [format!("{B} on")]);
    assert_eq!(local_after(&rep).unwrap(), "garbage line\n");
    // Already set at runtime: nothing to do, whatever the store holds.
    let t = fake(true, Some("garbage line\n"));
    for mode in [Mode::Plan, Mode::Apply] {
        let rep = run_recipe_fake(&r, mode, false, t.clone());
        assert_success(&rep);
        assert_eq!(find(&rep, "b").change, Change::None);
    }
    assert!(sets(&t).is_empty());
    let a = audit(&r, t);
    assert_eq!(a.resources[0].status, AuditResourceStatus::Compliant);
}

#[test]
fn a_matching_runtime_without_a_local_setting_is_a_persistent_difference() {
    let r = recipe("sb-pd", &sb(B, true, None));
    // Runtime already on; no local customization.
    let t = fake(true, None);
    let rep = plan(&r, t.clone());
    assert_eq!(find(&rep, "b").change, Change::Changed);
    let a = audit(&r, t.clone());
    let res = &a.resources[0];
    assert_eq!(res.status, AuditResourceStatus::Drift, "{res:?}");
    let dims: Vec<&str> = res.details.iter().map(|d| d.dimension.as_str()).collect();
    assert_eq!(dims, ["persistent"]);
    // A local setting with the other value is a difference too; the
    // running value differs as well.
    let t = fake(false, Some(&format!("{B}=0\n")));
    let a = audit(&r, t);
    let dims: Vec<String> = a.resources[0]
        .details
        .iter()
        .map(|d| format!("{}:{}->{}", d.dimension, d.observed, d.desired))
        .collect();
    assert_eq!(
        dims,
        [
            "runtime:off->on".to_string(),
            "persistent:off (local setting)->on (local setting)".to_string()
        ]
    );
    // A pending value is not the running value.
    let t = fake(true, Some(&format!("{B}=1\n")));
    t.el()
        .lock()
        .unwrap()
        .osbase
        .sebools
        .insert(B.to_string(), (true, Some(false)));
    let a = audit(&r, t);
    assert_eq!(a.resources[0].status, AuditResourceStatus::Drift);
    assert!(a.resources[0].details[0].observed.contains("pending: off"));
}

#[test]
fn hosts_without_selinux_disabled_selinux_and_unknown_booleans_are_errors() {
    let r = recipe("sb-ref", &sb(B, true, None));
    // Ubuntu: no SELinux tools at all.
    let ubuntu = FakeTarget::ubuntu2404().with_fake_fs().as_root();
    // Disabled.
    let disabled = FakeTarget::rocky9()
        .with_fake_fs()
        .as_root()
        .with_selinux_booleans("Disabled", &[(B, false)], None);
    // getenforce answers nothing understood.
    let garbled = FakeTarget::rocky9()
        .with_fake_fs()
        .as_root()
        .with_selinux_booleans("Weird", &[(B, false)], None);
    let unknown = recipe("sb-unk", &sb("no_such_boolean", true, None));
    for mode in [Mode::Plan, Mode::Apply] {
        let why = refused(&r, mode, ubuntu.clone());
        assert!(why.contains("SELinux is not installed"), "{mode:?}: {why}");
        let why = refused(&r, mode, disabled.clone());
        assert!(why.contains("reports Disabled"), "{mode:?}: {why}");
        let why = refused(&r, mode, garbled.clone());
        assert!(why.contains("could not be observed"), "{mode:?}: {why}");
        let why = refused(&unknown, mode, fake(false, None));
        assert!(
            why.contains("not defined by the loaded policy"),
            "{mode:?}: {why}"
        );
    }
    for (rr, t) in [
        (&r, ubuntu),
        (&r, disabled),
        (&r, garbled),
        (&unknown, fake(false, None)),
    ] {
        let a = audit(rr, t.clone());
        assert_eq!(
            a.resources[0].status,
            AuditResourceStatus::Error,
            "{:?}",
            a.resources
        );
        assert!(sets(&t).is_empty());
    }
    // Permissive is enabled: the change is made.
    let permissive = FakeTarget::rocky9()
        .with_fake_fs()
        .as_root()
        .with_selinux_booleans("Permissive", &[(B, false)], None);
    assert_success(&apply(&r, permissive));
}

#[test]
fn unreadable_or_unexpected_observations_are_errors_not_states() {
    let r = recipe("sb-obs", &sb(B, true, None));
    let reads = [
        FakeRead::Fail,
        FakeRead::Empty,
        FakeRead::Truncated,
        FakeRead::Killed,
        FakeRead::Indeterminate,
        FakeRead::ExtraLines,
    ];
    for mode in [Mode::Plan, Mode::Apply] {
        for read in reads {
            let t = fake(false, None);
            t.el()
                .lock()
                .unwrap()
                .osbase
                .getsebool_reads
                .push_back(read);
            let why = refused(&r, mode, t);
            assert!(
                why.contains("running value") && why.contains("could not be observed"),
                "{mode:?} {read:?}: {why}"
            );
        }
        let t = fake(false, None)
            .with_observations("getsebool", vec![exited(0, &format!("{B} --> maybe\n"))]);
        let why = refused(&r, mode, t);
        assert!(why.contains("not in the accepted form"), "{why}");
        // The policy store.
        for (what, local, want) in [
            ("garbage", "not a line\n", "is not NAME=0"),
            ("repeat", "x=1\nx=0\n", "repeats"),
        ] {
            let why = refused(&r, mode, fake(false, Some(local)));
            assert!(why.contains(want), "{what}: {why}");
        }
        let mut t = fake(false, None);
        t.fs.as_mut()
            .unwrap()
            .put_file("/etc/selinux/config", b"SELINUX=enforcing\n", 0o644, 0, 0);
        let why = refused(&r, mode, t);
        assert!(why.contains("SELINUXTYPE is not set"), "{why}");
        let mut t = fake(false, None);
        t.fs.as_mut().unwrap().nodes.remove("/etc/selinux/config");
        let why = refused(&r, mode, t);
        assert!(why.contains("does not exist"), "{why}");
        let mut t = fake(false, None);
        t.fs.as_mut().unwrap().put_file(
            "/etc/selinux/semanage.conf",
            b"store-root = /srv/selinux\n",
            0o644,
            0,
            0,
        );
        let why = refused(&r, mode, t);
        assert!(why.contains("store-root"), "{why}");
    }
}

#[test]
fn apply_needs_root_and_a_setsebool() {
    let r = recipe("sb-root", &sb(B, true, None));
    let user =
        FakeTarget::rocky9()
            .with_fake_fs()
            .with_selinux_booleans("Enforcing", &[(B, false)], None);
    let why = refused(&r, Mode::Apply, user.clone());
    assert!(why.contains("needs root"), "{why}");
    // Plan says what apply will need.
    let rep = plan(&r, user);
    assert!(
        find(&rep, "b")
            .notes
            .iter()
            .any(|n| n.contains("needs root")),
        "{:?}",
        find(&rep, "b").notes
    );
    let mut bare = fake(false, None);
    bare.executables.remove(SET);
    for mode in [Mode::Plan, Mode::Apply] {
        let why = refused(&r, mode, bare.clone());
        assert!(why.contains("setsebool was not found"), "{why}");
    }
    // Nothing to change: setsebool is not needed.
    let mut done = fake(true, Some(&format!("{B}=1\n")));
    done.executables.remove(SET);
    assert_success(&apply(&r, done));
}

#[test]
fn a_change_that_does_not_take_is_a_failure_and_an_interrupted_one_is_indeterminate() {
    let r = recipe("sb-f", &sb(B, true, None));
    let with = |mode: FakeChange| {
        let t = fake(false, None);
        t.el().lock().unwrap().osbase.sebool_set = mode;
        t
    };
    let rep = apply(&r, with(FakeChange::SucceedWithoutChange));
    let b = find(&rep, "b");
    assert_eq!(
        (b.execution, b.change, b.verification),
        (Execution::Failed, Change::Possible, Verification::Failed),
        "{b:?}"
    );
    assert!(b
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("reported success"));
    let rep = apply(&r, with(FakeChange::Fail));
    let b = find(&rep, "b");
    assert_eq!(
        (b.execution, b.change),
        (Execution::Failed, Change::Possible)
    );
    assert!(
        b.reason.as_deref().unwrap_or("").contains("exit code 1"),
        "{b:?}"
    );
    for mode in [
        FakeChange::KilledAfterChange,
        FakeChange::IndeterminateAfterChange,
    ] {
        let rep = apply(&r, with(mode));
        let b = find(&rep, "b");
        assert_eq!(
            (b.execution, b.change),
            (Execution::Indeterminate, Change::Possible),
            "{mode:?}: {b:?}"
        );
    }
    // The running value changed but nothing reached the store.
    let t = fake(false, None);
    t.el().lock().unwrap().osbase.sebool_persist_skips_store = true;
    let rep = apply(&r, t);
    let b = find(&rep, "b");
    assert_eq!(
        (b.execution, b.change, b.verification),
        (Execution::Failed, Change::Changed, Verification::Failed),
        "{b:?}"
    );
    assert!(
        b.reason
            .as_deref()
            .unwrap_or("")
            .contains("no local setting"),
        "{b:?}"
    );
}

#[test]
fn a_sensitive_resource_names_neither_the_boolean_nor_the_values() {
    let r = recipe(
        "sb-s",
        "version: 1\nresources:\n  - id: b\n    type: selinux_boolean\n    sensitive: true\n    with:\n      name: no_such_boolean\n      value: true\n",
    );
    let why = refused(&r, Mode::Plan, fake(false, None));
    assert!(
        why.contains("withheld") && !why.contains("no_such_boolean"),
        "{why}"
    );
    let r = recipe(
        "sb-s2",
        &format!("version: 1\nresources:\n  - id: b\n    type: selinux_boolean\n    sensitive: true\n    with:\n      name: {B}\n      value: true\n"),
    );
    let rep = plan(&r, fake(false, None));
    let b = find(&rep, "b");
    assert_eq!(
        b.diff.as_ref().map(|d| d.body.clone()),
        Some(DiffBody::Redacted)
    );
    let a = audit(&r, fake(false, None));
    for d in &a.resources[0].details {
        assert_eq!(d.observed, "[redacted]");
    }
}
