//! v1.22.0 P2A-05: `service.masked` (`systemctl mask` / `unmask`).
//!
//! These run the production engine, resource, audit and output code against
//! the scripted in-process target ([`FakeTarget`]): its `systemctl mask`
//! creates the link `/etc/systemd/system/<unit>` -> `/dev/null` on the fake
//! filesystem and refuses any other entry there, as systemd documents. What
//! only a real host can prove (systemd's exact answers for vendor masks,
//! runtime masks, not-found units, the implicit reload) is left to the
//! real-host stage and is not claimed here.
mod common;

use common::*;
use sinter::audit::{AuditReport, AuditResourceStatus};
use sinter::engine::{Mode, RunReport};
use sinter::executor::FakeTarget;
use sinter::result::{Change, Execution, Verification};
use std::path::{Path, PathBuf};

const UNIT: &str = "app.service";

fn recipe(label: &str, with: &str) -> PathBuf {
    let dir = trusted_root(label);
    write_recipe(
        &dir,
        "r.yaml",
        &format!(
            "version: 1\nresources:\n  - id: s\n    type: service\n    with:\n      name: app.service\n{}",
            with
        ),
    )
}

fn load_err(label: &str, body: &str) -> String {
    let dir = trusted_root(label);
    let p = write_recipe(&dir, "r.yaml", &format!("version: 1\nresources:\n{}", body));
    match sinter::model::load_model(&p) {
        Ok(_) => panic!("{label}: the recipe loaded"),
        Err(e) => e.message,
    }
}

/// A target with `app.service` in the given (ActiveState, UnitFileState).
fn target(active: &str, file: &str) -> FakeTarget {
    let load = if file == "masked" { "masked" } else { "loaded" };
    FakeTarget::rocky10()
        .with_fake_fs()
        .with_service(UNIT, (load, active, file))
}

/// The same with the persistent mask link in place.
fn masked_target(active: &str) -> FakeTarget {
    let mut t = target(active, "masked");
    t.fs.as_mut()
        .unwrap()
        .put_symlink("/etc/systemd/system/app.service", "/dev/null", 0, 0);
    t
}

/// Every mutating systemctl command: `verb unit`.
fn systemctl(r: &RunReport) -> Vec<String> {
    r.commands
        .iter()
        .filter(|c| c.program == "/usr/bin/systemctl")
        .filter(|c| {
            !matches!(
                c.args.first().map(String::as_str),
                Some("show" | "daemon-reload")
            )
        })
        .map(|c| c.args.join(" "))
        .collect()
}

fn audit(r: &Path, t: FakeTarget) -> AuditReport {
    let model = sinter::model::load_model(r).unwrap();
    let opts = sinter::engine::RunOptions {
        mode: Mode::Plan,
        sudo: true,
        target: sinter::engine::TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(t),
    };
    let engine = sinter::engine::Engine::new(model, opts).unwrap();
    sinter::audit::run_audit(engine).unwrap()
}

fn diff_text(r: &RunReport) -> String {
    format!("{:?}", find(r, "s").diff)
}

// ---------------------------------------------------------------------------
// load-time rules
// ---------------------------------------------------------------------------

#[test]
fn masked_is_a_literal_boolean_and_contradictions_are_load_errors() {
    let svc = |with: &str| {
        format!(
            "  - id: s\n    type: service\n    with:\n      name: app.service\n{}",
            with
        )
    };
    for (label, with, needle) in [
        (
            "m-str",
            "      masked: \"yes\"\n",
            "service masked must be the literal true or false",
        ),
        (
            "m-expr",
            "      masked: \"{{ true }}\"\n",
            "service masked must be the literal true or false",
        ),
        (
            "m-run",
            "      masked: true\n      state: running\n",
            "masked: true cannot be combined with state: running",
        ),
        (
            "m-en",
            "      masked: true\n      enabled: true\n",
            "masked: true cannot be combined with enabled: true",
        ),
    ] {
        let e = load_err(label, &svc(with));
        assert!(e.contains(needle), "{label}: {e}");
    }
    // An interpolated contradiction is caught when its value is known.
    let e = load_err(
        "m-var",
        "  - id: s\n    type: service\n    with:\n      name: app\n      masked: true\n      state: \"{{ vars.s }}\"\nvars:\n  s: { value: running }\n",
    );
    assert!(e.contains("masked: true cannot be combined"), "{e}");
    // `masked` alone is enough (no state or enabled needed).
    let r = recipe("m-alone", "      masked: true\n");
    sinter::model::load_model(&r).unwrap();
    // Without any of the three the old rule names all of them.
    let e = load_err("m-none", &svc(""));
    assert!(
        e.contains("at least one of state, enabled or masked"),
        "{e}"
    );
}

#[test]
fn ssh_units_cannot_be_masked_and_names_must_be_plain() {
    for unit in [
        "sshd",
        "sshd.service",
        "ssh",
        "ssh.service",
        "ssh.socket",
        "sshd.socket",
        "sshd@.service",
    ] {
        let e = load_err(
            "m-ssh",
            &format!(
                "  - id: s\n    type: service\n    with:\n      name: {}\n      masked: true\n",
                unit
            ),
        );
        assert!(e.contains("masking the SSH unit"), "{unit}: {e}");
    }
    // Unmasking an SSH unit is not refused.
    let dir = trusted_root("m-ssh-un");
    let p = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: s\n    type: service\n    with:\n      name: sshd\n      masked: false\n",
    );
    sinter::model::load_model(&p).unwrap();
    // A name that is not a plain unit file name cannot be masked.
    for name in ["\"../etc/x\"", "\"a/b\"", "\"-x\"", "\".hidden\""] {
        let e = load_err(
            "m-name",
            &format!(
                "  - id: s\n    type: service\n    with:\n      name: {}\n      masked: true\n",
                name
            ),
        );
        assert!(e.contains("cannot be masked"), "{name}: {e}");
    }
}

#[test]
fn the_mask_link_is_owned_a_link_or_file_on_it_is_a_conflict() {
    let svc = "  - id: s\n    type: service\n    with:\n      name: app\n      masked: true\n";
    let link = "  - id: l\n    type: link\n    with:\n      path: /etc/systemd/system/app.service\n      target: /dev/null\n";
    let file = "  - id: f\n    type: file\n    with:\n      path: /etc/systemd/system/app.service\n      content: \"x\\n\"\n";
    for (label, body) in [
        ("own-1", format!("{svc}{link}")),
        ("own-2", format!("{link}{svc}")),
        ("own-3", format!("{file}{svc}")),
    ] {
        let e = load_err(label, &body);
        assert!(
            e.contains("conflicting ownership of path /etc/systemd/system/app.service"),
            "{label}: {e}"
        );
    }
    // Without `masked` the service owns no path (unchanged).
    let dir = trusted_root("own-4");
    let p = write_recipe(
        &dir,
        "r.yaml",
        &format!(
            "version: 1\nresources:\n  - id: s\n    type: service\n    with:\n      name: app\n      state: stopped\n{link}"
        ),
    );
    sinter::model::load_model(&p).unwrap();
}

// ---------------------------------------------------------------------------
// plan / apply / idempotence
// ---------------------------------------------------------------------------

#[test]
fn mask_plans_applies_and_is_idempotent() {
    let r = recipe("mask-basic", "      masked: true\n");
    let plan = run_recipe_fake(&r, Mode::Plan, true, target("inactive", "disabled"));
    let s = find(&plan, "s");
    assert_eq!(s.change, Change::Changed);
    let d = diff_text(&plan);
    assert!(
        d.contains("masked=false") && d.contains("masked=true"),
        "{d}"
    );
    assert!(systemctl(&plan).is_empty(), "plan never mutates");

    let rep = run_recipe_fake(&r, Mode::Apply, true, target("inactive", "disabled"));
    let s = find(&rep, "s");
    assert_eq!(s.execution, Execution::Succeeded, "{:?}", s.reason);
    assert_eq!(s.change, Change::Changed);
    assert_eq!(s.verification, Verification::Verified);
    assert_eq!(systemctl(&rep), ["mask -- app.service"]);

    // Already masked: nothing runs (plan and apply).
    for mode in [Mode::Plan, Mode::Apply] {
        let rep = run_recipe_fake(&r, mode, true, masked_target("inactive"));
        assert_eq!(find(&rep, "s").change, Change::None);
        assert!(systemctl(&rep).is_empty(), "{:?}", systemctl(&rep));
    }
}

#[test]
fn stop_and_disable_come_before_the_mask() {
    let r = recipe(
        "mask-order",
        "      masked: true\n      state: stopped\n      enabled: false\n",
    );
    let rep = run_recipe_fake(&r, Mode::Apply, true, target("active", "enabled"));
    let s = find(&rep, "s");
    assert_eq!(s.execution, Execution::Succeeded, "{:?}", s.reason);
    assert_eq!(s.verification, Verification::Verified);
    assert_eq!(
        systemctl(&rep),
        [
            "stop -- app.service",
            "reset-failed -- app.service",
            "disable -- app.service",
            "mask -- app.service"
        ]
    );
    // `masked: true` alone does not stop a running unit (documented): the
    // mask is the only change.
    let r = recipe("mask-running", "      masked: true\n");
    let rep = run_recipe_fake(&r, Mode::Apply, true, target("active", "enabled"));
    assert_eq!(systemctl(&rep), ["mask -- app.service"]);
    // Second run of the ordered recipe: converged.
    let r = recipe(
        "mask-order2",
        "      masked: true\n      state: stopped\n      enabled: false\n",
    );
    let rep = run_recipe_fake(&r, Mode::Apply, true, masked_target("inactive"));
    assert_eq!(find(&rep, "s").change, Change::None);
    assert!(systemctl(&rep).is_empty());
}

#[test]
fn a_real_file_or_foreign_link_is_never_replaced() {
    let r = recipe("mask-file", "      masked: true\n");
    let with_file = || {
        let mut t = target("inactive", "disabled");
        t.fs.as_mut().unwrap().put_file(
            "/etc/systemd/system/app.service",
            b"[Service]\nExecStart=/bin/true\n",
            0o644,
            0,
            0,
        );
        t
    };
    let with_alias = || {
        let mut t = target("inactive", "disabled");
        t.fs.as_mut().unwrap().put_symlink(
            "/etc/systemd/system/app.service",
            "/usr/lib/systemd/system/other.service",
            0,
            0,
        );
        t
    };
    for (what, t) in [
        ("regular file", with_file()),
        ("symbolic link", with_alias()),
    ] {
        let e = try_run_recipe_fake(&r, Mode::Plan, true, t.clone())
            .err()
            .unwrap_or_else(|| panic!("{what}: plan succeeded"))
            .message;
        assert!(e.contains("cannot be masked") && e.contains(what), "{e}");
        assert!(e.contains("never deletes it"), "{e}");
        let rep = run_recipe_fake(&r, Mode::Apply, true, t);
        let s = find(&rep, "s");
        assert_ne!(s.execution, Execution::Succeeded);
        assert_eq!(s.change, Change::None);
        assert!(systemctl(&rep).is_empty(), "{:?}", systemctl(&rep));
    }
}

#[test]
fn unmask_comes_first_and_the_rest_is_decided_after_it() {
    let r = recipe(
        "unmask",
        "      masked: false\n      state: running\n      enabled: true\n",
    );
    // Plan: a change, no "masked and cannot be started" error, a note.
    let plan = run_recipe_fake(&r, Mode::Plan, true, masked_target("inactive"));
    let s = find(&plan, "s");
    assert_eq!(s.change, Change::Changed, "{:?}", s.reason);
    assert!(
        s.notes.iter().any(|n| n.contains("unmasked first")),
        "{:?}",
        s.notes
    );
    assert!(systemctl(&plan).is_empty());

    let rep = run_recipe_fake(&r, Mode::Apply, true, masked_target("inactive"));
    let s = find(&rep, "s");
    assert_eq!(s.execution, Execution::Succeeded, "{:?}", s.reason);
    assert_eq!(s.verification, Verification::Verified);
    assert_eq!(
        systemctl(&rep),
        [
            "unmask -- app.service",
            "enable -- app.service",
            "start -- app.service"
        ]
    );
    // Not masked: unmask is not run.
    let rep = run_recipe_fake(&r, Mode::Apply, true, target("active", "enabled"));
    assert_eq!(find(&rep, "s").change, Change::None);
    assert!(systemctl(&rep).is_empty());
    // A masked unit declared running without `masked` keeps today's failure.
    let r = recipe("unmask-none", "      state: running\n");
    let rep = run_recipe_fake(&r, Mode::Apply, true, masked_target("inactive"));
    let s = find(&rep, "s");
    assert!(
        s.reason
            .as_deref()
            .unwrap_or("")
            .contains("is masked and cannot be started"),
        "{:?}",
        s.reason
    );
    assert!(systemctl(&rep).is_empty());
}

#[test]
fn a_mask_outside_etc_or_a_runtime_mask_is_refused() {
    // Masked, but not by the link in /etc/systemd/system (a vendor mask).
    let r = recipe("unmask-vendor", "      masked: false\n");
    let t = target("inactive", "masked");
    let e = try_run_recipe_fake(&r, Mode::Plan, true, t.clone())
        .err()
        .expect("plan refused")
        .message;
    assert!(
        e.contains("cannot be unmasked") && e.contains("elsewhere"),
        "{e}"
    );
    let rep = run_recipe_fake(&r, Mode::Apply, true, t);
    assert_eq!(find(&rep, "s").change, Change::None);
    assert!(systemctl(&rep).is_empty());
    // A runtime-only mask, either way.
    for with in ["      masked: false\n", "      masked: true\n"] {
        let r = recipe("mask-runtime", with);
        let t = target("inactive", "masked-runtime");
        let e = try_run_recipe_fake(&r, Mode::Plan, true, t.clone())
            .err()
            .expect("plan refused")
            .message;
        assert!(e.contains("masked at runtime only"), "{e}");
        let rep = run_recipe_fake(&r, Mode::Apply, true, t);
        assert_eq!(find(&rep, "s").change, Change::None);
        assert!(systemctl(&rep).is_empty());
    }
}

#[test]
fn a_failed_mask_is_a_possible_change_never_a_success() {
    let r = recipe("mask-fail", "      masked: true\n      state: stopped\n");
    let mut t = target("active", "disabled");
    t.manager.verb_override.insert(
        "mask".to_string(),
        sinter::executor::Output {
            completion: sinter::executor::Completion::Exited(1),
            stdout: Vec::new(),
            stderr: b"Failed to mask unit: Access denied\n".to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
        },
    );
    let rep = run_recipe_fake(&r, Mode::Apply, true, t);
    let s = find(&rep, "s");
    assert_eq!(s.execution, Execution::Failed, "{:?}", s);
    // The stop before it really changed the unit.
    assert_eq!(s.change, Change::Changed, "{:?}", s);
}

// ---------------------------------------------------------------------------
// unset: unchanged behaviour
// ---------------------------------------------------------------------------

#[test]
fn without_masked_nothing_changes() {
    let r = recipe("mask-unset", "      state: stopped\n");
    let plan = run_recipe_fake(&r, Mode::Plan, true, target("active", "enabled"));
    let d = diff_text(&plan);
    assert!(!d.contains("masked"), "{d}");
    assert!(d.contains("active=active enabled=enabled"), "{d}");
    let rep = run_recipe_fake(&r, Mode::Apply, true, target("active", "enabled"));
    assert_eq!(
        systemctl(&rep),
        ["stop -- app.service", "reset-failed -- app.service"]
    );
    // No observation of the mask link either.
    assert!(
        !rep.commands.iter().any(|c| c
            .args
            .iter()
            .any(|a| a == "/etc/systemd/system/app.service")),
        "the mask link is observed only when masked is declared"
    );
}

// ---------------------------------------------------------------------------
// audit
// ---------------------------------------------------------------------------

#[test]
fn audit_reports_masked_only_when_declared() {
    let r = recipe("mask-audit", "      masked: true\n");
    let a = audit(&r, target("inactive", "disabled"));
    let s = &a.resources[0];
    assert_eq!(s.status, AuditResourceStatus::Drift);
    assert!(
        s.details.iter().any(|d| d.dimension == "masked"),
        "{:?}",
        s.details
    );
    let a = audit(&r, masked_target("inactive"));
    assert_ne!(
        a.resources[0].status,
        AuditResourceStatus::Drift,
        "{:?}",
        a.resources[0]
    );
    // A runtime-only mask is drift for either value.
    let a = audit(&r, target("inactive", "masked-runtime"));
    assert_eq!(a.resources[0].status, AuditResourceStatus::Drift);
    // masked: false against a masked unit.
    let r = recipe("mask-audit2", "      masked: false\n");
    let a = audit(&r, masked_target("inactive"));
    assert!(a.resources[0]
        .details
        .iter()
        .any(|d| d.dimension == "masked"));
    // Undeclared: no masked dimension, as before.
    let r = recipe("mask-audit3", "      state: stopped\n");
    let a = audit(&r, masked_target("inactive"));
    assert!(!a.resources[0]
        .details
        .iter()
        .any(|d| d.dimension == "masked"));
    // Audit only observes: no mutating systemctl, no stat of the link.
    assert!(a
        .commands
        .iter()
        .all(|c| c.program != "/usr/bin/systemctl"
            || c.args.first().map(String::as_str) == Some("show")));
}

/// A service name may not come from facts or command results (an existing
/// load rule), so the run-time name checks of the mask are a second line of
/// defence only: the name is known at load and held to the rules there.
#[test]
fn a_mask_name_from_facts_is_refused_at_load() {
    let r = write_recipe(
        &trusted_root("mask-fact"),
        "r.yaml",
        "version: 1\nresources:\n  - id: s\n    type: service\n    with:\n      name: \"{{ facts.hostname }}\"\n      masked: true\n",
    );
    let e = match sinter::model::load_model(&r) {
        Err(e) => e.message,
        Ok(_) => panic!("loaded"),
    };
    assert!(e.contains("may not be built from facts"), "{e}");
    // From a variable (known at load) the mask rules apply.
    let r = write_recipe(
        &trusted_root("mask-var"),
        "r.yaml",
        "version: 1\nvars:\n  u: { value: sshd }\nresources:\n  - id: s\n    type: service\n    with:\n      name: \"{{ vars.u }}\"\n      masked: true\n",
    );
    let e = match sinter::model::load_model(&r) {
        Err(e) => e.message,
        Ok(_) => panic!("loaded"),
    };
    assert!(e.contains("masking the SSH unit"), "{e}");
}
