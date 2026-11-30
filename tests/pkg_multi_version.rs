//! RA2-01 revision (2026-12-01): packages with several installed instances.
//!
//! `rpm -q` answers one record per installed instance. An installonly
//! package such as `kernel-core` keeps several versions side by side, and a
//! multilib host can carry one name for two architectures. Through the
//! scripted target (production engine, model, targetfs and result path) these
//! tests pin the contract:
//!
//! - `present` is met by any non-empty, fully valid set of records of exactly
//!   the requested name: plan, apply, a second apply and audit agree, and no
//!   package command that changes the host is dispatched (no removal of old
//!   versions, no upgrade);
//! - `absent` with more than one installed instance is refused before any
//!   mutation, in plan and in apply, on DNF4 and on DNF5;
//! - a set that holds any invalid record is an observation error everywhere.

mod common;

use common::*;
use sinter::audit::{run_audit, AuditReport, AuditResourceStatus};
use sinter::engine::{Engine, Mode, RunOptions, TargetSpec};
use sinter::executor::{Completion, FakeTarget, Output};
use sinter::fakepkg::FakePkg;
use sinter::model::load_model;
use sinter::result::{Change, Execution, Verification};
use std::path::{Path, PathBuf};

fn pkg_recipe(dir: &Path, name: &str, state: &str) -> PathBuf {
    write_recipe(
        dir,
        "r.yaml",
        &format!(
            "version: 1\nresources:\n  - id: p\n    type: package\n    with:\n      name: {}\n      state: {}\n",
            name, state
        ),
    )
}

fn audit_fake(recipe: &Path, fake: FakeTarget) -> AuditReport {
    let model = load_model(recipe).unwrap();
    let fake = with_walkable_parents(&model, fake);
    let opts = RunOptions {
        mode: Mode::Plan,
        sudo: false,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(fake),
    };
    run_audit(Engine::new(model, opts).unwrap()).unwrap()
}

fn audit_status(r: &AuditReport) -> AuditResourceStatus {
    r.resources.iter().find(|x| x.id == "p").unwrap().status
}

/// Three installed `kernel-core` versions (aarch64), as on an updated
/// Rocky 10 host.
fn kernel_core_meta() -> FakePkg {
    FakePkg {
        version: Some("6.12.0".to_string()),
        release: Some("55.9.1.el10_0".to_string()),
        arch: Some("aarch64".to_string()),
        duplicates: vec![
            ("aarch64".to_string(), "6.12.2".to_string()),
            ("aarch64".to_string(), "6.12.1".to_string()),
        ],
        ..Default::default()
    }
}

fn with_kernel_core(mut fake: FakeTarget, installed: bool) -> FakeTarget {
    fake.pkgdb
        .meta
        .insert("kernel-core".to_string(), kernel_core_meta());
    if installed {
        fake = fake.with_package("kernel-core");
    }
    fake
}

/// Commands that would change installed packages: the package managers'
/// install/remove and the exact-removal tools.
fn package_changes(r: &sinter::engine::RunReport) -> Vec<String> {
    r.commands
        .iter()
        .filter(|c| {
            let a = &c.args;
            let has = |w: &str| a.iter().any(|x| x == w);
            match c.program.as_str() {
                "/usr/bin/dnf" | "/usr/bin/apt-get" => {
                    (has("install") || has("remove") || has("upgrade") || has("erase"))
                        && !has("--assumeno")
                        && !has("--downloadonly")
                }
                "/usr/bin/rpm" => has("-e") || has("-U") || has("-i"),
                "/usr/bin/dpkg" => has("--remove") || has("--purge"),
                "/usr/bin/sh" => a.iter().any(|x| x == "sinter-erase"),
                _ => false,
            }
        })
        .map(|c| format!("{} {:?}", c.program, c.args))
        .collect()
}

fn dnf5(fake: FakeTarget) -> FakeTarget {
    let mut fake = fake;
    fake.program_outputs.insert(
        "/usr/bin/readlink".to_string(),
        Output {
            completion: Completion::Exited(0),
            stdout: b"/usr/bin/dnf5\n".to_vec(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        },
    );
    fake
}

#[test]
fn several_installed_versions_satisfy_present_in_plan_apply_reapply_and_audit() {
    let dir = trusted_root("multi-ver-present");
    let recipe = pkg_recipe(&dir, "kernel-core", "present");
    for base in [FakeTarget::rocky9(), FakeTarget::rocky10()] {
        let plan = run_recipe_fake(
            &recipe,
            Mode::Plan,
            false,
            with_kernel_core(base.clone(), true),
        );
        assert_success(&plan);
        assert_eq!(find(&plan, "p").change, Change::None);
        assert_eq!(mutation_command_count(&plan), 0);
        // apply, then the same apply again: both find the set installed and
        // dispatch nothing that installs, upgrades or removes a version.
        for _ in 0..2 {
            let r = run_recipe_fake(
                &recipe,
                Mode::Apply,
                true,
                with_kernel_core(base.clone(), true),
            );
            assert_success(&r);
            let p = find(&r, "p");
            assert_eq!(p.change, Change::None);
            assert!(package_changes(&r).is_empty(), "{:?}", package_changes(&r));
            // The observation used the record queryformat.
            assert!(r.commands.iter().any(|c| c.program == "/usr/bin/rpm"
                && c.args
                    == [
                        "-q",
                        "--queryformat",
                        "%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}\\n",
                        "--",
                        "kernel-core"
                    ]));
        }
        let a = audit_fake(&recipe, with_kernel_core(base.clone(), true));
        assert_eq!(audit_status(&a), AuditResourceStatus::Compliant);
    }
}

#[test]
fn several_architectures_satisfy_present() {
    let dir = trusted_root("multi-arch-present");
    let recipe = pkg_recipe(&dir, "glibc", "present");
    let mut fake = FakeTarget::rocky9().with_package("glibc");
    fake.pkgdb.meta.insert(
        "glibc".to_string(),
        FakePkg {
            duplicates: vec![("i686".to_string(), "1.0".to_string())],
            ..Default::default()
        },
    );
    let r = run_recipe_fake(&recipe, Mode::Apply, true, fake.clone());
    assert_success(&r);
    assert_eq!(find(&r, "p").change, Change::None);
    assert!(package_changes(&r).is_empty());
    assert_eq!(
        audit_status(&audit_fake(&recipe, fake)),
        AuditResourceStatus::Compliant
    );
}

#[test]
fn an_install_verified_against_a_multi_record_answer_is_verified() {
    // The package is absent; after `dnf install` the re-observation answers
    // several records (the name now has three instances). Verification reads
    // the whole set.
    let dir = trusted_root("multi-ver-install");
    let recipe = pkg_recipe(&dir, "kernel-core", "present");
    let r = run_recipe_fake(
        &recipe,
        Mode::Apply,
        true,
        with_kernel_core(FakeTarget::rocky9(), false),
    );
    assert_success(&r);
    let p = find(&r, "p");
    assert_eq!(p.change, Change::Changed);
    assert_eq!(p.verification, Verification::Verified);
}

#[test]
fn absent_with_several_installed_instances_is_refused_before_any_mutation() {
    let dir = trusted_root("multi-ver-absent");
    let recipe = pkg_recipe(&dir, "kernel-core", "absent");
    for (label, base) in [
        ("dnf4", FakeTarget::rocky9()),
        ("dnf5", dnf5(FakeTarget::rocky9())),
        ("rocky10", FakeTarget::rocky10()),
    ] {
        // Plan: an observation that cannot be planned safely is a plan
        // error (exit 4), as for any other refused observation.
        let Err(e) = try_run_recipe_fake(
            &recipe,
            Mode::Plan,
            false,
            with_kernel_core(base.clone(), true),
        ) else {
            panic!("{label}: plan must fail");
        };
        assert_eq!(e.kind, sinter::error::ErrorKind::Plan, "{label}");
        assert!(
            e.message.contains("more than one installed instance"),
            "{label}: {}",
            e.message
        );
        // Apply: a failed resource with no change, and nothing dispatched
        // past the observation (no preview, inventory, dry-run or removal).
        let r = run_recipe_fake(
            &recipe,
            Mode::Apply,
            true,
            with_kernel_core(base.clone(), true),
        );
        let p = find(&r, "p");
        assert_eq!(p.execution, Execution::Failed, "{label}");
        assert_eq!(p.change, Change::None, "{label}");
        let why = p.reason.clone().unwrap_or_default();
        assert!(
            why.contains("more than one installed instance"),
            "{label}: {why}"
        );
        assert!(why.contains("3 instances"), "{label}: {why}");
        assert!(
            package_changes(&r).is_empty(),
            "{label}: {:?}",
            package_changes(&r)
        );
        assert_eq!(mutation_command_count(&r), 0, "{label}");
        assert!(
            !r.commands
                .iter()
                .any(|c| c.program == "/usr/bin/dnf" || c.args.iter().any(|a| a == "-qa")),
            "{label}"
        );
        // Audit only reports the drift.
        let a = audit_fake(&recipe, with_kernel_core(base.clone(), true));
        assert_eq!(audit_status(&a), AuditResourceStatus::Drift, "{label}");
    }
}

#[test]
fn absent_refusal_hides_a_sensitive_name() {
    let dir = trusted_root("multi-ver-absent-sensitive");
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: p\n    type: package\n    sensitive: true\n    with:\n      name: kernel-core\n      state: absent\n",
    );
    let r = run_recipe_fake(
        &recipe,
        Mode::Apply,
        true,
        with_kernel_core(FakeTarget::rocky9(), true),
    );
    let p = find(&r, "p");
    assert_eq!(p.execution, Execution::Failed);
    let why = p.reason.clone().unwrap_or_default();
    assert!(!why.contains("kernel-core"), "{why}");
    assert!(why.contains("more than one installed instance"), "{why}");
}

#[test]
fn a_single_installed_version_keeps_absent_working() {
    // One record: the existing exact removal runs (DNF4 `rpm -e` on the
    // NEVRA).
    let dir = trusted_root("single-ver-absent");
    let recipe = pkg_recipe(&dir, "nano", "absent");
    let r = run_recipe_fake(
        &recipe,
        Mode::Apply,
        true,
        FakeTarget::rocky9().with_package("nano"),
    );
    assert_success(&r);
    let p = find(&r, "p");
    assert_eq!(p.change, Change::Changed);
    assert_eq!(p.verification, Verification::Verified);
}

#[test]
fn a_set_with_one_invalid_record_is_an_error_in_plan_apply_and_audit() {
    let dir = trusted_root("multi-ver-invalid");
    let recipe = pkg_recipe(&dir, "kernel-core", "present");
    for bad in [
        // a prefix match among valid records
        "kernel-core|(none)|6.12.0|1.el10|aarch64\nkernel-core-garbage|(none)|1|1|aarch64\n",
        // a malformed record
        "kernel-core|(none)|6.12.0|1.el10|aarch64\nkernel-core|(none)||1|aarch64\n",
        // a duplicate
        "kernel-core|(none)|6.12.0|1.el10|aarch64\nkernel-core|(none)|6.12.0|1.el10|aarch64\n",
        // truncated: no final terminator
        "kernel-core|(none)|6.12.0|1.el10|aarch64\nkernel-core|(none)|6.12.0|2.el10|aarch64",
    ] {
        let answer = Output {
            completion: Completion::Exited(0),
            stdout: bad.as_bytes().to_vec(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        };
        let fake = FakeTarget::rocky9().with_query_results(vec![answer.clone()]);
        assert!(try_run_recipe_fake(&recipe, Mode::Plan, false, fake).is_err());
        let fake = FakeTarget::rocky9().with_query_results(vec![answer.clone()]);
        let r = run_recipe_fake(&recipe, Mode::Apply, true, fake);
        let p = find(&r, "p");
        assert_eq!(p.execution, Execution::Failed, "{bad:?}");
        assert_eq!(p.change, Change::None, "{bad:?}");
        assert!(package_changes(&r).is_empty());
        let fake = FakeTarget::rocky9().with_query_results(vec![answer]);
        assert_eq!(
            audit_status(&audit_fake(&recipe, fake)),
            AuditResourceStatus::Error,
            "{bad:?}"
        );
    }
}
