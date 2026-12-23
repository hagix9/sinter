//! v1.22.0 Phase 2-D: DNF's arch-qualified package name `NAME.ARCH`
//! (`glibc.i686`, `zlib.i686`, `libstdc++.i686`).
//!
//! Regression since v0.4.0: on an x86_64 EL host a `package` resource named
//! `glibc.i686` could not be managed. `rpm -q glibc.i686` answers records
//! whose NAME is `glibc`, and every name comparison (observation, install
//! transaction, removal, side effects) compared the whole requested text.
//!
//! Through the scripted target (production engine, model, targetfs and
//! result path; the fake models rpm's and dnf's `NAME.ARCH` handling) these
//! tests pin the contract:
//!
//! - an arch-qualified name manages exactly that architecture: absent beside
//!   another architecture of the name, installed by `dnf install NAME.ARCH`,
//!   idempotent, audited per architecture;
//! - `state: absent` on `NAME.ARCH` removes only that architecture and
//!   refuses (fails closed) a transaction that would remove another one;
//! - the bare name keeps its behaviour (every architecture is one installed
//!   set; `absent` with several instances is refused);
//! - a name whose last `.`-part is not an architecture (`python3.11`) is a
//!   plain name; APT names are never split;
//! - no version pinning: an older installed version is not upgraded.
//!
//! The local and the SSH target run the same resource, targetfs and parsing
//! code (only the command transport differs), so these runs cover both.

mod common;

use common::*;
use sinter::audit::{run_audit, AuditReport, AuditResourceStatus};
use sinter::engine::{Engine, Mode, RunOptions, RunReport, TargetSpec};
use sinter::executor::{Completion, FakeTarget, Output};
use sinter::fakepkg::FakePkg;
use sinter::model::load_model;
use sinter::package_effects::{EffectKind, Knowledge};
use sinter::result::{Change, Execution, Verification};
use std::path::{Path, PathBuf};

/// A recipe of package resources `(id, name, state)`.
fn recipe(dir: &Path, items: &[(&str, &str, &str)]) -> PathBuf {
    let mut s = String::from("version: 1\nresources:\n");
    for (id, name, state) in items {
        s.push_str(&format!(
            "  - id: {id}\n    type: package\n    with:\n      name: {name}\n      state: {state}\n"
        ));
    }
    write_recipe(dir, "r.yaml", &s)
}

fn one(dir: &Path, name: &str, state: &str) -> PathBuf {
    recipe(dir, &[("p", name, state)])
}

fn out(code: i32, stdout: &str, stderr: &str) -> Output {
    Output {
        completion: Completion::Exited(code),
        stdout: stdout.as_bytes().to_vec(),
        stderr: stderr.as_bytes().to_vec(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

/// An x86_64 EL 9 host with `name` installed for x86_64 and, for each entry
/// of `extra`, a further instance `(arch, version)`.
fn el9_with(name: &str, extra: &[(&str, &str)]) -> FakeTarget {
    let mut fake = FakeTarget::rocky9().with_package(name);
    fake.pkgdb.meta.insert(
        name.to_string(),
        FakePkg {
            duplicates: extra
                .iter()
                .map(|(a, v)| (a.to_string(), v.to_string()))
                .collect(),
            ..Default::default()
        },
    );
    fake
}

fn audit(recipe: &Path, fake: FakeTarget) -> AuditReport {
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

fn audit_status(r: &AuditReport, id: &str) -> AuditResourceStatus {
    r.resources.iter().find(|x| x.id == id).unwrap().status
}

/// Commands that change installed packages.
fn package_changes(r: &RunReport) -> Vec<Vec<String>> {
    r.commands
        .iter()
        .filter(|c| {
            let a = &c.args;
            let has = |w: &str| a.iter().any(|x| x == w);
            match c.program.as_str() {
                "/usr/bin/dnf" | "/usr/bin/apt-get" => {
                    (has("install") || has("remove"))
                        && !has("--assumeno")
                        && !has("--downloadonly")
                }
                "/usr/bin/rpm" => has("-e") && !has("--test"),
                "/usr/bin/sh" => has("sinter-erase"),
                _ => false,
            }
        })
        .map(|c| c.args.clone())
        .collect()
}

fn observation_args(name: &str) -> Vec<String> {
    [
        "-q",
        "--queryformat",
        "%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}\\n",
        "--",
        name,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

fn dnf5(mut fake: FakeTarget) -> FakeTarget {
    fake.program_outputs.insert(
        "/usr/bin/readlink".to_string(),
        out(0, "/usr/bin/dnf5\n", ""),
    );
    fake
}

// ------------------------------------------------------------ install side

#[test]
fn i686_beside_x86_64_is_absent_then_installed_by_its_arch_qualified_name() {
    let dir = trusted_root("multiarch-install");
    let r = one(&dir, "glibc.i686", "present");
    // Plan: the i686 instance is absent although glibc.x86_64 is installed.
    let plan = run_recipe_fake(&r, Mode::Plan, false, el9_with("glibc", &[]));
    assert_success(&plan);
    let p = find(&plan, "p");
    assert_eq!(p.change, Change::Changed, "{:?}", p.reason);
    assert!(plan
        .commands
        .iter()
        .any(|c| c.program == "/usr/bin/rpm" && c.args == observation_args("glibc.i686")));
    assert!(package_changes(&plan).is_empty());
    // Apply: `dnf install glibc.i686` (exact argv, the operand as written),
    // verified by the re-observation of exactly that architecture.
    let apply = run_recipe_fake(&r, Mode::Apply, true, el9_with("glibc", &[]));
    assert_success(&apply);
    let p = find(&apply, "p");
    assert_eq!(p.change, Change::Changed, "{:?}", p.reason);
    assert_eq!(p.verification, Verification::Verified);
    let changes = package_changes(&apply);
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0].last().map(String::as_str), Some("glibc.i686"));
    assert!(changes[0].iter().any(|a| a == "install"));
    // Audit before the install: drift for i686, compliant for x86_64.
    let both = recipe(
        &dir,
        &[
            ("x", "glibc.x86_64", "present"),
            ("i", "glibc.i686", "present"),
        ],
    );
    let a = audit(&both, el9_with("glibc", &[]));
    assert_eq!(audit_status(&a, "x"), AuditResourceStatus::Compliant);
    assert_eq!(audit_status(&a, "i"), AuditResourceStatus::Drift);
}

#[test]
fn both_architectures_installed_is_idempotent_for_each_name_form() {
    let dir = trusted_root("multiarch-both");
    let r = recipe(
        &dir,
        &[
            ("x", "glibc.x86_64", "present"),
            ("i", "glibc.i686", "present"),
            ("b", "glibc", "present"),
        ],
    );
    let fake = el9_with("glibc", &[("i686", "1.0")]);
    for mode in [Mode::Plan, Mode::Apply, Mode::Apply] {
        let rep = run_recipe_fake(&r, mode, true, fake.clone());
        assert_success(&rep);
        for id in ["x", "i", "b"] {
            assert_eq!(find(&rep, id).change, Change::None, "{mode:?} {id}");
        }
        assert!(package_changes(&rep).is_empty(), "{mode:?}");
        assert_eq!(mutation_command_count(&rep), 0, "{mode:?}");
    }
    let a = audit(&r, fake);
    for id in ["x", "i", "b"] {
        assert_eq!(audit_status(&a, id), AuditResourceStatus::Compliant, "{id}");
    }
}

#[test]
fn only_i686_installed_makes_x86_64_drift_and_bare_name_present() {
    let dir = trusted_root("multiarch-only-i686");
    let r = recipe(
        &dir,
        &[
            ("x", "zlib.x86_64", "present"),
            ("i", "zlib.i686", "present"),
            ("b", "zlib", "present"),
        ],
    );
    let mut fake = FakeTarget::rocky9().with_package("zlib");
    fake.pkgdb.meta.insert(
        "zlib".to_string(),
        FakePkg {
            arch: Some("i686".to_string()),
            ..Default::default()
        },
    );
    let a = audit(&r, fake.clone());
    assert_eq!(audit_status(&a, "x"), AuditResourceStatus::Drift);
    assert_eq!(audit_status(&a, "i"), AuditResourceStatus::Compliant);
    assert_eq!(audit_status(&a, "b"), AuditResourceStatus::Compliant);
    let plan = run_recipe_fake(&r, Mode::Plan, false, fake);
    assert_eq!(find(&plan, "x").change, Change::Changed);
    assert_eq!(find(&plan, "i").change, Change::None);
    assert_eq!(find(&plan, "b").change, Change::None);
}

#[test]
fn an_older_installed_version_of_the_arch_is_not_upgraded() {
    // No version pinning: `present` is met by any installed version of the
    // architecture; nothing upgrades it.
    let dir = trusted_root("multiarch-old-version");
    let r = one(&dir, "glibc.i686", "present");
    let fake = el9_with("glibc", &[("i686", "0.9")]);
    for mode in [Mode::Plan, Mode::Apply] {
        let rep = run_recipe_fake(&r, mode, true, fake.clone());
        assert_success(&rep);
        assert_eq!(find(&rep, "p").change, Change::None, "{mode:?}");
        assert!(package_changes(&rep).is_empty(), "{mode:?}");
        assert!(
            !rep.commands.iter().any(|c| c.program == "/usr/bin/dnf"),
            "{mode:?}: no resolution, no upgrade"
        );
    }
}

#[test]
fn several_versions_of_one_arch_follow_the_multi_instance_rules() {
    let dir = trusted_root("multiarch-multi-version");
    // Two i686 versions (installonly-like) beside x86_64.
    let fake = el9_with("kernel-devel", &[("i686", "1.1"), ("i686", "1.2")]);
    let present = one(&dir, "kernel-devel.i686", "present");
    let rep = run_recipe_fake(&present, Mode::Apply, true, fake.clone());
    assert_success(&rep);
    assert_eq!(find(&rep, "p").change, Change::None);
    assert!(package_changes(&rep).is_empty());
    // absent on the arch with two instances is refused like a bare name with
    // two instances, and counts only that architecture's instances.
    let absent = one(&dir, "kernel-devel.i686", "absent");
    let rep = run_recipe_fake(&absent, Mode::Apply, true, fake);
    let p = find(&rep, "p");
    assert_eq!(p.execution, Execution::Failed);
    assert_eq!(p.change, Change::None);
    let why = p.reason.clone().unwrap_or_default();
    assert!(why.contains("more than one installed instance"), "{why}");
    assert!(why.contains("2 instances"), "{why}");
    assert!(package_changes(&rep).is_empty());
}

#[test]
fn an_unavailable_arch_fails_with_dnfs_own_no_match_and_changes_nothing() {
    // EL 10 ships no i686 packages: dnf answers "no match". The refusal
    // names the cause; nothing is installed.
    let dir = trusted_root("multiarch-unavailable");
    let r = one(&dir, "glibc.i686", "present");
    let mut fake = el9_with("glibc", &[]);
    fake.dnf_dry_run_output = Some(out(
        1,
        "Last metadata expiration check: 0:30:00 ago on Wed Sep 16 10:28:01 2026.\nNo match for argument: glibc.i686\n",
        "Error: Unable to find a match: glibc.i686\n",
    ));
    let rep = run_recipe_fake(&r, Mode::Apply, true, fake);
    let p = find(&rep, "p");
    assert_eq!(p.execution, Execution::Failed);
    assert_eq!(p.change, Change::None);
    let why = p.reason.clone().unwrap_or_default();
    assert!(why.contains("glibc.i686"), "{why}");
    assert!(
        why.to_lowercase().contains("no package") || why.contains("match"),
        "{why}"
    );
    assert!(package_changes(&rep).is_empty());
}

#[test]
fn a_transaction_for_another_arch_is_refused_before_any_change() {
    // dnf resolving `glibc.i686` to an x86_64 row would install a package the
    // arch-exact re-observation can never confirm: refused (DNF-01).
    let dir = trusted_root("multiarch-wrong-row");
    let r = one(&dir, "glibc.i686", "present");
    let mut fake = FakeTarget::rocky9();
    fake.dnf_dry_run_output = Some(out(
        1,
        "Dependencies resolved.\n\
         ================================================================================\n \
         Package                Architecture     Version                 Repository        Size\n\
         ================================================================================\n\
         Installing:\n \
         glibc          x86_64           1.0-1.el9             baseos           1 k\n\n\
         Transaction Summary\n\
         ================================================================================\n\
         Install  1 Package\n\n\
         Total download size: 1 k\n\
         Installed size: 2 k\n",
        "Operation aborted.\n",
    ));
    let rep = run_recipe_fake(&r, Mode::Apply, true, fake.clone());
    let p = find(&rep, "p");
    assert_eq!(p.execution, Execution::Failed, "{:?}", p.reason);
    assert_eq!(p.change, Change::None);
    let why = p.reason.clone().unwrap_or_default();
    assert!(
        why.contains("installs glibc.x86_64 instead of the requested architecture"),
        "{why}"
    );
    assert!(package_changes(&rep).is_empty());
    // A sensitive resource names neither the request nor dnf's rows.
    let s = write_recipe(
        &dir,
        "s.yaml",
        "version: 1\nresources:\n  - id: p\n    type: package\n    sensitive: true\n    with:\n      name: glibc.i686\n      state: present\n",
    );
    let rep = run_recipe_fake(&s, Mode::Apply, true, fake);
    let p = find(&rep, "p");
    assert_eq!(p.execution, Execution::Failed);
    let why = p.reason.clone().unwrap_or_default();
    assert!(!why.contains("glibc") && !why.contains("i686"), "{why}");
    assert!(package_changes(&rep).is_empty());
}

#[test]
fn a_record_of_another_arch_in_the_observation_fails_closed() {
    // rpm filters by the operand; a record of another architecture in the
    // answer is not a state Sinter can trust.
    let dir = trusted_root("multiarch-wrong-record");
    let r = one(&dir, "glibc.i686", "present");
    for answer in [
        "glibc|(none)|1.0|1.el9|x86_64\n",
        "glibc|(none)|1.0|1.el9|i686\nglibc|(none)|1.0|1.el9|x86_64\n",
        "glibc.i686|(none)|1.0|1.el9|i686\n",
    ] {
        let mut fake = FakeTarget::rocky9();
        fake.query_results.push_back(out(0, answer, ""));
        let rep = run_recipe_fake(&r, Mode::Apply, true, fake);
        let p = find(&rep, "p");
        assert_eq!(p.execution, Execution::Failed, "{answer:?}");
        assert!(
            p.reason
                .clone()
                .unwrap_or_default()
                .contains("named a different package"),
            "{answer:?}: {:?}",
            p.reason
        );
        assert!(package_changes(&rep).is_empty());
    }
}

// ------------------------------------------------------------ removal side

#[test]
fn absent_on_i686_removes_only_the_i686_instance_with_rpm_e() {
    // DNF4 exact removal: `rpm -e` of the i686 instance's own NEVRA; the
    // after-check proves exactly that one instance left and nothing else.
    let dir = trusted_root("multiarch-remove-i686");
    let r = one(&dir, "zlib.i686", "absent");
    let fake = el9_with("zlib", &[("i686", "1.0")]);
    let plan = run_recipe_fake(&r, Mode::Plan, false, fake.clone());
    assert_success(&plan);
    assert_eq!(find(&plan, "p").change, Change::Changed);
    let rep = run_recipe_fake(&r, Mode::Apply, true, fake.clone());
    assert_success(&rep);
    let p = find(&rep, "p");
    assert_eq!(p.change, Change::Changed, "{:?}", p.reason);
    assert_eq!(p.execution, Execution::Succeeded);
    let changes = package_changes(&rep);
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(
        changes[0].last().map(String::as_str),
        Some("zlib-1.0-1.el9.i686"),
        "{changes:?}"
    );
    // The bare name and x86_64 stay satisfied (only i686 was named).
    let rest = recipe(
        &dir,
        &[
            ("x", "zlib.x86_64", "present"),
            ("i", "zlib.i686", "absent"),
        ],
    );
    let a = audit(&rest, fake);
    assert_eq!(audit_status(&a, "x"), AuditResourceStatus::Compliant);
    assert_eq!(audit_status(&a, "i"), AuditResourceStatus::Drift);
}

#[test]
fn absent_on_an_arch_that_is_not_installed_changes_nothing() {
    let dir = trusted_root("multiarch-absent-noop");
    let r = one(&dir, "zlib.i686", "absent");
    for mode in [Mode::Plan, Mode::Apply] {
        let rep = run_recipe_fake(&r, mode, true, el9_with("zlib", &[]));
        assert_success(&rep);
        assert_eq!(find(&rep, "p").change, Change::None);
        assert!(package_changes(&rep).is_empty());
    }
}

#[test]
fn bare_name_absent_with_two_architectures_is_still_refused() {
    let dir = trusted_root("multiarch-bare-absent");
    let r = one(&dir, "zlib", "absent");
    let rep = run_recipe_fake(&r, Mode::Apply, true, el9_with("zlib", &[("i686", "1.0")]));
    let p = find(&rep, "p");
    assert_eq!(p.execution, Execution::Failed);
    let why = p.reason.clone().unwrap_or_default();
    assert!(why.contains("2 instances"), "{why}");
    assert!(package_changes(&rep).is_empty());
}

fn dnf5_zlib_preview(rows: &str, count: usize) -> Output {
    out(
        1,
        &format!(
            "Package Arch    Version     Repository      Size\nRemoving:\n{rows}\nTransaction Summary:\nRemoving:           {count} package{}\n",
            if count == 1 { "" } else { "s" }
        ),
        "After this operation, 1.0 KiB will be freed (install 0 B, remove 1.0 KiB).\nOperation aborted by the user.\n",
    )
}

const ZLIB_I686_ROW: &str = " zlib    i686    1.0-1.el9  @System    1.0 KiB\n";
const ZLIB_X86_ROW: &str = " zlib    x86_64  1.0-1.el9  @System    1.0 KiB\n";

fn zlib_inventory(both: bool) -> Output {
    let mut s = String::from("zlib\t1.0-1.el9\tx86_64\n");
    if both {
        s.push_str("zlib\t1.0-1.el9\ti686\n");
    }
    out(0, &s, "")
}

#[test]
fn dnf5_absent_on_i686_removes_only_i686() {
    let dir = trusted_root("multiarch-dnf5-remove");
    let r = one(&dir, "zlib.i686", "absent");
    let mut fake = dnf5(el9_with("zlib", &[("i686", "1.0")]));
    fake.dnf_remove_preview_results = vec![
        dnf5_zlib_preview(ZLIB_I686_ROW, 1),
        dnf5_zlib_preview(ZLIB_I686_ROW, 1),
    ]
    .into();
    fake.rpm_qa_results = vec![
        zlib_inventory(true),
        zlib_inventory(true),
        zlib_inventory(true),
        zlib_inventory(false),
    ]
    .into();
    let rep = run_recipe_fake(&r, Mode::Apply, true, fake);
    let p = find(&rep, "p");
    assert_eq!(p.change, Change::Changed, "{:?}", p.reason);
    assert_eq!(p.execution, Execution::Succeeded, "{:?}", p.reason);
    let changes = package_changes(&rep);
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0].last().map(String::as_str), Some("zlib.i686"));
    assert!(changes[0].iter().any(|a| a == "--no-autoremove"));
}

#[test]
fn dnf5_preview_that_also_removes_x86_64_is_refused_before_any_change() {
    let dir = trusted_root("multiarch-dnf5-other-arch");
    let r = one(&dir, "zlib.i686", "absent");
    let both_rows = format!("{ZLIB_I686_ROW}{ZLIB_X86_ROW}");
    let mut fake = dnf5(el9_with("zlib", &[("i686", "1.0")]));
    fake.dnf_remove_preview_results = vec![
        dnf5_zlib_preview(&both_rows, 2),
        dnf5_zlib_preview(&both_rows, 2),
    ]
    .into();
    fake.rpm_qa_results = vec![
        zlib_inventory(true),
        zlib_inventory(true),
        zlib_inventory(true),
    ]
    .into();
    let rep = run_recipe_fake(&r, Mode::Apply, true, fake);
    let p = find(&rep, "p");
    assert_eq!(p.change, Change::None);
    assert_eq!(p.execution, Execution::Failed, "{:?}", p.reason);
    assert!(
        p.reason
            .clone()
            .unwrap_or_default()
            .contains("not requested"),
        "{:?}",
        p.reason
    );
    assert!(package_changes(&rep).is_empty());
}

// --------------------------------------------------------- mixed and names

#[test]
fn a_recipe_mixing_architectures_plans_applies_and_audits_consistently() {
    let dir = trusted_root("multiarch-mixed");
    let r = recipe(
        &dir,
        &[
            ("gx", "glibc.x86_64", "present"),
            ("gi", "glibc.i686", "present"),
            ("zi", "zlib.i686", "absent"),
            ("z", "zlib", "present"),
            ("sx", "libstdc++.i686", "present"),
        ],
    );
    let host = || {
        let mut f = el9_with("glibc", &[]);
        f.packages.insert("zlib".to_string());
        f.pkgdb.meta.insert(
            "zlib".to_string(),
            FakePkg {
                duplicates: vec![("i686".to_string(), "1.0".to_string())],
                ..Default::default()
            },
        );
        f.packages.insert("libstdc++".to_string());
        f
    };
    let expect = [
        ("gx", Change::None),
        ("gi", Change::Changed),
        ("zi", Change::Changed),
        ("z", Change::None),
        ("sx", Change::Changed),
    ];
    let plan = run_recipe_fake(&r, Mode::Plan, false, host());
    assert_success(&plan);
    for (id, c) in expect {
        assert_eq!(find(&plan, id).change, c, "plan {id}");
    }
    let a = audit(&r, host());
    for (id, c) in expect {
        let want = if c == Change::None {
            AuditResourceStatus::Compliant
        } else {
            AuditResourceStatus::Drift
        };
        assert_eq!(audit_status(&a, id), want, "audit {id}");
    }
    let apply = run_recipe_fake(&r, Mode::Apply, true, host());
    assert_success(&apply);
    for (id, c) in expect {
        assert_eq!(find(&apply, id).change, c, "apply {id}");
    }
    let changes = package_changes(&apply);
    let operands: Vec<&str> = changes
        .iter()
        .filter_map(|a| a.last().map(String::as_str))
        .collect();
    assert_eq!(
        operands,
        vec!["glibc.i686", "zlib-1.0-1.el9.i686", "libstdc++.i686"],
        "{changes:?}"
    );
}

#[test]
fn a_dotted_name_that_is_not_an_architecture_is_a_plain_name() {
    // `python3.11`: `11` is not an architecture, so the whole text is the
    // package name everywhere.
    let dir = trusted_root("multiarch-python311");
    let r = one(&dir, "python3.11", "present");
    let rep = run_recipe_fake(&r, Mode::Apply, true, FakeTarget::rocky9());
    assert_success(&rep);
    let p = find(&rep, "p");
    assert_eq!(p.change, Change::Changed, "{:?}", p.reason);
    assert_eq!(p.verification, Verification::Verified);
    let changes = package_changes(&rep);
    assert_eq!(changes[0].last().map(String::as_str), Some("python3.11"));
    let again = run_recipe_fake(
        &r,
        Mode::Apply,
        true,
        FakeTarget::rocky9().with_package("python3.11"),
    );
    assert_success(&again);
    assert_eq!(find(&again, "p").change, Change::None);
}

#[test]
fn apt_names_are_never_split_and_debian_multiarch_is_an_invalid_name() {
    let dir = trusted_root("multiarch-apt");
    // A dotted APT name is passed and matched verbatim.
    let r = one(&dir, "libfoo.i686", "present");
    let rep = run_recipe_fake(
        &r,
        Mode::Plan,
        false,
        FakeTarget::ubuntu2404().with_package("libfoo.i686"),
    );
    assert_success(&rep);
    assert_eq!(find(&rep, "p").change, Change::None);
    assert!(rep
        .commands
        .iter()
        .any(|c| c.program == "/usr/bin/dpkg-query"
            && c.args.last().map(String::as_str) == Some("libfoo.i686")));
    // Debian's `pkg:arch` is not supported: an invalid name at load.
    let bad = one(&dir, "libc6:i386", "present");
    let e = load_model(&bad).unwrap_err();
    assert!(e.message.contains("invalid package name"), "{}", e.message);
}

// ------------------------------------------------------------ side effects

fn fx(r: &RunReport) -> &sinter::package_effects::PackageSideEffects {
    r.package_effects
        .get(&("p".to_string(), None))
        .expect("a side-effect report")
}

#[test]
fn side_effects_treat_the_arch_qualified_name_as_the_requested_package() {
    let dir = trusted_root("multiarch-effects");
    let r = one(&dir, "glibc.i686", "present");
    let rep = run_recipe_fake(&r, Mode::Apply, true, el9_with("glibc", &[]));
    assert_success(&rep);
    let f = fx(&rep);
    for k in [&f.preview, f.actual.as_ref().unwrap()] {
        let Knowledge::Determined { set, .. } = k else {
            panic!("not determined: {k:?}");
        };
        assert!(set.requested.is_some(), "{k:?}");
        assert!(
            set.of_kind(EffectKind::Install).is_empty(),
            "the requested i686 package is not a dependency install: {k:?}"
        );
        assert!(set.others.is_empty(), "{k:?}");
    }
    assert_eq!(
        f.comparison(),
        Some(sinter::package_effects::Comparison::Match)
    );
}

#[test]
fn side_effects_show_another_architecture_as_another_package() {
    // Installing glibc.i686 also brings libgcc.i686 (a dependency) and the
    // resolver installs glibc.x86_64 too: both are other packages.
    let dir = trusted_root("multiarch-effects-other");
    let r = one(&dir, "glibc.i686", "present");
    let mut fake = FakeTarget::rocky9();
    fake.dnf_dry_run_output = Some(out(
        1,
        "Dependencies resolved.\n\
         ================================================================================\n \
         Package                Architecture     Version                 Repository        Size\n\
         ================================================================================\n\
         Installing:\n \
         glibc          i686             1.0-1.el9             baseos           1 k\n\
         Installing dependencies:\n \
         glibc          x86_64           1.0-1.el9             baseos           1 k\n \
         libgcc         i686             1.0-1.el9             baseos           1 k\n\n\
         Transaction Summary\n\
         ================================================================================\n\
         Install  3 Packages\n\n\
         Total download size: 3 k\n\
         Installed size: 6 k\n",
        "Operation aborted.\n",
    ));
    let rep = run_recipe_fake(&r, Mode::Plan, false, fake.clone());
    assert_success(&rep);
    let rep = run_recipe_fake(&r, Mode::Apply, true, fake);
    let f = fx(&rep);
    let Knowledge::Determined { set, .. } = &f.preview else {
        panic!("not determined: {:?}", f.preview);
    };
    assert!(set.requested.is_some());
    let installs: Vec<(String, Option<String>)> = set
        .of_kind(EffectKind::Install)
        .into_iter()
        .map(|e| (e.name.clone(), e.arch.clone()))
        .collect();
    assert_eq!(
        installs,
        vec![
            ("glibc".to_string(), Some("x86_64".to_string())),
            ("libgcc".to_string(), Some("i686".to_string())),
        ]
    );
}
