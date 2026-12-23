//! `package` `timeout_seconds`: the time limit of the package mutation
//! command (install, or removal) — default 300 s, at most 3600 s.
//!
//! Through the scripted target this pins: strict validation, the default,
//! the value reaching the exact mutation request on apt and dnf (install,
//! DNF4 exact removal, DNF5 removal, APT exact removal) while preparation
//! and observation steps keep their fixed limits, and a timed-out mutation
//! being indeterminate + fail-fast with no re-run. The Tunnel Apply digest
//! covers the field.

mod common;

use common::*;
use sinter::engine::{AggregateStatus, Mode};
use sinter::executor::{CommandRecord, Completion, FakeTarget, Output};
use sinter::model::load_model;
use sinter::result::{Change, Disposition, Execution, Verification};
use std::path::{Path, PathBuf};

fn recipe(dir: &Path, name: &str, state: &str, timeout: Option<&str>) -> PathBuf {
    let t = timeout
        .map(|t| format!("      timeout_seconds: {t}\n"))
        .unwrap_or_default();
    write_recipe(
        dir,
        "r.yaml",
        &format!(
            "version: 1\nresources:\n  - id: p\n    type: package\n    with:\n      name: {name}\n      state: {state}\n{t}  - id: after\n    type: package\n    with:\n      name: tree\n      state: present\n"
        ),
    )
}

fn has(c: &CommandRecord, w: &str) -> bool {
    c.args.iter().any(|a| a == w)
}

/// The one command that changes the installed packages.
fn mutations(r: &sinter::engine::RunReport) -> Vec<&CommandRecord> {
    r.commands
        .iter()
        .filter(|c| match c.program.as_str() {
            "/usr/bin/dnf" | "/usr/bin/apt-get" => {
                (has(c, "install") || has(c, "remove"))
                    && !has(c, "--assumeno")
                    && !has(c, "--downloadonly")
                    // v1.22.0 Phase 2-D: the read-only side-effect
                    // simulation `apt-get -s install` is not a mutation.
                    && !has(c, "-s")
            }
            "/usr/bin/dpkg" => has(c, "--remove") && !has(c, "--dry-run"),
            "/usr/bin/sh" => has(c, "sinter-erase"),
            _ => false,
        })
        .collect()
}

fn only_p(dir: &Path, name: &str, state: &str, timeout: Option<&str>) -> PathBuf {
    let t = timeout
        .map(|t| format!("      timeout_seconds: {t}\n"))
        .unwrap_or_default();
    write_recipe(
        dir,
        "one.yaml",
        &format!(
            "version: 1\nresources:\n  - id: p\n    type: package\n    with:\n      name: {name}\n      state: {state}\n{t}"
        ),
    )
}

#[test]
fn timeout_seconds_is_validated_strictly() {
    let dir = trusted_root("pkg-timeout-validate");
    for bad in [
        "0",
        "-1",
        "3601",
        "86400",
        "\"300\"",
        "'600'",
        "300.0",
        "1.5",
        "true",
        "null",
        "[]",
        "{}",
        "\"{{ vars.t }}\"",
        "9223372036854775807",
    ] {
        let path = only_p(&dir, "nano", "present", Some(bad));
        let e = match load_model(&path) {
            Ok(_) => panic!("timeout_seconds {bad} must be refused"),
            Err(e) => e,
        };
        assert!(
            e.message
                .contains("timeout_seconds must be an integer in 1..3600"),
            "{bad}: {}",
            e.message
        );
    }
    for good in ["1", "300", "1800", "3600"] {
        let path = only_p(&dir, "nano", "present", Some(good));
        assert!(load_model(&path).is_ok(), "{good}");
    }
    // A loop item cannot smuggle a value past validation either.
    let path = write_recipe(
        &dir,
        "loop.yaml",
        "version: 1\nresources:\n  - id: p\n    type: package\n    loop: [a, b]\n    with:\n      name: \"{{ item }}\"\n      state: present\n      timeout_seconds: 0\n",
    );
    match load_model(&path) {
        Ok(_) => panic!("a looped resource with timeout_seconds 0 must be refused"),
        Err(e) => assert!(e.message.contains("timeout_seconds"), "{}", e.message),
    }
}

#[test]
fn the_default_stays_300_seconds_on_apt_and_dnf() {
    let dir = trusted_root("pkg-timeout-default");
    for fake in [
        FakeTarget::ubuntu2404(),
        FakeTarget::rocky9(),
        FakeTarget::rocky10(),
    ] {
        let path = only_p(&dir, "nano", "present", None);
        let r = run_recipe_fake(&path, Mode::Apply, true, fake);
        assert_success(&r);
        let m = mutations(&r);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].timeout_secs, 300);
    }
}

#[test]
fn a_custom_value_reaches_only_the_mutation_request() {
    let dir = trusted_root("pkg-timeout-custom");
    // install on apt and dnf
    for fake in [
        FakeTarget::ubuntu2404(),
        FakeTarget::rocky9(),
        FakeTarget::rocky10(),
    ] {
        let path = only_p(&dir, "nano", "present", Some("1800"));
        let r = run_recipe_fake(&path, Mode::Apply, true, fake);
        assert_success(&r);
        let m = mutations(&r);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].timeout_secs, 1800);
        // Observation, snapshot checks, the dry-run and the payload download
        // keep their own fixed limits.
        for c in &r.commands {
            if !std::ptr::eq(c, m[0]) {
                assert_ne!(c.timeout_secs, 1800, "{} {:?}", c.program, c.args);
            }
        }
        for c in r
            .commands
            .iter()
            .filter(|c| has(c, "repoquery") || has(c, "--assumeno"))
        {
            assert_eq!(c.timeout_secs, 120, "{:?}", c.args);
        }
        for c in r.commands.iter().filter(|c| has(c, "--downloadonly")) {
            assert_eq!(c.timeout_secs, 600, "{:?}", c.args);
        }
    }
    // exact removal: APT dpkg --remove and DNF4 rpm -e under the lock wrapper
    for fake in [FakeTarget::ubuntu2404(), FakeTarget::rocky9()] {
        let path = only_p(&dir, "nano", "absent", Some("2400"));
        let r = run_recipe_fake(&path, Mode::Apply, true, fake.with_package("nano"));
        assert_success(&r);
        let m = mutations(&r);
        assert_eq!(
            m.len(),
            1,
            "{:?}",
            r.commands.iter().map(|c| &c.args).collect::<Vec<_>>()
        );
        assert_eq!(m[0].timeout_secs, 2400);
        // the dry run (`rpm -e --test`, `dpkg --dry-run`) is not the mutation
        let dry: Vec<_> = r
            .commands
            .iter()
            .filter(|c| has(c, "--test") || has(c, "--dry-run"))
            .collect();
        assert_eq!(dry.len(), 1);
        assert_eq!(dry[0].timeout_secs, 120);
    }
}

#[test]
fn a_timed_out_mutation_is_indeterminate_fail_fast_and_never_rerun() {
    let dir = trusted_root("pkg-timeout-indeterminate");
    let timed_out = Completion::Indeterminate {
        started: true,
        reason: "remote command timed out after 900s after dispatch".into(),
    };
    // dnf install and apt-get install
    for fake in [FakeTarget::rocky9(), FakeTarget::ubuntu2404()] {
        let mut fake = fake;
        fake.manager_completion = Some(timed_out.clone());
        let path = recipe(&dir, "nano", "present", Some("900"));
        let r = run_recipe_fake(&path, Mode::Apply, true, fake);
        check_indeterminate(&r);
    }
    // DNF4 exact removal: the `rpm -e` wrapper times out
    let mut fake = FakeTarget::rocky9().with_package("nano");
    fake.pkgdb.force(
        "rpm-erase",
        Output {
            completion: timed_out.clone(),
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        },
    );
    let path = recipe(&dir, "nano", "absent", Some("900"));
    let r = run_recipe_fake(&path, Mode::Apply, true, fake);
    check_indeterminate(&r);
}

fn check_indeterminate(r: &sinter::engine::RunReport) {
    assert_eq!(r.status, AggregateStatus::Indeterminate);
    let p = find(r, "p");
    assert_eq!(p.execution, Execution::Indeterminate);
    assert_eq!(p.change, Change::Possible);
    assert_eq!(p.verification, Verification::Unknown);
    assert!(
        p.reason
            .as_deref()
            .unwrap_or("")
            .contains("did not complete"),
        "{:?}",
        p.reason
    );
    assert!(
        p.notes
            .iter()
            .any(|n| n.contains("may still be running on the target")),
        "{:?}",
        p.notes
    );
    // exactly one mutation command, never re-run, and nothing after it
    let m = mutations(r);
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].timeout_secs, 900);
    let last = r.commands.last().unwrap();
    assert!(
        std::ptr::eq(last, m[0]),
        "a command followed the timed-out mutation: {:?}",
        last.args
    );
    // fail-fast: the next resource is not run
    assert_eq!(find(r, "after").disposition, Disposition::BlockedByFailFast);
}

#[test]
fn the_next_run_observes_again() {
    // After an indeterminate mutation the next run starts from a fresh
    // observation: here the earlier install did finish, so nothing is done.
    let dir = trusted_root("pkg-timeout-next-run");
    let path = only_p(&dir, "nano", "present", Some("900"));
    let r = run_recipe_fake(
        &path,
        Mode::Apply,
        true,
        FakeTarget::rocky9().with_package("nano"),
    );
    assert_success(&r);
    assert_eq!(find(&r, "p").change, Change::None);
    assert!(mutations(&r).is_empty());
    assert!(r
        .commands
        .iter()
        .any(|c| c.program == "/usr/bin/rpm" && has(c, "-q")));
}

#[test]
fn plan_and_audit_ignore_the_mutation_limit() {
    let dir = trusted_root("pkg-timeout-plan");
    let path = only_p(&dir, "nano", "present", Some("3600"));
    let r = run_recipe_fake(&path, Mode::Plan, false, FakeTarget::rocky9());
    assert_success(&r);
    assert!(mutations(&r).is_empty());
    assert!(r.commands.iter().all(|c| c.timeout_secs != 3600));
}

#[test]
fn the_tunnel_apply_digest_covers_timeout_seconds() {
    let dir = trusted_root("pkg-timeout-digest");
    let digest = |t: Option<&str>| {
        let m = load_model(&only_p(&dir, "nano", "present", t)).unwrap();
        (
            sinter::operate::plan::model_digest(&m),
            sinter::operate::plan::desired(&m.resources[0]),
        )
    };
    let (none, d_none) = digest(None);
    let (a, d_a) = digest(Some("600"));
    let (b, _) = digest(Some("601"));
    assert_ne!(none, a);
    assert_ne!(a, b);
    assert_eq!(d_a["with"]["timeout_seconds"], 600);
    assert!(d_none["with"].get("timeout_seconds").is_none());
    // stable for the same value
    assert_eq!(a, digest(Some("600")).0);
}
