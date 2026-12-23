//! v1.22.0 P2A-04: `user.comment` (GECOS) and `password_locked` /
//! `password_aging` without `password_hash`.
//!
//! Production engine, resource, audit and output code against the scripted
//! target ([`FakeTarget`]), whose shadow-utils model follows the documented
//! behaviour of `useradd -c`, `usermod -c`, `usermod -L` and `chage`. The
//! real tools on each distribution are left to the real-host stage.
mod common;

use common::*;
use sinter::audit::{AuditReport, AuditResourceStatus};
use sinter::engine::{Mode, RunReport};
use sinter::executor::FakeTarget;
use sinter::result::{Change, Execution, Verification};
use std::path::{Path, PathBuf};

const HASH: &str = "$6$saltsalt$0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwx";

fn recipe(label: &str, with: &str) -> PathBuf {
    let dir = trusted_root(label);
    write_recipe(
        &dir,
        "r.yaml",
        &format!(
            "version: 1\nresources:\n  - id: u\n    type: user\n    with:\n      name: app\n{}",
            with
        ),
    )
}

fn load_err(label: &str, with: &str) -> String {
    match sinter::model::load_model(&recipe(label, with)) {
        Ok(_) => panic!("{label}: the recipe loaded"),
        Err(e) => e.message,
    }
}

/// Rocky Linux 10 x86_64 (a measured platform of the fence forms) with the
/// local user `app` (uid 990) and its group.
fn target() -> FakeTarget {
    FakeTarget::rocky10()
        .with_fake_fs()
        .with_group("app", 990)
        .with_user("app", 990, 990, "/home/app", "/usr/sbin/nologin")
        .with_executable("/usr/bin/chage")
        .with_executable("/usr/sbin/usermod")
        .with_shadow("app", HASH)
}

/// Every account command the run dispatched: `basename arg arg`.
fn cmds(r: &RunReport) -> Vec<String> {
    r.commands
        .iter()
        .filter_map(|c| {
            let b = c.program.rsplit('/').next().unwrap_or("");
            matches!(
                b,
                "useradd" | "usermod" | "userdel" | "chage" | "chpasswd" | "gpasswd"
            )
            .then(|| format!("{} {}", b, c.args.join(" ")))
        })
        .collect()
}

/// Every account command the scripted target received (also those the
/// report does not list): `program arg arg`.
fn calls(t: &FakeTarget) -> Vec<String> {
    t.accounts
        .calls
        .lock()
        .unwrap()
        .iter()
        .map(|(p, a, _)| format!("{} {}", p, a.join(" ")).trim().to_string())
        .collect()
}

fn apply(r: &Path, t: FakeTarget) -> RunReport {
    run_recipe_fake(r, Mode::Apply, true, t)
}

fn plan(r: &Path, t: FakeTarget) -> RunReport {
    run_recipe_fake(r, Mode::Plan, true, t)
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

/// The refusal of a plan (an error) and of an apply (a failed resource
/// without change and without account commands).
fn refused(r: &Path, t: FakeTarget, needle: &str) {
    let e = try_run_recipe_fake(r, Mode::Plan, true, t.clone())
        .err()
        .unwrap_or_else(|| panic!("plan was not refused ({needle})"))
        .message;
    assert!(e.contains(needle), "{e}");
    match try_run_recipe_fake(r, Mode::Apply, true, t.clone()) {
        Err(e) => assert!(e.message.contains(needle), "{}", e.message),
        Ok(rep) => {
            let u = find(&rep, "u");
            assert_ne!(u.execution, Execution::Succeeded);
            assert_eq!(u.change, Change::None);
            assert!(
                u.reason.as_deref().unwrap_or("").contains(needle),
                "{:?}",
                u.reason
            );
            assert!(cmds(&rep).is_empty(), "{:?}", cmds(&rep));
        }
    }
    assert!(calls(&t).is_empty(), "{:?}", calls(&t));
}

// ---------------------------------------------------------------------------
// comment
// ---------------------------------------------------------------------------

#[test]
fn comment_literals_are_validated() {
    for (label, v) in [
        ("c-colon", "\"a:b\""),
        ("c-nl", "\"a\\nb\""),
        ("c-tab", "\"a\\tb\""),
        ("c-utf8", "\"Ünïcode\""),
        ("c-long", &format!("\"{}\"", "x".repeat(256))),
    ] {
        let e = load_err(label, &format!("      comment: {}\n", v));
        assert!(
            e.contains("comment must be printable ASCII"),
            "{label}: {e}"
        );
    }
    let e = load_err("c-num", "      comment: [a]\n");
    assert!(e.contains("comment must be a string"), "{e}");
    for v in [
        "\"App user,Room 1,,\"",
        "\"\"",
        &format!("\"{}\"", "x".repeat(255)),
    ] {
        sinter::model::load_model(&recipe("c-ok", &format!("      comment: {}\n", v))).unwrap();
    }
    // An interpolated value is held to the same rule when it is evaluated.
    let dir = trusted_root("c-var");
    let p = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nvars:\n  c: { value: \"a:b\" }\nresources:\n  - id: u\n    type: user\n    with:\n      name: app\n      comment: \"{{ vars.c }}\"\n",
    );
    let e = match sinter::model::load_model(&p) {
        Err(e) => e.message,
        Ok(_) => {
            try_run_recipe_fake(&p, Mode::Plan, true, target())
                .err()
                .expect("refused")
                .message
        }
    };
    assert!(e.contains("not a valid GECOS comment"), "{e}");
}

#[test]
fn comment_is_set_with_usermod_and_useradd_and_converges() {
    let r = recipe("c-mod", "      comment: \"App user,ops\"\n");
    let p = plan(&r, target());
    let u = find(&p, "u");
    assert_eq!(u.change, Change::Changed);
    let d = format!("{:?}", u.diff);
    assert!(d.contains("comment=") && d.contains("App user,ops"), "{d}");
    assert!(cmds(&p).is_empty());

    let rep = apply(&r, target());
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Succeeded, "{:?}", u.reason);
    assert_eq!(u.verification, Verification::Verified);
    assert_eq!(cmds(&rep), ["usermod -c App user,ops app"]);

    let mut t = target();
    t.accounts.gecos.insert("app".into(), "App user,ops".into());
    let rep = apply(&r, t);
    assert_eq!(find(&rep, "u").change, Change::None);
    assert!(cmds(&rep).is_empty());

    // A new user gets it from useradd.
    let r = recipe(
        "c-add",
        "      uid: 1500\n      group: app\n      comment: \"New one\"\n",
    );
    let rep = apply(&r.with_file_name("r.yaml"), {
        let mut t = target();
        t.accounts.users.retain(|u| u.name != "app");
        t
    });
    assert_eq!(
        find(&rep, "u").execution,
        Execution::Succeeded,
        "{:?}",
        find(&rep, "u").reason
    );
    assert_eq!(cmds(&rep), ["useradd -u 1500 -g app -c New one -M app"]);
}

#[test]
fn comment_is_audited_only_when_declared() {
    let r = recipe("c-audit", "      comment: wanted\n");
    let a = audit(&r, target());
    assert_eq!(a.resources[0].status, AuditResourceStatus::Drift);
    assert!(a.resources[0]
        .details
        .iter()
        .any(|d| d.dimension == "comment"));
    let r = recipe("c-audit2", "      shell: /usr/sbin/nologin\n");
    let mut t = target();
    t.accounts.gecos.insert("app".into(), "anything".into());
    let a = audit(&r, t);
    assert_ne!(a.resources[0].status, AuditResourceStatus::Drift);
    assert!(!a.resources[0]
        .details
        .iter()
        .any(|d| d.dimension == "comment"));
}

// ---------------------------------------------------------------------------
// password_locked / password_aging without password_hash
// ---------------------------------------------------------------------------

#[test]
fn lock_and_aging_without_a_hash_load_with_their_rules() {
    sinter::model::load_model(&recipe("l-ok", "      password_locked: true\n")).unwrap();
    sinter::model::load_model(&recipe(
        "a-ok",
        "      password_aging: { max_days: 90, expire_date: -1 }\n",
    ))
    .unwrap();
    for (label, with, needle) in [
        (
            "a-last",
            "      password_aging: { last_change: 0 }\n",
            "last_change only with password_hash",
        ),
        (
            "a-empty",
            "      password_aging: {}\n",
            "must name one or more of",
        ),
        (
            "a-unknown",
            "      password_aging: { max_age: 3 }\n",
            "must name one or more of",
        ),
        (
            "a-range",
            "      password_aging: { max_days: -2 }\n",
            "must be an integer",
        ),
        (
            "l-str",
            "      password_locked: \"true\"\n",
            "password_locked must be the literal true or false",
        ),
        (
            "l-absent",
            "      state: absent\n      password_locked: true\n",
            "cannot be combined with state: absent",
        ),
    ] {
        let e = load_err(label, with);
        assert!(e.contains(needle), "{label}: {e}");
    }
}

#[test]
fn lock_without_a_hash_runs_usermod_l_only_and_converges() {
    let r = recipe("l-run", "      password_locked: true\n");
    let p = plan(&r, target());
    let u = find(&p, "u");
    assert_eq!(u.change, Change::Changed);
    assert!(
        u.notes
            .iter()
            .any(|n| n.contains("password_locked: false -> true")),
        "{:?}",
        u.notes
    );
    assert!(
        u.notes.iter().any(|n| n.contains("no expiry fence")),
        "{:?}",
        u.notes
    );
    assert!(
        !format!("{:?}", u).contains("$6$"),
        "the stored hash is never shown"
    );

    let t = target();
    let rep = apply(&r, t.clone());
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Succeeded, "{:?}", u.reason);
    assert_eq!(u.verification, Verification::Verified);
    assert_eq!(calls(&t), ["usermod -L -- app"], "no fence, no chpasswd");

    // Locked already: a hash, or no password at all (`!!`, `!`, `!*`).
    for field in [format!("!{}", HASH), "!!".into(), "!".into(), "!*".into()] {
        let t = target().with_shadow("app", &field);
        let rep = apply(&r, t.clone());
        assert_eq!(find(&rep, "u").change, Change::None, "{field}");
        assert!(calls(&t).is_empty(), "{field}: {:?}", calls(&t));
    }
    // `*` (no password, not locked) is locked to `!*` and then converges.
    let t = target().with_shadow("app", "*");
    let rep = apply(&r, t.clone());
    assert_eq!(calls(&t), ["usermod -L -- app"]);
    assert_eq!(find(&rep, "u").verification, Verification::Verified);
}

#[test]
fn false_never_unlocks_and_audit_reports_it() {
    let r = recipe("l-false", "      password_locked: false\n");
    let locked = || target().with_shadow("app", &format!("!{}", HASH));
    let t = locked();
    let rep = apply(&r, t.clone());
    let u = find(&rep, "u");
    assert_eq!(u.change, Change::None);
    assert!(
        u.notes.iter().any(|n| n.contains("Sinter never unlocks")),
        "{:?}",
        u.notes
    );
    assert!(calls(&t).is_empty());
    let a = audit(&r, locked());
    assert_eq!(a.resources[0].status, AuditResourceStatus::Drift);
    assert!(a.resources[0]
        .details
        .iter()
        .any(|d| d.dimension == "password_locked"));
    // Unlocked and false: compliant.
    let a = audit(&r, target());
    assert_ne!(a.resources[0].status, AuditResourceStatus::Drift);
}

#[test]
fn aging_without_a_hash_manages_only_the_named_fields() {
    let r = recipe(
        "a-run",
        "      password_aging: { max_days: 90, warn_days: 14, expire_date: 20500 }\n",
    );
    let p = plan(&r, target());
    let u = find(&p, "u");
    assert_eq!(u.change, Change::Changed);
    for n in [
        "password_aging.max_days: 99999 -> 90",
        "password_aging.warn_days: 7 -> 14",
        "password_aging.expire_date: empty -> 20500",
    ] {
        assert!(u.notes.iter().any(|x| x == n), "{n}: {:?}", u.notes);
    }
    // min_days, inactive_days and last_change are not declared: not compared.
    assert!(!u
        .notes
        .iter()
        .any(|x| x.contains("min_days") || x.contains("last_change")));

    let t = target();
    let rep = apply(&r, t.clone());
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Succeeded, "{:?}", u.reason);
    assert_eq!(u.verification, Verification::Verified);
    assert_eq!(
        calls(&t),
        ["chage -M 90 -W 14 -- app", "chage -E 20500 -- app"]
    );
    // Converged (the other fields differ and are left alone).
    let mut t = target();
    t.accounts
        .shadow_tail
        .insert("app".into(), "1:5:90:14:30:20500:".into());
    let rep = apply(&r, t.clone());
    assert_eq!(find(&rep, "u").change, Change::None);
    assert!(calls(&t).is_empty());
    // Only the expiry drifts: only chage -E runs.
    let mut t = target();
    t.accounts
        .shadow_tail
        .insert("app".into(), "19000:0:90:14:::".into());
    let rep = apply(&r, t.clone());
    assert_eq!(calls(&t), ["chage -E 20500 -- app"]);
    assert_eq!(find(&rep, "u").verification, Verification::Verified);
    // Audit names the drifting declared fields only.
    let a = audit(&r, target());
    let dims: Vec<&str> = a.resources[0]
        .details
        .iter()
        .map(|d| d.dimension.as_str())
        .collect();
    assert_eq!(
        dims,
        [
            "password_aging.max_days",
            "password_aging.warn_days",
            "password_aging.expire_date"
        ]
    );
}

#[test]
fn lock_then_aging_for_a_new_user() {
    let r = recipe(
        "la-new",
        "      uid: 1500\n      group: app\n      password_locked: true\n      password_aging: { max_days: 30 }\n",
    );
    let mut t = target();
    t.accounts.users.retain(|u| u.name != "app");
    let rep = apply(&r, t.clone());
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Succeeded, "{:?}", u.reason);
    assert_eq!(u.verification, Verification::Verified);
    assert_eq!(
        calls(&t),
        [
            "useradd -u 1500 -g app -M app",
            "usermod -L -- app",
            "chage -M 30 -- app"
        ]
    );
}

#[test]
fn failures_are_reported_truthfully() {
    let r = recipe(
        "la-fail",
        "      password_locked: true\n      password_aging: { max_days: 30 }\n",
    );
    // The lock fails: nothing else runs, the change is possible.
    let mut t = target();
    t.accounts.fail_nth.insert("usermod".into(), 1);
    let rep = apply(&r, t.clone());
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Failed);
    assert_eq!(u.change, Change::Possible);
    assert!(
        u.reason
            .as_deref()
            .unwrap_or("")
            .contains("usermod -L failed"),
        "{:?}",
        u.reason
    );
    assert_eq!(calls(&t), ["usermod -L -- app"]);
    // The aging fails after the lock: the lock is a real change.
    let mut t = target();
    t.accounts.fail_nth.insert("chage".into(), 1);
    let rep = apply(&r, t.clone());
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Failed);
    assert_eq!(u.change, Change::Changed);
    let why = u.reason.as_deref().unwrap_or("");
    assert!(
        why.contains("after earlier steps changed the account"),
        "{why}"
    );
    assert!(
        !why.contains("expired"),
        "no fence, so no expired account: {why}"
    );
}

#[test]
fn the_fence_refusals_and_preconditions_still_apply() {
    let r = recipe("la-ref", "      password_locked: true\n");
    // uid 0 and the connection account.
    let r0 = sinter_root_recipe();
    refused(&r0, target().with_shadow("root", HASH), "uid 0");
    let login = FakeTarget::rocky10().uid;
    let r1 = recipe("la-ops", "      password_locked: true\n").with_file_name("r.yaml");
    let t = target();
    let mut t = t;
    t.accounts.users.retain(|u| u.name != "app");
    let t = t
        .with_user("app", login, login, "/home/app", "/bin/bash")
        .with_shadow("app", HASH);
    refused(&r1, t, "connection account");
    // An unmeasured platform.
    let mut t = target();
    t.arch = "ppc64le".into();
    refused(&r, t, "not measured");
    // Not root: refused before the password database is read.
    let e = try_run_recipe_fake(&r, Mode::Plan, false, target())
        .err()
        .expect("refused without root")
        .message;
    assert!(e.contains("need root"), "{e}");
}

/// A recipe that declares the lock for `root` (uid 0).
fn sinter_root_recipe() -> PathBuf {
    let dir = trusted_root("la-root");
    write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: u\n    type: user\n    with:\n      name: root\n      password_locked: true\n",
    )
}

#[test]
fn with_a_hash_nothing_changed() {
    // The restore form still requires the six fields and still fences.
    let dir = trusted_root("la-hash");
    std::fs::create_dir_all(dir.join("secrets")).unwrap();
    let p = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: u\n    type: user\n    with:\n      name: app\n      password_hash: { secret: secrets/pw.age }\n      password_aging: { max_days: 90 }\n",
    );
    let e = match sinter::model::load_model(&p) {
        Err(e) => e.message,
        Ok(_) => panic!("the six-field rule with password_hash must hold"),
    };
    assert!(e.contains("password_aging must name exactly"), "{e}");
}
