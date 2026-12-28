//! v1.25.0: `user.expires`, the expiry of an account.
//!
//! Production engine, resource, audit and output code against the scripted
//! target, whose clock stands at 2025-12-08 (day 20430). That PAM really
//! refuses an expired account is a check for a real host.
mod common;

use common::*;
use sinter::audit::{AuditReport, AuditResourceStatus};
use sinter::engine::{Mode, RunReport};
use sinter::executor::{Completion, FakeTarget, Output};
use sinter::result::{Change, Execution, Verification};
use std::path::{Path, PathBuf};

/// The two ways to declare the end of an account, day 20909 (2027-04-01), and
/// the way to take it away.
const WAYS: [(&str, &str, &str); 2] = [
    (
        "expires",
        "      expires: 2027-04-01\n",
        "      expires: never\n",
    ),
    (
        "aging",
        "      password_aging: { expire_date: 20909 }\n",
        "      password_aging: { expire_date: null }\n",
    ),
];

const HASH: &str = "$6$saltsalt$0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwx";

fn recipe(label: &str, with: &str) -> PathBuf {
    users(label, &[("app", with)])
}

/// One `user` resource per entry: name and the lines below it.
fn users(label: &str, list: &[(&str, &str)]) -> PathBuf {
    let dir = trusted_root(label);
    let mut text = "version: 1\nresources:\n".to_string();
    for (i, (name, with)) in list.iter().enumerate() {
        let id = if i == 0 {
            "u".to_string()
        } else {
            format!("u{i}")
        };
        text.push_str(&format!(
            "  - id: {id}\n    type: user\n    with:\n      name: {name}\n{with}"
        ));
    }
    write_recipe(&dir, "r.yaml", &text)
}

fn load_err(label: &str, with: &str) -> String {
    match sinter::model::load_model(&recipe(label, with)) {
        Ok(_) => panic!("{label}: the recipe loaded"),
        Err(e) => e.message,
    }
}

fn target() -> FakeTarget {
    FakeTarget::rocky10()
        .with_fake_fs()
        .with_group("app", 990)
        .with_user("app", 990, 990, "/home/app", "/bin/bash")
        .with_executable("/usr/bin/chage")
        .with_executable("/usr/sbin/usermod")
        .with_shadow("app", HASH)
}

fn expiring(day: &str) -> FakeTarget {
    let mut t = target();
    t.accounts
        .shadow_tail
        .insert("app".into(), format!("19000:0:99999:7::{day}:"));
    t
}

/// Every account command the scripted target received.
fn calls(t: &FakeTarget) -> Vec<String> {
    t.accounts
        .calls
        .lock()
        .unwrap()
        .iter()
        .map(|(p, a, _)| format!("{} {}", p, a.join(" ")).trim().to_string())
        .collect()
}

fn apply(r: &Path, t: &FakeTarget) -> RunReport {
    run_recipe_fake(r, Mode::Apply, true, t.clone())
}

fn audit(r: &Path, t: &FakeTarget) -> AuditReport {
    let model = sinter::model::load_model(r).unwrap();
    let opts = sinter::engine::RunOptions {
        mode: Mode::Plan,
        sudo: true,
        target: sinter::engine::TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(t.clone()),
    };
    sinter::audit::run_audit(sinter::engine::Engine::new(model, opts).unwrap()).unwrap()
}

/// Plan and apply both refuse resource `u` with `needle`, and no command
/// ran for it.
fn refused(r: &Path, t: &FakeTarget, needle: &str) {
    let e = try_run_recipe_fake(r, Mode::Plan, true, t.clone())
        .err()
        .unwrap_or_else(|| panic!("plan was not refused ({needle})"))
        .message;
    assert!(e.contains(needle), "{e}");
    assert!(!e.contains("$6$"), "{e}");
    match try_run_recipe_fake(r, Mode::Apply, true, t.clone()) {
        Err(e) => assert!(e.message.contains(needle), "{}", e.message),
        Ok(rep) => {
            let u = find(&rep, "u");
            assert_ne!(u.execution, Execution::Succeeded);
            assert_eq!(u.change, Change::None);
            let why = u.reason.as_deref().unwrap_or("");
            assert!(why.contains(needle), "{why}");
        }
    }
    assert!(calls(t).is_empty(), "{:?}", calls(t));
}

fn answer(code: i32, stdout: &str) -> Output {
    Output {
        completion: Completion::Exited(code),
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

#[test]
fn values_are_checked_when_the_recipe_is_read() {
    for ok in [
        "2027-04-01",
        "\"2027-04-01\"",
        "never",
        "expired",
        "\"{{ vars.d }}\"",
    ] {
        let p = recipe("e-ok", &format!("      expires: {ok}\n"));
        if ok.contains("vars") {
            let t = std::fs::read_to_string(&p).unwrap();
            std::fs::write(
                &p,
                t.replace(
                    "resources:",
                    "vars:\n  d: { value: \"2027-04-01\" }\nresources:",
                ),
            )
            .unwrap();
        }
        sinter::model::load_model(&p).unwrap_or_else(|e| panic!("{ok}: {}", e.message));
    }
    for bad in ["2027-02-29", "tomorrow", "20800", "-1", "true", "[a]"] {
        let e = load_err("e-bad", &format!("      expires: {bad}\n"));
        assert!(
            e.contains("expires must be a date YYYY-MM-DD, never or expired"),
            "{bad}: {e}"
        );
    }
    let e = load_err("e-absent", "      state: absent\n      expires: never\n");
    assert!(e.contains("cannot be combined with state: absent"), "{e}");
    let e = load_err(
        "e-twice",
        "      expires: never\n      password_aging: { max_days: 9, expire_date: 1 }\n",
    );
    assert!(e.contains("set the same field"), "{e}");
}

#[test]
fn an_evaluated_value_is_checked_too() {
    let dir = trusted_root("e-var");
    let p = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nvars:\n  d: { value: \"2027-02-30\" }\nresources:\n  - id: u\n    type: user\n    with:\n      name: app\n      expires: \"{{ vars.d }}\"\n",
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
    assert!(e.contains("expires must be a date"), "{e}");
}

#[test]
fn a_date_is_set_removed_and_converges() {
    let r = recipe("e-set", "      expires: 2027-04-01\n");
    let t = target();
    let p = run_recipe_fake(&r, Mode::Plan, true, t.clone());
    let u = find(&p, "u");
    assert_eq!(u.change, Change::Changed);
    assert!(
        u.notes
            .iter()
            .any(|n| n.starts_with("expires: never -> 2027-04-01 (from this day, 00:00 UTC")),
        "{:?}",
        u.notes
    );
    assert!(!format!("{u:?}").contains("$6$"));
    assert!(calls(&t).is_empty());

    let rep = apply(&r, &t);
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Succeeded, "{:?}", u.reason);
    assert_eq!(u.verification, Verification::Verified);
    assert_eq!(calls(&t), ["chage -E 20909 -- app"]);

    let t = expiring("20909");
    assert_eq!(find(&apply(&r, &t), "u").change, Change::None);
    assert_eq!(audit(&r, &t).resources[0].details.len(), 0);

    let r = recipe("e-never", "      expires: never\n");
    let rep = apply(&r, &t);
    assert_eq!(find(&rep, "u").verification, Verification::Verified);
    assert_eq!(calls(&t), ["chage -E -1 -- app"]);
    let t = target();
    assert_eq!(find(&apply(&r, &t), "u").change, Change::None);
    assert!(calls(&t).is_empty());
}

#[test]
fn audit_reports_the_expiry_only_when_it_is_declared() {
    let a = audit(
        &recipe("e-aud", "      expires: 2027-04-01\n"),
        &expiring("20500"),
    );
    assert_eq!(a.resources[0].status, AuditResourceStatus::Drift);
    let d = &a.resources[0].details[0];
    assert_eq!(d.dimension, "expires");
    let a = audit(
        &recipe("e-aud2", "      shell: /bin/bash\n"),
        &expiring("1"),
    );
    assert_ne!(a.resources[0].status, AuditResourceStatus::Drift);
}

#[test]
fn a_past_date_needs_the_word_expired() {
    // Today counts: PAM refuses the account from that day.
    for d in ["2025-12-08", "2020-01-01"] {
        let r = recipe("e-past", &format!("      expires: {d}\n"));
        refused(&r, &target(), "is not in the future");
        refused(&r, &target(), "Write expires: expired");
    }
    let r = recipe("e-tomorrow", "      expires: 2025-12-09\n");
    let t = target();
    apply(&r, &t);
    assert_eq!(calls(&t), ["chage -E 20431 -- app"]);

    // The day has come, the recipe is still the same: nothing to do.
    let r = recipe("e-came", "      expires: 2025-12-01\n");
    let t = expiring("20423");
    assert_eq!(find(&apply(&r, &t), "u").change, Change::None);

    let r = recipe("e-word", "      expires: expired\n");
    let t = target();
    let rep = apply(&r, &t);
    assert_eq!(find(&rep, "u").verification, Verification::Verified);
    assert_eq!(calls(&t), ["chage -E 1 -- app"]);
    // Any past date is `expired`; a future one or the ambiguous 0 is not.
    for (day, n) in [("20423", 0), ("20430", 0), ("20431", 1), ("0", 1)] {
        let t = expiring(day);
        apply(&r, &t);
        assert_eq!(calls(&t).len(), n, "{day}");
    }
}

#[test]
fn an_unknown_state_is_an_error_and_never_no_change() {
    let r = recipe("e-unk", "      expires: never\n");
    // No record, an unreadable database, a short or odd record.
    let mut t = target();
    t.accounts.no_shadow_users.insert("app".into());
    refused(&r, &t, "no readable record");
    let mut t = target();
    t.accounts.forced_shadow = Some(answer(1, ""));
    refused(&r, &t, "failed unexpectedly");
    let mut t = target();
    t.accounts.forced_shadow = Some(answer(0, "app:!:1:2\n"));
    refused(&r, &t, "the expiry of app cannot be read");
    refused(&r, &expiring("soon"), "the expiry of app cannot be read");
    let a = audit(&r, &expiring("soon"));
    assert_eq!(a.resources[0].status, AuditResourceStatus::Error);

    // The clock.
    let r = recipe("e-clock", "      expires: 2027-04-01\n");
    for bad in [answer(1, ""), answer(0, "noon\n"), answer(0, "0\n")] {
        let t = target().with_observations("date", vec![bad; 4]);
        refused(&r, &t, "clock of the host could not be read");
    }
}

#[test]
fn needs_root_a_measured_platform_and_a_local_account() {
    let r = recipe("e-pre", "      expires: 2027-04-01\n");
    let e = try_run_recipe_fake(&r, Mode::Plan, false, target())
        .err()
        .expect("refused without root")
        .message;
    assert!(e.contains("expires needs root"), "{e}");
    let mut t = target();
    t.arch = "ppc64le".into();
    refused(
        &r,
        &t,
        "expires is supported only where the chage and usermod -L forms were measured",
    );
    let mut t = target();
    let u = t.accounts.users.remove(0);
    t.accounts.nss_users.push(u);
    refused(&r, &t, "non-local identity source");
}

#[test]
fn root_and_the_accounts_of_the_run_are_kept() {
    let r = users("e-root", &[("root", "      expires: 2027-04-01\n")]);
    refused(&r, &target().with_shadow("root", HASH), "uid 0");
    let login = FakeTarget::rocky10().uid;
    let own = || {
        let mut t = expiring("20500");
        t.accounts.users[0].uid = login;
        t
    };
    for v in ["2027-04-01", "expired"] {
        let r = recipe("e-own", &format!("      expires: {v}\n"));
        refused(&r, &own(), "the accounts this run uses must stay usable");
    }
    // Taking the expiry away locks nobody out.
    let t = own();
    apply(&recipe("e-own-never", "      expires: never\n"), &t);
    assert_eq!(calls(&t), ["chage -E -1 -- app"]);
}

/// A run as root on the host itself, without sudo: nothing shows that an
/// administrator other than the changed one can still get in.
fn console(root_field: &str, boss_field: &str, boss_tail: &str) -> FakeTarget {
    let mut t = target()
        .with_group("wheel", 10)
        .with_user("boss", 991, 990, "/home/boss", "/bin/bash")
        .with_membership("wheel", "app")
        .with_membership("wheel", "boss")
        .with_shadow("root", root_field)
        .with_shadow("boss", boss_field);
    t.uid = 0;
    t.gid = 0;
    t.accounts
        .shadow_tail
        .insert("boss".into(), format!("19000:0:99999:7::{boss_tail}:"));
    t
}

#[test]
fn the_last_usable_administrator_is_kept() {
    let r = recipe("e-last", "      expires: 2027-04-01\n");
    let locked = format!("!{HASH}");
    let last = "no other administrator would stay usable";
    let set = |r: &Path, t: FakeTarget| {
        apply(r, &t);
        assert_eq!(calls(&t), ["chage -E 20909 -- app"]);
    };
    // Someone else stays: root with a password, or boss.
    set(&r, console(HASH, &locked, ""));
    set(&r, console("*", HASH, ""));
    set(&r, console("*", HASH, "20910"));
    // Nobody certainly does.
    refused(&r, &console("*", &locked, ""), last);
    refused(&r, &console("!!", "", ""), last);
    refused(&r, &console("*", HASH, "20909"), last);
    refused(&r, &console("*", HASH, "1"), last);
    let mut t = console("*", HASH, "");
    t.accounts.users[1].shell = "/usr/sbin/nologin".into();
    refused(&r, &t, last);
    // By primary group.
    let mut t = console("*", &locked, "");
    t.accounts
        .groups
        .iter_mut()
        .find(|g| g.name == "wheel")
        .unwrap()
        .members
        .clear();
    t.accounts.users[0].gid = 10;
    refused(&r, &t, last);
    // Not an administrator, and never: no question.
    let mut t = console("*", &locked, "");
    t.accounts.groups.iter_mut().for_each(|g| g.members.clear());
    set(&r, t);
    let t = console("*", &locked, "");
    apply(&recipe("e-last-never", "      expires: never\n"), &t);
    assert!(calls(&t).is_empty());
}

#[test]
fn the_same_recipe_does_not_expire_all_administrators() {
    for (other, ok) in [
        ("      expires: 2027-04-01\n", false),
        ("      expires: expired\n", false),
        ("      state: absent\n", false),
        ("      password_locked: true\n", false),
        ("      password_aging: { expire_date: 20600 }\n", false),
        ("      expires: 2028-01-01\n", true),
        ("      expires: never\n", true),
        ("      shell: /bin/bash\n", true),
        // What makes `boss` an administrator who can log in is changed too.
        ("      shell: /usr/sbin/nologin\n", false),
        ("      shell: /bin/false\n", false),
        ("      groups_absent: [wheel]\n", false),
        ("      group: app\n", false),
        ("      password_locked: false\n", true),
        ("      comment: Boss\n", true),
    ] {
        let r = users(
            "e-both",
            &[("app", "      expires: 2027-04-01\n"), ("boss", other)],
        );
        let t = console("*", HASH, "");
        let p = try_run_recipe_fake(&r, Mode::Plan, true, t.clone());
        // The later date of `boss` is itself refused: app ends before it.
        let e = p.err().map(|e| e.message).unwrap_or_default();
        assert_eq!(!e.starts_with("u:"), ok, "{other}: {e}");
    }
}

/// A value that is known only at run time counts as the worst one.
#[test]
fn an_unknown_shell_of_the_other_administrator_does_not_count() {
    let dir = trusted_root("e-shell");
    let r = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nvars: { sh: { value: /bin/bash } }\nresources:\n  - id: u\n    type: user\n    with: { name: app, expires: 2027-04-01 }\n  - id: u1\n    type: user\n    with: { name: boss, shell: \"{{ vars.sh }}\" }\n",
    );
    let e = try_run_recipe_fake(&r, Mode::Plan, true, console("*", HASH, ""));
    let e = e.err().map(|e| e.message).unwrap_or_default();
    assert!(
        e.contains("no other administrator would stay usable"),
        "{e}"
    );
}

#[test]
fn a_new_account_gets_its_expiry_last() {
    let r = recipe(
        "e-new",
        "      uid: 1500\n      group: app\n      password_locked: true\n      expires: 2027-04-01\n",
    );
    let mut t = target();
    t.accounts.users.clear();
    let rep = apply(&r, &t);
    let u = find(&rep, "u");
    assert_eq!(u.verification, Verification::Verified, "{:?}", u.reason);
    assert_eq!(
        calls(&t),
        [
            "useradd -u 1500 -g app -M app",
            "usermod -L -- app",
            "chage -E 20909 -- app"
        ]
    );
    // chage fails after useradd: the account exists, and that is said.
    let r = recipe(
        "e-new2",
        "      uid: 1500\n      group: app\n      expires: 2027-04-01\n",
    );
    let mut t = target();
    t.accounts.users.clear();
    t.accounts.fail_nth.insert("chage".into(), 1);
    let rep = apply(&r, &t);
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Failed);
    assert_eq!(u.change, Change::Changed);
    let why = u.reason.as_deref().unwrap_or("");
    assert!(
        why.contains("could not be set after earlier steps changed the account"),
        "{why}"
    );
}

#[test]
fn a_command_that_did_nothing_is_not_a_success() {
    let r = recipe("e-lie", "      expires: 2027-04-01\n");
    let mut t = target();
    t.accounts.forced.insert("chage".into(), answer(0, ""));
    let u = find(&apply(&r, &t), "u").clone();
    assert_eq!(u.execution, Execution::Failed);
    assert_eq!(u.verification, Verification::Failed);
}

// v1.25.0 R2 (Owner ruling on IA-R1-02): `password_aging.expire_date` has the
// protections of `expires`.

#[test]
fn an_impossible_expire_date_is_refused_when_the_recipe_is_read() {
    // 0 is ambiguous; seconds instead of days; past the last date.
    for bad in ["0", "1806537600", "2932897"] {
        let e = load_err(
            "x-bad",
            &format!("      password_aging: {{ expire_date: {bad} }}\n"),
        );
        assert!(e.contains("is not a usable day"), "{bad}: {e}");
        assert!(e.contains("Use expires"), "{bad}: {e}");
    }
    for ok in ["1", "2932896", "-1", "null"] {
        let r = recipe(
            "x-ok",
            &format!("      password_aging: {{ expire_date: {ok} }}\n"),
        );
        sinter::model::load_model(&r).unwrap_or_else(|e| panic!("{ok}: {}", e.message));
    }
}

#[test]
fn a_past_expire_date_names_the_safe_way() {
    for day in ["20430", "1"] {
        let r = recipe(
            "x-past",
            &format!("      password_aging: {{ max_days: 90, expire_date: {day} }}\n"),
        );
        refused(&r, &target(), "is not in the future");
        refused(
            &r,
            &target(),
            "Write expires: expired if you mean that, and leave expire_date out of password_aging",
        );
        // The host already has it: the recipe stays valid.
        let mut t = target();
        t.accounts
            .shadow_tail
            .insert("app".into(), format!("19000:0:90:7::{day}:"));
        assert_eq!(find(&apply(&r, &t), "u").change, Change::None);
    }
    // What the message says works.
    let r = recipe(
        "x-way",
        "      password_aging: { max_days: 90 }\n      expires: expired\n",
    );
    let t = target();
    assert_eq!(
        find(&apply(&r, &t), "u").verification,
        Verification::Verified
    );
    assert_eq!(calls(&t), ["chage -M 90 -- app", "chage -E 1 -- app"]);
    // A new account too.
    let r = recipe(
        "x-new",
        "      uid: 1500\n      group: app\n      password_aging: { expire_date: 20000 }\n",
    );
    let mut t = target();
    t.accounts.users.clear();
    refused(&r, &t, "is not in the future");
    // The clock.
    let r = recipe("x-clock", WAYS[1].1);
    let t = target().with_observations("date", vec![answer(1, ""); 4]);
    refused(&r, &t, "clock of the host could not be read");
}

#[test]
fn both_ways_keep_root_the_run_and_the_last_administrator() {
    let locked = format!("!{HASH}");
    for (way, set, never) in WAYS {
        let r = users("x-root", &[("root", set)]);
        refused(&r, &target().with_shadow("root", HASH), "uid 0");
        let mut t = target();
        t.accounts.users[0].uid = t.uid;
        let r = recipe("x-own", set);
        refused(&r, &t, "account");

        refused(
            &r,
            &console("*", &locked, ""),
            "no other administrator would stay usable",
        );
        refused(
            &r,
            &console("*", HASH, "20909"),
            "no other administrator would stay usable",
        );
        for t in [console("*", HASH, "20910"), console(HASH, &locked, "")] {
            apply(&r, &t);
            assert_eq!(calls(&t), ["chage -E 20909 -- app"], "{way}");
        }
        // Taking the date away needs no other administrator.
        let mut t = console("*", &locked, "");
        t.accounts
            .shadow_tail
            .insert("app".into(), "19000:0:99999:7::20500:".into());
        apply(&recipe("x-never", never), &t);
        assert_eq!(calls(&t), ["chage -E -1 -- app"], "{way}");
        // Both administrators in one recipe, in every mix of the two ways.
        for (_, other, _) in WAYS {
            let r = users("x-both", &[("app", set), ("boss", other)]);
            refused(
                &r,
                &console("*", HASH, ""),
                "no other administrator would stay usable",
            );
        }
    }
}

#[test]
fn a_recipe_that_removes_the_group_of_the_other_administrator_is_refused() {
    let dir = trusted_root("x-group");
    let r = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: u\n    type: user\n    with: { name: app, expires: 2027-04-01 }\n  - id: g\n    type: group\n    with: { name: wheel, state: absent }\n",
    );
    refused(
        &r,
        &console("*", HASH, ""),
        "no other administrator would stay usable",
    );
}

/// The account of the run counts as the remaining administrator only while
/// neither the host nor the recipe ends it.
#[test]
fn the_account_of_the_run_must_stay_itself() {
    let last = "no other administrator would stay usable";
    let with_run = |tail: &str| {
        let mut t = console("*", "*", "");
        t.uid = 1000;
        t.gid = 1000;
        // The fake target's own name for the account of the run.
        let mut t = t.with_shadow("fakeuser", "*");
        t.accounts
            .shadow_tail
            .insert("fakeuser".into(), format!("19000:0:99999:7::{tail}:"));
        t
    };
    for (_, set, _) in WAYS {
        let r = recipe("x-run", set);
        for tail in ["", "20910"] {
            let t = with_run(tail);
            apply(&r, &t);
            assert_eq!(calls(&t), ["chage -E 20909 -- app"], "{tail}");
        }
        refused(&r, &with_run("20909"), last);
        for (other, ok) in [
            ("      shell: /usr/sbin/nologin\n", false),
            ("      group: app\n      shell: /bin/bash\n", true),
        ] {
            let r = users("x-run2", &[("app", set), ("fakeuser", other)]);
            if ok {
                let p = try_run_recipe_fake(&r, Mode::Plan, true, with_run(""));
                assert!(p.is_ok(), "{other}: {:?}", p.err().map(|e| e.message));
            } else {
                refused(&r, &with_run(""), last);
            }
        }
    }
}

/// `max_days` with `inactive_days` ends an account as well (pam_unix).
#[test]
fn aging_does_not_end_the_last_administrator_at_once() {
    // The password is from day 19000, the host's day is 20430.
    let r = recipe(
        "x-inact",
        "      password_aging: { max_days: 90, inactive_days: 30 }\n",
    );
    let locked = format!("!{HASH}");
    refused(
        &r,
        &console("*", &locked, ""),
        "longer ago than max_days and inactive_days allow",
    );
    // Someone else stays, or the password is new enough, or no administrator.
    let t = console("*", HASH, "");
    apply(&r, &t);
    assert_eq!(calls(&t), ["chage -M 90 -I 30 -- app"]);
    let mut t = console("*", &locked, "");
    t.accounts
        .shadow_tail
        .insert("app".into(), "20400:0:99999:7:::".into());
    apply(&r, &t);
    assert_eq!(calls(&t), ["chage -M 90 -I 30 -- app"]);
    let t = target();
    apply(&r, &t);
    assert_eq!(calls(&t), ["chage -M 90 -I 30 -- app"]);
    // The other administrator is refused by PAM already, or by this recipe.
    let mut t = console("*", HASH, "");
    t.accounts
        .shadow_tail
        .insert("boss".into(), "19000:0:90:7:30::".into());
    refused(&recipe("x-inact2", WAYS[0].1), &t, "no other administrator");
    let r = users(
        "x-inact3",
        &[
            ("app", WAYS[0].1),
            (
                "boss",
                "      password_aging: { max_days: 90, inactive_days: 30 }\n",
            ),
        ],
    );
    refused(&r, &console("*", HASH, ""), "no other administrator");
}

/// Plan of a bundle: the first recipe ends the other administrator, so the
/// second one must not end this one.
#[test]
fn an_earlier_recipe_of_the_bundle_counts() {
    let plan = |r: &Path, carry| {
        let opts = sinter::engine::RunOptions {
            mode: Mode::Plan,
            sudo: true,
            target: sinter::engine::TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(console("*", HASH, "")),
        };
        let model = sinter::model::load_model(r).unwrap();
        sinter::engine::Engine::new(model, opts)
            .unwrap()
            .with_plan_carry(carry, "one".into())
            .run()
    };
    for (_, set, _) in WAYS {
        let second = recipe("x-second", set);
        plan(&second, Default::default()).unwrap();
        for first in [WAYS[1].1, "      password_locked: true\n"] {
            let first = plan(&users("x-first", &[("boss", first)]), Default::default()).unwrap();
            let e = plan(&second, first.plan_carry.unwrap()).err().unwrap();
            assert!(
                e.message.contains("no other administrator"),
                "{}",
                e.message
            );
        }
    }
}

const LAST: &str = "no other administrator would stay usable";

/// `app` ends by `set`, and the group `gone` is removed, first or last.
fn removing(label: &str, set: &str, gone: &str, first: bool) -> PathBuf {
    let user = format!("  - id: u\n    type: user\n    with:\n      name: app\n{set}");
    let group =
        format!("  - id: g\n    type: group\n    with: {{ name: {gone}, state: absent }}\n");
    let (a, b) = if first {
        (&group, &user)
    } else {
        (&user, &group)
    };
    let dir = trusted_root(label);
    write_recipe(&dir, "r.yaml", &format!("version: 1\nresources:\n{a}{b}"))
}

/// The ways a run reaches the host. `ops` (1000) is the account behind it in
/// all of them but the last, where nobody is.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Run {
    Ssh,
    LocalSudoOption,
    SudoSinter,
    Root,
}

/// `app` in `wheel`, no password for root, and `ops` with the groups `of`.
fn run_as(run: Run, ops_gid: u32, of: &[&str]) -> FakeTarget {
    let mut t = target()
        .with_group("wheel", 10)
        .with_group("admin", 11)
        .with_group("ops", 1000)
        .with_membership("wheel", "app")
        .with_shadow("root", "*");
    // The fake target answers a lookup of its own uid with this name.
    let name = if run == Run::LocalSudoOption {
        "fakeuser"
    } else {
        "ops"
    };
    if run != Run::LocalSudoOption {
        t = t.with_user(name, 1000, ops_gid, "/home/ops", "/bin/bash");
    }
    t = t.with_shadow(name, "*");
    for g in of {
        t = t.with_membership(g, name);
    }
    (t.uid, t.gid) = (0, 0);
    match run {
        Run::Ssh => t.accounts.ssh_login = Some(name.into()),
        Run::LocalSudoOption => (t.uid, t.gid) = (1000, ops_gid),
        Run::SudoSinter => t.accounts.sudo_uid = Some("1000".into()),
        Run::Root => {}
    }
    t
}

/// Rights that can only come from a group this recipe removes are gone
/// afterwards, for the account of the run as for every other.
#[test]
fn the_account_of_the_run_does_not_stay_by_a_group_that_is_removed() {
    for (_, set, _) in WAYS {
        let only = removing("g-only", set, "wheel", false);
        for run in [Run::Ssh, Run::LocalSudoOption, Run::SudoSinter] {
            // The account of the run is what keeps the host administrable.
            let t = run_as(run, 1000, &["wheel"]);
            apply(&recipe("g-none", set), &t);
            assert_eq!(calls(&t), ["chage -E 20909 -- app"], "{run:?}");
            // As a member, and by its primary group.
            refused(&only, &run_as(run, 1000, &["wheel"]), LAST);
            refused(&only, &run_as(run, 10, &[]), LAST);
            // A SUDO_UID left over in the shell of the account of the run is
            // that of someone else, whose rights nothing shows.
            if run == Run::LocalSudoOption {
                let mut t = run_as(run, 1000, &["wheel"])
                    .with_user("other", 1001, 1001, "/home/other", "/bin/bash")
                    .with_shadow("other", "*");
                t.accounts.sudo_uid = Some("1001".into());
                refused(&only, &t, LAST);
                apply(&recipe("g-left-over", set), &t);
                assert_eq!(calls(&t), ["chage -E 20909 -- app"]);
            }
            // The same when the group goes first: apply still knows it.
            let before = removing("g-before", set, "wheel", true);
            let t = run_as(run, 1000, &["wheel"]).with_executable("/usr/sbin/groupdel");
            let e = try_run_recipe_fake(&before, Mode::Plan, true, t.clone());
            assert!(e.err().unwrap().message.contains(LAST), "{run:?}");
            let rep = try_run_recipe_fake(&before, Mode::Apply, true, t.clone()).unwrap();
            let why = find(&rep, "u").reason.clone().unwrap_or_default();
            assert!(why.contains(LAST), "{run:?}: {why}");
            assert_eq!(calls(&t), ["groupdel wheel"], "{run:?}");
            // Another group that stays gives the rights as well, or they never
            // came from the group that is removed.
            for of in [&["wheel", "admin"][..], &["admin"], &[]] {
                let t = run_as(run, 1000, of);
                let p = try_run_recipe_fake(&only, Mode::Plan, true, t);
                assert!(
                    p.is_ok(),
                    "{run:?} {of:?}: {:?}",
                    p.err().map(|e| e.message)
                );
            }
            // Another `gid` for the group counts as its removal.
            let dir = trusted_root("g-gid");
            let moved = write_recipe(
                &dir,
                "r.yaml",
                &std::fs::read_to_string(&only)
                    .unwrap()
                    .replace("state: absent", "gid: 77"),
            );
            let e = try_run_recipe_fake(&moved, Mode::Plan, true, run_as(run, 10, &[]));
            assert!(e.err().unwrap().message.contains(LAST), "{run:?}");
            // Declared as it is, the group stays.
            let text = std::fs::read_to_string(&moved).unwrap();
            let same = write_recipe(&dir, "same.yaml", &text.replace("gid: 77", "gid: 10"));
            let t = run_as(run, 1000, &["wheel"]);
            apply(&same, &t);
            assert_eq!(calls(&t), ["chage -E 20909 -- app"], "{run:?}");
        }
        // root on the host itself: nobody is shown, and only a password of
        // root, not that of a member of the group, still counts.
        let t = run_as(Run::Root, 1000, &["wheel"]).with_shadow("ops", HASH);
        apply(&recipe("g-root", set), &t);
        assert_eq!(calls(&t), ["chage -E 20909 -- app"]);
        refused(&only, &t_fresh(&["wheel"]), LAST);
        let t = t_fresh(&["wheel"]).with_shadow("root", HASH);
        assert!(try_run_recipe_fake(&only, Mode::Plan, true, t).is_ok());
        let t = t_fresh(&["wheel", "admin"]);
        assert!(try_run_recipe_fake(&only, Mode::Plan, true, t).is_ok());
    }
}

/// A run as root itself, `ops` with a password.
fn t_fresh(of: &[&str]) -> FakeTarget {
    run_as(Run::Root, 1000, of).with_shadow("ops", HASH)
}

/// root over SSH needs no group; an account of LDAP or SSSD may have its
/// rights from the group that is removed, which cannot be told.
#[test]
fn a_removed_group_and_an_account_whose_rights_are_not_known() {
    for (_, set, _) in WAYS {
        let only = removing("g-src", set, "wheel", false);
        let mut root = run_as(Run::Root, 1000, &["wheel"]).with_membership("wheel", "root");
        root.accounts.ssh_login = Some("root".into());
        let p = try_run_recipe_fake(&only, Mode::Plan, true, root);
        assert!(p.is_ok(), "{:?}", p.err().map(|e| e.message));
        for of in [&["wheel"][..], &[]] {
            let mut t = run_as(Run::SudoSinter, 1000, of);
            let ops = t.accounts.users.pop().unwrap();
            t.accounts.nss_users.push(ops);
            apply(&recipe("g-nss", set), &t);
            assert_eq!(calls(&t), ["chage -E 20909 -- app"]);
            t.accounts.calls = Default::default();
            refused(&only, &t, LAST);
        }
    }
}

/// `sudo sinter …` on the host: the account in `SUDO_UID` is protected like the
/// one that connects.
#[test]
fn the_caller_of_sudo_is_protected() {
    let caller = "the account that called sudo for this run";
    let gone = "      state: absent\n";
    let out = "      groups_absent: [wheel]\n";
    let lock = "      password_locked: true\n";
    for with in [WAYS[0].1, WAYS[1].1, lock, out, gone] {
        let r = users("s-own", &[("ops", with)]);
        let t = || {
            let mut t = run_as(Run::SudoSinter, 1000, &["wheel"])
                .with_executable("/usr/sbin/userdel")
                .with_executable("/usr/bin/gpasswd")
                .with_executable("/usr/sbin/chpasswd");
            t.accounts.usergroups_enab = false;
            t.with_shadow("root", HASH)
        };
        let why = |t: FakeTarget| match try_run_recipe_fake(&r, Mode::Plan, true, t) {
            Ok(_) => String::new(),
            Err(e) => e.message,
        };
        assert!(why(t()).contains(caller), "{with}: {}", why(t()));
        // Without SUDO_UID, with that of another account, of root, or with
        // something that is no uid, it is any other account.
        for other in [None, Some("990"), Some("0"), Some("+1000"), Some("")] {
            let mut t = t();
            t.accounts.sudo_uid = other.map(String::from);
            assert_eq!(why(t), "", "{with} {other:?}");
        }
        let t = t();
        let _ = try_run_recipe_fake(&r, Mode::Apply, true, t.clone());
        assert!(calls(&t).is_empty(), "{with}: {:?}", calls(&t));
    }
}
