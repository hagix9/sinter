//! `user` and `group` resource tests.
//!
//! These run the production engine, resource, audit and output code against a
//! scripted in-process target ([`FakeTarget`]) whose local account databases
//! and shadow-utils commands follow the real tools' documented refusals. They
//! prove Sinter's own decisions, argv, ordering, refusals and truthfulness.
//! What only a real Linux host can prove (the exact behavior of
//! `getent -s files`, `useradd`/`usermod`/`userdel`/`groupadd`/`groupdel` on
//! each distribution, real NSS shadowing) is `PENDING REAL-OS ACCEPTANCE` and
//! is not claimed here.
mod common;

use common::*;
use sinter::audit::{AuditReport, AuditResourceStatus};
use sinter::engine::{AggregateStatus, Mode, RunReport};
use sinter::executor::{Completion, FakeTarget, Output};
use sinter::result::{Change, Execution, Verification};
use std::path::{Path, PathBuf};

fn fake() -> FakeTarget {
    FakeTarget::ubuntu2404().with_fake_fs()
}

fn recipe(label: &str, body: &str) -> PathBuf {
    let dir = trusted_root(label);
    write_recipe(&dir, "r.yaml", &format!("version: 1\nresources:\n{}", body))
}

fn plan(r: &Path, t: FakeTarget) -> RunReport {
    run_recipe_fake(r, Mode::Plan, false, t)
}

fn apply(r: &Path, t: FakeTarget) -> RunReport {
    run_recipe_fake(r, Mode::Apply, false, t)
}

fn try_apply(r: &Path, t: FakeTarget) -> Result<RunReport, sinter::error::SinterError> {
    try_run_recipe_fake(r, Mode::Apply, false, t)
}

/// The refusal text of an apply that must not succeed and must not have run
/// an account command: either an engine error or a failed resource's reason.
fn refused_apply(r: &Path, t: FakeTarget) -> String {
    match try_apply(r, t) {
        Err(e) => e.message,
        Ok(rep) => {
            assert_ne!(rep.status, AggregateStatus::Success);
            assert!(account_cmds(&rep).is_empty(), "{:?}", account_cmds(&rep));
            rep.resources
                .iter()
                .filter(|x| x.execution == Execution::Failed)
                .filter_map(|x| x.reason.clone())
                .collect::<Vec<_>>()
                .join("; ")
        }
    }
}

fn try_plan(r: &Path, t: FakeTarget) -> Result<RunReport, sinter::error::SinterError> {
    try_run_recipe_fake(r, Mode::Plan, false, t)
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

fn afind<'a>(r: &'a AuditReport, id: &str) -> &'a sinter::audit::AuditResourceResult {
    r.resources.iter().find(|x| x.id == id).unwrap()
}

/// Every account-management command the run dispatched: `program arg arg`.
fn account_cmds(r: &RunReport) -> Vec<String> {
    r.commands
        .iter()
        .filter(|c| {
            matches!(
                c.program.rsplit('/').next().unwrap_or(""),
                "useradd"
                    | "usermod"
                    | "userdel"
                    | "groupadd"
                    | "groupdel"
                    | "groupmod"
                    | "gpasswd"
            )
        })
        .map(|c| format!("{} {}", c.program, c.args.join(" ")))
        .collect()
}

fn group(id: &str, name: &str, extra: &str) -> String {
    format!(
        "  - id: {id}\n    type: group\n    with:\n      name: {name}\n{extra}",
        id = id,
        name = name,
        extra = extra
    )
}

fn user(id: &str, name: &str, with: &str, top: &str) -> String {
    format!(
        "  - id: {id}\n    type: user\n{top}    with:\n      name: {name}\n{with}",
        id = id,
        name = name,
        with = with,
        top = top
    )
}

fn forced(code: i32, stderr: &str) -> Output {
    Output {
        completion: Completion::Exited(code),
        stdout: Vec::new(),
        stderr: stderr.as_bytes().to_vec(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

// ---------------------------------------------------------------------------
// group
// ---------------------------------------------------------------------------

#[test]
fn group_plan_reports_a_create_and_mutates_nothing() {
    let r = recipe("g-plan", &group("g", "app", "      gid: 990\n"));
    let rep = plan(&r, fake());
    let g = find(&rep, "g");
    assert_eq!(g.change, Change::Changed);
    assert!(!g.unknown);
    assert_eq!(mutation_command_count(&rep), 0);
    assert!(account_cmds(&rep).is_empty());
}

#[test]
fn group_apply_creates_with_exact_argv_and_verifies() {
    let r = recipe(
        "g-create",
        &group("g", "app", "      gid: 990\n      system: true\n"),
    );
    let rep = apply(&r, fake());
    let g = find(&rep, "g");
    assert_eq!(g.change, Change::Changed);
    assert_eq!(g.verification, Verification::Verified);
    assert_eq!(
        account_cmds(&rep),
        ["/usr/sbin/groupadd --system -g 990 app"]
    );
    assert_success(&rep);
}

#[test]
fn group_default_state_is_present_and_gid_is_optional() {
    let r = recipe("g-min", &group("g", "app", ""));
    let rep = apply(&r, fake());
    assert_eq!(account_cmds(&rep), ["/usr/sbin/groupadd app"]);
    assert_eq!(find(&rep, "g").verification, Verification::Verified);
}

#[test]
fn group_matching_is_idempotent() {
    let r = recipe("g-idem", &group("g", "app", "      gid: 990\n"));
    let rep = apply(&r, fake().with_group("app", 990));
    assert_eq!(find(&rep, "g").change, Change::None);
    assert_eq!(mutation_command_count(&rep), 0);
    assert_success(&rep);
}

#[test]
fn group_gid_mismatch_is_refused_not_renumbered() {
    let r = recipe("g-gid", &group("g", "app", "      gid: 991\n"));
    let t = fake().with_group("app", 990);
    let e = try_plan(&r, t.clone()).err().expect("plan must refuse");
    assert!(e.message.contains("never renumbered"), "{}", e.message);
    let rep = try_apply(&r, t);
    match rep {
        Err(e) => assert!(e.message.contains("never renumbered"), "{}", e.message),
        Ok(rep) => {
            assert_ne!(rep.status, AggregateStatus::Success);
            assert!(account_cmds(&rep).is_empty());
        }
    }
}

#[test]
fn group_create_refuses_a_gid_already_in_use() {
    let r = recipe("g-collide", &group("g", "app", "      gid: 990\n"));
    let t = fake().with_group("other", 990);
    let e = try_plan(&r, t).err().expect("must refuse");
    assert!(e.message.contains("already in use"), "{}", e.message);
}

#[test]
fn group_absent_deletes_without_touching_anything_else() {
    let r = recipe("g-del", &group("g", "app", "      state: absent\n"));
    let rep = apply(&r, fake().with_group("app", 990));
    assert_eq!(account_cmds(&rep), ["/usr/sbin/groupdel app"]);
    let g = find(&rep, "g");
    assert_eq!(g.change, Change::Changed);
    assert_eq!(g.verification, Verification::Verified);
}

#[test]
fn group_absent_when_already_absent_is_unchanged() {
    let r = recipe("g-del2", &group("g", "app", "      state: absent\n"));
    let rep = apply(&r, fake());
    assert_eq!(find(&rep, "g").change, Change::None);
    assert_eq!(mutation_command_count(&rep), 0);
}

#[test]
fn group_absent_refuses_a_users_primary_group() {
    let r = recipe("g-del3", &group("g", "app", "      state: absent\n"));
    let t = fake()
        .with_group("app", 990)
        .with_user("svc", 990, 990, "/h", "/bin/sh");
    let e = try_plan(&r, t).err().expect("must refuse");
    assert!(e.message.contains("primary group"), "{}", e.message);
    assert!(e.message.contains("svc"), "{}", e.message);
}

#[test]
fn group_absent_refuses_the_root_group() {
    let r = recipe("g-del4", &group("g", "root", "      state: absent\n"));
    let e = try_plan(&r, fake()).err().expect("must refuse");
    assert!(e.message.contains("root group"), "{}", e.message);
}

#[test]
fn group_provided_only_by_nss_is_an_error_never_a_create() {
    let r = recipe("g-nss", &group("g", "corp", ""));
    let mut t = fake();
    t.accounts.nss_groups.push(sinter::fakesys::FakeGroup {
        name: "corp".into(),
        gid: 5000,
        members: vec![],
    });
    let m = refused_apply(&r, t.clone());
    assert!(m.contains("non-local"), "{}", m);
    let rep = audit(&r, t);
    assert_eq!(afind(&rep, "g").status, AuditResourceStatus::Error);
}

#[test]
fn group_local_lookup_that_getent_cannot_do_fails_closed() {
    let r = recipe("g-nolookup", &group("g", "app", ""));
    let mut t = fake();
    t.accounts.files_lookup_fails = Some(Completion::Exited(1));
    let m = refused_apply(&r, t);
    assert!(m.contains("failed unexpectedly"), "{}", m);
}

#[test]
fn group_failed_command_is_reported_as_possible_change_and_fails_dependents() {
    let r = recipe(
        "g-fail",
        &format!(
            "{}{}",
            group("g", "app", ""),
            "  - id: after\n    type: command\n    with:\n      program: /bin/true\n    depends_on: [g]\n"
        ),
    );
    let mut t = fake();
    t.accounts.forced.insert(
        "groupadd".into(),
        forced(10, "groupadd: cannot lock /etc/group"),
    );
    let rep = apply(&r, t);
    let g = find(&rep, "g");
    assert_eq!(g.execution, Execution::Failed);
    assert_eq!(g.change, Change::Possible);
    assert_eq!(g.verification, Verification::Unknown);
    assert!(g.reason.as_deref().unwrap().contains("cannot lock"));
    assert_ne!(find(&rep, "after").execution, Execution::Succeeded);
    assert_eq!(rep.status, AggregateStatus::ApplyFailed);
}

#[test]
fn group_success_without_effect_fails_verification() {
    let r = recipe("g-verify", &group("g", "app", ""));
    let mut t = fake();
    t.accounts.forced.insert("groupadd".into(), forced(0, ""));
    let rep = apply(&r, t);
    let g = find(&rep, "g");
    assert_eq!(g.change, Change::Changed);
    assert_eq!(g.execution, Execution::Failed);
    assert_eq!(g.verification, Verification::Failed);
}

#[test]
fn group_audit_dimensions() {
    let body = format!(
        "{}{}{}",
        group("ok", "okg", "      gid: 700\n"),
        group("missing", "nog", ""),
        group("wrong", "wrongg", "      gid: 801\n"),
    );
    let r = recipe("g-audit", &body);
    let t = fake().with_group("okg", 700).with_group("wrongg", 800);
    let rep = audit(&r, t);
    assert_eq!(afind(&rep, "ok").status, AuditResourceStatus::Compliant);
    let m = afind(&rep, "missing");
    assert_eq!(m.status, AuditResourceStatus::Drift);
    assert_eq!(m.details[0].dimension, "state");
    let w = afind(&rep, "wrong");
    assert_eq!(w.status, AuditResourceStatus::Drift);
    assert_eq!(w.details[0].dimension, "gid");
    assert_eq!(
        (
            w.details[0].observed.as_str(),
            w.details[0].desired.as_str()
        ),
        ("800", "801")
    );
}

#[test]
fn group_absent_audit_reports_a_present_group_as_drift() {
    let r = recipe("g-audit2", &group("g", "app", "      state: absent\n"));
    let rep = audit(&r, fake().with_group("app", 990));
    assert_eq!(afind(&rep, "g").status, AuditResourceStatus::Drift);
}

// ---------------------------------------------------------------------------
// group / user validation
// ---------------------------------------------------------------------------

fn load_err(label: &str, body: &str) -> String {
    let r = recipe(label, body);
    sinter::model::load_model(&r)
        .err()
        .unwrap_or_else(|| panic!("expected a validation error for {}", label))
        .message
}

#[test]
fn account_names_are_validated() {
    for (i, bad) in [
        "9x", "-x", "a:b", "a,b", "a b", "root;id", "$(id)", "a/b", "1000", "", "9App", "-App",
        "App$", ".", "..", ".x", "./x", "../x",
    ]
    .iter()
    .enumerate()
    {
        let m = load_err(
            &format!("bad-name-{}", i),
            &group("g", &format!("{:?}", bad), ""),
        );
        assert!(
            m.contains("name") || m.contains("empty"),
            "{:?}: {}",
            bad,
            m
        );
    }
}

#[test]
fn account_ids_are_range_checked_and_root_ids_are_never_declarable() {
    for v in ["0", "-1", "4294967295", "\"x\"", "1.5"] {
        let m = load_err(
            &format!("bad-gid-{}", v.len()),
            &group("g", "app", &format!("      gid: {}\n", v)),
        );
        assert!(m.contains("gid"), "{}: {}", v, m);
    }
    let m = load_err("bad-uid", &user("u", "app", "      uid: 0\n", ""));
    assert!(m.contains("uid"), "{}", m);
}

#[test]
fn unsupported_fields_are_rejected() {
    for f in [
        "password",
        // `password_hash` is supported since Phase D, as a secret reference
        // only (tests/password_hash.rs): a bare value is a schema error there.
        "locked",
        // `expires` is supported since v1.25.0 (tests/user_expires.rs): a value
        // that is no date is a schema error of its own there.
        "ssh_keys",
        "move_home",
        "remove_home",
        "force",
        "non_unique",
        // `comment` (GECOS) is supported since v1.22.0 P2A-04
        // (tests/user_comment_lock.rs); the field is valid, not unknown.
        "append",
    ] {
        let m = load_err(
            &format!("field-{}", f),
            &user("u", "app", &format!("      {}: x\n", f), ""),
        );
        assert!(m.contains("unknown field"), "{}: {}", f, m);
    }
    let m = load_err("gfield", &group("g", "app", "      members: [a]\n"));
    assert!(m.contains("unknown field"), "{}", m);
}

#[test]
fn user_paths_and_groups_are_validated() {
    for (i, w) in [
        "      shell: nologin\n",
        "      shell: /a:b\n",
        "      home: relative\n",
        "      home: /\n",
        "      home: \"/a/../b\"\n",
        "      group: \"Bad Group\"\n",
        "      groups: [\"a,b\"]\n",
        "      groups: [a, a]\n",
        "      group: a\n      groups: [a]\n",
        "      state: maybe\n",
        "      create_home: \"yes\"\n",
    ]
    .iter()
    .enumerate()
    {
        let m = load_err(&format!("user-val-{}", i), &user("u", "app", w, ""));
        assert!(!m.is_empty(), "{}", w);
    }
}

#[test]
fn two_resources_may_not_manage_the_same_account() {
    let m = load_err(
        "dup",
        &format!("{}{}", group("a", "app", ""), group("b", "app", "")),
    );
    assert!(m.contains("conflicting ownership"), "{}", m);
    // A user and a group of the same name are different objects.
    let r = recipe(
        "dup-ok",
        &format!("{}{}", group("a", "app", ""), user("b", "app", "", "")),
    );
    assert!(sinter::model::load_model(&r).is_ok());
}

// ---------------------------------------------------------------------------
// user
// ---------------------------------------------------------------------------

#[test]
fn user_minimal_create_is_explicit_about_the_home_directory() {
    let r = recipe("u-min", &user("u", "svc", "", ""));
    let rep = apply(&r, fake());
    assert_eq!(account_cmds(&rep), ["/usr/sbin/useradd -M svc"]);
    let u = find(&rep, "u");
    assert_eq!(u.change, Change::Changed);
    assert_eq!(u.verification, Verification::Verified);
}

/// v1.22.0 (safe-system-config-edit §2, GS-33): a `.` inside a name is
/// accepted for users and groups; whether the target's tools accept it is
/// checked on real hosts (VM stage), not here.
#[test]
fn a_dot_inside_an_account_name_is_accepted() {
    let r = recipe("u-dot", &user("u", "first.last", "", ""));
    let rep = apply(&r, fake());
    assert_eq!(account_cmds(&rep), ["/usr/sbin/useradd -M first.last"]);
    assert_eq!(find(&rep, "u").change, Change::Changed);
    let r = recipe("g-dot", &group("g", "team.ops", ""));
    let rep = apply(&r, fake());
    assert_eq!(account_cmds(&rep), ["/usr/sbin/groupadd team.ops"]);
}

#[test]
fn user_full_create_uses_exact_argv() {
    let w = "      uid: 990\n      group: app\n      groups: [wheel, adm]\n      shell: /usr/sbin/nologin\n      home: /var/lib/app\n      create_home: true\n      system: true\n";
    let r = recipe("u-full", &user("u", "app", w, ""));
    let t = fake()
        .with_group("app", 990)
        .with_group("wheel", 10)
        .with_group("adm", 4);
    let rep = apply(&r, t);
    assert_eq!(
        account_cmds(&rep),
        ["/usr/sbin/useradd --system -u 990 -g app -G wheel,adm -s /usr/sbin/nologin -d /var/lib/app -m app"]
    );
    assert_eq!(find(&rep, "u").verification, Verification::Verified);
}

#[test]
fn user_matching_is_idempotent_and_unmanaged_dimensions_are_ignored() {
    let w = "      uid: 990\n      shell: /usr/sbin/nologin\n";
    let r = recipe("u-idem", &user("u", "app", w, ""));
    // The home, the primary group and memberships are not declared: whatever
    // they are, they are not touched.
    let t = fake()
        .with_group("grp", 50)
        .with_user("app", 990, 50, "/anywhere", "/usr/sbin/nologin")
        .with_membership("grp", "app");
    let rep = apply(&r, t);
    assert_eq!(find(&rep, "u").change, Change::None);
    assert_eq!(mutation_command_count(&rep), 0);
}

#[test]
fn user_update_is_one_usermod_and_membership_is_additive() {
    let w = "      group: app\n      groups: [wheel]\n      shell: /usr/sbin/nologin\n      home: /srv/app\n";
    let r = recipe("u-upd", &user("u", "app", w, ""));
    let t = fake()
        .with_group("app", 990)
        .with_group("wheel", 10)
        .with_group("keep", 20)
        .with_user("app", 990, 20, "/var/lib/app", "/bin/sh")
        .with_membership("keep", "app");
    let rep = apply(&r, t);
    assert_eq!(
        account_cmds(&rep),
        ["/usr/sbin/usermod -g app -s /usr/sbin/nologin -d /srv/app -a -G wheel app"]
    );
    let cmd = &account_cmds(&rep)[0];
    for forbidden in [" -m", " -r", " -f", " -u ", " -l ", " -o"] {
        assert!(!cmd.contains(forbidden), "{} in {}", forbidden, cmd);
    }
    assert_eq!(find(&rep, "u").verification, Verification::Verified);
}

#[test]
fn user_already_a_member_needs_no_usermod() {
    let r = recipe("u-member", &user("u", "app", "      groups: [wheel]\n", ""));
    let t = fake()
        .with_group("wheel", 10)
        .with_user("app", 990, 990, "/h", "/bin/sh")
        .with_membership("wheel", "app");
    let rep = apply(&r, t);
    assert_eq!(find(&rep, "u").change, Change::None);
    assert!(account_cmds(&rep).is_empty());
}

#[test]
fn user_uid_mismatch_is_refused_and_nothing_is_run() {
    let r = recipe("u-uid", &user("u", "app", "      uid: 991\n", ""));
    let t = fake().with_user("app", 990, 990, "/h", "/bin/sh");
    let e = try_plan(&r, t.clone()).err().expect("plan must refuse");
    assert!(e.message.contains("never renumbered"), "{}", e.message);
    match try_apply(&r, t) {
        Err(e) => assert!(e.message.contains("never renumbered")),
        Ok(rep) => {
            assert!(account_cmds(&rep).is_empty());
            assert_ne!(rep.status, AggregateStatus::Success);
        }
    }
}

#[test]
fn user_create_refuses_a_uid_already_in_use() {
    let r = recipe("u-uidcol", &user("u", "app", "      uid: 990\n", ""));
    let t = fake().with_user("other", 990, 990, "/h", "/bin/sh");
    let e = try_plan(&r, t).err().expect("must refuse");
    assert!(e.message.contains("already in use"), "{}", e.message);
}

#[test]
fn user_with_a_missing_group_and_no_dependency_is_an_error() {
    let r = recipe("u-nogrp", &user("u", "app", "      group: ghost\n", ""));
    let e = try_plan(&r, fake()).err().expect("must fail");
    assert!(e.message.contains("does not exist"), "{}", e.message);
    assert!(e.message.contains("depends_on"), "{}", e.message);
    let m = refused_apply(&r, fake());
    assert!(m.contains("does not exist"), "{}", m);
}

#[test]
fn group_then_user_with_depends_on_plans_deferred_and_applies_in_order() {
    let body = format!(
        "{}{}",
        group("g", "app", "      gid: 990\n"),
        user(
            "u",
            "app",
            "      uid: 990\n      group: app\n",
            "    depends_on: [g]\n"
        )
    );
    let r = recipe("g-u", &body);
    let p = plan(&r, fake());
    assert_eq!(find(&p, "g").change, Change::Changed);
    let pu = find(&p, "u");
    assert!(pu.unknown, "user must be deferred in plan");
    assert!(pu.reason.as_deref().unwrap().contains("deferred"));
    assert_eq!(mutation_command_count(&p), 0);

    let a = apply(&r, fake());
    assert_success(&a);
    assert_eq!(
        account_cmds(&a),
        [
            "/usr/sbin/groupadd -g 990 app",
            "/usr/sbin/useradd -u 990 -g app -M app"
        ]
    );
    assert_eq!(find(&a, "u").verification, Verification::Verified);
}

#[test]
fn a_group_that_runs_earlier_is_known_to_plan_without_depends_on() {
    // F-3. The group is declared before the user and the user does not list
    // it: apply finds the group (it ran first), so plan defers instead of
    // reporting an error apply would never give. No dependency is added.
    let body = format!(
        "{}{}",
        group("g", "app", ""),
        user("u", "app", "      group: app\n", "")
    );
    let r = recipe("u-earlier", &body);
    let p = plan(&r, fake());
    assert_eq!(find(&p, "g").change, Change::Changed);
    let pu = find(&p, "u");
    assert!(pu.unknown, "the user is deferred, not an error");
    assert!(
        pu.reason.as_deref().unwrap().contains("runs earlier"),
        "{:?}",
        pu.reason
    );
    assert_eq!(mutation_command_count(&p), 0);
    // Apply does exactly what the plan expected: the group, then the user.
    let a = apply(&r, fake());
    assert_success(&a);
    assert_eq!(
        account_cmds(&a),
        ["/usr/sbin/groupadd app", "/usr/sbin/useradd -g app -M app"]
    );
}

#[test]
fn a_group_that_runs_later_is_still_a_plan_error_as_it_is_an_apply_error() {
    // The user is declared before the group and does not list it: Sinter
    // neither reorders nor infers. Plan and apply both refuse.
    let body = format!(
        "{}{}",
        user("u", "app", "      group: app\n", ""),
        group("g", "app", "")
    );
    let r = recipe("u-later", &body);
    let e = try_plan(&r, fake()).err().expect("plan must refuse");
    assert!(e.message.contains("does not exist"), "{}", e.message);
    assert!(e.message.contains("depends_on"), "{}", e.message);
    let m = refused_apply(&r, fake());
    assert!(m.contains("does not exist"), "{}", m);
    // Listing the group moves it first: plan defers and apply succeeds.
    let body = format!(
        "{}{}",
        user("u", "app", "      group: app\n", "    depends_on: [g]\n"),
        group("g", "app", "")
    );
    let r = recipe("u-later-listed", &body);
    assert!(find(&plan(&r, fake()), "u").unknown);
    assert_success(&apply(&r, fake()));
}

#[test]
fn file_owner_naming_a_created_user_is_deferred_only_with_explicit_depends_on() {
    let dir = trusted_root("owner-defer");
    // A directory that exists on the scripted target: plan runs apply's
    // parent path check for the planned file.
    let target = std::path::Path::new("/etc/app/conf");
    let owned = |deps: &str| {
        format!(
            "{}  - id: f\n    type: file\n{}    with:\n      path: {}\n      content: x\n      owner: svcacct\n",
            user("u", "svcacct", "", ""),
            deps,
            target.display()
        )
    };
    // Without depends_on, the user declared first: it runs first, so plan
    // defers the file as apply will find the account (F-3).
    let r = write_recipe(
        &dir,
        "no.yaml",
        &format!("version: 1\nresources:\n{}", owned("")),
    );
    let p = try_plan(&r, fake()).expect("an earlier producer is known to plan");
    let f = find(&p, "f");
    assert!(f.unknown);
    assert!(f.reason.as_deref().unwrap().contains("runs earlier"));
    // Without depends_on, the file declared first: nothing is inferred or
    // reordered, the plan error stays (and apply fails the same way).
    let later = format!(
        "  - id: f\n    type: file\n    with:\n      path: {}\n      content: x\n      owner: svcacct\n{}",
        target.display(),
        user("u", "svcacct", "", "")
    );
    let r = write_recipe(
        &dir,
        "later.yaml",
        &format!("version: 1\nresources:\n{}", later),
    );
    let e = try_plan(&r, fake()).err().expect("must fail");
    assert!(e.message.contains("unknown user"), "{}", e.message);
    let m = refused_apply(&r, fake());
    assert!(m.contains("unknown user"), "{}", m);

    // With depends_on: the user is planned, the file is deferred.
    let r = write_recipe(
        &dir,
        "yes.yaml",
        &format!("version: 1\nresources:\n{}", owned("    depends_on: [u]\n")),
    );
    let p = try_plan(&r, fake()).expect("deferred plan must succeed");
    assert_eq!(find(&p, "u").change, Change::Changed);
    let f = find(&p, "f");
    assert!(f.unknown);
    assert!(f
        .reason
        .as_deref()
        .unwrap()
        .contains("created by a dependency"));
    assert_eq!(mutation_command_count(&p), 0);

    // The account exists already: the file plans normally.
    let p = try_plan(&r, fake().with_user("svcacct", 990, 990, "/h", "/bin/sh")).expect("plan");
    assert!(!find(&p, "f").unknown);
}

#[test]
fn file_group_naming_a_created_group_is_deferred_with_explicit_depends_on() {
    let dir = trusted_root("group-defer");
    let target = dir.join("conf");
    let body = format!(
        "{}  - id: f\n    type: file\n    depends_on: [g]\n    with:\n      path: {}\n      content: x\n      group: svcgrp\n",
        group("g", "svcgrp", ""),
        target.display()
    );
    let r = write_recipe(&dir, "r.yaml", &format!("version: 1\nresources:\n{}", body));
    let p = try_plan(&r, fake()).expect("plan");
    assert!(find(&p, "f").unknown);
}

#[test]
fn consumer_of_a_deferred_user_is_unknown_not_unchanged() {
    // A dependent of an unknown resource is unknown (existing propagation).
    let body = format!(
        "{}{}  - id: tail\n    type: command\n    with:\n      program: /bin/true\n    depends_on: [u]\n",
        group("g", "app", ""),
        user("u", "app", "      group: app\n", "    depends_on: [g]\n")
    );
    let r = recipe("chain", &body);
    let p = plan(&r, fake());
    assert!(find(&p, "u").unknown);
    assert!(find(&p, "tail").unknown);
}

#[test]
fn user_absent_deletes_without_removing_the_home_or_files() {
    let r = recipe("u-del", &user("u", "svc", "      state: absent\n", ""));
    let t = fake().with_user("svc", 990, 50, "/home/svc", "/bin/sh");
    let p = plan(&r, t.clone());
    assert_eq!(find(&p, "u").change, Change::Changed);
    assert!(find(&p, "u")
        .notes
        .iter()
        .any(|n| n.contains("home directory and mail spool are kept")));
    assert_eq!(mutation_command_count(&p), 0);

    let rep = apply(&r, t);
    assert_eq!(account_cmds(&rep), ["/usr/sbin/userdel svc"]);
    let u = find(&rep, "u");
    assert_eq!(u.verification, Verification::Verified);
    assert!(u.notes.iter().any(|n| n.contains("were kept")));
    assert!(u.notes.iter().any(|n| n.contains("uid 990 remain")));
}

#[test]
fn user_absent_when_already_absent_is_unchanged() {
    let r = recipe("u-del2", &user("u", "svc", "      state: absent\n", ""));
    let rep = apply(&r, fake());
    assert_eq!(find(&rep, "u").change, Change::None);
    assert_eq!(mutation_command_count(&rep), 0);
}

#[test]
fn user_absent_reports_the_private_group_userdel_removed() {
    let r = recipe("u-del3", &user("u", "svc", "      state: absent\n", ""));
    let t = fake()
        .with_group("svc", 990)
        .with_user("svc", 990, 990, "/home/svc", "/bin/sh");
    let rep = apply(&r, t);
    let u = find(&rep, "u");
    assert_eq!(u.verification, Verification::Verified);
    assert!(
        u.notes.iter().any(|n| n.contains("private group svc")),
        "{:?}",
        u.notes
    );
}

#[test]
fn user_absent_refuses_root_and_the_executing_and_session_accounts() {
    // root
    let r = recipe(
        "u-del-root",
        &user("u", "root", "      state: absent\n", ""),
    );
    let e = try_plan(&r, fake()).err().expect("root");
    assert!(e.message.contains("root"), "{}", e.message);
    // the account this run executes as (uid 1000 of the fake)
    let r = recipe(
        "u-del-me",
        &user("u", "fakeuser", "      state: absent\n", ""),
    );
    let e = try_plan(&r, fake()).err().expect("self");
    assert!(
        e.message.contains("refusing to delete user"),
        "{}",
        e.message
    );
    // under --sudo the effective user is root, but the session user is still
    // protected
    let model = sinter::model::load_model(&r).unwrap();
    let opts = sinter::engine::RunOptions {
        mode: Mode::Plan,
        sudo: true,
        target: sinter::engine::TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(fake()),
    };
    let e = sinter::engine::Engine::new(model, opts)
        .unwrap()
        .run()
        .err()
        .expect("session user");
    assert!(e.message.contains("session"), "{}", e.message);
}

#[test]
fn user_with_running_processes_fails_truthfully() {
    let r = recipe("u-busy", &user("u", "svc", "      state: absent\n", ""));
    let mut t = fake().with_user("svc", 990, 50, "/home/svc", "/bin/sh");
    t.accounts.running_users.insert("svc".into());
    let rep = apply(&r, t);
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Failed);
    assert_eq!(u.change, Change::Possible);
    assert_eq!(u.verification, Verification::Unknown);
    assert!(u
        .reason
        .as_deref()
        .unwrap()
        .contains("currently used by process"));
    assert_eq!(rep.status, AggregateStatus::ApplyFailed);
}

#[test]
fn user_failure_after_effect_still_reports_possible_change() {
    let r = recipe("u-partial", &user("u", "svc", "", ""));
    let mut t = fake();
    t.accounts.fail_after_effect.insert("useradd".into());
    let rep = apply(&r, t);
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Failed);
    assert_eq!(u.change, Change::Possible);
}

#[test]
fn user_success_without_effect_fails_verification() {
    let r = recipe("u-noeffect", &user("u", "svc", "", ""));
    let mut t = fake();
    t.accounts.forced.insert("useradd".into(), forced(0, ""));
    let rep = apply(&r, t);
    let u = find(&rep, "u");
    assert_eq!(u.change, Change::Changed);
    assert_eq!(u.verification, Verification::Failed);
}

#[test]
fn failed_user_stops_its_dependents() {
    let body = format!(
        "{}  - id: f\n    type: command\n    with:\n      program: /bin/true\n    depends_on: [u]\n",
        user("u", "svc", "", "")
    );
    let r = recipe("u-dep-fail", &body);
    let mut t = fake();
    t.accounts
        .forced
        .insert("useradd".into(), forced(1, "boom"));
    let rep = apply(&r, t);
    assert_ne!(find(&rep, "f").execution, Execution::Succeeded);
}

#[test]
fn user_provided_only_by_nss_is_never_created() {
    let r = recipe("u-nss", &user("u", "corpuser", "", ""));
    let mut t = fake();
    t.accounts.nss_users.push(sinter::fakesys::FakeUser {
        name: "corpuser".into(),
        uid: 5000,
        gid: 5000,
        home: "/home/corpuser".into(),
        shell: "/bin/bash".into(),
    });
    let m = refused_apply(&r, t.clone());
    assert!(m.contains("non-local"), "{}", m);
    assert_eq!(afind(&audit(&r, t), "u").status, AuditResourceStatus::Error);
}

#[test]
fn user_audit_reports_each_declared_dimension_independently() {
    let w = "      uid: 990\n      group: app\n      groups: [wheel]\n      shell: /usr/sbin/nologin\n      home: /var/lib/app\n";
    let r = recipe("u-audit", &user("u", "app", w, ""));
    let t = fake()
        .with_group("app", 990)
        .with_group("other", 50)
        .with_group("wheel", 10)
        .with_user("app", 991, 50, "/home/app", "/bin/bash");
    let rep = audit(&r, t);
    let u = afind(&rep, "u");
    assert_eq!(u.status, AuditResourceStatus::Drift);
    let dims: Vec<&str> = u.details.iter().map(|d| d.dimension.as_str()).collect();
    assert_eq!(dims, ["uid", "group", "shell", "home", "groups"]);
}

#[test]
fn user_audit_compliant_absent_and_missing() {
    let body = format!(
        "{}{}{}",
        user("ok", "okuser", "      shell: /bin/sh\n", ""),
        user("gone", "gone", "      state: absent\n", ""),
        user("missing", "nouser", "", ""),
    );
    let r = recipe("u-audit2", &body);
    let t = fake().with_user("okuser", 700, 700, "/h", "/bin/sh");
    let rep = audit(&r, t);
    assert_eq!(afind(&rep, "ok").status, AuditResourceStatus::Compliant);
    assert_eq!(afind(&rep, "gone").status, AuditResourceStatus::Compliant);
    assert_eq!(afind(&rep, "missing").status, AuditResourceStatus::Drift);
}

#[test]
fn user_audit_with_a_missing_group_is_drift_not_an_error() {
    let r = recipe("u-audit3", &user("u", "app", "      groups: [ghost]\n", ""));
    let t = fake().with_user("app", 700, 700, "/h", "/bin/sh");
    let rep = audit(&r, t);
    assert_eq!(afind(&rep, "u").status, AuditResourceStatus::Drift);
}

#[test]
fn audit_and_plan_never_run_an_account_mutation() {
    let body = format!(
        "{}{}",
        group("g", "app", ""),
        user("u", "app", "      group: app\n", "    depends_on: [g]\n")
    );
    let r = recipe("readonly", &body);
    let rep = audit(&r, fake());
    for c in &rep.commands {
        assert!(
            !is_mutation_command(&c.program, &c.args),
            "audit mutated: {} {:?}",
            c.program,
            c.args
        );
    }
    let p = plan(&r, fake());
    assert!(account_cmds(&p).is_empty());
}

#[test]
fn interpolated_and_looped_names_resolve_before_use() {
    let r = recipe(
        "loop",
        "  - id: g\n    type: group\n    with:\n      name: \"svc-{{ item }}\"\n    loop: [a, b]\n",
    );
    let rep = apply(&r, fake());
    assert_eq!(
        account_cmds(&rep),
        ["/usr/sbin/groupadd svc-a", "/usr/sbin/groupadd svc-b"]
    );
}

#[test]
fn sensitive_account_resources_redact_names_in_commands_and_errors() {
    let body = "  - id: u\n    type: user\n    sensitive: true\n    with:\n      name: topsecretname\n      uid: 990\n";
    let r = recipe("sens", body);
    let rep = apply(&r, fake());
    let u = find(&rep, "u");
    let shown = format!("{:?} {:?}", u.reason, u.notes);
    assert!(!shown.contains("topsecretname"));
    for c in &rep.commands {
        let line = format!("{} {:?}", c.program, c.args);
        assert!(
            !line.contains("topsecretname") || c.program == "[redacted]",
            "{}",
            line
        );
    }
    let e = try_plan(
        &recipe(
            "sens2",
            "  - id: u\n    type: user\n    sensitive: true\n    with:\n      name: topsecretname\n      uid: 990\n",
        ),
        fake().with_user("other", 990, 990, "/h", "/bin/sh"),
    )
    .err()
    .expect("collision");
    assert!(!e.message.contains("topsecretname"), "{}", e.message);
}

#[test]
fn account_commands_are_fixed_executables_with_argv_only() {
    let w = "      group: app\n      groups: [wheel]\n      shell: /usr/sbin/nologin\n      home: /var/lib/app\n      create_home: true\n";
    let r = recipe("argv", &user("u", "app", w, ""));
    let t = fake().with_group("app", 990).with_group("wheel", 10);
    let rep = apply(&r, t);
    for c in rep.commands.iter().filter(|c| {
        matches!(
            c.program.rsplit('/').next().unwrap(),
            "useradd" | "usermod" | "userdel" | "groupadd" | "groupdel"
        )
    }) {
        assert!(c.program.starts_with("/usr/sbin/"), "{}", c.program);
        assert!(
            !c.args
                .iter()
                .any(|a| a.contains(' ') || a.contains(';') || a.contains('$')),
            "shell-looking argument: {:?}",
            c.args
        );
    }
    assert!(!rep
        .commands
        .iter()
        .any(|c| c.program.ends_with("/sh") || c.program.ends_with("/bash")));
}

#[test]
fn local_lookup_is_always_files_only_before_any_decision() {
    let r = recipe("files-only", &user("u", "app", "", ""));
    let rep = apply(&r, fake());
    let first = rep
        .commands
        .iter()
        .find(|c| c.program == "/usr/bin/getent" && c.args.iter().any(|a| a == "app"))
        .expect("a lookup of the account");
    assert_eq!(first.args, ["-s", "files", "passwd", "app"]);
}

#[test]
fn service_account_unit_group_user_directory_file_applies_end_to_end() {
    // The Gateway-style unit: group -> user -> state directory -> config file
    // owned by the new account, each link an explicit depends_on.
    let body = format!(
        "{}{}{}{}",
        group("grp", "sinter-gw", "      system: true\n"),
        user(
            "usr",
            "sinter-gw",
            "      group: sinter-gw\n      shell: /usr/sbin/nologin\n      home: /var/lib/sinter-gw\n      system: true\n",
            "    depends_on: [grp]\n"
        ),
        "  - id: dir\n    type: directory\n    depends_on: [usr, grp]\n    with:\n      path: /var/lib/sinter-gw\n      owner: sinter-gw\n      group: sinter-gw\n      mode: \"0750\"\n",
        "  - id: conf\n    type: file\n    depends_on: [dir, usr]\n    with:\n      path: /etc/sinter-gw.env\n      content: \"A=1\\n\"\n      owner: root\n      group: sinter-gw\n      mode: \"0640\"\n",
    );
    let r = recipe("e2e", &body);
    let t = fake()
        .with_fs_dir("/var")
        .with_fs_dir("/var/lib")
        .with_fs_dir("/etc");

    let p = plan(&r, t.clone());
    assert_eq!(find(&p, "grp").change, Change::Changed);
    assert!(find(&p, "usr").unknown);
    assert!(find(&p, "dir").unknown);
    assert!(find(&p, "conf").unknown);
    assert_eq!(mutation_command_count(&p), 0);

    let a = run_recipe_fake(&r, Mode::Apply, true, t);
    assert_success(&a);
    for id in ["grp", "usr", "dir", "conf"] {
        assert_eq!(find(&a, id).verification, Verification::Verified, "{}", id);
    }
    assert_eq!(
        account_cmds(&a),
        [
            "/usr/sbin/groupadd --system sinter-gw",
            "/usr/sbin/useradd --system -g sinter-gw -s /usr/sbin/nologin -d /var/lib/sinter-gw -M sinter-gw"
        ]
    );
}

// ---------------------------------------------------------------------------
// independent-review regressions
// ---------------------------------------------------------------------------

#[test]
fn user_without_group_is_refused_when_a_same_named_group_exists() {
    // useradd would fail ("group app exists - use -g"): say so in plan and
    // apply, before anything runs.
    let r = recipe("u-samegrp", &user("u", "app", "", ""));
    let t = fake().with_group("app", 990);
    let e = try_plan(&r, t.clone()).err().expect("plan must refuse");
    assert!(e.message.contains("declare group:"), "{}", e.message);
    let m = refused_apply(&r, t);
    assert!(m.contains("declare group:"), "{}", m);
}

#[test]
fn user_without_group_is_refused_when_a_dependency_creates_the_same_name() {
    let body = format!(
        "{}{}",
        group("g", "app", ""),
        user("u", "app", "", "    depends_on: [g]\n")
    );
    let r = recipe("u-samegrp-dep", &body);
    let e = try_plan(&r, fake()).err().expect("plan must refuse");
    assert!(e.message.contains("declare group:"), "{}", e.message);
}

#[test]
fn user_created_without_group_reports_the_private_group() {
    let r = recipe("u-private", &user("u", "app", "", ""));
    let rep = apply(&r, fake());
    let u = find(&rep, "u");
    assert_eq!(u.verification, Verification::Verified);
    assert!(
        u.notes.iter().any(|n| n.contains("private group app")),
        "{:?}",
        u.notes
    );
}

#[test]
fn sensitive_plan_diffs_are_redacted_at_the_result_level() {
    let body = "  - id: u\n    type: user\n    sensitive: true\n    with:\n      name: topsecretname\n      group: secretgrp\n      home: /srv/secret\n";
    let r = recipe("sens-diff", body);
    let t =
        fake()
            .with_group("secretgrp", 50)
            .with_user("topsecretname", 700, 700, "/old", "/bin/sh");
    let rep = plan(&r, t);
    let u = find(&rep, "u");
    assert_eq!(u.change, Change::Changed);
    assert!(matches!(
        u.diff.as_ref().map(|d| &d.body),
        Some(sinter::result::DiffBody::Redacted)
    ));
}

#[test]
fn sensitive_errors_do_not_carry_ids() {
    let body = "  - id: u\n    type: user\n    sensitive: true\n    with:\n      name: topsecretname\n      uid: 4242\n";
    let r = recipe("sens-ids", body);
    let e = try_plan(&r, fake().with_user("other", 4242, 4242, "/h", "/bin/sh"))
        .err()
        .expect("collision");
    assert!(!e.message.contains("4242"), "{}", e.message);
    let e = try_plan(
        &r,
        fake().with_user("topsecretname", 4343, 4343, "/h", "/bin/sh"),
    )
    .err()
    .expect("renumbering");
    assert!(
        !e.message.contains("4242") && !e.message.contains("4343"),
        "{}",
        e.message
    );
}

#[test]
fn owner_deferral_requires_a_confirmed_absence() {
    let dir = trusted_root("defer-confirmed");
    let body = format!(
        "version: 1\nresources:\n{}  - id: f\n    type: file\n    depends_on: [u]\n    with:\n      path: {}\n      content: x\n      owner: svcacct\n",
        user("u", "svcacct", "", ""),
        dir.join("conf").display()
    );
    let r = write_recipe(&dir, "r.yaml", &body);
    // The local lookup itself is broken: that is not "absent", so the plan
    // error stays instead of a deferral.
    let mut t = fake();
    t.accounts.files_lookup_fails = Some(Completion::Exited(1));
    assert!(try_plan(&r, t).is_err());
}

#[test]
fn user_with_one_covered_and_one_uncovered_missing_group_is_an_error() {
    let body = format!(
        "{}{}",
        group("g", "covered", ""),
        user(
            "u",
            "app",
            "      group: covered\n      groups: [uncovered]\n",
            "    depends_on: [g]\n"
        )
    );
    let r = recipe("mixed", &body);
    let e = try_plan(&r, fake()).err().expect("must fail");
    assert!(e.message.contains("does not exist"), "{}", e.message);
}

#[test]
fn nss_only_primary_or_supplementary_group_is_an_error() {
    let mut t = fake();
    t.accounts.nss_groups.push(sinter::fakesys::FakeGroup {
        name: "corp".into(),
        gid: 5000,
        members: vec![],
    });
    let r = recipe("nss-pg", &user("u", "app", "      group: corp\n", ""));
    let m = refused_apply(&r, t.clone());
    assert!(m.contains("non-local"), "{}", m);
    let r = recipe("nss-sg", &user("u", "app", "      groups: [corp]\n", ""));
    let m = refused_apply(&r, t);
    assert!(m.contains("non-local"), "{}", m);
}

#[test]
fn an_indeterminate_account_command_is_possible_change_and_indeterminate() {
    let r = recipe("u-indet", &user("u", "svc", "", ""));
    let mut t = fake();
    t.accounts.forced.insert(
        "useradd".into(),
        Output {
            completion: Completion::Indeterminate {
                started: true,
                reason: "connection lost".into(),
            },
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        },
    );
    let rep = apply(&r, t);
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Indeterminate);
    assert_eq!(u.change, Change::Possible);
    assert_eq!(u.verification, Verification::Unknown);
    assert_eq!(rep.status, AggregateStatus::Indeterminate);
}

#[test]
fn truncated_or_multi_record_getent_output_fails_closed() {
    for (i, bad) in [
        "svc:x:990:990::/h:/s\nsvc:x:991:991::/h:/s\n",
        "svc:x:990:990::/h:/s",
        "svc:x:+990:990::/h:/s\n",
    ]
    .iter()
    .enumerate()
    {
        let r = recipe(&format!("bad-getent-{}", i), &user("u", "svc", "", ""));
        let mut t = fake();
        t.observation_overrides
            .entry("getent".into())
            .or_default()
            .push_back(Output {
                completion: Completion::Exited(0),
                stdout: bad.as_bytes().to_vec(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
            });
        let m = refused_apply(&r, t);
        assert!(m.contains("account lookup"), "{:?}: {}", bad, m);
    }
}

// ---------------------------------------------------------------------------
// F-3: plan knows what runs earlier, apply is unchanged
// ---------------------------------------------------------------------------

fn file_owned_by(id: &str, path: &Path, owner: &str, group: &str, top: &str) -> String {
    format!(
        "  - id: {id}\n    type: file\n{top}    with:\n      path: {path}\n      content: x\n      owner: {owner}\n      group: {group}\n",
        path = path.display()
    )
}

#[test]
fn group_user_file_in_declaration_order_without_depends_on_plans_and_applies_alike() {
    // The D2b / D3b recipes of the real-Linux report: plan used to be rc 4,
    // apply succeeded. Now plan defers each consumer and apply is as before.
    let dir = trusted_root("f3-chain");
    // A directory that exists on the scripted target.
    let conf = Path::new("/etc/app/conf").to_path_buf();
    let body = format!(
        "{}{}{}",
        group("g", "svcgrp", ""),
        user("u", "svcacct", "      group: svcgrp\n", ""),
        file_owned_by("f", &conf, "svcacct", "svcgrp", "")
    );
    let r = write_recipe(&dir, "r.yaml", &format!("version: 1\nresources:\n{}", body));
    let p = try_plan(&r, fake()).expect("the plan no longer contradicts apply");
    assert_eq!(find(&p, "g").change, Change::Changed);
    assert!(find(&p, "u").unknown, "user deferred to the group");
    assert!(find(&p, "f").unknown, "file deferred to the user and group");
    assert_eq!(mutation_command_count(&p), 0);
    // The same recipe with explicit depends_on gives the same plan outcome.
    let body2 = format!(
        "{}{}{}",
        group("g", "svcgrp", ""),
        user(
            "u",
            "svcacct",
            "      group: svcgrp\n",
            "    depends_on: [g]\n"
        ),
        file_owned_by("f", &conf, "svcacct", "svcgrp", "    depends_on: [u, g]\n")
    );
    let r2 = write_recipe(
        &dir,
        "r2.yaml",
        &format!("version: 1\nresources:\n{}", body2),
    );
    let p2 = try_plan(&r2, fake()).expect("plan");
    for id in ["g", "u", "f"] {
        let (a, b) = (find(&p, id), find(&p2, id));
        assert_eq!((a.change, a.unknown), (b.change, b.unknown), "{id}");
    }
    // Apply: the order and the commands are exactly those of the explicit form.
    let a = apply(&r, fake());
    assert_eq!(a.status, AggregateStatus::Success, "{:?}", a.resources);
    assert_eq!(
        account_cmds(&a),
        [
            "/usr/sbin/groupadd svcgrp",
            "/usr/sbin/useradd -g svcgrp -M svcacct"
        ]
    );
    // ... and the file got the new account's owner and group.
    assert_eq!(find(&a, "f").change, Change::Changed);
}

#[test]
fn several_earlier_producers_cover_user_groups_and_file_owner_and_group() {
    let dir = trusted_root("f3-several");
    let body = format!(
        "{}{}{}{}",
        group("g1", "alpha", ""),
        group("g2", "beta", ""),
        user(
            "u",
            "svcacct",
            "      group: alpha\n      groups: [beta]\n",
            ""
        ),
        file_owned_by("f", &dir.join("conf"), "svcacct", "beta", "")
    );
    let r = write_recipe(&dir, "r.yaml", &format!("version: 1\nresources:\n{}", body));
    let p = try_plan(&r, fake()).expect("plan");
    assert!(find(&p, "u").unknown && find(&p, "f").unknown);
    // One group missing from the producers: still the error, with the advice.
    let body = format!(
        "{}{}",
        group("g1", "alpha", ""),
        user(
            "u",
            "svcacct",
            "      group: alpha\n      groups: [ghost]\n",
            ""
        )
    );
    let r = write_recipe(
        &dir,
        "r2.yaml",
        &format!("version: 1\nresources:\n{}", body),
    );
    let e = try_plan(&r, fake())
        .err()
        .expect("an uncovered group is an error");
    assert!(e.message.contains("ghost"), "{}", e.message);
    assert!(e.message.contains("depends_on"), "{}", e.message);
}

#[test]
fn an_earlier_producer_that_is_skipped_or_absent_does_not_cover_the_consumer() {
    // when: false -> the group is never created; apply fails, so plan fails.
    let body = format!(
        "{}{}",
        group("g", "app", "").replace(
            "    type: group\n",
            "    type: group\n    when: \"false\"\n"
        ),
        user("u", "app", "      group: app\n", "")
    );
    let r = recipe("f3-skipped", &body);
    let e = try_plan(&r, fake()).err().expect("plan must refuse");
    assert!(e.message.contains("does not exist"), "{}", e.message);
    let rep = apply(&r, fake());
    assert_eq!(rep.status, AggregateStatus::ApplyFailed);
    assert_eq!(find(&rep, "u").execution, Execution::Failed);
    assert!(account_cmds(&rep).is_empty(), "{:?}", account_cmds(&rep));
    // state: absent -> nothing is created, nothing covers.
    let body = format!(
        "{}{}",
        group("g", "app", "      state: absent\n"),
        user("u", "app", "      group: app\n", "")
    );
    let r = recipe("f3-absent", &body);
    let e = try_plan(&r, fake()).err().expect("plan must refuse");
    assert!(e.message.contains("does not exist"), "{}", e.message);
}

#[test]
fn an_earlier_producer_whose_condition_plan_cannot_decide_defers_instead_of_failing() {
    let body = format!(
        "  - id: probe\n    type: command\n    with:\n      program: /bin/echo\n      args: [\"x\"]\n      register: p\n{}{}",
        group("g", "app", "").replace(
            "    type: group\n",
            "    type: group\n    depends_on: [probe]\n    when: \"registers.p.stdout == \\\"x\\\\n\\\"\"\n"
        ),
        user("u", "app", "      group: app\n", "")
    );
    let r = recipe("f3-unknown-when", &body);
    let p = try_plan(&r, fake()).expect("an undecidable producer defers");
    assert!(find(&p, "u").unknown);
}

#[test]
fn a_same_named_group_that_certainly_runs_earlier_is_refused_in_plan_as_in_apply() {
    // useradd without `group` fails when the private group already exists:
    // apply refuses once the earlier group is there, so plan says so now.
    let body = format!("{}{}", group("g", "app", ""), user("u", "app", "", ""));
    let r = recipe("f3-private", &body);
    let e = try_plan(&r, fake()).err().expect("plan must refuse");
    assert!(e.message.contains("same name"), "{}", e.message);
    let a = try_apply(&r, fake());
    match a {
        Err(e) => assert!(e.message.contains("same name"), "{}", e.message),
        Ok(rep) => assert_ne!(rep.status, AggregateStatus::Success),
    }
    // A producer plan cannot decide never makes plan fail on this rule.
    let body = format!(
        "  - id: probe\n    type: command\n    with:\n      program: /bin/echo\n      args: [\"x\"]\n      register: p\n{}{}",
        group("g", "app", "").replace(
            "    type: group\n",
            "    type: group\n    depends_on: [probe]\n    when: \"registers.p.stdout == \\\"x\\\\n\\\"\"\n"
        ),
        user("u", "app", "", "")
    );
    let r = recipe("f3-private-unknown", &body);
    assert!(try_plan(&r, fake()).is_ok());
}

#[test]
fn a_sensitive_consumer_deferred_to_an_earlier_producer_names_no_account() {
    let dir = trusted_root("f3-sensitive");
    let body = format!(
        "{}  - id: f\n    type: file\n    sensitive: true\n    with:\n      path: {}\n      content: x\n      owner: topsecretacct\n",
        user("u", "topsecretacct", "", ""),
        dir.join("conf").display()
    );
    let r = write_recipe(&dir, "r.yaml", &format!("version: 1\nresources:\n{}", body));
    let p = try_plan(&r, fake()).expect("plan");
    let f = find(&p, "f");
    assert!(f.unknown);
    assert!(
        !f.reason
            .clone()
            .unwrap_or_default()
            .contains("topsecretacct"),
        "{:?}",
        f.reason
    );
}

#[test]
fn audit_of_accounts_declared_in_order_without_depends_on_is_not_deferred_or_compliant() {
    // Deferral exists only in plan. Audit reports what the host has: accounts
    // that do not exist are drift, never a pass.
    let dir = trusted_root("f3-audit");
    let body = format!(
        "{}{}",
        group("g", "svcgrp", ""),
        user("u", "svcacct", "      group: svcgrp\n", "")
    );
    let r = write_recipe(&dir, "r.yaml", &format!("version: 1\nresources:\n{}", body));
    let rep = audit(&r, fake());
    assert_ne!(afind(&rep, "g").status, AuditResourceStatus::Compliant);
    assert_ne!(afind(&rep, "u").status, AuditResourceStatus::Compliant);
}

fn skipped_command(id: &str) -> String {
    format!(
        "  - id: {id}\n    type: command\n    when: \"false\"\n    with:\n      program: /bin/true\n"
    )
}

#[test]
fn an_earlier_producer_blocked_by_its_own_dependency_does_not_cover_the_consumer() {
    // A resource whose dependency is skipped is blocked and creates nothing;
    // the run goes on, so the consumer fails in apply: plan must say so too.
    for (label, middle, dep) in [
        ("f3-blocked-direct", "", "skip"),
        (
            "f3-blocked-chain",
            "  - id: mid\n    type: command\n    depends_on: [skip]\n    with:\n      program: /bin/true\n",
            "mid",
        ),
    ] {
        let body = format!(
            "{}{}{}{}",
            skipped_command("skip"),
            middle,
            group("g", "app", "").replace(
                "    type: group\n",
                &format!("    type: group\n    depends_on: [{dep}]\n")
            ),
            user("u", "app", "      group: app\n", "")
        );
        let r = recipe(label, &body);
        let e = try_plan(&r, fake()).err().expect("plan must refuse");
        assert!(e.message.contains("does not exist"), "{label}: {}", e.message);
        let rep = apply(&r, fake());
        assert_eq!(find(&rep, "g").disposition.label(), "blocked_by_dependency");
        assert_eq!(find(&rep, "u").execution, Execution::Failed, "{label}");
        assert!(account_cmds(&rep).is_empty(), "{label}: {:?}", account_cmds(&rep));
    }
}

#[test]
fn a_blocked_same_named_group_neither_refuses_the_user_in_plan_nor_in_apply() {
    // The group never exists (blocked), so useradd's private group is fine.
    let body = format!(
        "{}{}{}",
        skipped_command("skip"),
        group("g", "app", "").replace(
            "    type: group\n",
            "    type: group\n    depends_on: [skip]\n"
        ),
        user("u", "app", "", "")
    );
    let r = recipe("f3-blocked-private", &body);
    assert!(try_plan(&r, fake()).is_ok());
    let rep = apply(&r, fake());
    assert_eq!(find(&rep, "u").execution, Execution::Succeeded);
    assert_eq!(account_cmds(&rep), ["/usr/sbin/useradd -M app"]);
}

// ---------------------------------------------------------------------------
// v1.19.0 C: groups_absent (removal of supplementary membership)
// ---------------------------------------------------------------------------

const GPASSWD: &str = "/usr/bin/gpasswd";

/// A target where `gpasswd` is present.
fn gfake() -> FakeTarget {
    fake().with_executable(GPASSWD)
}

fn recipe_vars(label: &str, vars: &str, body: &str) -> PathBuf {
    let dir = trusted_root(label);
    write_recipe(
        &dir,
        "r.yaml",
        &format!("version: 1\nvars:\n{}resources:\n{}", vars, body),
    )
}

fn indeterminate() -> Output {
    Output {
        completion: Completion::Indeterminate {
            started: true,
            reason: "connection lost".into(),
        },
        stdout: Vec::new(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

#[test]
fn groups_absent_literals_are_validated() {
    for (i, w) in [
        "      groups_absent: [\"a,b\"]\n",
        "      groups_absent: [\"-x\"]\n",
        "      groups_absent: [a, a]\n",
        "      groups_absent: [1]\n",
        "      groups_absent: legacy\n",
        "      groups_absent: {a: b}\n",
        "      group: a\n      groups_absent: [a]\n",
        "      groups: [a]\n      groups_absent: [a]\n",
        "      groups: [b, a]\n      groups_absent: [c, a]\n",
        "      state: absent\n      groups_absent: [a]\n",
        "      state: absent\n      groups_absent: []\n",
    ]
    .iter()
    .enumerate()
    {
        let m = load_err(&format!("ga-val-{}", i), &user("u", "app", w, ""));
        assert!(!m.is_empty(), "{}", w);
    }
    // Specific wording of the new refusals.
    let m = load_err(
        "ga-both",
        &user(
            "u",
            "app",
            "      groups: [a]\n      groups_absent: [a]\n",
            "",
        ),
    );
    assert!(m.contains("both groups and groups_absent"), "{}", m);
    let m = load_err(
        "ga-prim",
        &user("u", "app", "      group: a\n      groups_absent: [a]\n", ""),
    );
    assert!(m.contains("must not be listed in groups_absent"), "{}", m);
    let m = load_err(
        "ga-state",
        &user(
            "u",
            "app",
            "      state: absent\n      groups_absent: [a]\n",
            "",
        ),
    );
    assert!(m.contains("state: absent"), "{}", m);
    // Accepted: an empty list, null, an interpolated value, and names that
    // differ only in case (byte-exact comparison: `Wheel` is not `wheel`).
    for (i, w) in [
        "      groups_absent: []\n",
        "      groups_absent: null\n",
        "      groups_absent: \"{{ vars.x }}\"\n",
        "      groups_absent: [\"{{ vars.x }}\", legacy]\n",
        "      groups: [wheel]\n      groups_absent: [Wheel]\n",
        "      group: app\n      groups_absent: [App]\n",
        "      state: present\n      groups_absent: [legacy]\n",
    ]
    .iter()
    .enumerate()
    {
        let r = recipe(&format!("ga-ok-{}", i), &user("u", "app", w, ""));
        assert!(sinter::model::load_model(&r).is_ok(), "{}", w);
    }
}

#[test]
fn groups_absent_interpolated_conflicts_are_refused_after_evaluation() {
    let vars = "  x:\n    value: wheel\n  s:\n    value: absent\n";
    for (label, w, needle) in [
        (
            "ga-ev-both",
            "      groups: [wheel]\n      groups_absent: [\"{{ vars.x }}\"]\n",
            "both groups and groups_absent",
        ),
        (
            "ga-ev-prim",
            "      group: \"{{ vars.x }}\"\n      groups_absent: [wheel]\n",
            "must not be listed in groups_absent",
        ),
        (
            "ga-ev-dup",
            "      groups_absent: [wheel, \"{{ vars.x }}\"]\n",
            "more than once",
        ),
        (
            "ga-ev-state",
            "      state: \"{{ vars.s }}\"\n      groups_absent: [legacy]\n",
            "state: absent",
        ),
        (
            "ga-ev-name",
            "      groups_absent: [\"{{ vars.x }},adm\"]\n",
            "not a valid account name",
        ),
    ] {
        let r = recipe_vars(label, vars, &user("u", "app", w, ""));
        let t = gfake()
            .with_group("wheel", 10)
            .with_group("legacy", 30)
            .with_user("app", 990, 990, "/h", "/bin/sh")
            .with_membership("wheel", "app")
            .with_membership("legacy", "app");
        let e = try_plan(&r, t.clone()).err().expect(label);
        assert!(e.message.contains(needle), "{}: {}", label, e.message);
        let m = refused_apply(&r, t);
        assert!(m.contains(needle), "{}: {}", label, m);
    }
}

#[test]
fn groups_absent_removes_with_exact_gpasswd_argv_and_converges() {
    let r = recipe(
        "ga-argv",
        &user("u", "app", "      groups_absent: [legacy]\n", ""),
    );
    let t = gfake()
        .with_group("legacy", 30)
        .with_group("keep", 31)
        .with_user("app", 990, 990, "/h", "/bin/sh")
        .with_membership("legacy", "app")
        .with_membership("keep", "app");
    let rep = apply(&r, t);
    assert_eq!(account_cmds(&rep), ["/usr/bin/gpasswd -d app legacy"]);
    let u = find(&rep, "u");
    assert_eq!(u.change, Change::Changed);
    assert_eq!(u.execution, Execution::Succeeded);
    assert_eq!(
        u.verification,
        Verification::Verified,
        "re-observed: {:?}",
        u.reason
    );
    assert!(
        u.notes
            .iter()
            .any(|n| n.contains("removed from") && n.contains("legacy")),
        "{:?}",
        u.notes
    );
    assert_eq!(rep.status, AggregateStatus::Success);
    // The state the run left (re-observed and verified above): a second
    // apply runs no command at all.
    let after = gfake()
        .with_group("legacy", 30)
        .with_group("keep", 31)
        .with_user("app", 990, 990, "/h", "/bin/sh")
        .with_membership("keep", "app");
    let rep = apply(&r, after);
    assert_eq!(find(&rep, "u").change, Change::None);
    assert!(account_cmds(&rep).is_empty(), "{:?}", account_cmds(&rep));
    assert_eq!(mutation_command_count(&rep), 0);
}

#[test]
fn groups_absent_not_a_member_or_nonexistent_is_no_change() {
    let r = recipe(
        "ga-noop",
        &user("u", "app", "      groups_absent: [legacy, ghost]\n", ""),
    );
    let t = gfake()
        .with_group("legacy", 30)
        .with_user("app", 990, 990, "/h", "/bin/sh");
    let rep = apply(&r, t.clone());
    assert_eq!(find(&rep, "u").change, Change::None);
    assert!(account_cmds(&rep).is_empty());
    let rep = plan(&r, t.clone());
    assert_eq!(find(&rep, "u").change, Change::None);
    assert_eq!(
        afind(&audit(&r, t), "u").status,
        AuditResourceStatus::Compliant
    );
    // An empty list is a no-op too (no "remove all").
    let r = recipe(
        "ga-empty",
        &user("u", "app", "      groups_absent: []\n", ""),
    );
    let t = gfake()
        .with_group("legacy", 30)
        .with_user("app", 990, 990, "/h", "/bin/sh")
        .with_membership("legacy", "app");
    let rep = apply(&r, t);
    assert_eq!(find(&rep, "u").change, Change::None);
    assert!(account_cmds(&rep).is_empty());
    // A user that does not exist yet is created without any removal.
    let r = recipe(
        "ga-create",
        &user("u", "svc", "      groups_absent: [legacy]\n", ""),
    );
    let rep = apply(&r, gfake().with_group("legacy", 30));
    assert_eq!(account_cmds(&rep), ["/usr/sbin/useradd -M svc"]);
    assert_eq!(find(&rep, "u").verification, Verification::Verified);
}

#[test]
fn groups_absent_runs_before_exactly_one_usermod() {
    let w = "      groups: [wheel]\n      groups_absent: [legacy, old]\n      shell: /usr/sbin/nologin\n";
    let r = recipe("ga-order", &user("u", "app", w, ""));
    let t = gfake()
        .with_group("wheel", 10)
        .with_group("legacy", 30)
        .with_group("old", 31)
        .with_user("app", 990, 990, "/h", "/bin/sh")
        .with_membership("legacy", "app")
        .with_membership("old", "app");
    let rep = apply(&r, t);
    assert_eq!(
        account_cmds(&rep),
        [
            "/usr/bin/gpasswd -d app legacy",
            "/usr/bin/gpasswd -d app old",
            "/usr/sbin/usermod -s /usr/sbin/nologin -a -G wheel app",
        ]
    );
    let u = find(&rep, "u");
    assert_eq!(u.verification, Verification::Verified);
    // The add-only argv of `groups` is unchanged (`-a -G`, never `-G` alone,
    // never `-r`).
    let usermods: Vec<_> = account_cmds(&rep)
        .into_iter()
        .filter(|c| c.contains("usermod"))
        .collect();
    assert_eq!(usermods.len(), 1);
    assert!(!usermods[0].contains(" -r"), "{}", usermods[0]);
    // A removal alone runs no usermod.
    let r = recipe(
        "ga-only",
        &user("u", "app", "      groups_absent: [legacy]\n", ""),
    );
    let t = gfake()
        .with_group("legacy", 30)
        .with_user("app", 990, 990, "/h", "/bin/sh")
        .with_membership("legacy", "app");
    let rep = apply(&r, t);
    assert!(!account_cmds(&rep).iter().any(|c| c.contains("usermod")));
}

#[test]
fn groups_absent_partial_failure_is_a_failure_and_a_rerun_converges() {
    let w = "      groups_absent: [ga, gb]\n      shell: /usr/sbin/nologin\n";
    let r = recipe("ga-partial", &user("u", "app", w, ""));
    let base = || {
        gfake()
            .with_group("ga", 30)
            .with_group("gb", 31)
            .with_user("app", 990, 990, "/h", "/bin/sh")
    };
    let mut t = base()
        .with_membership("ga", "app")
        .with_membership("gb", "app");
    t.accounts.fail_nth.insert("gpasswd".into(), 2);
    let rep = apply(&r, t);
    assert_eq!(
        account_cmds(&rep),
        ["/usr/bin/gpasswd -d app ga", "/usr/bin/gpasswd -d app gb"],
        "stops at the first failure; no usermod"
    );
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Failed);
    assert_eq!(u.change, Change::Changed, "one removal is done");
    assert_eq!(u.verification, Verification::Unknown);
    assert_ne!(rep.status, AggregateStatus::Success);
    assert!(
        u.reason.as_deref().unwrap_or("").contains("gpasswd failed"),
        "{:?}",
        u.reason
    );
    assert!(
        u.notes
            .iter()
            .any(|n| n.contains("before the failure") && n.contains("ga") && !n.contains("gb")),
        "{:?}",
        u.notes
    );
    // Re-run on the state left behind: the remaining group, then usermod.
    let rep = apply(&r, base().with_membership("gb", "app"));
    assert_eq!(
        account_cmds(&rep),
        [
            "/usr/bin/gpasswd -d app gb",
            "/usr/sbin/usermod -s /usr/sbin/nologin app"
        ]
    );
    assert_eq!(find(&rep, "u").verification, Verification::Verified);
    assert_eq!(rep.status, AggregateStatus::Success);
    // A non-zero exit of the first removal: failed, possible change.
    let mut t = base().with_membership("ga", "app");
    t.accounts
        .forced
        .insert("gpasswd".into(), forced(3, "gpasswd: injected"));
    let rep = apply(&r, t);
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Failed);
    assert_eq!(u.change, Change::Possible);
    assert_eq!(u.verification, Verification::Unknown);
    assert!(!account_cmds(&rep).iter().any(|c| c.contains("usermod")));
    // Terminated by a signal.
    let mut t = base().with_membership("ga", "app");
    t.accounts.forced.insert(
        "gpasswd".into(),
        Output {
            completion: Completion::Signaled(9),
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        },
    );
    let rep = apply(&r, t);
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Failed);
    assert_eq!(u.change, Change::Possible);
    assert!(
        u.reason.as_deref().unwrap_or("").contains("signal"),
        "{:?}",
        u.reason
    );
    assert_ne!(rep.status, AggregateStatus::Success);
    // Indeterminate.
    let mut t = base().with_membership("ga", "app");
    t.accounts.forced.insert("gpasswd".into(), indeterminate());
    let rep = apply(&r, t);
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Indeterminate);
    assert_eq!(u.change, Change::Possible);
    assert_eq!(rep.status, AggregateStatus::Indeterminate);
    // A usermod failure after a removal: failed, changed, removal noted.
    let mut t = base().with_membership("ga", "app");
    t.accounts
        .forced
        .insert("usermod".into(), forced(1, "usermod: injected"));
    let rep = apply(&r, t);
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Failed);
    assert_eq!(u.change, Change::Changed);
    assert!(
        u.notes.iter().any(|n| n.contains("before the failure")),
        "{:?}",
        u.notes
    );
}

#[test]
fn groups_absent_a_command_that_leaves_the_membership_fails_verification() {
    let r = recipe(
        "ga-verify",
        &user("u", "app", "      groups_absent: [legacy]\n", ""),
    );
    let mut t = gfake()
        .with_group("legacy", 30)
        .with_user("app", 990, 990, "/h", "/bin/sh")
        .with_membership("legacy", "app");
    // Exit 0 without the effect.
    t.accounts.forced.insert("gpasswd".into(), forced(0, ""));
    let rep = apply(&r, t);
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Failed);
    assert_eq!(u.verification, Verification::Failed);
    assert_ne!(rep.status, AggregateStatus::Success);
}

#[test]
fn groups_absent_refuses_the_primary_group_by_gid() {
    // `group` is not declared; `app` (gid 990) is the current primary group.
    for member in [false, true] {
        let r = recipe(
            &format!("ga-pgid-{}", member),
            &user("u", "app", "      groups_absent: [app]\n", ""),
        );
        let mut t = gfake()
            .with_group("app", 990)
            .with_user("app", 990, 990, "/h", "/bin/sh");
        if member {
            t = t.with_membership("app", "app");
        }
        let e = try_plan(&r, t.clone()).err().expect("plan refuses");
        assert!(e.message.contains("primary group"), "{}", e.message);
        let m = refused_apply(&r, t.clone());
        assert!(m.contains("primary group"), "{}", m);
        // audit reports the membership (by gid) as drift, read-only.
        let a = audit(&r, t);
        let u = afind(&a, "u");
        assert_eq!(u.status, AuditResourceStatus::Drift);
        for c in &a.commands {
            assert!(!is_mutation_command(&c.program, &c.args));
        }
    }
}

#[test]
fn groups_absent_refuses_protected_accounts() {
    // root.
    let r = recipe(
        "ga-root",
        &user("u", "root", "      groups_absent: [legacy]\n", ""),
    );
    let t = gfake()
        .with_group("legacy", 30)
        .with_membership("legacy", "root");
    let m = refused_apply(&r, t.clone());
    assert!(m.contains("it is root"), "{}", m);
    assert!(try_plan(&r, t).is_err());
    // The account this run executes as (the fake target runs as uid 1000).
    let r = recipe(
        "ga-self",
        &user("u", "runner", "      groups_absent: [legacy]\n", ""),
    );
    let t = gfake()
        .with_group("legacy", 30)
        .with_user("runner", 1000, 1000, "/h", "/bin/sh")
        .with_membership("legacy", "runner");
    let m = refused_apply(&r, t.clone());
    assert!(m.contains("this run executes as"), "{}", m);
    let e = try_plan(&r, t).err().expect("plan refuses");
    assert!(e.message.contains("supplementary group"), "{}", e.message);
    // A uid-0 alias under another name.
    let r = recipe(
        "ga-uid0",
        &user("u", "toor", "      groups_absent: [legacy]\n", ""),
    );
    let t = gfake()
        .with_group("legacy", 30)
        .with_user("toor", 0, 0, "/root", "/bin/sh")
        .with_membership("legacy", "toor");
    let m = refused_apply(&r, t);
    assert!(m.contains("it is root"), "{}", m);
    // A protected account that is not a member: nothing to do, no refusal.
    let t = gfake()
        .with_group("legacy", 30)
        .with_user("toor", 0, 0, "/root", "/bin/sh");
    let rep = apply(&r, t);
    assert_eq!(find(&rep, "u").change, Change::None);
}

#[test]
fn groups_absent_without_gpasswd_on_the_target_is_refused() {
    let r = recipe(
        "ga-nogpasswd",
        &user("u", "app", "      groups_absent: [legacy]\n", ""),
    );
    let t = fake()
        .with_group("legacy", 30)
        .with_user("app", 990, 990, "/h", "/bin/sh")
        .with_membership("legacy", "app");
    let m = refused_apply(&r, t.clone());
    assert!(m.contains("/usr/bin/gpasswd is not present"), "{}", m);
    assert!(try_plan(&r, t).is_err());
}

#[test]
fn groups_absent_nss_only_group_is_an_error() {
    let mut t = gfake().with_user("app", 990, 990, "/h", "/bin/sh");
    t.accounts.nss_groups.push(sinter::fakesys::FakeGroup {
        name: "corp".into(),
        gid: 5000,
        members: vec!["app".into()],
    });
    let r = recipe(
        "ga-nss",
        &user("u", "app", "      groups_absent: [corp]\n", ""),
    );
    let m = refused_apply(&r, t.clone());
    assert!(m.contains("non-local"), "{}", m);
    assert!(try_plan(&r, t.clone()).is_err());
    assert_eq!(afind(&audit(&r, t), "u").status, AuditResourceStatus::Error);
}

#[test]
fn groups_absent_plan_and_audit_report_drift_and_never_mutate() {
    let r = recipe(
        "ga-readonly",
        &user("u", "app", "      groups_absent: [legacy, ghost]\n", ""),
    );
    let t = gfake()
        .with_group("legacy", 30)
        .with_user("app", 990, 990, "/h", "/bin/sh")
        .with_membership("legacy", "app");
    let rep = plan(&r, t.clone());
    let u = find(&rep, "u");
    assert_eq!(u.change, Change::Changed);
    assert!(account_cmds(&rep).is_empty());
    assert_eq!(mutation_command_count(&rep), 0);
    match u.diff.as_ref().map(|d| &d.body) {
        Some(sinter::result::DiffBody::Summary { current, desired }) => {
            assert_eq!(current, "groups_absent=member of: legacy");
            assert_eq!(desired, "groups_absent=not a member of: legacy,ghost");
        }
        other => panic!("{:?}", other),
    }
    assert!(
        u.notes.iter().any(|n| n.contains("gpasswd -d")),
        "{:?}",
        u.notes
    );
    let a = audit(&r, t);
    let au = afind(&a, "u");
    assert_eq!(au.status, AuditResourceStatus::Drift);
    assert_eq!(au.details.len(), 1);
    assert_eq!(au.details[0].dimension, "groups_absent");
    assert_eq!(au.details[0].observed, "member of: legacy");
    assert_eq!(au.details[0].desired, "not a member of: legacy,ghost");
    for c in &a.commands {
        assert!(
            !is_mutation_command(&c.program, &c.args),
            "audit mutated: {} {:?}",
            c.program,
            c.args
        );
    }
}

#[test]
fn groups_absent_compares_names_byte_for_byte() {
    // `Wheel` and `wheel` are two groups: removing `Wheel` never touches a
    // membership of `wheel`.
    let r = recipe(
        "ga-case",
        &user("u", "app", "      groups_absent: [Wheel]\n", ""),
    );
    let t = gfake()
        .with_group("wheel", 10)
        .with_group("Wheel", 11)
        .with_user("app", 990, 990, "/h", "/bin/sh")
        .with_membership("wheel", "app");
    let rep = apply(&r, t);
    assert_eq!(find(&rep, "u").change, Change::None);
    assert!(account_cmds(&rep).is_empty());
    let t = gfake()
        .with_group("wheel", 10)
        .with_group("Wheel", 11)
        .with_user("app", 990, 990, "/h", "/bin/sh")
        .with_membership("wheel", "app")
        .with_membership("Wheel", "app");
    let rep = apply(&r, t);
    assert_eq!(account_cmds(&rep), ["/usr/bin/gpasswd -d app Wheel"]);
    // A member entry that differs only in case is another account.
    let t = gfake()
        .with_group("Wheel", 11)
        .with_user("app", 990, 990, "/h", "/bin/sh")
        .with_membership("Wheel", "App");
    let rep = apply(&r, t);
    assert_eq!(find(&rep, "u").change, Change::None);
    // Adding `wheel` and removing `Wheel` in one resource is allowed.
    let r = recipe(
        "ga-case2",
        &user(
            "u",
            "app",
            "      groups: [wheel]\n      groups_absent: [Wheel]\n",
            "",
        ),
    );
    let t = gfake()
        .with_group("wheel", 10)
        .with_group("Wheel", 11)
        .with_user("app", 990, 990, "/h", "/bin/sh")
        .with_membership("Wheel", "app");
    let rep = apply(&r, t);
    assert_eq!(
        account_cmds(&rep),
        [
            "/usr/bin/gpasswd -d app Wheel",
            "/usr/sbin/usermod -a -G wheel app"
        ]
    );
}

#[test]
fn groups_absent_on_a_sensitive_resource_withholds_names() {
    let body = "  - id: u\n    type: user\n    sensitive: true\n    with:\n      name: topsecretname\n      groups_absent: [secretgrpa, secretgrpb]\n";
    let r = recipe("ga-sens", body);
    let base = || {
        gfake()
            .with_group("secretgrpa", 30)
            .with_group("secretgrpb", 31)
            .with_user("topsecretname", 990, 990, "/h", "/bin/sh")
            .with_membership("secretgrpa", "topsecretname")
            .with_membership("secretgrpb", "topsecretname")
    };
    let leaks = |s: &str| s.contains("topsecretname") || s.contains("secretgrp");
    // Plan: redacted diff, a note without names.
    let rep = plan(&r, base());
    let u = find(&rep, "u");
    assert_eq!(u.change, Change::Changed);
    assert!(matches!(
        u.diff.as_ref().map(|d| &d.body),
        Some(sinter::result::DiffBody::Redacted)
    ));
    let shown = format!("{:?} {:?}", u.reason, u.notes);
    assert!(!leaks(&shown), "{}", shown);
    // Apply: notes count the removals, never name them.
    let rep = apply(&r, base());
    let u = find(&rep, "u");
    assert_eq!(u.verification, Verification::Verified);
    let shown = format!("{:?} {:?}", u.reason, u.notes);
    assert!(!leaks(&shown), "{}", shown);
    assert!(
        u.notes
            .iter()
            .any(|n| n.contains("2 supplementary group(s)")),
        "{:?}",
        u.notes
    );
    for c in &rep.commands {
        let line = format!("{} {:?}", c.program, c.args);
        assert!(!leaks(&line) || c.program == "[redacted]", "{}", line);
    }
    // A partial failure: names withheld in the reason and the notes.
    let mut t = base();
    t.accounts.fail_nth.insert("gpasswd".into(), 2);
    let rep = apply(&r, t);
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Failed);
    let shown = format!("{:?} {:?}", u.reason, u.notes);
    assert!(!leaks(&shown), "{}", shown);
    assert!(
        u.notes
            .iter()
            .any(|n| n.contains("1 supplementary group(s)")),
        "{:?}",
        u.notes
    );
    // A refusal (primary gid): no names.
    let body = "  - id: u\n    type: user\n    sensitive: true\n    with:\n      name: topsecretname\n      groups_absent: [secretgrpa]\n";
    let r = recipe("ga-sens2", body);
    let t =
        gfake()
            .with_group("secretgrpa", 990)
            .with_user("topsecretname", 990, 990, "/h", "/bin/sh");
    let e = try_plan(&r, t).err().expect("refused");
    assert!(!leaks(&e.message), "{}", e.message);
    assert!(e.message.contains("primary group"), "{}", e.message);
    // Audit: redacted details.
    let a = audit(&r, base());
    let au = afind(&a, "u");
    assert_eq!(au.status, AuditResourceStatus::Drift);
    let shown = format!("{:?}", au.details);
    assert!(!leaks(&shown), "{}", shown);
}

#[test]
fn groups_absent_through_a_dependency_order_keeps_add_only_groups_unchanged() {
    // The existing add-only behaviour with no groups_absent is untouched: the
    // same argv as before, and gpasswd is never asked for.
    let w = "      group: app\n      groups: [wheel]\n      shell: /usr/sbin/nologin\n      home: /srv/app\n";
    let r = recipe("ga-addonly", &user("u", "app", w, ""));
    let t = fake()
        .with_group("app", 990)
        .with_group("wheel", 10)
        .with_group("keep", 20)
        .with_user("app", 990, 20, "/var/lib/app", "/bin/sh")
        .with_membership("keep", "app");
    let rep = apply(&r, t);
    assert_eq!(
        account_cmds(&rep),
        ["/usr/sbin/usermod -g app -s /usr/sbin/nologin -d /srv/app -a -G wheel app"]
    );
    assert!(!rep
        .commands
        .iter()
        .any(|c| c.args.iter().any(|a| a == GPASSWD)));
}

// ---------------------------------------------------------------------------
// v1.19.0 C (M-03): re-observation after a groups_absent failure
// ---------------------------------------------------------------------------

/// The `groups_absent_observation` of resource `id` in the apply JSON, as
/// `(group, command, observed)`; `None` when the key is absent.
fn ga_observation(rep: &RunReport, id: &str) -> Option<Vec<(String, String, String)>> {
    let doc = sinter::output::run_report_json(rep, "apply");
    let r = doc["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == id)
        .unwrap()
        .clone();
    r.get("groups_absent_observation").map(|v| {
        v.as_array()
            .unwrap()
            .iter()
            .map(|m| {
                (
                    m["group"].as_str().unwrap().to_string(),
                    m["command"].as_str().unwrap().to_string(),
                    m["observed"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    })
}

fn obs(g: &str, command: &str, observed: &str) -> (String, String, String) {
    (g.to_string(), command.to_string(), observed.to_string())
}

fn ga3() -> FakeTarget {
    gfake()
        .with_group("ga", 30)
        .with_group("gb", 31)
        .with_group("gc", 32)
        .with_user("app", 990, 990, "/h", "/bin/sh")
        .with_membership("ga", "app")
        .with_membership("gb", "app")
        .with_membership("gc", "app")
}

const GA3: &str = "      groups_absent: [ga, gb, gc]\n      shell: /usr/sbin/nologin\n";

#[test]
fn m03_all_removed_is_verified_without_an_observation_field() {
    let r = recipe("m03-ok", &user("u", "app", GA3, ""));
    let rep = apply(&r, ga3());
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Succeeded);
    assert_eq!(u.verification, Verification::Verified);
    assert!(u.membership_removals.is_empty());
    assert_eq!(ga_observation(&rep, "u"), None, "success keeps its shape");
    assert!(
        u.notes
            .iter()
            .any(|n| n.contains("the user was removed from") && n.contains("ga,gb,gc")),
        "{:?}",
        u.notes
    );
    assert_eq!(rep.status, AggregateStatus::Success);
}

#[test]
fn m03_partial_failure_reports_the_observed_state_per_group() {
    let r = recipe("m03-partial", &user("u", "app", GA3, ""));
    // The third removal fails without its effect: 2 of 3 removed.
    let mut t = ga3();
    t.accounts.fail_nth.insert("gpasswd".into(), 3);
    let rep = apply(&r, t.clone());
    // No retry, no re-add, no usermod: exactly the three removals.
    assert_eq!(
        account_cmds(&rep),
        [
            "/usr/bin/gpasswd -d app ga",
            "/usr/bin/gpasswd -d app gb",
            "/usr/bin/gpasswd -d app gc",
        ]
    );
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Failed);
    assert_eq!(u.change, Change::Changed, "two removals are observed");
    assert_eq!(rep.status, AggregateStatus::ApplyFailed);
    assert_eq!(
        ga_observation(&rep, "u").unwrap(),
        [
            obs("ga", "succeeded", "not_member"),
            obs("gb", "succeeded", "not_member"),
            obs("gc", "failed", "member"),
        ]
    );
    assert!(
        u.notes
            .iter()
            .any(|n| n.contains("not a member of ga,gb") && n.contains("still a member of gc")),
        "{:?}",
        u.notes
    );
    // The command note claims a command result, not a removal.
    assert!(
        !u.notes.iter().any(|n| n.contains("was removed")),
        "{:?}",
        u.notes
    );
}

#[test]
fn m03_first_removal_failure_removes_nothing_and_reports_the_observation() {
    let r = recipe("m03-first", &user("u", "app", GA3, ""));
    let mut t = ga3();
    t.accounts.fail_nth.insert("gpasswd".into(), 1);
    let rep = apply(&r, t);
    assert_eq!(account_cmds(&rep), ["/usr/bin/gpasswd -d app ga"]);
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Failed);
    assert_eq!(u.change, Change::Possible, "nothing observed removed");
    assert_eq!(rep.status, AggregateStatus::ApplyFailed);
    assert_eq!(
        ga_observation(&rep, "u").unwrap(),
        [
            obs("ga", "failed", "member"),
            obs("gb", "not_run", "member"),
            obs("gc", "not_run", "member"),
        ]
    );
    assert!(
        !u.notes.iter().any(|n| n.contains("gpasswd -d succeeded")),
        "{:?}",
        u.notes
    );
    // A failed gpasswd that did take effect: the membership is observed
    // gone, but a failed command cannot prove the run made that change
    // (M-03 R3): possible, not changed; the command stays failed.
    let mut t = ga3();
    t.accounts.fail_after_effect.insert("gpasswd".into());
    let rep = apply(&r, t);
    assert_eq!(account_cmds(&rep), ["/usr/bin/gpasswd -d app ga"]);
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Failed);
    assert_eq!(u.change, Change::Possible);
    assert_eq!(
        ga_observation(&rep, "u").unwrap()[0],
        obs("ga", "failed", "not_member")
    );
}

/// v1.19.0 C (M-03 R3): a group that someone else removed while the run
/// was removing the user from it: the membership is gone, but the run did
/// not make that change. It is reported as possible (never changed), the
/// note says the removal is not attributed to the run, and the failure keeps
/// its exit status. Nothing is retried or re-added.
#[test]
fn m03_r3_a_vanished_group_is_not_claimed_as_this_runs_change() {
    let r = recipe("m03-vanished", &user("u", "app", GA3, ""));
    let mut t = ga3();
    t.accounts.fail_nth.insert("gpasswd".into(), 1);
    t.accounts.group_vanishes_after = Some(("gpasswd".into(), "ga".into()));
    let rep = apply(&r, t);
    assert_eq!(account_cmds(&rep), ["/usr/bin/gpasswd -d app ga"]);
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Failed);
    assert_eq!(u.change, Change::Possible);
    assert_eq!(rep.status, AggregateStatus::ApplyFailed);
    assert_eq!(
        ga_observation(&rep, "u").unwrap(),
        [
            obs("ga", "failed", "not_member"),
            obs("gb", "not_run", "member"),
            obs("gc", "not_run", "member"),
        ]
    );
    assert!(
        u.notes.iter().any(|n| n.contains(
            "1 group(s) no longer exist, so their removal is not attributed to this run"
        )),
        "{:?}",
        u.notes
    );
}

/// R6 GA-M01: the apply text and JSON of resource `id`.
fn ga_m01_rendered(rep: &RunReport) -> (String, String) {
    let mut out = Vec::new();
    for fmt in [
        sinter::output::OutputFormat::Text,
        sinter::output::OutputFormat::Json,
    ] {
        let ro = sinter::output::RenderOptions {
            verbose: true,
            format: fmt,
            color: false,
        };
        let mut b = Vec::new();
        sinter::output::render_apply(rep, &ro, &mut b).unwrap();
        out.push(String::from_utf8_lossy(&b).into_owned());
    }
    (out.remove(0), out.remove(0))
}

const GA_M01_NOT_ATTRIBUTED: &str =
    "no longer exist, so their removal is not attributed to this run";

/// R6 GA-M01: gpasswd -d succeeded, then the only listed group was removed
/// by someone else. The run converges (verified: the user is in no listed
/// group) but cannot prove the change was its own: `possible`, never
/// `changed`, in the result, the TEXT and the JSON. No retry, no re-add.
#[test]
fn r6_ga_m01_the_only_group_vanishing_after_success_is_possible() {
    let r = recipe(
        "ga-m01-one",
        &user("u", "app", "      groups_absent: [ga]\n", ""),
    );
    let mut t = ga3();
    t.accounts.groups_vanish_after_removal.insert("ga".into());
    let rep = apply(&r, t);
    assert_eq!(account_cmds(&rep), ["/usr/bin/gpasswd -d app ga"]);
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Succeeded);
    assert_eq!(
        u.verification,
        Verification::Verified,
        "convergence is kept"
    );
    assert_eq!(u.change, Change::Possible, "attribution is not proven");
    assert_eq!(
        ga_observation(&rep, "u").unwrap(),
        [obs("ga", "succeeded", "not_member")]
    );
    assert!(
        u.notes.iter().any(|n| n.contains(GA_M01_NOT_ATTRIBUTED)),
        "{:?}",
        u.notes
    );
    assert!(
        !u.notes.iter().any(|n| n.contains("was removed")),
        "{:?}",
        u.notes
    );
    assert_eq!(
        json_change_status(&rep, "u"),
        ("possible".to_string(), "success".to_string())
    );
    let (text, json) = ga_m01_rendered(&rep);
    assert!(
        text.contains("POSSIBLE") && !text.contains("CHANGED"),
        "{}",
        text
    );
    assert!(
        json.contains("\"possible\"") && !json.contains("\"changed\""),
        "{}",
        json
    );
}

/// R6 GA-M01: every listed group vanished after its successful removal.
#[test]
fn r6_ga_m01_all_groups_vanishing_after_success_is_possible() {
    let r = recipe(
        "ga-m01-all",
        &user("u", "app", "      groups_absent: [ga, gb, gc]\n", ""),
    );
    let mut t = ga3();
    for g in ["ga", "gb", "gc"] {
        t.accounts.groups_vanish_after_removal.insert(g.into());
    }
    let rep = apply(&r, t);
    assert_eq!(account_cmds(&rep).len(), 3, "no retry and no re-add");
    let u = find(&rep, "u");
    assert_eq!(u.verification, Verification::Verified);
    assert_eq!(u.change, Change::Possible);
    assert!(
        u.notes
            .iter()
            .any(|n| n.contains("3 group(s) no longer exist")),
        "{:?}",
        u.notes
    );
    assert_eq!(json_change_status(&rep, "u").0, "possible");
}

/// R6 GA-M01: one group vanished, the other is still a local group without
/// the user: the observed removal is the run's change (`changed`), and the
/// vanished one is still not attributed.
#[test]
fn r6_ga_m01_a_vanished_group_beside_an_observed_removal_is_changed() {
    let r = recipe(
        "ga-m01-mixed",
        &user("u", "app", "      groups_absent: [ga, gb]\n", ""),
    );
    let mut t = ga3();
    t.accounts.groups_vanish_after_removal.insert("ga".into());
    let rep = apply(&r, t);
    let u = find(&rep, "u");
    assert_eq!(u.verification, Verification::Verified);
    assert_eq!(u.change, Change::Changed);
    assert_eq!(
        ga_observation(&rep, "u").unwrap(),
        [
            obs("ga", "succeeded", "not_member"),
            obs("gb", "succeeded", "not_member"),
        ]
    );
    assert!(
        u.notes
            .iter()
            .any(|n| n.contains("1 group(s) no longer exist")),
        "{:?}",
        u.notes
    );
    assert_eq!(json_change_status(&rep, "u").0, "changed");
}

/// R6 GA-M01: the groups vanished, but a usermod (another account change)
/// also ran and was verified: the account was changed by the run.
#[test]
fn r6_ga_m01_another_account_change_keeps_changed() {
    let r = recipe("ga-m01-usermod", &user("u", "app", GA3, ""));
    let mut t = ga3();
    for g in ["ga", "gb", "gc"] {
        t.accounts.groups_vanish_after_removal.insert(g.into());
    }
    let rep = apply(&r, t);
    assert_eq!(
        account_cmds(&rep).last().map(String::as_str),
        Some("/usr/sbin/usermod -s /usr/sbin/nologin app")
    );
    let u = find(&rep, "u");
    assert_eq!(u.verification, Verification::Verified);
    assert_eq!(u.change, Change::Changed);
    assert!(
        u.notes
            .iter()
            .any(|n| n.contains("3 group(s) no longer exist")),
        "{:?}",
        u.notes
    );
}

/// R6 GA-M01: the same on a sensitive resource keeps every name out of the
/// result, the TEXT and the JSON.
#[test]
fn r6_ga_m01_a_sensitive_resource_withholds_names() {
    let body = "  - id: u\n    type: user\n    sensitive: true\n    with:\n      name: topsecretname\n      groups_absent: [secretgrpa]\n";
    let r = recipe("ga-m01-sens", body);
    let mut t = gfake()
        .with_group("secretgrpa", 30)
        .with_user("topsecretname", 990, 990, "/h", "/bin/sh")
        .with_membership("secretgrpa", "topsecretname");
    t.accounts
        .groups_vanish_after_removal
        .insert("secretgrpa".into());
    let rep = apply(&r, t);
    let u = find(&rep, "u");
    assert_eq!(u.change, Change::Possible);
    assert_eq!(
        ga_observation(&rep, "u").unwrap(),
        [obs("<redacted>", "succeeded", "not_member")]
    );
    let leaks = |s: &str| s.contains("topsecretname") || s.contains("secretgrp");
    let shown = format!("{:?} {:?}", u.reason, u.notes);
    assert!(!leaks(&shown), "{}", shown);
    let (text, json) = ga_m01_rendered(&rep);
    assert!(!leaks(&text), "{}", text);
    assert!(!leaks(&json), "{}", json);
}

#[test]
fn m03_a_failed_reobservation_is_unknown_and_claims_no_removal() {
    let r = recipe("m03-unknown", &user("u", "app", GA3, ""));
    let mut t = ga3();
    t.accounts.fail_nth.insert("gpasswd".into(), 2);
    t.accounts.lookups_fail_after = Some("gpasswd".into());
    let rep = apply(&r, t);
    assert_eq!(
        account_cmds(&rep),
        ["/usr/bin/gpasswd -d app ga", "/usr/bin/gpasswd -d app gb"]
    );
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Failed);
    assert_ne!(u.verification, Verification::Verified);
    assert_eq!(
        u.change,
        Change::Possible,
        "an exit code alone is not a change"
    );
    assert_eq!(rep.status, AggregateStatus::ApplyFailed);
    assert_eq!(
        ga_observation(&rep, "u").unwrap(),
        [
            obs("ga", "succeeded", "unknown"),
            obs("gb", "failed", "unknown"),
            obs("gc", "not_run", "unknown"),
        ]
    );
    assert!(
        u.notes
            .iter()
            .any(|n| n.contains("unknown for ga,gb,gc") && n.contains("no removal is claimed")),
        "{:?}",
        u.notes
    );
    assert!(
        !u.notes.iter().any(|n| n.contains("was removed")),
        "{:?}",
        u.notes
    );
    // A re-observation failure after a later step (usermod) is unknown too.
    let mut t = ga3();
    t.accounts
        .forced
        .insert("usermod".into(), forced(1, "usermod: injected"));
    t.accounts.lookups_fail_after = Some("usermod".into());
    let rep = apply(&r, t);
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Failed);
    assert_eq!(u.change, Change::Possible);
    assert!(ga_observation(&rep, "u")
        .unwrap()
        .iter()
        .all(|(_, c, o)| c == "succeeded" && o == "unknown"));
}

#[test]
fn m03_a_later_usermod_failure_reobserves_the_removed_groups() {
    let r = recipe("m03-usermod", &user("u", "app", GA3, ""));
    let mut t = ga3();
    t.accounts
        .forced
        .insert("usermod".into(), forced(1, "usermod: injected"));
    let rep = apply(&r, t);
    assert_eq!(
        account_cmds(&rep),
        [
            "/usr/bin/gpasswd -d app ga",
            "/usr/bin/gpasswd -d app gb",
            "/usr/bin/gpasswd -d app gc",
            "/usr/sbin/usermod -s /usr/sbin/nologin app",
        ],
        "no retry and no re-add after the failure"
    );
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Failed);
    assert_eq!(u.change, Change::Changed);
    assert_eq!(rep.status, AggregateStatus::ApplyFailed);
    assert!(u.reason.as_deref().unwrap_or("").contains("usermod failed"));
    assert_eq!(
        ga_observation(&rep, "u").unwrap(),
        [
            obs("ga", "succeeded", "not_member"),
            obs("gb", "succeeded", "not_member"),
            obs("gc", "succeeded", "not_member"),
        ]
    );
}

#[test]
fn m03_exit_zero_without_effect_is_observed_as_still_a_member() {
    let r = recipe(
        "m03-noeffect",
        &user("u", "app", "      groups_absent: [ga, gb]\n", ""),
    );
    let mut t = ga3();
    t.accounts.forced.insert("gpasswd".into(), forced(0, ""));
    let rep = apply(&r, t);
    let u = find(&rep, "u");
    assert_eq!(u.verification, Verification::Failed);
    assert_eq!(rep.status, AggregateStatus::ApplyFailed);
    assert_eq!(
        ga_observation(&rep, "u").unwrap(),
        [
            obs("ga", "succeeded", "member"),
            obs("gb", "succeeded", "member"),
        ]
    );
    assert!(
        !u.notes.iter().any(|n| n.contains("was removed")),
        "{:?}",
        u.notes
    );
}

#[test]
fn m03_observation_withholds_names_of_a_sensitive_resource() {
    let body = "  - id: u\n    type: user\n    sensitive: true\n    with:\n      name: topsecretname\n      groups_absent: [secretgrpa, secretgrpb]\n";
    let r = recipe("m03-sens", body);
    let mut t = gfake()
        .with_group("secretgrpa", 30)
        .with_group("secretgrpb", 31)
        .with_user("topsecretname", 990, 990, "/h", "/bin/sh")
        .with_membership("secretgrpa", "topsecretname")
        .with_membership("secretgrpb", "topsecretname");
    t.accounts.fail_nth.insert("gpasswd".into(), 2);
    let rep = apply(&r, t);
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Failed);
    assert_eq!(
        ga_observation(&rep, "u").unwrap(),
        [
            obs("<redacted>", "succeeded", "not_member"),
            obs("<redacted>", "failed", "member"),
        ]
    );
    let leaks = |s: &str| s.contains("topsecretname") || s.contains("secretgrp");
    let shown = format!("{:?} {:?}", u.reason, u.notes);
    assert!(!leaks(&shown), "{}", shown);
    assert!(
        u.notes
            .iter()
            .any(|n| n.contains("1 not a member, 1 still a member, 0 unknown")),
        "{:?}",
        u.notes
    );
    let json = sinter::output::run_report_json(&rep, "apply").to_string();
    assert!(!leaks(&json), "{}", json);
    for fmt in [
        sinter::output::OutputFormat::Text,
        sinter::output::OutputFormat::Json,
    ] {
        let ro = sinter::output::RenderOptions {
            verbose: true,
            format: fmt,
            color: false,
        };
        let mut b = Vec::new();
        sinter::output::render_apply(&rep, &ro, &mut b).unwrap();
        let s = String::from_utf8_lossy(&b);
        assert!(!leaks(&s), "{}", s);
    }
}

#[test]
fn m03_plan_and_audit_are_unchanged_by_the_reobservation() {
    let r = recipe("m03-plan", &user("u", "app", GA3, ""));
    let rep = plan(&r, ga3());
    let u = find(&rep, "u");
    assert!(u.membership_removals.is_empty());
    assert_eq!(ga_observation(&rep, "u"), None);
    assert_eq!(mutation_command_count(&rep), 0);
    let a = audit(&r, ga3());
    assert_eq!(afind(&a, "u").status, AuditResourceStatus::Drift);
    let doc = sinter::output::audit_report_json(&a).to_string();
    assert!(!doc.contains("groups_absent_observation"), "{}", doc);
}

/// The `change` and the aggregate `status` of resource `id` in the apply
/// JSON (the status decides the exit code: apply_failed 5, indeterminate 6).
fn json_change_status(rep: &RunReport, id: &str) -> (String, String) {
    let doc = sinter::output::run_report_json(rep, "apply");
    let r = doc["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == id)
        .unwrap()
        .clone();
    (
        r["change"].as_str().unwrap().to_string(),
        doc["status"].as_str().unwrap().to_string(),
    )
}

/// M-03 R2: when the removals were the only commands and none is observed
/// (gpasswd exited 0 without effect, or the final re-observation failed),
/// the change is `possible`, never `changed`; with a usermod that ran the
/// account was changed.
#[test]
fn m03_r2_removal_only_drift_claims_a_change_only_where_observed() {
    let only = recipe(
        "m03r2-only",
        &user("u", "app", "      groups_absent: [ga, gb]\n", ""),
    );
    // gpasswd exits 0 without effect: still a member.
    let mut t = ga3();
    t.accounts.forced.insert("gpasswd".into(), forced(0, ""));
    let rep = apply(&only, t);
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Failed);
    assert_eq!(u.verification, Verification::Failed);
    assert_eq!(u.change, Change::Possible, "{:?}", u.notes);
    assert_eq!(rep.status, AggregateStatus::ApplyFailed);
    assert_eq!(
        json_change_status(&rep, "u"),
        ("possible".to_string(), "apply_failed".to_string())
    );
    // Every gpasswd exits 0 with effect but the final re-observation fails:
    // unknown, so possible.
    let mut t = ga3();
    t.accounts.lookups_fail_after = Some("gpasswd".into());
    let rep = apply(&only, t);
    let u = find(&rep, "u");
    assert_ne!(u.execution, Execution::Succeeded);
    assert_ne!(u.verification, Verification::Verified);
    assert_eq!(u.change, Change::Possible, "{:?}", u.notes);
    assert_ne!(rep.status, AggregateStatus::Success);
    assert_eq!(
        ga_observation(&rep, "u").unwrap(),
        [
            obs("ga", "succeeded", "unknown"),
            obs("gb", "succeeded", "unknown"),
        ]
    );
    assert!(
        !u.notes.iter().any(|n| n.contains("was removed")),
        "{:?}",
        u.notes
    );
    // With a usermod that ran, the account was changed (the shell), so the
    // change stays, the membership is still reported as observed.
    let r = recipe("m03r2-usermod", &user("u", "app", GA3, ""));
    let mut t = ga3();
    t.accounts.forced.insert("gpasswd".into(), forced(0, ""));
    let rep = apply(&r, t);
    let u = find(&rep, "u");
    assert_eq!(u.verification, Verification::Failed);
    assert_eq!(u.change, Change::Changed);
    assert!(ga_observation(&rep, "u")
        .unwrap()
        .iter()
        .all(|(_, c, o)| c == "succeeded" && o == "member"));
    assert_eq!(
        json_change_status(&rep, "u"),
        ("changed".to_string(), "apply_failed".to_string())
    );
}

/// M-03 R2: a gpasswd that did not complete is `indeterminate` in the
/// observation, the run is indeterminate (exit 6), nothing else runs.
#[test]
fn m03_r2_an_indeterminate_removal_is_reported_and_reobserved() {
    let r = recipe("m03r2-indet", &user("u", "app", GA3, ""));
    let mut t = ga3();
    t.accounts.forced.insert("gpasswd".into(), indeterminate());
    let rep = apply(&r, t);
    assert_eq!(account_cmds(&rep), ["/usr/bin/gpasswd -d app ga"]);
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Indeterminate);
    assert_eq!(u.change, Change::Possible);
    assert_eq!(rep.status, AggregateStatus::Indeterminate);
    assert_eq!(
        json_change_status(&rep, "u"),
        ("possible".to_string(), "indeterminate".to_string())
    );
    assert_eq!(
        ga_observation(&rep, "u").unwrap(),
        [
            obs("ga", "indeterminate", "member"),
            obs("gb", "not_run", "member"),
            obs("gc", "not_run", "member"),
        ]
    );
}
