//! v1.19.0: ASCII upper case in `user` and `group` names.
//!
//! Sinter accepts `[A-Za-z_][A-Za-z0-9_.-]*` (1..32 bytes; `.` since v1.22.0), keeps the name
//! exactly as written (never lowercases or case-folds it) and treats names
//! that differ only in case as different accounts. Everything else about
//! the name rule is unchanged. These tests run the production engine against
//! the scripted target ([`FakeTarget`]); whether a real distribution's
//! account tools accept upper case is `PENDING REAL-OS ACCEPTANCE` and is not
//! claimed here.
mod common;

use common::*;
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

fn account_cmds(r: &RunReport) -> Vec<String> {
    r.commands
        .iter()
        .filter(|c| {
            matches!(
                c.program.rsplit('/').next().unwrap_or(""),
                "useradd" | "usermod" | "userdel" | "groupadd" | "groupdel" | "groupmod"
            )
        })
        .map(|c| format!("{} {}", c.program, c.args.join(" ")))
        .collect()
}

fn group(id: &str, name: &str, extra: &str) -> String {
    format!("  - id: {id}\n    type: group\n    with:\n      name: {name}\n{extra}")
}

fn user(id: &str, name: &str, with: &str, top: &str) -> String {
    format!("  - id: {id}\n    type: user\n{top}    with:\n      name: {name}\n{with}")
}

fn load_err(label: &str, body: &str) -> String {
    let r = recipe(label, body);
    sinter::model::load_model(&r)
        .err()
        .unwrap_or_else(|| panic!("expected a validation error for {}", label))
        .message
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

#[test]
fn upper_case_group_and_user_are_created_with_the_name_as_written() {
    let body = format!(
        "{}{}{}",
        group("g", "OpsTeam", "      gid: 2200\n"),
        group("g2", "OPSADMIN", "      gid: 2300\n"),
        user(
            "u",
            "OpsAdmin",
            "      uid: 2100\n      group: OpsTeam\n      groups: [OPSADMIN]\n",
            "    depends_on: [g, g2]\n"
        )
    );
    let r = recipe("uc-create", &body);
    let p = plan(&r, fake());
    assert_eq!(mutation_command_count(&p), 0);
    let rep = apply(&r, fake());
    assert_success(&rep);
    assert_eq!(
        account_cmds(&rep),
        [
            "/usr/sbin/groupadd -g 2200 OpsTeam",
            "/usr/sbin/groupadd -g 2300 OPSADMIN",
            "/usr/sbin/useradd -u 2100 -g OpsTeam -G OPSADMIN -M OpsAdmin",
        ]
    );
    for id in ["g", "g2", "u"] {
        assert_eq!(find(&rep, id).verification, Verification::Verified, "{id}");
    }
    // Nothing adds an option that would make the target accept a name.
    for c in &rep.commands {
        assert!(
            !c.args
                .iter()
                .any(|a| a.contains("badname") || a.contains("bad-name")),
            "{:?}",
            c.args
        );
    }
}

#[test]
fn upper_case_reapply_is_idempotent_and_a_change_is_one_usermod() {
    let w =
        "      uid: 2100\n      group: OpsTeam\n      groups: [OpsTeam2]\n      shell: /bin/sh\n";
    let r = recipe("uc-idem", &user("u", "OpsAdmin", w, ""));
    let base = || {
        fake()
            .with_group("OpsTeam", 2200)
            .with_group("OpsTeam2", 2201)
            .with_user("OpsAdmin", 2100, 2200, "/home/OpsAdmin", "/bin/sh")
    };
    let rep = apply(&r, base().with_membership("OpsTeam2", "OpsAdmin"));
    assert_eq!(find(&rep, "u").change, Change::None);
    assert_eq!(mutation_command_count(&rep), 0);
    // Shell differs and the membership is missing: one usermod, the name
    // and the group as declared.
    let w2 = "      uid: 2100\n      group: OpsTeam\n      groups: [OpsTeam2]\n      shell: /usr/sbin/nologin\n";
    let r2 = recipe("uc-mod", &user("u", "OpsAdmin", w2, ""));
    let rep = apply(&r2, base());
    assert_eq!(
        account_cmds(&rep),
        ["/usr/sbin/usermod -s /usr/sbin/nologin -a -G OpsTeam2 OpsAdmin"]
    );
    assert_eq!(find(&rep, "u").verification, Verification::Verified);
}

#[test]
fn upper_case_absent_deletes_exactly_that_account() {
    let body = format!(
        "{}{}",
        user("u", "OpsAdmin", "      state: absent\n", ""),
        group("g", "OpsTeam", "      state: absent\n")
    );
    let r = recipe("uc-del", &body);
    let t = fake()
        .with_group("OpsTeam", 2200)
        .with_group("opsteam", 2201)
        .with_user("OpsAdmin", 2100, 2201, "/home/OpsAdmin", "/bin/sh")
        .with_user("opsadmin", 2101, 2201, "/home/opsadmin", "/bin/sh");
    let rep = apply(&r, t);
    assert_eq!(
        account_cmds(&rep),
        ["/usr/sbin/userdel OpsAdmin", "/usr/sbin/groupdel OpsTeam"]
    );
    assert_success(&rep);
}

#[test]
fn names_that_differ_only_in_case_are_different_accounts() {
    // Both declared in one recipe: no ownership collision, two useradds.
    let body = format!(
        "{}{}{}{}",
        group("g1", "OpsTeam", ""),
        group("g2", "opsteam", ""),
        user(
            "u1",
            "OpsAdmin",
            "      groups: [OpsTeam, opsteam]\n",
            "    depends_on: [g1, g2]\n"
        ),
        user("u2", "opsadmin", "", "")
    );
    let r = recipe("uc-coexist", &body);
    let rep = apply(&r, fake());
    assert_success(&rep);
    assert_eq!(
        account_cmds(&rep),
        [
            "/usr/sbin/groupadd OpsTeam",
            "/usr/sbin/groupadd opsteam",
            "/usr/sbin/useradd -G OpsTeam,opsteam -M OpsAdmin",
            "/usr/sbin/useradd -M opsadmin",
        ]
    );
    // The exact same name twice is still one account managed twice.
    let m = load_err(
        "uc-dup",
        &format!(
            "{}{}",
            user("a", "OpsAdmin", "", ""),
            user("b", "OpsAdmin", "", "")
        ),
    );
    assert!(m.contains("OpsAdmin"), "{m}");
    // A target account that differs only in case is not the declared one:
    // the declared account is created, the other is not touched.
    let r = recipe("uc-other-case", &user("u", "OpsAdmin", "", ""));
    let rep = apply(
        &r,
        fake().with_user("opsadmin", 2101, 2101, "/home/opsadmin", "/bin/sh"),
    );
    assert_eq!(account_cmds(&rep), ["/usr/sbin/useradd -M OpsAdmin"]);
}

#[test]
fn primary_and_supplementary_groups_compare_exactly() {
    // The same group as primary and supplementary is still refused.
    let m = load_err(
        "uc-prim-dup",
        &user(
            "u",
            "OpsAdmin",
            "      group: OpsTeam\n      groups: [OpsTeam]\n",
            "",
        ),
    );
    assert!(!m.is_empty());
    // A group that differs only in case is another group.
    let r = recipe(
        "uc-prim-ok",
        &user(
            "u",
            "OpsAdmin",
            "      group: OpsTeam\n      groups: [opsteam]\n",
            "",
        ),
    );
    let rep = apply(
        &r,
        fake()
            .with_group("OpsTeam", 2200)
            .with_group("opsteam", 2201),
    );
    assert_eq!(
        account_cmds(&rep),
        ["/usr/sbin/useradd -g OpsTeam -G opsteam -M OpsAdmin"]
    );
}

#[test]
fn a_file_owned_by_an_upper_case_account_waits_for_it() {
    let dir = trusted_root("uc-owner");
    let body = format!(
        "version: 1\nresources:\n{}  - id: f\n    type: file\n    depends_on: [u]\n    with:\n      path: /etc/app/conf\n      content: x\n      owner: OpsAdmin\n",
        user("u", "OpsAdmin", "", "")
    );
    let r = write_recipe(&dir, "r.yaml", &body);
    let p = try_run_recipe_fake(&r, Mode::Plan, false, fake()).expect("plan completes");
    assert!(find(&p, "f").unknown, "{:?}", find(&p, "f").reason);
}

#[test]
fn package_creates_accounts_accepts_upper_case_names() {
    let r = recipe(
        "uc-creates",
        "  - id: p\n    type: package\n    with:\n      name: example\n      state: present\n      creates_accounts: { users: [OpsAdmin], groups: [OpsTeam] }\n",
    );
    sinter::model::load_model(&r).expect("upper-case creates_accounts loads");
    // v1.22.0 (GS-33): a dot inside the name is accepted, never first.
    let r = recipe(
        "uc-creates-dot",
        "  - id: p\n    type: package\n    with:\n      name: example\n      state: present\n      creates_accounts: { users: [\"Ops.Admin\"] }\n",
    );
    sinter::model::load_model(&r).expect("a dotted creates_accounts name loads");
    let m = load_err(
        "uc-creates-bad",
        "  - id: p\n    type: package\n    with:\n      name: example\n      state: present\n      creates_accounts: { users: [\".OpsAdmin\"] }\n",
    );
    assert!(m.contains("[A-Za-z_][A-Za-z0-9_.-]*"), "{m}");
}

#[test]
fn dangerous_names_are_still_refused_before_anything_runs() {
    for (i, bad) in [
        "\"$(id)\"",
        "\"a;b\"",
        "\"../x\"",
        "\"-G\"",
        "\"OpsAdmin:0\"",
        "\"Ops Admin\"",
        "\".OpsAdmin\"",
        "\"..\"",
        "\"OpsAdmin$\"",
        "\"9Ops\"",
        "\"\\u00c9ric\"",
        "\"Ops\\u200bAdmin\"",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ]
    .iter()
    .enumerate()
    {
        let m = load_err(&format!("uc-bad-{i}"), &user("u", bad, "", ""));
        assert!(m.contains("name"), "{bad}: {m}");
        let m = load_err(
            &format!("uc-bad-grp-{i}"),
            &user("u", "OpsAdmin", &format!("      groups: [{bad}]\n"), ""),
        );
        assert!(!m.is_empty(), "{bad}");
    }
}

#[test]
fn uid_0_stays_protected_whatever_the_case_of_the_name() {
    // `Root` with uid 0 on the target: removal is refused, nothing runs.
    let r = recipe("uc-root", &user("u", "Root", "      state: absent\n", ""));
    let rep = apply(&r, fake().with_user("Root", 0, 0, "/root", "/bin/sh"));
    assert!(account_cmds(&rep).is_empty(), "{:?}", account_cmds(&rep));
    assert_ne!(rep.status, AggregateStatus::Success);
    // `Root` with another uid is an ordinary account.
    let rep = apply(
        &r,
        fake().with_user("Root", 2400, 2400, "/home/Root", "/bin/sh"),
    );
    assert_eq!(account_cmds(&rep), ["/usr/sbin/userdel Root"]);
}

#[test]
fn the_target_refusing_an_upper_case_name_is_reported_as_it_refused() {
    let r = recipe("uc-refused", &user("u", "OpsAdmin", "", ""));
    let mut t = fake();
    t.accounts.forced.insert(
        "useradd".into(),
        forced(
            3,
            "useradd: invalid user name 'OpsAdmin': use --badname to ignore",
        ),
    );
    let rep = apply(&r, t);
    let u = find(&rep, "u");
    assert_eq!(u.execution, Execution::Failed);
    assert_eq!(u.change, Change::Possible);
    assert_eq!(u.verification, Verification::Unknown);
    let reason = u.reason.as_deref().unwrap();
    assert!(reason.contains("exit code 3"), "{reason}");
    assert!(reason.contains("invalid user name 'OpsAdmin'"), "{reason}");
    assert!(
        reason.contains("the target's account tools refused this name")
            && reason.contains("never adds --badname"),
        "{reason}"
    );
    assert_eq!(rep.status, AggregateStatus::ApplyFailed);
    // One attempt, as declared: no retry with another name or an option.
    assert_eq!(account_cmds(&rep), ["/usr/sbin/useradd -M OpsAdmin"]);
}

#[test]
fn a_sensitive_upper_case_name_stays_redacted() {
    let body = "  - id: u\n    type: user\n    sensitive: true\n    with:\n      name: TopSecretName\n      uid: 990\n";
    let rep = apply(&recipe("uc-sens", body), fake());
    let u = find(&rep, "u");
    let shown = format!("{:?} {:?}", u.reason, u.notes);
    assert!(!shown.contains("TopSecretName"));
    for c in &rep.commands {
        let line = format!("{} {:?}", c.program, c.args);
        assert!(
            !line.contains("TopSecretName") || c.program == "[redacted]",
            "{}",
            line
        );
    }
    // Refused by the target: the reason carries no name and no stderr.
    let mut t = fake();
    t.accounts.forced.insert(
        "useradd".into(),
        forced(3, "useradd: invalid user name 'TopSecretName'"),
    );
    let rep = apply(&recipe("uc-sens2", body), t);
    let reason = find(&rep, "u").reason.clone().unwrap_or_default();
    assert!(!reason.contains("TopSecretName"), "{reason}");
    // The fixed explanation is still given (it carries no name).
    assert!(reason.contains("refused this name"), "{reason}");
    // Another failure gets no such explanation.
    let mut t = fake();
    t.accounts.forced.insert(
        "useradd".into(),
        forced(10, "useradd: cannot lock /etc/passwd"),
    );
    let rep = apply(&recipe("uc-lock", &user("u", "OpsAdmin", "", "")), t);
    let reason = find(&rep, "u").reason.clone().unwrap_or_default();
    assert!(
        reason.contains("cannot lock") && !reason.contains("refused this name"),
        "{reason}"
    );
}
