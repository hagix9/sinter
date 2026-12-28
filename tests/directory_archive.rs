//! `directory` with `archive` (v1.25.0): what plan, apply and audit do with an
//! archive, against the scripted target. How the script judges an archive is
//! tested by running it (`unpack_script_real.rs`).
#![cfg(unix)]

use sinter::audit::{run_audit, AuditReport, AuditResourceStatus};
use sinter::engine::{Engine, Mode, RunOptions, RunReport, TargetSpec};
use sinter::executor::FakeTarget;
use sinter::model::load_model;
use sinter::result::{Change, Execution};

const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const PLAIN: &str = "path: /opt/app-1, archive: /opt/app-1.tar.gz";

fn target() -> FakeTarget {
    let mut t = FakeTarget::rocky10().with_fake_fs().as_root();
    let fs = t.fs.as_mut().unwrap();
    fs.mkdir_node("/opt", 0o755, 0, 0);
    fs.archives.insert("/opt/app-1.tar.gz".into(), Ok(()));
    t
}

fn load(fields: &str) -> sinter::error::Result<sinter::model::Model> {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("r.yaml");
    std::fs::write(
        &p,
        format!(
            "version: 1\nresources:\n  - id: d\n    type: directory\n    with: {{ {fields} }}\n"
        ),
    )
    .unwrap();
    load_model(&p)
}

fn engine(fields: &str, t: FakeTarget, mode: Mode) -> Engine {
    Engine::new(
        load(fields).unwrap(),
        RunOptions {
            mode,
            sudo: false,
            target: TargetSpec { ssh: None },
            verbose: true,
            fault: None,
            fake_target: Some(t),
        },
    )
    .unwrap()
}

fn run(fields: &str, t: FakeTarget, mode: Mode) -> RunReport {
    engine(fields, t, mode).run().unwrap()
}

fn audit(fields: &str, t: FakeTarget) -> AuditReport {
    run_audit(engine(fields, t, Mode::Plan)).unwrap()
}

/// The target as an apply left it.
fn after(r: &RunReport) -> FakeTarget {
    let mut t = target();
    t.fs = r.fake_fs.clone();
    t
}

fn plain() -> String {
    format!("{PLAIN}, sha256: \"{ABC}\"")
}

fn why(r: &RunReport) -> String {
    r.resources[0].reason.clone().unwrap_or_default()
}

#[test]
fn unpacked_once_and_then_unchanged() {
    let p = run(&plain(), target(), Mode::Plan);
    assert_eq!(p.resources[0].change, Change::Changed);
    assert!(!p.fake_fs.as_ref().unwrap().nodes.contains_key("/opt/app-1"));
    let r = run(&plain(), target(), Mode::Apply);
    assert_eq!(
        r.resources[0].execution,
        Execution::Succeeded,
        "{}",
        why(&r)
    );
    assert_eq!(r.resources[0].change, Change::Changed);
    for mode in [Mode::Plan, Mode::Apply] {
        let again = run(&plain(), after(&r), mode);
        assert_eq!(again.resources[0].change, Change::None, "{}", why(&again));
        assert_ne!(again.resources[0].execution, Execution::Failed);
    }
    let a = audit(&plain(), after(&r));
    assert_eq!(
        a.resources[0].status,
        AuditResourceStatus::Compliant,
        "{:?}",
        a.resources[0]
    );
}

#[test]
fn a_directory_that_differs_is_reported_and_never_touched() {
    let done = run(&plain(), target(), Mode::Apply);
    let mut changed = after(&done);
    let fs = changed.fs.as_mut().unwrap();
    fs.unpacked.insert("/opt/app-1".into(), "changed".into());
    let mut foreign = target();
    foreign
        .fs
        .as_mut()
        .unwrap()
        .mkdir_node("/opt/app-1", 0o755, 0, 0);
    let other = plain().replace("ba78", "0000");
    let owner = format!("{}, mode: \"0750\"", plain());
    for (fields, t, want) in [
        (plain(), changed, "changed since it was unpacked"),
        (plain(), foreign, "that Sinter did not unpack"),
        (other, after(&done), "unpacked from another archive"),
        (owner, after(&done), "another owner, group, mode"),
    ] {
        // Plan refuses with the words apply would fail with.
        let e = engine(&fields, t.clone(), Mode::Plan).run().err().unwrap();
        assert!(e.message.contains(want), "{}", e.message);
        let r = run(&fields, t.clone(), Mode::Apply);
        assert_eq!(r.resources[0].execution, Execution::Failed);
        assert_eq!(r.resources[0].change, Change::None);
        assert!(why(&r).contains(want), "{}", why(&r));
        assert!(r.fake_fs.as_ref().unwrap().nodes.contains_key("/opt/app-1"));
        let a = audit(&fields, t);
        assert_eq!(a.resources[0].status, AuditResourceStatus::Drift, "{want}");
    }
}

#[test]
fn a_refused_archive_leaves_nothing_at_the_path() {
    for (word, want) in [
        (Err("link".to_string()), "leads out of the directory"),
        (Err("size".to_string()), "larger than max_bytes"),
        (Err("CANARY".to_string()), "not understood"),
    ] {
        let mut t = target();
        let fs = t.fs.as_mut().unwrap();
        fs.archives.insert("/opt/app-1.tar.gz".into(), word);
        let r = run(&plain(), t, Mode::Apply);
        assert_eq!(r.resources[0].execution, Execution::Failed);
        assert_eq!(r.resources[0].change, Change::None);
        assert!(
            why(&r).contains(want) && !why(&r).contains("CANARY"),
            "{}",
            why(&r)
        );
        assert!(!r.fake_fs.as_ref().unwrap().nodes.contains_key("/opt/app-1"));
    }
    let mut t = target();
    t.fs.as_mut().unwrap().mkdir_node("/opt", 0o1777, 0, 0);
    let e = engine(&plain(), t, Mode::Plan).run().err().unwrap();
    assert!(
        e.message.contains("other accounts can write"),
        "{}",
        e.message
    );
}

/// A directory of another account, in it nothing yet.
fn with_account_tree(top: &str, mode: u32, home: &str) -> FakeTarget {
    let mut t = target()
        .with_group("app", 1001)
        .with_user("app", 1001, 1001, "/home/app", "/bin/bash")
        .with_user("other", 1002, 1002, "/home/other", "/bin/bash");
    let fs = t.fs.as_mut().unwrap();
    fs.mkdir_node(top, mode, 0, 0);
    fs.mkdir_node(home, 0o755, 1001, 1001);
    t
}

#[test]
fn below_a_directory_of_another_account_the_comparison_runs_as_that_account() {
    let bare = plain().replace("path: /opt/app-1", "path: /home/app/app-1");
    for fields in [
        bare.clone(),
        format!("{bare}, owner: app"),
        format!("{bare}, owner: app, group: app, mode: \"0750\""),
    ] {
        let start = with_account_tree("/home", 0o755, "/home/app");
        let r = run(&fields, start.clone(), Mode::Apply);
        assert_eq!(
            r.resources[0].execution,
            Execution::Succeeded,
            "{}",
            why(&r)
        );
        let fs = r.fake_fs.clone().unwrap();
        assert_eq!(fs.nodes["/home/app/app-1"].uid, 1001);
        assert_eq!(fs.unpacked_by["/home/app/app-1"], 1001);
        let mut t = start;
        t.fs = Some(fs);
        for mode in [Mode::Plan, Mode::Apply] {
            let again = run(&fields, t.clone(), mode);
            assert_eq!(again.resources[0].change, Change::None, "{}", why(&again));
            assert_ne!(again.resources[0].execution, Execution::Failed);
        }
        let a = audit(&fields, t.clone());
        assert_eq!(
            a.resources[0].status,
            AuditResourceStatus::Compliant,
            "{fields}: {:?}",
            a.resources[0]
        );
        // A later change is still seen, and a record of anybody else is none.
        let mut changed = t.clone();
        let m = &mut changed.fs.as_mut().unwrap().unpacked;
        m.insert("/home/app/app-1".into(), "changed".into());
        for (uid, want) in [(0, "did not unpack"), (1002, "did not unpack")] {
            let mut foreign = t.clone();
            let m = &mut foreign.fs.as_mut().unwrap().unpacked_by;
            m.insert("/home/app/app-1".into(), uid);
            differs(&fields, foreign, want);
        }
        differs(&fields, changed, "changed since it was unpacked");
    }
}

/// Plan and apply refuse with these words, audit reports drift.
fn differs(fields: &str, t: FakeTarget, want: &str) {
    let e = engine(fields, t.clone(), Mode::Plan).run().err().unwrap();
    assert!(e.message.contains(want), "{}", e.message);
    let r = run(fields, t.clone(), Mode::Apply);
    assert_eq!(r.resources[0].execution, Execution::Failed);
    assert!(why(&r).contains(want), "{}", why(&r));
    let a = audit(fields, t);
    assert_eq!(a.resources[0].status, AuditResourceStatus::Drift, "{want}");
}

#[test]
fn in_a_shared_directory_the_owner_must_be_named() {
    let bare = plain().replace("path: /opt/app-1", "path: /tmp/box/app-1");
    let owned = format!("{bare}, owner: app");
    let start = with_account_tree("/tmp", 0o1777, "/tmp/box");
    let e = engine(&bare, start.clone(), Mode::Plan)
        .run()
        .err()
        .unwrap();
    assert!(e.message.contains("sets `owner`"), "{}", e.message);
    let r = run(&bare, start.clone(), Mode::Apply);
    assert_eq!(r.resources[0].execution, Execution::Failed);
    assert!(r.fake_fs.unwrap().unpacked.is_empty());
    let r = run(&owned, start.clone(), Mode::Apply);
    assert_eq!(
        r.resources[0].execution,
        Execution::Succeeded,
        "{}",
        why(&r)
    );
    // What is there with the record of the account is believed only when the
    // recipe names the account.
    let mut t = start;
    t.fs = r.fake_fs.clone();
    let ok = run(&owned, t.clone(), Mode::Plan);
    assert_eq!(ok.resources[0].change, Change::None, "{}", why(&ok));
    let e = engine(&bare, t.clone(), Mode::Plan).run().err().unwrap();
    assert!(e.message.contains("sets `owner`"), "{}", e.message);
    let a = audit(&bare, t);
    assert_eq!(a.resources[0].status, AuditResourceStatus::Error);
}

#[test]
fn what_a_recipe_may_not_say() {
    let all = plain();
    for (fields, want) in [
        (PLAIN.to_string(), "archive needs sha256"),
        (format!("path: /opt/a, sha256: \"{ABC}\""), "need archive"),
        ("path: /opt/a, strip_top: true".to_string(), "need archive"),
        (format!("{all}, parents: true"), "cannot be used together"),
        (
            format!("{all}, on_conflict: refuse"),
            "cannot be used together",
        ),
        (format!("{all}, state: absent"), "needs state: present"),
        (format!("{all}, strip_top: \"yes\""), "true or false"),
        (
            format!("{all}, max_entries: 0"),
            "max_entries of an archive",
        ),
        (
            format!("{all}, max_bytes: 99999999999999"),
            "max_bytes of an archive",
        ),
        (all.replace(".tar.gz", ".zip"), "named .tar"),
        (
            all.replace("path: /opt/app-1", "path: /etc/app"),
            "system settings",
        ),
        (
            all.replace("path: /opt/app-1", "path: /home/a/.ssh"),
            "system settings",
        ),
    ] {
        let e = load(&fields)
            .err()
            .unwrap_or_else(|| panic!("accepted: {fields}"));
        assert!(e.message.contains(want), "{fields}: {}", e.message);
    }
}
