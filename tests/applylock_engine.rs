//! The engine under the lock of an apply, on the scripted target
//! (docs/design/v1.24.0/apply-lock.md). The script itself is tested by
//! `applylock_script.rs`.
#![cfg(unix)]

use sinter::applylock::{self, LockEnd, Request};
use sinter::engine::AggregateStatus;
use sinter::engine::{Engine, Mode, RunOptions, RunReport, TargetSpec};
use sinter::error::{ErrorKind, Result};
use sinter::executor::{Completion, FakeTarget, Output};
use sinter::model::{load_model, Model};
use sinter::progress::NoopSink;
use std::sync::Arc;

fn target() -> FakeTarget {
    FakeTarget::ubuntu2404()
        .with_fake_fs()
        .with_fs_dir("/etc/app")
}

fn opts(mode: Mode, t: &FakeTarget) -> RunOptions {
    RunOptions {
        mode,
        sudo: true,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(t.clone()),
    }
}

fn recipe(body: &str) -> Model {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("r.yaml");
    std::fs::write(&p, format!("version: 1\nresources:\n{body}")).unwrap();
    load_model(&p).unwrap_or_else(|e| panic!("{}", e.message))
}

fn two_files() -> Model {
    recipe(
        "  - id: a\n    type: file\n    with:\n      path: /etc/app/a.conf\n      content: \"a\\n\"\n  - id: b\n    type: file\n    with:\n      path: /etc/app/b.conf\n      content: \"b\\n\"\n",
    )
}

fn engine(t: &FakeTarget, m: Model, r: Request) -> Result<Engine> {
    Engine::new_locked(m, opts(Mode::Apply, t), Arc::new(NoopSink), r)
}

fn apply(t: &FakeTarget, m: Model, run: &str) -> Result<RunReport> {
    engine(t, m, Request::new(run))?.run()
}

fn code(r: Result<RunReport>) -> &'static str {
    let e = r.err().expect("refused");
    assert_eq!(e.kind, ErrorKind::Connect, "{}", e.message);
    assert!(e.message.ends_with("nothing was changed"), "{}", e.message);
    e.code.expect("a code")
}

#[test]
fn an_apply_takes_the_lock_once_and_releases_it() {
    let t = target();
    let rep = apply(&t, two_files(), "run-a").unwrap();
    assert_eq!(rep.status, AggregateStatus::Success);
    let l = rep.host_lock.as_ref().unwrap();
    assert!(!l.notable());
    assert_eq!(l.end, LockEnd::Released);
    let s = t.host_lock.state();
    assert_eq!(
        (s.taken, s.holder.as_ref(), s.record.as_ref()),
        (1, None, None)
    );
    // Every command was announced, and its end told.
    let (last, all) = s.marks.split_last().unwrap();
    assert_eq!(last, "Q");
    assert!(all.len() > 4);
    assert!(all.chunks(2).all(|c| c == ["B", "E"]), "{:?}", s.marks);
    // The lock is not among the commands a report counts, and an ordinary
    // report does not mention it.
    assert!(!rep
        .commands
        .iter()
        .any(|c| c.args.iter().any(|a| a.contains("applylock"))));
    let doc = sinter::output::run_report_json(&rep, "apply");
    assert!(doc.get("host_lock").is_none());
}

#[test]
fn a_plan_takes_no_lock_and_is_not_held_up() {
    let t = target();
    t.host_lock.state().holder = Some("run-x".into());
    let rep = Engine::new_locked(
        two_files(),
        opts(Mode::Plan, &t),
        Arc::new(NoopSink),
        Request::new("run-a"),
    )
    .unwrap()
    .run()
    .unwrap();
    assert!(rep.host_lock.is_none());
    assert_eq!(t.host_lock.state().taken, 0);
}

#[test]
fn a_second_apply_on_one_host_is_refused_and_on_another_is_not() {
    let t = target();
    let first = engine(&t, two_files(), Request::new("run-a")).unwrap();
    assert_eq!(code(apply(&t, two_files(), "run-b")), applylock::BUSY);
    let other = target();
    let rep = apply(&other, two_files(), "run-c").unwrap();
    assert_eq!(rep.status, AggregateStatus::Success);
    assert_eq!(first.run().unwrap().status, AggregateStatus::Success);
    // Recipe after recipe on one host: each has its own lock.
    assert!(apply(&t, two_files(), "run-d").is_ok());
    assert_eq!(t.host_lock.state().taken, 2);
}

#[test]
fn an_engine_that_never_runs_and_a_failed_run_release_the_lock() {
    let t = target();
    drop(engine(&t, two_files(), Request::new("run-a")).unwrap());
    assert_eq!(t.host_lock.state().holder, None);
    // The parent directory is missing: the run fails.
    let bad =
        "  - id: a\n    type: file\n    with:\n      path: /etc/none/a.conf\n      content: x\n";
    if let Ok(r) = apply(&t, recipe(bad), "run-b") {
        assert_ne!(r.status, AggregateStatus::Success);
    }
    let s = t.host_lock.state();
    assert_eq!(
        (s.taken, s.holder.as_ref(), s.record.as_ref()),
        (2, None, None)
    );
}

#[test]
fn an_unfinished_run_stops_the_next_one_with_or_without_the_option() {
    let t = target();
    t.host_lock.state().record = Some("run-a".into());
    assert_eq!(code(apply(&t, two_files(), "run-b")), applylock::UNFINISHED);
    let r = Request::new("run-b").allow_unavailable(true);
    let e = engine(&t, two_files(), r).err().unwrap();
    assert_eq!(e.code, Some(applylock::UNFINISHED));
    assert!(e.message.contains("run-a"), "{}", e.message);
    // The script proved that nothing of it is left: the run goes on and says so.
    t.host_lock.state().answer = Some("HELD run-a restart".into());
    let e = engine(&t, two_files(), Request::new("run-b")).unwrap();
    assert!(e.host_lock_notes()[0].contains("the host was restarted"));
    let rep = e.run().unwrap();
    let doc = sinter::output::run_report_json(&rep, "apply");
    assert_eq!(doc["host_lock"]["state"], "released");
    assert_eq!(doc["host_lock"]["previous"]["run"], "run-a");
}

#[test]
fn a_target_without_a_lock_needs_the_option() {
    let t = target();
    for (answer, want) in [
        ("REFUSED missing-flock", applylock::UNAVAILABLE),
        ("something else", applylock::UNAVAILABLE),
        ("REFUSED unsafe-directory", applylock::UNSAFE),
    ] {
        t.host_lock.state().answer = Some(answer.into());
        assert_eq!(code(apply(&t, two_files(), "run-a")), want, "{answer}");
    }
    let allowed = || Request::new("run-a").allow_unavailable(true);
    let e = engine(&t, two_files(), allowed()).err().unwrap();
    assert_eq!(e.code, Some(applylock::UNSAFE));
    t.host_lock.state().answer = Some("REFUSED missing-flock".into());
    let e = engine(&t, two_files(), allowed()).unwrap();
    assert!(e.host_lock_notes()[0].contains("it has no `flock`"));
    let rep = e.run().unwrap();
    assert_eq!(rep.status, AggregateStatus::Success);
    let doc = sinter::output::run_report_json(&rep, "apply");
    assert_eq!(doc["host_lock"]["state"], "none");
    assert_eq!(doc["host_lock"]["reason"], "it has no `flock`");
    assert!(t.host_lock.state().marks.is_empty());
}

/// Wherever the lock goes, the run never reports success, nothing more is
/// changed after that point, and the next run is held up.
#[test]
fn a_lock_lost_at_any_point_ends_the_run_as_indeterminate() {
    let t = target();
    apply(&t, two_files(), "run-a").unwrap();
    let marks = t.host_lock.state().marks.len();
    let mut seen = std::collections::BTreeSet::new();
    // The last mark is `Q`: without its answer the release is not confirmed.
    for n in 0..marks {
        let t = target();
        t.host_lock.state().ends_after = Some(n);
        match apply(&t, two_files(), "run-a") {
            Ok(r) => {
                assert_eq!(r.status, AggregateStatus::Indeterminate, "{n}");
                assert_eq!(r.host_lock.as_ref().unwrap().end, LockEnd::Lost, "{n}");
                let fs = r.fake_fs.as_ref().unwrap();
                seen.insert(
                    ["a", "b"].map(|f| fs.file_bytes(&format!("/etc/app/{f}.conf")).is_some()),
                );
                let doc = sinter::output::run_report_json(&r, "apply");
                assert_eq!(doc["host_lock"]["state"], "lost");
            }
            Err(e) => assert_eq!(
                (e.kind, e.code),
                (ErrorKind::Indeterminate, Some(applylock::LOST)),
                "{n}: {}",
                e.message
            ),
        }
        assert_eq!(t.host_lock.state().record.as_deref(), Some("run-a"), "{n}");
        assert_eq!(code(apply(&t, two_files(), "run-b")), applylock::UNFINISHED);
    }
    // Lost before the first file, between the two, and after both; never the
    // second without the first.
    assert_eq!(
        seen.into_iter().collect::<Vec<_>>(),
        [[false, false], [true, false], [true, true]]
    );
}

#[test]
fn a_command_that_may_still_run_keeps_the_host_marked() {
    let mut t = target().with_executable("/usr/local/bin/job");
    t.program_outputs.insert(
        "/usr/local/bin/job".into(),
        Output {
            completion: Completion::Indeterminate {
                started: true,
                reason: "the connection was cut".into(),
            },
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        },
    );
    let m = recipe("  - id: j\n    type: command\n    with:\n      program: /usr/local/bin/job\n");
    let rep = apply(&t, m, "run-a").unwrap();
    assert_eq!(rep.status, AggregateStatus::Indeterminate);
    let l = rep.host_lock.unwrap();
    assert_eq!(l.end, LockEnd::Kept);
    assert!(l.notes_after()[0].contains("the host stays marked"));
    assert_eq!(code(apply(&t, two_files(), "run-b")), applylock::UNFINISHED);
}

/// The handlers belong to the run: they start only while the lock is held, and
/// it is released after the last of them.
#[test]
fn handlers_run_under_the_lock_or_not_at_all() {
    let unit = "foo.service";
    let t = || target().with_loaded_unit(unit, "A", ("loaded", "active", "enabled"));
    let m = || {
        recipe(&format!(
            "  - id: a\n    type: file\n    with:\n      path: /etc/app/a.conf\n      content: \"a\\n\"\n    notify: [r]\nhandlers:\n  - id: r\n    service: {unit}\n    action: restart\n"
        ))
    };
    let restarted = |r: &RunReport| {
        r.commands
            .iter()
            .any(|c| c.args.first().is_some_and(|a| a == "restart"))
    };
    let whole = t();
    let rep = apply(&whole, m(), "run-a").unwrap();
    assert_eq!(rep.status, AggregateStatus::Success);
    assert!(restarted(&rep));
    let marks = whole.host_lock.state().marks.len();
    let mut first = None;
    for n in 0..marks {
        let t = t();
        t.host_lock.state().ends_after = Some(n);
        let Ok(r) = apply(&t, m(), "run-a") else {
            continue;
        };
        assert_eq!(r.status, AggregateStatus::Indeterminate, "{n}");
        let file = r.fake_fs.as_ref().unwrap().file_bytes("/etc/app/a.conf");
        match (restarted(&r), first) {
            (true, None) => first = Some(n),
            (false, Some(f)) => panic!("restarted at {f} but not at {n}"),
            (false, None) if file.is_some() => {
                // Changed, then lost: the handler did not run and is named.
                let named = r.handlers_pending.iter().any(|h| h == "r")
                    || r.handlers_run.iter().any(|h| h.id == "r");
                assert!(named, "{n}");
            }
            _ => {}
        }
    }
    let first = first.expect("the restart was sent at some point");
    assert!(first > 4 && first < marks - 1, "{first} of {marks}");
}

/// What the lock cannot do: an engine without it stands for a Sinter before
/// v1.25.0, which neither asks for the lock nor is seen by it.
#[test]
fn an_older_sinter_is_neither_held_up_nor_noticed() {
    let t = target();
    let held = engine(&t, two_files(), Request::new("run-a")).unwrap();
    let old = Engine::new(two_files(), opts(Mode::Apply, &t)).unwrap();
    let old = old.run().unwrap();
    assert_eq!(old.status, AggregateStatus::Success);
    assert!(old.host_lock.is_none());
    let new = held.run().unwrap();
    assert!(!new.host_lock.unwrap().notable());
    assert_eq!(t.host_lock.state().taken, 1);
}

/// Every apply of the product goes through a constructor with a lock.
#[test]
fn the_cli_and_the_runner_apply_only_under_the_lock() {
    let main = include_str!("../src/main.rs");
    let runner = include_str!("../src/operate/runner.rs");
    for (text, name) in [(main, "main.rs"), (runner, "runner.rs")] {
        assert!(!text.contains("Engine::new_approved_apply("), "{name}");
        assert!(
            text.contains("Engine::new_approved_apply_locked("),
            "{name}"
        );
    }
    assert!(main.contains("(Phase::Apply, None, ..) => Engine::new_locked("));
    // A restore builds its engine itself and takes the lock before its first
    // change.
    let restore = include_str!("../src/backup_restore.rs");
    let lock = restore.find("fs.take_apply_lock(").unwrap();
    assert!(lock < restore.find("fs.mutation_permit()").unwrap());
    // MCP and the tunnel never apply: they hand requests to the runner.
    assert!(!include_str!("../src/mcp.rs").contains("mode: Mode::Apply"));
}

/// The options belong to apply; a wait has an upper limit.
#[test]
fn the_options_are_for_apply_only() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("r.yaml");
    std::fs::write(&p, "version: 1\nresources: []\n").unwrap();
    for (args, want) in [
        (&["plan", "--host-lock-wait", "1"][..], "are for apply"),
        (&["audit", "--allow-no-host-lock"], "are for apply"),
        (&["apply", "--host-lock-wait", "3601"], "3601"),
        (&["backup", "restore", "--host-lock-wait", "3601"], "3601"),
    ] {
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_sinter"))
            .args(args)
            .arg(&p)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(2), "{args:?} {text}");
        assert!(text.contains(want), "{args:?} {text}");
    }
}
