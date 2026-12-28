//! Handlers that are owed since an earlier run, on the scripted target
//! (docs/design/v1.24.0/handler-reconvergence.md). The script itself is tested
//! by `owed_script.rs`. A run that loses its lock sends nothing more that
//! changes the host, which is what a run that is cut off there leaves.
#![cfg(unix)]

use sinter::applylock::Request;
use sinter::audit::run_audit;
use sinter::checks::CheckStatus;
use sinter::engine::{AggregateStatus, Engine, Mode, RunOptions, RunReport, TargetSpec};
use sinter::error::{ErrorKind, Result, SinterError};
use sinter::executor::{Completion, FakeTarget, Output};
use sinter::model::{load_model, Model};
use sinter::output::{render_apply, render_plan, OutputFormat, RenderOptions};
use sinter::owed::{Fate, Item};
use sinter::progress::NoopSink;
use std::sync::Arc;

const UNIT: &str = "foo.service";
const PROG: &str = "/usr/local/bin/refresh";
const CA: &str = "/usr/sbin/update-ca-certificates";
const RESTART: &str = "    service: foo.service\n    action: restart\n";
const RELOAD: &str = "    service: foo.service\n    action: reload\n";
const TRUST: &str = "    type: ca_trust\n";
const COMMAND: &str =
    "    type: command\n    with:\n      program: /usr/local/bin/refresh\n      args: [now]\n";

fn target() -> FakeTarget {
    FakeTarget::ubuntu2404()
        .with_fake_fs()
        .with_fs_dir("/etc/app")
        .with_executable(PROG)
        .with_executable(CA)
        .with_loaded_unit(UNIT, "A", ("loaded", "active", "enabled"))
}

fn load(body: &str) -> Model {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("r.yaml");
    std::fs::write(&p, format!("version: 1\n{body}")).unwrap();
    load_model(&p).unwrap_or_else(|e| panic!("{}", e.message))
}

fn file(id: &str, content: &str, more: &str) -> String {
    format!("  - id: {id}\n    type: file\n    with:\n      path: /etc/app/{id}.conf\n      content: \"{content}\\n\"\n{more}")
}

/// One file that notifies the handler `h`.
fn one(handler: &str) -> Model {
    load(&format!(
        "resources:\n{}handlers:\n  - id: h\n{handler}",
        file("conf", "v1", "    notify: [h]\n")
    ))
}

/// The same, and a command after it that fails.
fn then_fails(handler: &str) -> Model {
    load(&format!(
        "resources:\n{}  - id: broken\n    type: command\n    with:\n      program: /usr/local/bin/none\nhandlers:\n  - id: h\n{handler}",
        file("conf", "v1", "    notify: [h]\n")
    ))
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

fn apply_with(t: &FakeTarget, m: Model, r: Request) -> Result<RunReport> {
    Engine::new_locked(m, opts(Mode::Apply, t), Arc::new(NoopSink), r)?.run()
}

fn apply(t: &FakeTarget, m: Model, run: &str) -> RunReport {
    apply_with(t, m, Request::new(run)).unwrap_or_else(|e| panic!("{}", e.message))
}

fn plan(t: &FakeTarget, m: Model) -> RunReport {
    let e = Engine::new(m, opts(Mode::Plan, t)).unwrap();
    e.with_owed_handlers().run().unwrap()
}

/// The same host after `rep`.
fn after(t: &FakeTarget, rep: &RunReport) -> FakeTarget {
    let mut t = t.clone();
    t.fs = rep.fake_fs.clone();
    t
}

/// A run that changed the file and stopped before its handler.
fn owing(handler: &str) -> FakeTarget {
    let t = target();
    let rep = apply(&t, then_fails(handler), "run-a");
    assert_eq!(rep.status, AggregateStatus::ApplyFailed);
    assert_eq!(rep.handlers_pending, ["h"]);
    assert_eq!(ran(&rep), 0);
    assert_eq!(t.owed.state().entries.len(), 1);
    after(&t, &rep)
}

/// How often a handler's own command was sent.
fn ran(rep: &RunReport) -> usize {
    let handler = |c: &&sinter::executor::CommandRecord| {
        c.program == PROG
            || c.program == CA
            || (c.program.ends_with("systemctl")
                && matches!(
                    c.args.first().map(String::as_str),
                    Some("restart" | "reload")
                ))
    };
    rep.commands.iter().filter(handler).count()
}

fn items(rep: &RunReport) -> &[Item] {
    &rep.handlers_owed.as_ref().expect("looked for").entries
}

fn only(rep: &RunReport) -> &Item {
    match items(rep) {
        [i] => i,
        v => panic!("{v:?}"),
    }
}

fn exited(code: i32) -> Output {
    Output {
        completion: Completion::Exited(code),
        stdout: Vec::new(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

fn text(rep: &RunReport, format: OutputFormat, plan: bool) -> String {
    let o = RenderOptions {
        verbose: false,
        format,
        color: false,
    };
    let mut b = Vec::new();
    if plan {
        render_plan(rep, &o, &mut b).unwrap();
    } else {
        render_apply(rep, &o, &mut b).unwrap();
    }
    String::from_utf8(b).unwrap()
}

#[test]
fn a_run_that_succeeds_leaves_nothing_owed_and_says_nothing() {
    for h in [RESTART, RELOAD, TRUST, COMMAND] {
        let t = target();
        let rep = apply(&t, one(h), "run-a");
        assert_eq!((rep.status, ran(&rep)), (AggregateStatus::Success, 1));
        assert!(!rep.handlers_owed.as_ref().unwrap().notable());
        assert!(!text(&rep, OutputFormat::Json, false).contains("handlers_owed"));
        let s = t.owed.state();
        assert_eq!(s.ops, ["list", "put", "put", "drop"], "{h}");
        assert!(s.entries.is_empty());
        drop(s);
        // Nothing changes: one read, no write, no handler.
        let again = apply(&after(&t, &rep), one(h), "run-b");
        assert_eq!(ran(&again), 0);
        assert_eq!(t.owed.state().ops.len(), 5);
    }
}

#[test]
fn the_next_apply_makes_up_for_a_handler_that_did_not_run() {
    for h in [RESTART, RELOAD, TRUST, COMMAND] {
        let t = owing(h);
        let p = plan(&t, one(h));
        assert_eq!(p.handlers_pending, ["h"], "announced");
        assert_eq!((only(&p).fate, only(&p).run.as_str()), (Fate::Due, "run-a"));
        assert!(text(&p, OutputFormat::Text, true)
            .contains("h (for conf), since run run-a: apply will run it"));
        let rep = apply(&t, one(h), "run-b");
        assert_eq!(
            (rep.status, ran(&rep)),
            (AggregateStatus::Success, 1),
            "{h}"
        );
        assert_eq!(rep.handlers_run.len(), 1);
        assert_eq!(only(&rep).fate, Fate::MadeUp);
        let j: serde_json::Value =
            serde_json::from_str(&text(&rep, OutputFormat::Json, false)).unwrap();
        assert_eq!(j["handlers_owed"]["state"], "known");
        assert_eq!(j["handlers_owed"]["entries"][0]["result"], "made_up_for");
        assert_eq!(j["handlers_owed"]["entries"][0]["run"], "run-a");
        assert!(t.owed.state().entries.is_empty());
        assert_eq!(ran(&apply(&t, one(h), "run-c")), 0, "once");
    }
}

/// Cut a run at every point where it could be cut, for each kind of handler,
/// and let the next apply finish. The handler has run after the change, and a
/// restart never runs twice for one change.
#[test]
fn a_cut_at_any_point_loses_no_handler() {
    for h in [RESTART, RELOAD, TRUST, COMMAND] {
        let whole = target();
        apply(&whole, one(h), "run-a");
        let marks = whole.host_lock.state().marks.len();
        assert!(marks > 8);
        let mut twice = 0;
        for n in 0..marks {
            let t = target();
            t.host_lock.state().ends_after = Some(n);
            let (first, t) = match apply_with(&t, one(h), Request::new("run-a")) {
                Ok(r) => {
                    assert_eq!(r.status, AggregateStatus::Indeterminate, "{h} {n}");
                    (ran(&r), after(&t, &r))
                }
                Err(_) => (0, t),
            };
            {
                let mut l = t.host_lock.state();
                (l.ends_after, l.record, l.holder) = (None, None, None);
            }
            let rep = apply(&t, one(h), "run-b");
            assert_eq!(rep.status, AggregateStatus::Success, "{h} {n}");
            let all = first + ran(&rep);
            assert!((1..=2).contains(&all), "{h} {n}: {all}");
            twice += usize::from(all == 2);
            assert!(t.owed.state().entries.is_empty(), "{h} {n}");
            assert_eq!(ran(&apply(&after(&t, &rep), one(h), "run-c")), 0);
        }
        // The points where it runs twice: its end is not told, the removal
        // does not start. An observation in between is no such point.
        let window = if h == RESTART { 0 } else { 2 };
        assert_eq!(twice, window, "{h}");
    }
}

/// The run that makes up for it is cut as well.
#[test]
fn a_second_cut_loses_no_handler_either() {
    for h in [RESTART, COMMAND] {
        for n in 0..12 {
            let t = owing(h);
            let before = t.host_lock.state().marks.len();
            t.host_lock.state().ends_after = Some(before + n);
            let first = apply_with(&t, one(h), Request::new("run-b"));
            let done = first.as_ref().map_or(0, ran);
            {
                let mut l = t.host_lock.state();
                (l.ends_after, l.record, l.holder) = (None, None, None);
            }
            let rep = apply(&t, one(h), "run-c");
            assert_eq!(rep.status, AggregateStatus::Success, "{h} {n}");
            let all = done + ran(&rep);
            assert!(all == 1 || (all == 2 && h == COMMAND), "{h} {n}: {all}");
            assert!(t.owed.state().entries.is_empty());
        }
    }
}

#[test]
fn a_handler_that_fails_stays_owed_until_it_succeeds() {
    let mut t = target();
    t.manager.verb_override.insert("restart".into(), exited(1));
    let rep = apply(&t, one(RESTART), "run-a");
    assert_eq!(rep.status, AggregateStatus::ApplyFailed);
    assert_eq!(only(&rep).fate, Fate::Kept);
    let mut t = after(&t, &rep);
    let rep = apply(&t, one(RESTART), "run-b");
    assert_eq!(rep.status, AggregateStatus::ApplyFailed, "tried again");
    assert_eq!(
        (only(&rep).fate, only(&rep).run.as_str()),
        (Fate::Kept, "run-a")
    );
    t.manager.verb_override.clear();
    let rep = apply(&t, one(RESTART), "run-c");
    assert_eq!((rep.status, ran(&rep)), (AggregateStatus::Success, 1));
}

/// A service that has started since the change has read it. Nothing else
/// cancels: not a program, not a service that does not run, not an answer that
/// is not understood.
#[test]
fn only_a_later_start_of_the_service_cancels() {
    let by_hand = |t: &FakeTarget| *t.owed.state().starts.entry(UNIT.into()).or_insert(0) += 1;
    let reboot = |t: &FakeTarget| t.owed.state().boots += 1;
    for h in [RESTART, RELOAD] {
        for event in [&by_hand as &dyn Fn(&FakeTarget), &reboot] {
            let t = owing(h);
            event(&t);
            let p = plan(&t, one(h));
            assert!(p.handlers_pending.is_empty());
            assert_eq!(only(&p).fate, Fate::NotNeeded);
            assert_eq!(t.owed.state().entries.len(), 1, "a plan removes nothing");
            let rep = apply(&t, one(h), "run-b");
            assert_eq!((rep.status, ran(&rep)), (AggregateStatus::Success, 0));
            assert_eq!(only(&rep).fate, Fate::NotNeeded);
            assert!(t.owed.state().entries.is_empty());
        }
    }
    for h in [TRUST, COMMAND] {
        let t = owing(h);
        reboot(&t);
        assert_eq!(ran(&apply(&t, one(h), "run-b")), 1, "{h}");
    }
    let t = owing(RESTART).with_loaded_unit(UNIT, "A", ("loaded", "inactive", "enabled"));
    reboot(&t);
    assert_eq!(ran(&apply(&t, one(RESTART), "run-b")), 1);
    let mut t = owing(RESTART);
    by_hand(&t);
    t.manager.net.answers.insert(
        format!("/usr/bin/systemctl show --property=ActiveState,InvocationID -- {UNIT}"),
        (1, String::new(), "no answer".into()),
    );
    assert_eq!(ran(&apply(&t, one(RESTART), "run-b")), 1);
}

#[test]
fn without_an_entry_nothing_runs() {
    // The file is as declared, written by something else a moment ago.
    let t = target().with_fs_file("/etc/app/conf.conf", "v1\n");
    let rep = apply(&t, one(RESTART), "run-a");
    assert_eq!((rep.status, ran(&rep)), (AggregateStatus::Success, 0));
    assert!(items(&rep).is_empty());
}

#[test]
fn what_the_recipe_does_not_say_any_more_is_kept_and_named() {
    let t = owing(COMMAND);
    let other = COMMAND.replace("[now]", "[later]");
    let same = file("conf", "v1", "");
    let hs = format!("handlers:\n  - id: h\n{COMMAND}");
    let elsewhere = file("x", "x", "    notify: [h]\n");
    // The status tells whether this recipe itself has the handler that is owed.
    let (ok, open) = (AggregateStatus::Success, AggregateStatus::ApplyFailed);
    for (name, m, resource, status) in [
        ("definition", one(&other), Some("conf"), open),
        (
            "notify",
            load(&format!("resources:\n{same}{elsewhere}{hs}")),
            Some("conf"),
            ok,
        ),
        (
            "resource",
            load(&format!("resources:\n{elsewhere}{hs}")),
            None,
            ok,
        ),
        (
            "skipped",
            load(&format!(
                "resources:\n{}{hs}",
                file("conf", "v1", "    notify: [h]\n    when: \"false\"\n")
            )),
            Some("conf"),
            open,
        ),
    ] {
        let p = plan(&t, m.clone());
        assert_eq!(only_kept(&p).resource.as_deref(), resource, "{name}");
        let rep = apply(&t, m, "run-b");
        assert_eq!(rep.status, status, "{name}");
        let summary = summary_of(&rep);
        assert_eq!(
            summary.contains("RESULT: SUCCESS"),
            status == ok,
            "{summary}"
        );
        assert_eq!(
            summary.contains("HANDLERS NOT RUN"),
            status == open,
            "{summary}"
        );
        assert_eq!(only_kept(&rep).resource.as_deref(), resource, "{name}");
        assert_eq!(only_kept(&rep).run, "run-a", "{name}");
        assert!(
            text(&rep, OutputFormat::Text, false).contains("still owed"),
            "{name}"
        );
        assert_eq!(t.owed.state().entries.len(), 1, "{name}");
    }
    // The earlier recipe still makes up for it.
    assert_eq!(ran(&apply(&t, one(COMMAND), "run-c")), 1);
}

/// The resource changes again and its handler, which has another definition by
/// now, succeeds: that is not what was owed.
#[test]
fn another_handler_of_the_same_name_makes_up_for_nothing() {
    for (args, fate) in [("[now]", Fate::MadeUp), ("[later]", Fate::Kept)] {
        let t = owing(COMMAND);
        let handler = COMMAND.replace("[now]", args);
        let conf = file("conf", "v2", "    notify: [h]\n");
        let m = load(&format!(
            "resources:\n{conf}handlers:\n  - id: h\n{handler}"
        ));
        let rep = apply(&t, m, "run-b");
        assert_eq!((ran(&rep), only(&rep).fate), (1, fate));
        // The entry of the earlier definition is neither used up nor lost.
        let left = usize::from(fate == Fate::Kept);
        assert_eq!(t.owed.state().entries.len(), left);
        // Its own recipe still makes up for it.
        let rep = apply(&after(&t, &rep), one(COMMAND), "run-c");
        assert_eq!((ran(&rep), t.owed.state().entries.len()), (1, 0));
    }
}

/// A second change is cut off as well while the entry of another definition is
/// there: both are kept, and neither stands for the other.
#[test]
fn two_definitions_are_owed_side_by_side() {
    let t = owing(COMMAND);
    let later = COMMAND.replace("[now]", "[later]");
    let m = load(&format!(
        "resources:\n{}  - id: broken\n    type: command\n    with:\n      program: /usr/local/bin/none\nhandlers:\n  - id: h\n{later}",
        file("conf", "v2", "    notify: [h]\n")
    ));
    let rep = apply(&t, m, "run-b");
    assert_eq!(rep.status, AggregateStatus::ApplyFailed);
    assert_eq!(t.owed.state().entries.len(), 2);
    let t = after(&t, &rep);
    let m = load(&format!(
        "resources:\n{}handlers:\n  - id: h\n{later}",
        file("conf", "v2", "    notify: [h]\n")
    ));
    let rep = apply(&t, m, "run-c");
    assert_eq!(rep.status, AggregateStatus::ApplyFailed, "one is left");
    assert_eq!(ran(&rep), 1);
    let mut fates: Vec<_> = items(&rep).iter().map(|i| i.fate.label()).collect();
    fates.sort();
    assert_eq!(fates, ["kept", "made_up_for"]);
    assert_eq!(t.owed.state().entries.len(), 1);
}

/// A host without a machine id has nothing to keep an account's record under.
#[test]
fn without_a_machine_id_a_run_goes_on_only_when_told_to() {
    let t = target();
    let word = "no-machine-id".to_string();
    t.owed.state().refuse.insert("list".into(), word);
    let e = apply_with(&t, one(RESTART), Request::new("run-a"))
        .err()
        .expect("refused");
    assert_eq!(e.code, Some(sinter::owed::UNKNOWN));
    assert!(e.message.contains("--allow-no-host-lock"), "{}", e.message);
    let mut r = Request::new("run-a");
    r.allow_unavailable = true;
    let rep = apply_with(&t, one(RESTART), r).unwrap_or_else(|e| panic!("{}", e.message));
    assert_eq!((rep.status, ran(&rep)), (AggregateStatus::Success, 1));
    let owed = rep.handlers_owed.as_ref().unwrap();
    assert!(owed.not_recorded.is_some() && owed.unknown.is_none());
    assert!(t.owed.state().ops.iter().all(|o| !o.starts_with("put")));
    // Any other reason is not one to go on with.
    let word = "unsafe-directory".to_string();
    t.owed.state().refuse.insert("list".into(), word);
    let mut r = Request::new("run-b");
    r.allow_unavailable = true;
    assert!(apply_with(&t, one(RESTART), r).is_err());
}

/// The closing summary of an apply.
fn summary_of(rep: &RunReport) -> String {
    use sinter::summary::{render, Command, Entry};
    let e = Entry::of_run("web01", Command::Apply, &Default::default(), rep);
    render(Command::Apply, &[e], false)
}

fn only_kept(rep: &RunReport) -> &Item {
    let i = only(rep);
    assert_eq!(i.fate, Fate::Kept);
    i
}

#[test]
fn a_change_that_cannot_be_recorded_is_not_made() {
    let t = target();
    t.owed
        .state()
        .refuse
        .insert("put".into(), "cannot-write".into());
    let rep = apply(&t, one(RESTART), "run-a");
    assert_eq!(rep.status, AggregateStatus::ApplyFailed);
    let why = rep.resources[0].reason.clone().unwrap();
    assert!(
        why.contains("cannot-write") && why.contains("was not changed"),
        "{why}"
    );
    let fs = rep.fake_fs.as_ref().unwrap();
    assert!(fs.file_bytes("/etc/app/conf.conf").is_none());
    assert_eq!(ran(&rep), 0);
    // A resource that notifies nobody does not need the record.
    let m = || load(&format!("resources:\n{}", file("conf", "v1", "")));
    assert_eq!(apply(&t, m(), "run-b").status, AggregateStatus::Success);
}

/// What cannot be read is said, never taken for "nothing is owed".
#[test]
fn a_record_that_cannot_be_read_is_not_an_empty_one() {
    let t = owing(RESTART);
    t.owed
        .state()
        .refuse
        .insert("list".into(), "unsafe-directory".into());
    let e = apply_with(&t, one(RESTART), Request::new("run-b"))
        .err()
        .expect("refused");
    assert_eq!(
        (e.kind, e.code),
        (ErrorKind::Connect, Some(sinter::owed::UNKNOWN))
    );
    assert!(e.message.contains("unsafe-directory"), "{}", e.message);
    assert!(e.message.ends_with("nothing was changed"), "{}", e.message);
    assert_eq!(t.host_lock.state().holder, None, "the lock is free again");
    let quiet = || load(&format!("resources:\n{}", file("y", "y", "")));
    for rep in [plan(&t, one(RESTART)), apply(&t, quiet(), "run-c")] {
        let o = rep.handlers_owed.as_ref().unwrap();
        assert_eq!(o.unknown.as_deref(), Some("unsafe-directory"));
        assert_eq!(o.to_json()["state"], "unknown");
        assert!(o.lines(&[])[0].starts_with("not known"));
    }
    let a = audit(&t, one(RESTART)).unwrap();
    let c = a.checks.iter().find(|c| c.kind == "owed_handler").unwrap();
    assert_eq!(c.status, CheckStatus::NotConfirmed);
    assert_eq!(c.observed, "not known");
    assert_eq!(a.exit_code(), 8);
    // An account without a machine id has no record that could name one.
    t.owed
        .state()
        .refuse
        .insert("list".into(), "no-machine-id".into());
    let a = audit(&t, one(RESTART)).unwrap();
    assert_eq!((a.exit_code(), a.unconfirmed()), (0, 1));
}

fn audit(t: &FakeTarget, m: Model) -> Result<sinter::audit::AuditReport> {
    run_audit(Engine::new(m, opts(Mode::Plan, t))?.with_owed_handlers())
}

#[test]
fn an_audit_does_not_confirm_a_handler_that_is_owed() {
    for h in [RESTART, TRUST, COMMAND] {
        let t = owing(h);
        let of = |t: &FakeTarget, m| -> Vec<(CheckStatus, String)> {
            let a = audit(t, m).unwrap();
            a.checks
                .iter()
                .filter(|c| c.kind == "owed_handler")
                .map(|c| (c.status, c.name.clone()))
                .collect()
        };
        assert_eq!(
            of(&t, one(h)),
            [(CheckStatus::NotConfirmed, "h".to_string())]
        );
        // Also when the recipe cannot name it.
        let other = load(&format!("resources:\n{}", file("y", "y", "")));
        assert_eq!(of(&t, other).len(), 1);
        let rep = apply(&t, one(h), "run-b");
        assert!(of(&after(&t, &rep), one(h)).is_empty());
    }
}

/// An audit without drift is not exit 0 while a handler is owed, with every
/// policy; drift still comes first. JSON and JUnit say it as well.
#[test]
fn an_audit_with_an_owed_handler_never_looks_clean() {
    let t = owing(RESTART);
    let a = audit(&t, one(RESTART)).unwrap();
    assert_eq!((a.aggregate_label(), a.exit_code()), ("no_drift", 8));
    let j = sinter::output::audit_report_json(&a);
    assert_eq!(j["checks"][0]["type"], sinter::owed::CHECK);
    assert_eq!(j["checks"][0]["status"], "not_confirmed");
    let doc = serde_json::json!({ "result": j });
    let run = sinter::junit::Execution {
        recipe: "r",
        host: "web01",
        exit_code: Some(8),
        doc: &doc,
    };
    let x = sinter::junit::render(&[run], false, None);
    assert!(x.contains("failures=\"1\""), "{x}");
    let drifted = load(&format!(
        "resources:\n{}handlers:\n  - id: h\n{RESTART}",
        file("conf", "v2", "    notify: [h]\n")
    ));
    assert_eq!(audit(&t, drifted).unwrap().exit_code(), 7);
    // The handler has another definition now: apply will not make up for it.
    let a = audit(&t, one(RELOAD)).unwrap();
    assert_eq!(a.exit_code(), 8);
    let why = a.checks[0].reason.clone().unwrap();
    assert!(why.contains("by hand"), "{why}");
    let rep = apply(&t, one(RESTART), "run-b");
    assert_eq!(
        audit(&after(&t, &rep), one(RESTART)).unwrap().exit_code(),
        0
    );
}

/// Without the lock nothing is read, written or removed, and the run says so.
#[test]
fn a_run_without_a_lock_leaves_the_record_alone() {
    let t = owing(RESTART);
    let ops = t.owed.state().ops.len();
    t.host_lock.state().answer = Some("REFUSED missing-flock".into());
    let r = Request::new("run-b").allow_unavailable(true);
    let rep = apply_with(&t, one(RESTART), r).unwrap();
    assert_eq!(ran(&rep), 0);
    let o = rep.handlers_owed.as_ref().unwrap();
    assert_eq!(o.to_json()["state"], "not_recorded");
    assert!(text(&rep, OutputFormat::Text, false).contains("not recorded"));
    assert_eq!(t.owed.state().ops.len(), ops);
    assert_eq!(t.owed.state().entries.len(), 1);
}

/// Neither the record nor a message names what it is about.
#[test]
fn the_record_holds_no_name_and_no_secret() {
    let t = target();
    let m = load(
        "resources:\n  - id: s\n    type: file\n    sensitive: true\n    with:\n      path: /etc/app/CANARY-path\n      content: \"CANARY-content\\n\"\n    notify: [h]\n  - id: broken\n    type: command\n    with:\n      program: /usr/local/bin/none\nhandlers:\n  - id: h\n    type: command\n    sensitive: true\n    with:\n      program: /usr/local/bin/refresh\n      args: [CANARY-arg]\n",
    );
    let rep = apply(&t, m, "run-a");
    let entries = format!("{:?}", t.owed.state().entries);
    assert_eq!(t.owed.state().entries.len(), 1);
    for w in ["CANARY", "/etc", "refresh", "conf"] {
        assert!(!entries.contains(w), "{entries}");
    }
    for f in [OutputFormat::Text, OutputFormat::Json] {
        assert!(!text(&rep, f, false).contains("CANARY"));
    }
    // The secret's digest is not in it either: another argument, same entry.
    let digest_of = |arg: &str| {
        let t = target();
        let m = load(&format!("resources:\n{}  - id: broken\n    type: command\n    with:\n      program: /usr/local/bin/none\nhandlers:\n  - id: h\n    type: command\n    sensitive: true\n    with:\n      program: {PROG}\n      args: [{arg}]\n", file("conf", "v1", "    notify: [h]\n")));
        apply(&t, m, "run-a");
        let s = t.owed.state();
        s.entries.values().next().unwrap()[5].clone()
    };
    assert_eq!(digest_of("one"), digest_of("two"));
}

/// An entry that cannot be removed is said, and never hides the success.
#[test]
fn an_entry_that_cannot_be_removed_is_reported() {
    let t = owing(RESTART);
    t.owed
        .state()
        .refuse
        .insert("drop".into(), "cannot-remove".into());
    let rep = apply(&t, one(RESTART), "run-b");
    assert_eq!((rep.status, ran(&rep)), (AggregateStatus::Success, 1));
    let i = only_kept(&rep);
    assert!(i.why.contains("cannot-remove"), "{}", i.why);
}

/// An engine that does not look says nothing at all: no key that could be read
/// as "nothing is owed".
#[test]
fn a_plan_that_does_not_look_makes_no_statement() -> std::result::Result<(), SinterError> {
    let t = owing(RESTART);
    let ops = t.owed.state().ops.len();
    let rep = Engine::new(one(RESTART), opts(Mode::Plan, &t))?.run()?;
    assert!(rep.handlers_owed.is_none());
    assert_eq!(t.owed.state().ops.len(), ops);
    Ok(())
}

// --- several resources that notify one handler ------------------------------

const MANY: [&str; 3] = ["a", "b", "c"];

/// `ids` that each notify `h`, then `more`.
fn many(ids: &[&str], content: &str, more: &str, handler: &str) -> Model {
    let files: String = ids
        .iter()
        .map(|i| file(i, content, "    notify: [h]\n"))
        .collect();
    load(&format!(
        "resources:\n{files}{more}handlers:\n  - id: h\n{handler}"
    ))
}

const FAILS: &str =
    "  - id: broken\n    type: command\n    with:\n      program: /usr/local/bin/none\n";

/// What the host has of `ids`, and the states of its entries.
fn there(t: &FakeTarget, ids: &[&str]) -> (usize, Vec<String>) {
    let has = |i: &&&str| {
        let fs = t.fs.as_ref().unwrap();
        fs.file_bytes(&format!("/etc/app/{i}.conf")).is_some()
    };
    let s = t.owed.state();
    let states = s.entries.values().map(|e| e[2].clone()).collect();
    (ids.iter().filter(has).count(), states)
}

/// One entry, written once before the first change and once after the last.
#[test]
fn many_resources_need_one_entry() {
    for h in [RESTART, RELOAD, TRUST, COMMAND] {
        let t = target();
        let rep = apply(&t, many(&MANY, "v1", "", h), "run-a");
        assert_eq!((rep.status, ran(&rep)), (AggregateStatus::Success, 1));
        assert_eq!(t.owed.state().ops, ["list", "put", "put", "drop"], "{h}");
        let t = after(&t, &rep);
        let again = apply(&t, many(&MANY, "v1", "", h), "run-b");
        assert_eq!(ran(&again), 0);
        assert_eq!(t.owed.state().ops.len(), 5, "nothing is written");
        // Only the second one changes: the entry comes before it.
        let t = t.with_fs_file("/etc/app/b.conf", "other\n");
        let rep = apply(&t, many(&MANY, "v1", "", h), "run-c");
        assert_eq!(t.owed.state().ops[5..], ["list", "put", "put", "drop"]);
        assert_eq!((rep.status, ran(&rep)), (AggregateStatus::Success, 1));
        assert!(t.owed.state().entries.is_empty());
    }
}

/// Cut at every point: no change without an entry; the entry carries nothing
/// that could cancel the handler before the last change is made; the next
/// apply runs the handler.
#[test]
fn a_cut_among_many_changes_loses_no_handler() {
    for h in [RESTART, RELOAD, TRUST, COMMAND] {
        let whole = target();
        apply(&whole, many(&MANY, "v1", "", h), "run-a");
        let marks = whole.host_lock.state().marks.len();
        let mut seen = std::collections::BTreeSet::new();
        for n in 0..marks {
            let t = target();
            t.host_lock.state().ends_after = Some(n);
            let (first, t) = match apply_with(&t, many(&MANY, "v1", "", h), Request::new("run-a")) {
                Ok(r) => (ran(&r), after(&t, &r)),
                Err(_) => (0, t),
            };
            {
                let mut l = t.host_lock.state();
                (l.ends_after, l.record, l.holder) = (None, None, None);
            }
            let (changed, states) = there(&t, &MANY);
            seen.insert(changed);
            if changed > 0 && first == 0 {
                assert_eq!(states.len(), 1, "{h} {n}");
            }
            if (1..MANY.len()).contains(&changed) {
                assert_eq!(states, ["intent"], "{h} {n}");
                // The service starts again in between, before the changes that
                // are still to come: that proves nothing for them.
                *t.owed.state().starts.entry(UNIT.into()).or_insert(0) += 1;
            }
            let rep = apply(&t, many(&MANY, "v1", "", h), "run-b");
            assert_eq!(rep.status, AggregateStatus::Success, "{h} {n}");
            let all = first + ran(&rep);
            assert!((1..=2).contains(&all), "{h} {n}: {all}");
            assert!(t.owed.state().entries.is_empty(), "{h} {n}");
            let last = apply(&after(&t, &rep), many(&MANY, "v1", "", h), "run-c");
            assert_eq!(ran(&last), 0, "{h} {n}");
        }
        assert_eq!(seen.len(), MANY.len() + 1, "cut at every number of changes");
    }
}

/// A run that stopped is made up for by every recipe that has one of the
/// resources, whichever of them was changed.
#[test]
fn any_of_the_resources_finds_the_entry() {
    for ids in [&["a"][..], &["c"], &["b", "c"], &["c", "d"], &MANY] {
        let t = target();
        let rep = apply(&t, many(&MANY, "v1", FAILS, RESTART), "run-a");
        assert_eq!(rep.status, AggregateStatus::ApplyFailed);
        let i = only(&rep);
        assert_eq!(
            (i.resource.as_deref(), i.handler.as_deref()),
            (None, Some("h"))
        );
        let t = after(&t, &rep);
        assert_eq!(there(&t, &MANY), (3, vec!["owed".to_string()]));
        let p = plan(&t, many(ids, "v1", "", RESTART));
        assert_eq!(p.handlers_pending, ["h"], "{ids:?}");
        let rep = apply(&t, many(ids, "v1", "", RESTART), "run-b");
        assert_eq!((rep.status, ran(&rep)), (AggregateStatus::Success, 1));
        assert!(t.owed.state().entries.is_empty(), "{ids:?}");
    }
    // The other way round: the entry of one resource, and a recipe with more.
    let t = owing(RESTART);
    let rep = apply(&t, many(&["conf", "d"], "v1", "", RESTART), "run-b");
    assert_eq!((rep.status, ran(&rep)), (AggregateStatus::Success, 1));
    assert!(t.owed.state().entries.is_empty());
}

/// The resources all change once more, in a recipe with one more of them.
#[test]
fn an_entry_of_other_resources_is_settled_by_the_handler_too() {
    let t = target();
    let rep = apply(&t, many(&MANY, "v1", FAILS, COMMAND), "run-a");
    let t = after(&t, &rep);
    let rep = apply(&t, many(&["a", "b", "c", "d"], "v2", "", COMMAND), "run-b");
    assert_eq!((rep.status, ran(&rep)), (AggregateStatus::Success, 1));
    assert!(t.owed.state().entries.is_empty());
}

#[test]
fn an_entry_of_several_resources_follows_the_rules_of_74() {
    let t = target();
    let rep = apply(&t, many(&MANY, "v1", FAILS, COMMAND), "run-a");
    let t = after(&t, &rep);
    let skipped: String = MANY
        .iter()
        .map(|i| file(i, "v1", "    notify: [h]\n    when: \"false\"\n"))
        .collect();
    let skipped = format!("resources:\n{skipped}handlers:\n  - id: h\n{COMMAND}");
    let later = COMMAND.replace("[now]", "[later]");
    let (ok, open) = (AggregateStatus::Success, AggregateStatus::ApplyFailed);
    for (name, m, status) in [
        ("definition", many(&MANY, "v1", "", &later), open),
        ("skipped", load(&skipped), open),
        // Another recipe that has a handler of the same name.
        ("others", many(&["x", "y"], "v1", "", COMMAND), ok),
        (
            "others, defined otherwise",
            many(&["x", "y"], "v2", "", &later),
            ok,
        ),
    ] {
        let rep = apply(&t, m, "run-b");
        assert_eq!(rep.status, status, "{name}");
        assert_eq!(only_kept(&rep).run, "run-a", "{name}");
        assert_eq!(t.owed.state().entries.len(), 1, "{name}");
    }
    let a = audit(&t, many(&MANY, "v1", "", COMMAND)).unwrap();
    assert_eq!(a.exit_code(), 8);
    let c = a.checks.iter().find(|c| c.kind == "owed_handler").unwrap();
    assert!(c
        .reason
        .as_ref()
        .unwrap()
        .contains("a resource that notifies it"));
    assert_eq!(ran(&apply(&t, many(&MANY, "v1", "", COMMAND), "run-c")), 1);
}

/// The last resource that notifies the handler is skipped or as declared: the
/// entry says all the same that the changes were made, before anything else
/// can go wrong.
#[test]
fn the_entry_is_complete_when_no_change_can_follow() {
    for last in [
        file("z", "v1", "    notify: [h]\n    when: \"false\"\n"),
        file("a2", "v1", "    notify: [h]\n"),
    ] {
        let t = target().with_fs_file("/etc/app/a2.conf", "v1\n");
        let m = many(&["a", "b"], "v1", &format!("{last}{FAILS}"), RESTART);
        let rep = apply(&t, m, "run-a");
        assert_eq!(rep.status, AggregateStatus::ApplyFailed);
        assert_eq!(there(&t, &[]).1, ["owed"]);
        // So a start of the service by hand is enough.
        *t.owed.state().starts.entry(UNIT.into()).or_insert(0) += 1;
        let m = many(&["a", "b"], "v1", "", RESTART);
        assert_eq!(ran(&apply(&after(&t, &rep), m, "run-b")), 0);
    }
}

#[test]
fn a_change_among_many_that_cannot_be_recorded_is_not_made() {
    let t = target();
    t.owed
        .state()
        .refuse
        .insert("put".into(), "cannot-write".into());
    let rep = apply(&t, many(&MANY, "v1", "", RESTART), "run-a");
    assert_eq!(rep.status, AggregateStatus::ApplyFailed);
    assert_eq!(there(&after(&t, &rep), &MANY).0, 0);
}

/// One of several changes failed: whether it is still going on is not known,
/// so a start of the service proves nothing, although the others are done.
#[test]
fn a_failed_change_among_many_keeps_the_entry_from_being_cancelled() {
    let broken = FAILS.to_string() + "    notify: [h]\n";
    let t = target();
    let rep = apply(&t, many(&["a", "b"], "v1", &broken, RESTART), "run-a");
    assert_eq!(rep.status, AggregateStatus::ApplyFailed);
    assert_eq!(there(&t, &[]).1, ["intent"]);
    *t.owed.state().starts.entry(UNIT.into()).or_insert(0) += 1;
    let rep = apply(
        &after(&t, &rep),
        many(&["a", "b"], "v1", "", RESTART),
        "run-b",
    );
    assert_eq!((rep.status, ran(&rep)), (AggregateStatus::Success, 1));
    assert!(t.owed.state().entries.is_empty());
}

/// Resources that are skipped, and the handler they notify.
fn skipped(ids: &[&str]) -> String {
    ids.iter()
        .map(|i| file(i, "v1", "    notify: [h]\n    when: \"false\"\n"))
        .collect()
}

/// Two entries of one handler, of which this recipe can settle only one: the
/// other one is why the run is no success, so the report has to name it.
#[test]
fn the_entry_that_is_left_is_reported_beside_the_settled_one() {
    for h in [RESTART, TRUST, COMMAND] {
        let t = target();
        let rep = apply(&t, many(&["a", "b"], "v1", FAILS, h), "run-a");
        let t = after(&t, &rep);
        let rep = apply(&t, many(&["c", "d"], "v1", FAILS, h), "run-b");
        let t = after(&t, &rep);
        assert_eq!(t.owed.state().entries.len(), 2);
        let m = many(&["a", "b"], "v1", &skipped(&["c", "d"]), h);
        let rep = apply(&t, m, "run-c");
        assert_eq!((rep.status, ran(&rep)), (AggregateStatus::ApplyFailed, 1));
        let fates: Vec<_> = items(&rep)
            .iter()
            .map(|i| (i.run.as_str(), i.fate, i.handler.as_deref()))
            .collect();
        assert_eq!(
            fates,
            [
                ("run-a", Fate::MadeUp, Some("h")),
                ("run-b", Fate::Kept, Some("h"))
            ],
            "{h}"
        );
        let o = rep.handlers_owed.as_ref().unwrap();
        assert!(o.lines(&[]).iter().any(|l| l.contains("run-b: still owed")));
        assert_eq!(o.to_json()["entries"].as_array().unwrap().len(), 2);
        let t = after(&t, &rep);
        let rep = apply(&t, many(&["a", "b", "c", "d"], "v1", "", h), "run-d");
        // The restart for a and b in run-c was a start after run-b's changes.
        let more = usize::from(h != RESTART);
        assert_eq!((rep.status, ran(&rep)), (AggregateStatus::Success, more));
        assert!(t.owed.state().entries.is_empty());
    }
}

/// More resources than one entry names: two entries, each before its first
/// change, and one that is left is reported.
#[test]
fn more_than_a_thousand_resources_have_two_entries() {
    let ids: Vec<String> = (0..1001).map(|i| format!("f{i}")).collect();
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    let t = target();
    let rep = apply(&t, many(&ids, "v1", FAILS, COMMAND), "run-a");
    assert_eq!(rep.status, AggregateStatus::ApplyFailed);
    let t = after(&t, &rep);
    assert_eq!(there(&t, &ids), (1001, vec!["owed".to_string(); 2]));
    {
        let s = t.owed.state();
        let mut named: Vec<usize> = s.entries.values().map(|e| e.len() - 7).collect();
        named.sort_unstable();
        assert_eq!(named, [1, 1000]);
        assert_eq!(s.ops, ["list", "put", "put", "put", "put"]);
    }
    let m = many(&ids[..1000], "v1", &skipped(&ids[1000..]), COMMAND);
    let rep = apply(&t, m, "run-b");
    assert_eq!((rep.status, ran(&rep)), (AggregateStatus::ApplyFailed, 1));
    let fates: Vec<_> = items(&rep).iter().map(|i| i.fate).collect();
    assert_eq!(fates, [Fate::MadeUp, Fate::Kept]);
    let t = after(&t, &rep);
    let rep = apply(&t, many(&ids, "v1", "", COMMAND), "run-c");
    assert_eq!((rep.status, ran(&rep)), (AggregateStatus::Success, 1));
    assert!(t.owed.state().entries.is_empty());
    // Cut before the change of the last one: its entry is there first.
    let t = target();
    t.owed.state().refuse.insert("drop".into(), "x".into());
    let rep = apply(&t, many(&ids, "v1", "", COMMAND), "run-a");
    assert_eq!(ran(&rep), 1);
    assert_eq!(t.owed.state().entries.len(), 2);
}

/// The recipe has the resources of an entry, but they do not notify the
/// handler any more: a person has to act, and is told for what.
#[test]
fn resources_that_no_longer_notify_are_named() {
    let t = target();
    let rep = apply(&t, many(&MANY, "v1", FAILS, RESTART), "run-a");
    let t = after(&t, &rep);
    // The first one the entry names is not in the recipe.
    let m = load(&format!(
        "resources:\n{}{}",
        file("b", "v1", ""),
        file("c", "v1", "")
    ));
    for rep in [plan(&t, m.clone()), apply(&t, m, "run-b")] {
        let i = only_kept(&rep);
        assert_eq!(
            (i.resource.as_deref(), i.handler.as_deref()),
            (Some("b"), None)
        );
        assert!(
            i.why.contains("by hand, then remove the entry"),
            "{}",
            i.why
        );
    }
}

/// A record that is longer than what is read is not "exit status 0".
#[test]
fn a_record_that_is_too_long_says_so() {
    let t = target();
    for i in 0..8000 {
        let mut e: Vec<String> = ["run-x", "boot-0", "owed", "command", "run"]
            .map(String::from)
            .into();
        e.extend(["1".repeat(64), "-".into(), "2".repeat(32)]);
        let key = format!("{i:032x}-{}", "0".repeat(32));
        t.owed.state().entries.insert(key, e);
    }
    let e = apply_with(&t, one(RESTART), Request::new("run-a"))
        .err()
        .unwrap();
    assert_eq!(e.code, Some("handlers_owed_unknown"));
    assert!(e.message.contains("longer than"), "{}", e.message);
    assert!(!e.message.contains("exit status"), "{}", e.message);
}
