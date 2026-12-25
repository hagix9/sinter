//! The closing summary of plan, apply and audit (v1.23.0 P1-B), from reports
//! of a scripted target.
#![cfg(unix)]

use sinter::audit::run_audit;
use sinter::engine::{Engine, Mode, RunOptions, TargetSpec};
use sinter::error::SinterError;
use sinter::executor::FakeTarget;
use sinter::fakesys::FakeFs;
use sinter::model::load_model;
use sinter::summary::{names, render, Command, End, Entry, State};

fn base(fs: Option<FakeFs>) -> FakeTarget {
    let mut t = FakeTarget::ubuntu2404().with_fake_fs().as_root();
    match fs {
        Some(fs) => t.fs = Some(fs),
        None => {
            let fs = t.fs.as_mut().unwrap();
            for (p, m) in [
                ("/etc", 0o755),
                ("/etc/app", 0o755),
                ("/var", 0o755),
                ("/var/backups", 0o755),
                ("/tmp", 0o1777),
                ("/root", 0o700),
            ] {
                fs.mkdir_node(p, m, 0, 0);
            }
            fs.put_file("/etc/app/same", b"x", 0o644, 0, 0);
        }
    }
    t
}

fn go(
    command: Command,
    host: &str,
    recipe: &str,
    fs: Option<FakeFs>,
    fault: Option<&str>,
) -> (Entry, Option<FakeFs>) {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("r.yaml");
    std::fs::write(&p, recipe).unwrap();
    let model = load_model(&p).unwrap();
    let names = names(&model.resources);
    let engine = Engine::new(
        model,
        RunOptions {
            mode: match command {
                Command::Plan => Mode::Plan,
                Command::Apply => Mode::Apply,
                Command::Audit => Mode::Plan,
            },
            sudo: false,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: fault.map(str::to_string),
            fake_target: Some(base(fs)),
        },
    )
    .unwrap();
    if command == Command::Audit {
        return (
            Entry::of_audit(host, &names, &run_audit(engine).unwrap()),
            None,
        );
    }
    let r = engine.run().unwrap();
    (Entry::of_run(host, command, &names, &r), r.fake_fs)
}

const RECIPE: &str = r#"version: 1
resources:
  - { id: same, type: file, with: { path: /etc/app/same, content: x } }
  - { id: conf, type: file, with: { path: /etc/app/conf, content: y } }
  - { id: off, type: file, when: "false", with: { path: /etc/app/off, content: y } }
"#;

fn has(text: &str, want: &[&str]) {
    for w in want {
        assert!(text.contains(w), "no {w:?} in:\n{text}");
    }
}

#[test]
fn plan_apply_and_audit_say_what_they_are() {
    let (e, _) = go(Command::Plan, "web01", RECIPE, None, None);
    let t = render(Command::Plan, &[e], false);
    has(
        &t,
        &[
            "== Sinter PLAN SUMMARY ==",
            "RESOURCES THAT WILL CHANGE (1)\nweb01\n  file: /etc/app/conf\n",
            "RESULT: PLANNED (nothing was changed)\n",
            "Hosts: 1 / OK: 1 / Will change: 1 / Possible: 0 / Failed: 0 / Skipped: 1\n",
        ],
    );
    assert!(!t.contains("CHANGED RESOURCES"), "{t}");

    let (e, _) = go(Command::Audit, "web01", RECIPE, None, None);
    assert_eq!(e.end, End::Drift);
    let t = render(Command::Audit, &[e], false);
    has(
        &t,
        &[
            "DRIFTED RESOURCES (1)\nweb01\n  file: /etc/app/conf\n",
            "RESULT: DRIFT\n",
            "Hosts: 1 / OK: 1 / Drift: 1 / Failed: 0 / Skipped: 1\n",
        ],
    );
    assert!(!t.contains("CHANGED"), "{t}");

    let (e, fs) = go(Command::Apply, "web01", RECIPE, None, None);
    let t = render(Command::Apply, &[e], false);
    has(
        &t,
        &[
            "CHANGED RESOURCES (1)\nweb01\n  file: /etc/app/conf\n",
            "RESULT: SUCCESS\n",
            "Hosts: 1 / OK: 1 / Changed: 1 / Failed: 0 / Skipped: 1\n",
        ],
    );
    assert!(!t.contains("WILL CHANGE"), "{t}");

    // Nothing to do: no list at all.
    let (e, fs) = go(Command::Apply, "web01", RECIPE, fs, None);
    let t = render(Command::Apply, &[e], false);
    has(&t, &["OK: 2 / Changed: 0 / Failed: 0", "RESULT: SUCCESS"]);
    assert!(!t.contains("RESOURCES"), "{t}");
    let (e, _) = go(Command::Audit, "web01", RECIPE, fs, None);
    has(
        &render(Command::Audit, &[e], false),
        &["RESULT: NO DRIFT\n", "OK: 2 / Drift: 0"],
    );
}

#[test]
fn a_partial_failure_shows_what_was_done_and_what_was_not() {
    let recipe = r#"version: 1
resources:
  - { id: a, type: file, with: { path: /etc/app/a, content: y } }
  - { id: gone, type: file, depends_on: [a], with: { path: /etc/app/none/b, content: y } }
  - { id: c, type: file, depends_on: [gone], with: { path: /etc/app/c, content: y } }
"#;
    let (bad, _) = go(Command::Apply, "web01", recipe, None, None);
    assert_eq!(bad.end, End::Failed);
    let (good, _) = go(Command::Apply, "db01", RECIPE, None, None);
    let t = render(Command::Apply, &[good, bad, Entry::not_run("web02")], false);
    has(
        &t,
        &[
            "CHANGED RESOURCES (2)\ndb01\n  file: /etc/app/conf\nweb01\n  file: /etc/app/a\n",
            "FAILED RESOURCES (1)\nweb01\n  file: /etc/app/none/b\n",
            "RESULT: FAILED (1 of 3 hosts completed)\n",
            "Hosts: 3 / OK: 1 / Changed: 2 / Failed: 1 / Skipped: 1 / Not run: 1\n",
        ],
    );
    let row = |h: &str| {
        t.lines()
            .find(|l| l.starts_with(h) && l.contains("  "))
            .unwrap()
            .to_string()
    };
    assert!(row("web01").ends_with("  FAILED"));
    // Nothing is known of a host that was not reached: no zeros.
    assert!(row("web02").ends_with("  NOT RUN"));
    let cells = row("web02");
    let cells = cells
        .trim_start_matches("web02")
        .trim_end_matches("NOT RUN");
    assert!(cells.split_whitespace().all(|c| c == "-"), "{cells}");
}

#[test]
fn a_host_with_an_error_or_an_unknown_outcome_is_never_a_success() {
    let e = Entry::of_error("web01", &SinterError::apply("no\nroute\u{1b}[31m"));
    let t = render(Command::Apply, &[e], false);
    has(&t, &["ERRORS (1)", "RESULT: FAILED\n", " / Errors: 1\n"]);
    assert!(!t.contains('\u{1b}') && !t.contains("no\nroute"), "{t}");

    let one = "version: 1\nresources:\n  - { id: f, type: file, with: { path: /etc/app/f, content: y } }\n";
    let (e, _) = go(
        Command::Apply,
        "web01",
        one,
        None,
        Some("indeterminate_publish"),
    );
    assert_eq!(e.end, End::Indeterminate);
    let t = render(Command::Apply, &[e], false);
    has(&t, &["UNVERIFIED RESOURCES (1)", "RESULT: INDETERMINATE\n"]);
    assert!(!t.contains("CHANGED RESOURCES"), "{t}");
}

#[test]
fn a_possible_change_is_not_counted_as_a_change() {
    let recipe =
        "version: 1\nresources:\n  - { id: c, type: command, with: { program: /usr/bin/true } }\n";
    let (e, _) = go(Command::Plan, "h", recipe, None, None);
    assert_eq!(e.items[0].0, State::Possible);
    let t = render(Command::Plan, &[e], false);
    has(
        &t,
        &[
            "POSSIBLE CHANGES (1)\nh\n  command: c\n",
            "Will change: 0 / Possible: 1",
        ],
    );
    let (e, _) = go(Command::Audit, "h", recipe, None, None);
    let t = render(Command::Audit, &[e], false);
    has(&t, &["UNVERIFIED RESOURCES (1)", "Unverified: 1"]);
}

#[test]
fn colour_only_repeats_the_words_and_secrets_stay_hidden() {
    let recipe = r#"version: 1
vars:
  p: { value: SECRET_CANARY, sensitive: true }
resources:
  - { id: s, type: file, sensitive: true, with: { path: /etc/app/HIDDEN_CANARY, content: y } }
  - { id: d, type: file, with: { path: /etc/app/d, content: "{{ vars.p }}" } }
"#;
    for command in [Command::Plan, Command::Apply, Command::Audit] {
        let (e, _) = go(command, "h", recipe, None, None);
        let plain = render(command, std::slice::from_ref(&e), false);
        assert!(
            !plain.contains("CANARY") && !plain.contains('\u{1b}'),
            "{plain}"
        );
        has(&plain, &["  file: s\n"]);
        let coloured = render(command, &[e], true);
        assert!(coloured.contains("\u{1b}[33m"), "{coloured:?}");
        // Without the colour codes it is the same text.
        let mut bare = String::new();
        let mut rest = coloured.as_str();
        while let Some(i) = rest.find('\u{1b}') {
            bare.push_str(&rest[..i]);
            rest = &rest[i + rest[i..].find('m').unwrap() + 1..];
        }
        bare.push_str(rest);
        assert_eq!(bare, plain);
    }
}

#[test]
fn several_recipes_on_one_host_are_one_row() {
    let (a, fs) = go(Command::Apply, "h", RECIPE, None, None);
    let (b, _) = go(Command::Apply, "h", RECIPE, fs, None);
    let t = render(Command::Apply, &[a, b], false);
    has(&t, &["Hosts: 1 / OK: 3 / Changed: 1"]);
    assert_eq!(
        t.lines()
            .filter(|l| l.ends_with("SUCCESS") && l.starts_with('h'))
            .count(),
        1
    );
}

/// A saved backup is not a changed resource: the two are counted apart, and a
/// run that only saved a backup says that nothing changed.
#[test]
fn a_backup_never_counts_as_a_changed_resource() {
    let recipe = r#"version: 1
backup:
  paths: [/etc/app/same]
resources:
  - { id: same, type: file, with: { path: /etc/app/same, content: x } }
"#;
    let (e, _) = go(Command::Plan, "web01", recipe, None, None);
    let t = render(Command::Plan, &[e], false);
    has(
        &t,
        &["Backup result: Planned: 1 / New: 0", "Will change: 0"],
    );
    assert!(!t.contains("RESOURCES THAT WILL CHANGE"), "{t}");

    let (e, fs) = go(Command::Apply, "web01", recipe, None, None);
    let t = render(Command::Apply, &[e], false);
    has(
        &t,
        &[
            "  BACKED UP /etc/app/same\n",
            "Backup result: New: 1 / Updated: 0 / Unchanged: 0",
            "Hosts: 1 / OK: 1 / Changed: 0 / Failed: 0",
        ],
    );
    assert!(!t.contains("CHANGED RESOURCES"), "{t}");

    // Both at once: one of each, neither added to the other.
    let both = recipe.replace("content: x", "content: z");
    let (e, _) = go(Command::Apply, "web01", &both, fs, None);
    has(
        &render(Command::Apply, &[e], false),
        &[
            "Backup result: New: 0 / Updated: 0 / Unchanged: 1",
            "CHANGED RESOURCES (1)\nweb01\n  file: /etc/app/same\n",
            "OK: 0 / Changed: 1 / Failed: 0",
        ],
    );
}
