//! v1.18.0 R1 (design vars-facts-when-register-template.md §13): `register`
//! on every Core resource type, the closed fields (`status`, `changed`,
//! `skipped`, `reason`, per type `observed.*` / `result.*`, the command
//! fields unchanged), what plan, apply and audit know of them,
//! `register_limit_bytes` (OD-R1, default 64 KiB) and the refusal of
//! `registers.*` on every approval path (Owner instruction 2026-12-06 #4
//! §3.5). Production loader and engine on the scripted target.
//!
//! The approval paths are pinned where they live: `src/main.rs` (local
//! `plan --approval-request` / `apply --approval`), `src/risk/tests.rs`
//! (`sinter approve`) and `src/operate/tests.rs` (request tool, approver,
//! co-sign, runner); the shared rule and the engine guards here.
#![cfg(unix)]

mod common;

use common::*;
use sinter::engine::{AggregateStatus, Engine, Mode, RunOptions, RunReport, TargetSpec};
use sinter::executor::{Completion, FakeTarget, Output};
use sinter::model::load_model;
use sinter::result::{Change, ConditionResult, Disposition, Execution};
use std::path::PathBuf;

const PROG: &str = "/opt/app/gen";

fn host() -> FakeTarget {
    FakeTarget::rocky9()
        .with_fake_fs()
        .as_root()
        .with_fs_dir("/etc")
        .with_fs_dir("/etc/app")
        .with_executable(PROG)
}

fn with_output(mut t: FakeTarget, stdout: Vec<u8>, code: i32) -> FakeTarget {
    t.program_outputs.insert(
        PROG.to_string(),
        Output {
            completion: Completion::Exited(code),
            stdout,
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        },
    );
    t
}

fn recipe(label: &str, body: &str) -> PathBuf {
    let dir = trusted_root(label);
    write_recipe(&dir, "r.yaml", body)
}

fn load_err(body: &str) -> String {
    let p = recipe("r1-load", body);
    match load_model(&p) {
        Ok(_) => panic!("loaded: {}", body),
        Err(e) => {
            assert_eq!(e.kind.exit_code(), 2, "{}", e.message);
            e.message
        }
    }
}

fn run(body: &str, mode: Mode, t: FakeTarget) -> RunReport {
    run_recipe_fake(&recipe("r1-run", body), mode, false, t)
}

fn cond(r: &RunReport, id: &str) -> ConditionResult {
    r.conditions
        .get(id)
        .unwrap_or_else(|| panic!("no condition record of {id}"))
        .result
}

fn opts(mode: Mode, t: FakeTarget) -> RunOptions {
    RunOptions {
        mode,
        sudo: false,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(t),
    }
}

/// A file producer and consumers reading its register in `when`.
const FILE_WHEN: &str = "version: 1
resources:
  - id: p
    type: file
    with: { path: /etc/app/p.conf, content: \"x\\n\", register: pr }
  - id: before_absent
    type: file
    depends_on: [p]
    when: registers.pr.observed.kind == \"absent\"
    with: { path: /etc/app/b.conf, content: y }
  - id: after_file
    type: file
    depends_on: [p]
    when: registers.pr.result.kind == \"file\" && registers.pr.result.sha256 is not null
    with: { path: /etc/app/c.conf, content: y }
  - id: changed
    type: file
    depends_on: [p]
    when: registers.pr.changed && registers.pr.status == \"succeeded\" && !registers.pr.skipped && registers.pr.reason is null
    with: { path: /etc/app/d.conf, content: y }
  - id: digest_moved
    type: file
    depends_on: [p]
    when: (registers.pr.observed.sha256 ?? \"none\") != registers.pr.result.sha256
    with: { path: /etc/app/e.conf, content: y }
";

#[test]
fn a_file_register_drives_when_in_apply() {
    let r = run(FILE_WHEN, Mode::Apply, host());
    assert_eq!(r.status, AggregateStatus::Success, "{:?}", r.status);
    for id in ["before_absent", "after_file", "changed", "digest_moved"] {
        assert_eq!(cond(&r, id), ConditionResult::True, "{id}");
        assert_eq!(find(&r, id).execution, Execution::Succeeded, "{id}");
    }
    // Run again: nothing changes, the file is there before and after.
    let p = recipe("r1-again", FILE_WHEN);
    let t = host().with_fs_file("/etc/app/p.conf", "x\n");
    let r = run_recipe_fake(&p, Mode::Apply, false, t);
    assert_eq!(cond(&r, "before_absent"), ConditionResult::False);
    assert_eq!(cond(&r, "after_file"), ConditionResult::True);
    assert_eq!(cond(&r, "changed"), ConditionResult::False);
    assert_eq!(cond(&r, "digest_moved"), ConditionResult::False);
}

#[test]
fn plan_knows_observed_and_the_prediction_never_the_result() {
    let r = run(FILE_WHEN, Mode::Plan, host());
    // observed.* is known in plan.
    assert_eq!(cond(&r, "before_absent"), ConditionResult::True);
    // result.* and the status of a resource that runs are Unknown.
    assert_eq!(cond(&r, "after_file"), ConditionResult::Unknown);
    assert!(find(&r, "after_file").unknown);
    let rec = &r.conditions["after_file"];
    assert_eq!(rec.reason.as_deref(), Some("apply_time_value"), "{rec:?}");
    // `changed` is the plan's prediction (true), status is Unknown.
    assert_eq!(cond(&r, "changed"), ConditionResult::Unknown);
    assert_eq!(cond(&r, "digest_moved"), ConditionResult::Unknown);
    // A plan never runs a command and no mutation is made.
    assert!(r.commands.iter().all(|c| c.program != PROG));
    assert!(!r
        .commands
        .iter()
        .any(|c| c.program.ends_with("/mv") || c.program.ends_with("/install")));
}

#[test]
fn an_earlier_planned_change_makes_the_plan_observation_unknown() {
    // `a` replaces the producer's directory content? No: `a` creates the
    // parent directory of the producer's path, so the plan cannot know what
    // the producer will see.
    let body = "version: 1
resources:
  - id: a
    type: directory
    with: { path: /etc/app/sub }
  - id: p
    type: file
    depends_on: [a]
    with: { path: /etc/app/sub/p.conf, content: x, register: pr }
  - id: c
    type: file
    depends_on: [p]
    when: registers.pr.observed.kind == \"absent\"
    with: { path: /etc/app/c.conf, content: y }
";
    let r = run(body, Mode::Plan, host());
    assert_eq!(cond(&r, "c"), ConditionResult::Unknown);
    // An unrelated earlier change leaves it known.
    let body2 = body.replace("/etc/app/sub }", "/etc/other }");
    let r = run(&body2, Mode::Plan, host().with_fs_dir("/etc/app/sub"));
    assert_eq!(cond(&r, "c"), ConditionResult::True);
    // Any change of a type without a path (here a package) is conservative.
    let body3 = "version: 1
resources:
  - id: a
    type: package
    with: { name: tmux, state: present }
  - id: p
    type: file
    depends_on: [a]
    with: { path: /etc/app/p.conf, content: x, register: pr }
  - id: c
    type: file
    depends_on: [p]
    when: registers.pr.observed.kind == \"absent\"
    with: { path: /etc/app/c.conf, content: y }
";
    let r = run(body3, Mode::Plan, host());
    assert_eq!(cond(&r, "c"), ConditionResult::Unknown);
    // Apply observes right before the producer: known.
    let r = run(body3, Mode::Apply, host());
    assert_eq!(cond(&r, "c"), ConditionResult::True);
}

#[test]
fn directory_link_package_and_service_registers() {
    let body = "version: 1
resources:
  - id: d
    type: directory
    with: { path: /etc/app/d, register: rd }
  - id: l
    type: link
    with: { path: /etc/app/l, target: /etc/app/d, register: rl }
  - id: k
    type: package
    with: { name: tmux, state: present, register: rk }
  - id: s
    type: service
    with: { name: crond, state: running, register: rs }
  - id: c
    type: file
    depends_on: [d, l, k, s]
    when: >-
      registers.rd.observed.kind == \"absent\" && registers.rd.result.kind == \"directory\"
      && registers.rl.observed.target is null && registers.rl.result.target == \"/etc/app/d\"
      && registers.rk.observed.installed == false && registers.rk.result.installed
      && registers.rs.observed.active_state == \"inactive\" && registers.rs.result.active_state == \"active\"
    with: { path: /etc/app/c.conf, content: y }
";
    let t = || host().with_service("crond", ("loaded", "inactive", "enabled"));
    let r = run(body, Mode::Apply, t());
    assert_eq!(
        cond(&r, "c"),
        ConditionResult::True,
        "{:?}",
        r.conditions["c"]
    );
    // Plan: every observed.* is known before the first change; the
    // results are Unknown.
    let r = run(body, Mode::Plan, t());
    assert_eq!(cond(&r, "c"), ConditionResult::Unknown);
}

#[test]
fn a_type_without_observed_fields_has_the_common_fields() {
    let body = "version: 1
resources:
  - id: h
    type: group
    with: { name: app, register: rh }
  - id: c
    type: file
    depends_on: [h]
    when: registers.rh.status == \"succeeded\" && registers.rh.changed
    with: { path: /etc/app/c.conf, content: y }
";
    let r = run(body, Mode::Apply, host());
    assert_eq!(
        cond(&r, "c"),
        ConditionResult::True,
        "{:?}",
        r.conditions["c"]
    );
    let e = load_err(&body.replace(
        "registers.rh.changed",
        "registers.rh.observed.kind == \"x\"",
    ));
    assert!(
        e.contains("unknown_field: registers.rh.observed.kind"),
        "{e}"
    );
    assert!(
        e.contains("a group register has the fields status, changed, skipped, reason"),
        "{e}"
    );
}

// ---------------------------------------------------------------------------
// command: the existing fields unchanged, plus the common ones;
// register_limit_bytes (OD-R1).
// ---------------------------------------------------------------------------

fn cmd_body(limit: Option<usize>, when: &str) -> String {
    format!(
        "version: 1
resources:
  - id: g
    type: command
    with:
      program: {PROG}
      register: out
{}  - id: c
    type: file
    depends_on: [g]
    when: {when}
    with: {{ path: /etc/app/c.conf, content: y }}
",
        limit
            .map(|n| format!("      register_limit_bytes: {n}\n"))
            .unwrap_or_default()
    )
}

#[test]
fn command_registers_keep_their_fields_and_gain_the_common_ones() {
    let t = with_output(host(), b"hello\n".to_vec(), 0);
    let body = cmd_body(
        None,
        "registers.out.stdout == \"hello\\n\" && registers.out.exit_code == 0 && registers.out.executed && registers.out.execution == \"succeeded\" && registers.out.changed && registers.out.status == \"succeeded\" && registers.out.skipped == false",
    );
    let r = run(&body, Mode::Apply, t);
    assert_eq!(
        cond(&r, "c"),
        ConditionResult::True,
        "{:?}",
        r.conditions["c"]
    );
    // Plan: everything of a command that runs is Unknown (as before).
    let r = run(&body, Mode::Plan, host());
    assert_eq!(cond(&r, "c"), ConditionResult::Unknown);
    let rec = &r.conditions["c"];
    assert_eq!(rec.reason.as_deref(), Some("register_not_run"), "{rec:?}");
    assert!(
        r.commands.iter().all(|c| c.program != PROG),
        "plan ran the command"
    );
}

#[test]
fn register_limit_bytes_boundaries() {
    let use_it = "registers.out.stdout != \"\"";
    let complete = "registers.out.stdout_complete";
    // Exactly the default (64 KiB) is kept; one byte more is not.
    for (n, kept) in [(64 * 1024, true), (64 * 1024 + 1, false)] {
        let t = || with_output(host(), vec![b'a'; n], 0);
        let r = run(&cmd_body(None, complete), Mode::Apply, t());
        assert_eq!(
            cond(&r, "c"),
            if kept {
                ConditionResult::True
            } else {
                ConditionResult::False
            },
            "{n}"
        );
        let r = run(&cmd_body(None, use_it), Mode::Apply, t());
        if kept {
            assert_eq!(cond(&r, "c"), ConditionResult::True, "{n}");
        } else {
            // Using incomplete output is an error, never a truncated value.
            assert_eq!(cond(&r, "c"), ConditionResult::Error, "{n}");
            assert_eq!(find(&r, "c").execution, Execution::Failed);
            assert!(find(&r, "c")
                .reason
                .as_deref()
                .unwrap()
                .contains("register_limit_bytes"));
        }
    }
    // An explicit limit up to the capture limit (1 MiB).
    let t = with_output(host(), vec![b'a'; 512 * 1024], 0);
    let r = run(&cmd_body(Some(1024 * 1024), use_it), Mode::Apply, t);
    assert_eq!(cond(&r, "c"), ConditionResult::True);
    let t = with_output(host(), vec![b'a'; 2048], 0);
    let r = run(&cmd_body(Some(1024), complete), Mode::Apply, t);
    assert_eq!(cond(&r, "c"), ConditionResult::False);
    // Output over the capture limit stays incomplete whatever the limit.
    let mut t = with_output(host(), vec![b'a'; 100], 0);
    t.program_outputs.get_mut(PROG).unwrap().stdout_truncated = true;
    let r = run(&cmd_body(Some(1024 * 1024), complete), Mode::Apply, t);
    assert_eq!(cond(&r, "c"), ConditionResult::False);
    // The bounds and the field itself.
    for bad in ["1023", "1048577", "0", "\"65536\"", "-1"] {
        let e = load_err(&cmd_body(None, "\"true\"").replace(
            "      register: out\n",
            &format!("      register: out\n      register_limit_bytes: {bad}\n"),
        ));
        assert!(
            e.contains("register_limit_bytes must be an integer in 1024..1048576"),
            "{bad}: {e}"
        );
    }
    let e = load_err(&cmd_body(Some(4096), "\"true\"").replace("      register: out\n", ""));
    assert!(e.contains("register_limit_bytes needs register"), "{e}");
}

#[test]
fn invalid_utf8_and_failed_commands() {
    let t = with_output(host(), vec![0xff, 0xfe, b'\n'], 0);
    let r = run(
        &cmd_body(None, "registers.out.stdout_complete"),
        Mode::Apply,
        t,
    );
    assert_eq!(cond(&r, "c"), ConditionResult::False);
    let t = with_output(host(), vec![0xff, 0xfe, b'\n'], 0);
    let r = run(
        &cmd_body(None, "registers.out.stdout == \"x\""),
        Mode::Apply,
        t,
    );
    assert_eq!(cond(&r, "c"), ConditionResult::Error);
    // A failing command stops the run; its consumer is blocked and never
    // reads the register.
    let t = with_output(host(), b"x\n".to_vec(), 3);
    let r = run(
        &cmd_body(None, "registers.out.exit_code == 3"),
        Mode::Apply,
        t,
    );
    assert_eq!(find(&r, "g").execution, Execution::Failed);
    assert_ne!(find(&r, "c").disposition, Disposition::Normal);
    assert!(!r.conditions.contains_key("c"));
}

#[test]
fn a_timed_out_command_is_indeterminate_and_its_consumer_does_not_run() {
    let mut t = host();
    t.program_outputs.insert(
        PROG.to_string(),
        Output {
            completion: Completion::Indeterminate {
                started: true,
                reason: "command timed out after 1 seconds".into(),
            },
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        },
    );
    let r = run(
        &cmd_body(None, "registers.out.exit_code == 0"),
        Mode::Apply,
        t,
    );
    assert_eq!(find(&r, "g").execution, Execution::Indeterminate);
    assert_ne!(find(&r, "c").execution, Execution::Succeeded);
    assert!(!r.conditions.contains_key("c"));
}

// ---------------------------------------------------------------------------
// skip, allow_skipped (W1), handlers, loops, names, references.
// ---------------------------------------------------------------------------

#[test]
fn a_skipped_producer_reads_as_skipped_with_null_observations() {
    let body = "version: 1
resources:
  - id: p
    type: file
    when: \"false\"
    with: { path: /etc/app/p.conf, content: x, register: pr }
  - id: g
    type: command
    when: \"false\"
    with: { program: /opt/app/gen, register: out }
  - id: c
    type: file
    depends_on: [{ id: p, allow_skipped: true }, { id: g, allow_skipped: true }]
    when: >-
      registers.pr.skipped && registers.pr.status == \"skipped\" && registers.pr.reason == \"when_false\"
      && registers.pr.observed.kind is null && registers.pr.result.sha256 is null
      && registers.pr.changed == false
      && registers.out.executed == false && registers.out.exit_code is null
      && registers.out.execution == \"not_run\" && registers.out.skipped
    with: { path: /etc/app/c.conf, content: y }
";
    for mode in [Mode::Plan, Mode::Apply] {
        let r = run(body, mode, host());
        assert_eq!(
            cond(&r, "c"),
            ConditionResult::True,
            "{mode:?}: {:?}",
            r.conditions["c"]
        );
    }
    // Compatibility (audit R1 L-1): with a plain depends_on the reader of a
    // skipped producer is blocked, never an `undefined register` failure.
    let plain = "version: 1
resources:
  - id: g
    type: command
    when: \"false\"
    with: { program: /opt/app/gen, register: out }
  - id: c
    type: file
    depends_on: [g]
    when: registers.out.executed == false
    with: { path: /etc/app/c.conf, content: y }
";
    for mode in [Mode::Plan, Mode::Apply] {
        let r = run(plain, mode, host());
        assert_eq!(
            find(&r, "c").disposition,
            Disposition::BlockedByDependency,
            "{mode:?}"
        );
        // The when is evaluated before the dependency check (W1) and reads a
        // known value: no error.
        assert_eq!(cond(&r, "c"), ConditionResult::True, "{mode:?}");
        if mode == Mode::Apply {
            assert_eq!(r.status, AggregateStatus::Success);
        }
    }
}

#[test]
fn handlers_loops_names_and_references() {
    // A producer that notifies a handler: the register and the handler are
    // independent.
    let body = "version: 1
handlers:
  - { id: h, service: crond, action: restart }
resources:
  - id: p
    type: file
    notify: [h]
    with: { path: /etc/app/p.conf, content: x, register: pr }
  - id: c
    type: file
    depends_on: [p]
    when: registers.pr.changed
    with: { path: /etc/app/c.conf, content: y }
";
    let t = host().with_service("crond", ("loaded", "active", "enabled"));
    let r = run(body, Mode::Apply, t);
    assert_eq!(cond(&r, "c"), ConditionResult::True);
    assert_eq!(r.handlers_run.len(), 1);
    // A handler has no register.
    let e = load_err(&body.replace(
        "  - { id: h, service: crond, action: restart }",
        "  - { id: h, service: crond, action: restart, register: x }",
    ));
    assert!(e.contains("unknown field register"), "{e}");
    // Inside a loop: refused for every type.
    let e = load_err(
        "version: 1
resources:
  - id: p
    type: file
    loop: [a, b]
    with: { path: \"/etc/app/{{ item }}\", content: x, register: pr }
",
    );
    assert!(e.contains("register is forbidden inside a loop"), "{e}");
    // Duplicate names across types.
    let e = load_err(
        "version: 1
resources:
  - id: p
    type: file
    with: { path: /etc/app/p, content: x, register: same }
  - id: g
    type: command
    with: { program: /opt/app/gen, register: same }
",
    );
    assert!(e.contains("duplicate register name same"), "{e}");
    // Not a direct dependency (also not transitively), unknown name, a
    // non-string name, a plugin-less unknown field.
    let base = "version: 1
resources:
  - id: p
    type: file
    with: { path: /etc/app/p, content: x, register: pr }
  - id: m
    type: file
    depends_on: [p]
    with: { path: /etc/app/m, content: x }
  - id: c
    type: file
    depends_on: [m]
    when: registers.pr.changed
    with: { path: /etc/app/c.conf, content: y }
";
    let e = load_err(base);
    assert!(
        e.contains("register pr must be listed directly in depends_on"),
        "{e}"
    );
    let e = load_err(&base.replace("registers.pr.changed", "registers.nope.changed"));
    assert!(e.contains("references unknown register nope"), "{e}");
    let e = load_err(&base.replace("register: pr }", "register: 5 }"));
    assert!(e.contains("register must be a non-empty identifier"), "{e}");
    let ok = base.replace("depends_on: [m]", "depends_on: [m, p]");
    for (field, want) in [
        (
            "registers.pr.observed",
            "use registers.<name>.observed.<field>",
        ),
        (
            "registers.pr.result.mode == 1",
            "unknown_field: registers.pr.result.mode",
        ),
        (
            "registers.pr.stdout == \"\"",
            "unknown_field: registers.pr.stdout",
        ),
        (
            "registers.pr.observed.content == \"\"",
            "unknown_field: registers.pr.observed.content",
        ),
    ] {
        let e = load_err(&ok.replace("registers.pr.changed", field));
        assert!(e.contains(want), "{field}: {e}");
    }
    // Written before its producer in the document, with depends_on: fine
    // (the run order follows depends_on).
    let fwd = "version: 1
resources:
  - id: c
    type: file
    depends_on: [p]
    when: registers.pr.observed.kind == \"absent\"
    with: { path: /etc/app/c.conf, content: y }
  - id: p
    type: file
    with: { path: /etc/app/p, content: x, register: pr }
";
    let r = run(fwd, Mode::Apply, host());
    assert_eq!(cond(&r, "c"), ConditionResult::True);
    // The subscript form is the same field.
    let sub = ok.replace(
        "registers.pr.changed",
        "registers.pr.observed[\"kind\"] == \"absent\" && registers.pr[\"skipped\"] == false",
    );
    let r = run(&sub, Mode::Apply, host());
    assert_eq!(cond(&r, "c"), ConditionResult::True);
}

#[test]
fn a_type_mismatch_is_an_error_where_it_is_evaluated() {
    let body = "version: 1
resources:
  - id: p
    type: file
    with: { path: /etc/app/p, content: x, register: pr }
  - id: c
    type: file
    depends_on: [p]
    when: registers.pr.observed.kind == 1
    with: { path: /etc/app/c.conf, content: y }
  - id: other
    type: file
    with: { path: /etc/app/o.conf, content: y }
";
    // Plan: the observation is known, so the error shows in plan (OD-W2:
    // recorded, the plan goes on, exit 4).
    let r = run(body, Mode::Plan, host());
    assert_eq!(cond(&r, "c"), ConditionResult::Error);
    assert_eq!(find(&r, "c").execution, Execution::Failed);
    assert_eq!(find(&r, "other").execution, Execution::Succeeded);
    assert_eq!(r.status, AggregateStatus::PlanError, "{:?}", r.status);
}

fn sha(text: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

#[test]
fn templates_read_registers_in_syntax_1_and_2() {
    for (label, tmpl, s2, rendered) in [
        (
            "r1t-s1",
            "kind={{ registers.pr.observed.kind }}\n",
            false,
            "kind=absent\n",
        ),
        (
            "r1t-s2",
            "{% if registers.pr.result.kind == \"file\" %}present{% endif %}\n",
            true,
            "present\n",
        ),
    ] {
        let dir = trusted_root(label);
        std::fs::write(dir.join("t.tmpl"), tmpl).unwrap();
        // The rendered content is checked through the template's own
        // register (`result.sha256`).
        let p = write_recipe(
            &dir,
            "r.yaml",
            &format!(
                "version: 1
resources:
  - id: p
    type: file
    with: {{ path: /etc/app/p, content: x, register: pr }}
  - id: t
    type: template
    depends_on: [p]
    with:
      path: /etc/app/out.conf
      source: t.tmpl
      register: tr
{}  - id: check
    type: file
    depends_on: [t]
    when: registers.tr.result.sha256 == \"{}\"
    with: {{ path: /etc/app/check, content: x }}
",
                if s2 { "      syntax: 2\n" } else { "" },
                sha(rendered)
            ),
        );
        let m = load_model(&p).unwrap();
        let t = m.resources.iter().find(|r| r.id == "t").unwrap();
        assert!(t.register_refs.contains("pr"), "{label}");
        assert!(sinter::facts::binding_refusals(&m)
            .iter()
            .any(|w| w.contains("t: it reads registers.{pr}.*")));
        let r = run_recipe_fake(&p, Mode::Apply, false, host());
        assert_eq!(find(&r, "t").execution, Execution::Succeeded, "{label}");
        assert_eq!(cond(&r, "check"), ConditionResult::True, "{label}");
        // Plan: syntax 1 reads observed (known); syntax 2 reads result.*
        // (Unknown, so the template is unknown).
        let r = run_recipe_fake(&p, Mode::Plan, false, host());
        assert_eq!(find(&r, "t").unknown, s2, "{label}");
        // A field the producer does not have is a load error in a body too.
        std::fs::write(dir.join("t.tmpl"), "{{ registers.pr.observed.nope }}\n").unwrap();
        let Err(e) = load_model(&p) else {
            panic!("{label}: loaded")
        };
        assert!(
            e.message.contains("unknown_field"),
            "{label}: {}",
            e.message
        );
    }
}

#[test]
fn sensitive_producers_keep_their_values_out_of_every_document() {
    let body = "version: 1
resources:
  - id: p
    type: file
    sensitive: true
    with: { path: /etc/app/p.conf, content: \"topsecret\\n\", register: pr }
  - id: c
    type: file
    depends_on: [p]
    when: registers.pr.observed.kind == \"absent\"
    with: { path: /etc/app/c.conf, content: \"{{ registers.pr.result.sha256 }}\\n\" }
";
    let r = run(body, Mode::Apply, host());
    assert_eq!(find(&r, "c").execution, Execution::Succeeded);
    assert!(find(&r, "c").sensitive, "the consumer is sensitive");
    let digest = {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(b"topsecret\n"))
    };
    let j = sinter::output::run_report_json(&r, "apply").to_string();
    assert!(!j.contains(&digest), "{j}");
    assert!(!j.contains("topsecret"), "{j}");
    assert_eq!(r.conditions["c"].to_json()["inputs"], "<redacted>");
    let mut text = Vec::new();
    sinter::output::render_apply(
        &r,
        &sinter::output::RenderOptions {
            verbose: true,
            format: sinter::output::OutputFormat::Text,
            color: false,
        },
        &mut text,
    )
    .unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(!text.contains(&digest), "{text}");
}

#[test]
fn unread_registers_cost_no_observation_and_plan_audit_run_nothing() {
    let reads = "version: 1
resources:
  - id: p
    type: file
    with: { path: /etc/app/p, content: x, register: pr }
  - id: g
    type: command
    with: { program: /opt/app/gen, register: out }
  - id: c
    type: file
    depends_on: [p, g]
    when: registers.pr.observed.kind == \"absent\" || registers.out.exit_code == 0
    with: { path: /etc/app/c.conf, content: y }
";
    let unread = "version: 1
resources:
  - id: p
    type: file
    with: { path: /etc/app/p, content: x, register: pr }
";
    let sha = |r: &RunReport| {
        r.commands
            .iter()
            .filter(|c| c.program.ends_with("sha256sum"))
            .count()
    };
    let r = run(unread, Mode::Plan, host());
    let base = sha(&r);
    let r2 = run(&unread.replace(", register: pr", ""), Mode::Plan, host());
    assert_eq!(base, sha(&r2), "an unread register is not observed");
    let r = run(reads, Mode::Plan, host());
    assert!(r.commands.iter().all(|c| c.program != PROG));
    // Audit: observed.* is known, the command register is Unknown; the
    // command is never run.
    let model = load_model(&recipe("r1-audit", reads)).unwrap();
    let a =
        sinter::audit::run_audit(Engine::new(model, opts(Mode::Plan, host())).unwrap()).unwrap();
    assert!(a.commands.iter().all(|c| c.program != PROG));
    let j = sinter::output::audit_report_json(&a);
    let c = j["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "c")
        .unwrap()
        .clone();
    // `observed.kind == "absent"` is true, so the `||` is decided without
    // the command register.
    assert_ne!(c["status"], "not_auditable", "{j}");
    let only_cmd = reads.replace(
        "registers.pr.observed.kind == \"absent\" || registers.out.exit_code == 0",
        "registers.pr.result.kind == \"file\"",
    );
    let model = load_model(&recipe("r1-audit2", &only_cmd)).unwrap();
    let a =
        sinter::audit::run_audit(Engine::new(model, opts(Mode::Plan, host())).unwrap()).unwrap();
    let j = sinter::output::audit_report_json(&a);
    let c = j["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "c")
        .unwrap()
        .clone();
    assert_eq!(c["status"], "not_auditable", "{j}");
}

// ---------------------------------------------------------------------------
// Approval paths (the shared rule and the engine guards) and the
// combinations with F3 probes, T1 templates and W1 resource results.
// ---------------------------------------------------------------------------

#[test]
fn the_engine_guards_refuse_registers_on_approval_paths() {
    for body in [
        FILE_WHEN.to_string(),
        cmd_body(None, "registers.out.exit_code == 0"),
        // In a with value.
        "version: 1
resources:
  - id: p
    type: file
    with: { path: /etc/app/p, content: x, register: pr }
  - id: c
    type: file
    depends_on: [p]
    with: { path: /etc/app/c.conf, content: \"{{ registers.pr.status }}\" }
"
        .to_string(),
    ] {
        let model = load_model(&recipe("r1-guard", &body)).unwrap();
        let why = sinter::facts::binding_refusals(&model);
        assert!(
            why.iter()
                .any(|w| w.starts_with("refused_until_approved_plan_binding: ")
                    && w.contains("registers.{")),
            "{why:?}"
        );
        let e = Engine::new(model.clone(), opts(Mode::Plan, host()))
            .unwrap()
            .with_approval_binding(sinter::approved_plan::Binding::Unkeyed)
            .run()
            .err()
            .expect("a bound plan with registers ran");
        assert!(
            e.message.contains("refused_until_approved_plan_binding"),
            "{}",
            e.message
        );
        let e = Engine::new_approval_replan(model.clone(), opts(Mode::Plan, host()))
            .err()
            .expect("an approval re-plan with registers connected");
        assert!(e.message.contains("nothing was contacted"), "{}", e.message);
        assert!(Engine::new(model, opts(Mode::Plan, host()))
            .unwrap()
            .run()
            .is_ok());
    }
    // A producer nobody reads is not refused (nothing is read).
    let model = load_model(&recipe(
        "r1-guard-unread",
        "version: 1
resources:
  - id: p
    type: file
    with: { path: /etc/app/p, content: x, register: pr }
",
    ))
    .unwrap();
    assert!(sinter::facts::binding_refusals(&model).is_empty());
    let p = &model.resources[0];
    assert!(sinter::facts::binding_markers(p).is_empty());
}

#[test]
fn registers_with_probes_templates_and_resource_results() {
    let dir = trusted_root("r1-combo");
    std::fs::write(
        dir.join("t.tmpl"),
        "{% if registers.pr.changed && resources.p.changed %}{{ registers.pr.observed.kind | upper }}{% endif %}\n",
    )
    .unwrap();
    let p = write_recipe(
        &dir,
        "r.yaml",
        "version: 1
probes:
  d: { type: directory, path: /etc/other }
resources:
  - id: p
    type: file
    with: { path: /etc/app/p, content: x, register: pr }
  - id: c
    type: file
    depends_on: [p]
    when: probes.d.kind == \"directory\" && registers.pr.observed.kind == \"absent\" && resources.p.changed
    with: { path: /etc/app/c.conf, content: y }
  - id: t
    type: template
    depends_on: [p]
    with: { path: /etc/app/t.conf, source: t.tmpl, syntax: 2, register: tr }
  - id: check
    type: file
    depends_on: [t]
    when: registers.tr.result.sha256 == \"SHA\"
    with: { path: /etc/app/check, content: x }
".replace("SHA", &sha("ABSENT\n")).as_str(),
    );
    let m = load_model(&p).unwrap();
    let why = sinter::facts::binding_refusals(&m);
    for want in [
        "refused_until_approved_plan_binding: probes",
        "c: it reads resources.{p}.*",
        "c: it reads registers.{pr}.*",
        "t: it reads resources.{p}.*",
        "t: it reads registers.{pr}.*",
    ] {
        assert!(why.iter().any(|w| w.contains(want)), "{want}: {why:?}");
    }
    let c = m.resources.iter().find(|r| r.id == "c").unwrap();
    let marks = sinter::facts::binding_markers(c);
    assert!(
        marks.contains(&"unbound:registers.pr".to_string()),
        "{marks:?}"
    );
    assert!(
        marks.contains(&"unbound:resources.p".to_string()),
        "{marks:?}"
    );
    let r = run_recipe_fake(&p, Mode::Apply, false, host().with_fs_dir("/etc/other"));
    assert_eq!(cond(&r, "c"), ConditionResult::True);
    assert_eq!(find(&r, "t").change, Change::Changed);
    assert_eq!(cond(&r, "check"), ConditionResult::True);
}

// A register on a plugin type: `plugin::firewalld_020_tests::
// r1_a_register_on_a_plugin_type_is_refused` (it needs a real plugin root).

#[test]
fn a_value_known_only_after_apply_makes_the_plan_unknown_not_an_error() {
    let body = "version: 1
resources:
  - id: p
    type: file
    with: { path: /etc/app/p, content: x, register: pr }
  - id: c
    type: file
    depends_on: [p]
    with: { path: /etc/app/c.conf, content: \"{{ registers.pr.result.sha256 }}\\n\" }
  - id: o
    type: file
    with: { path: /etc/app/o.conf, content: y }
";
    let r = run(body, Mode::Plan, host());
    assert_eq!(r.status, AggregateStatus::Success, "{:?}", r.status);
    assert!(find(&r, "c").unknown);
    assert!(!find(&r, "o").unknown);
    let r = run(body, Mode::Apply, host());
    assert_eq!(find(&r, "c").execution, Execution::Succeeded);
    // A template body that reads it: the same.
    let dir = trusted_root("r1-tmpl-unknown");
    std::fs::write(dir.join("t.tmpl"), "{{ registers.pr.result.kind }}\n").unwrap();
    let p = write_recipe(
        &dir,
        "r.yaml",
        "version: 1
resources:
  - id: p
    type: file
    with: { path: /etc/app/p, content: x, register: pr }
  - id: t
    type: template
    depends_on: [p]
    with: { path: /etc/app/t.conf, source: t.tmpl }
",
    );
    let r = run_recipe_fake(&p, Mode::Plan, false, host());
    assert_eq!(r.status, AggregateStatus::Success, "{:?}", r.status);
    assert!(find(&r, "t").unknown);
    let r = run_recipe_fake(&p, Mode::Apply, false, host());
    assert_eq!(find(&r, "t").execution, Execution::Succeeded);
}
