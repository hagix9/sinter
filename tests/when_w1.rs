//! v1.18.0 W1 (design vars-facts-when-register-template.md §12): `when`
//! reads the result of a direct dependency (`resources.<id>.status`,
//! `.changed`, `.skipped_reason`), a dependency may be written
//! `{ id, allow_skipped: true }`, each evaluated `when` is recorded
//! (`condition { result, reason, inputs }`), a `when` that cannot be
//! evaluated in plan is that resource's error (OD-W2) and a static type
//! error in a `when` is refused when loading (OD-W3). Production loader and
//! engine on the scripted target.
//!
//! The refusal on the approval paths is pinned where those paths live:
//! `src/main.rs` (local `plan --approval-request` / `apply --approval`),
//! `src/risk/tests.rs` (`sinter approve`) and `src/operate/tests.rs`
//! (request tool, approver, co-sign, runner); the engine guards here.
#![cfg(unix)]

mod common;

use common::*;
use sinter::engine::{AggregateStatus, Engine, Mode, RunOptions, RunReport, TargetSpec};
use sinter::executor::FakeTarget;
use sinter::model::load_model;
use sinter::result::{ConditionResult, Disposition, Execution};
use std::path::PathBuf;

fn host() -> FakeTarget {
    FakeTarget::rocky9()
        .with_fake_fs()
        .as_root()
        .with_fs_dir("/etc")
        .with_fs_dir("/etc/app")
}

fn recipe(label: &str, body: &str) -> PathBuf {
    let dir = trusted_root(label);
    write_recipe(&dir, "r.yaml", body)
}

fn load_err(body: &str) -> String {
    let p = recipe("w1-load", body);
    match load_model(&p) {
        Ok(_) => panic!("loaded: {}", body),
        Err(e) => {
            assert_eq!(e.kind.exit_code(), 2, "{}", e.message);
            e.message
        }
    }
}

fn plan(body: &str) -> RunReport {
    run_recipe_fake(&recipe("w1-plan", body), Mode::Plan, false, host())
}

fn apply(body: &str) -> RunReport {
    run_recipe_fake(&recipe("w1-apply", body), Mode::Apply, false, host())
}

fn res<'a>(r: &'a RunReport, id: &str) -> &'a sinter::result::ResourceResult {
    find(r, id)
}

fn cond(r: &RunReport, id: &str) -> ConditionResult {
    r.conditions
        .get(id)
        .unwrap_or_else(|| panic!("no condition record of {id}"))
        .result
}

fn json_res(r: &RunReport, mode: &str, id: &str) -> serde_json::Value {
    let j = sinter::output::run_report_json(r, mode);
    j["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == id)
        .unwrap_or_else(|| panic!("no {id} in {j}"))
        .clone()
}

/// `a` creates a file (changes), `b` reads it.
const CHANGED: &str = "version: 1
resources:
  - id: a
    type: file
    with: { path: /etc/app/a.conf, content: \"x\\n\" }
  - id: b
    type: file
    depends_on: [a]
    when: resources.a.changed
    with: { path: /etc/app/b.conf, content: \"y\\n\" }
  - id: c
    type: file
    depends_on: [a]
    when: resources.a.status == \"succeeded\" && !resources.a.changed
    with: { path: /etc/app/c.conf, content: \"z\\n\" }
";

#[test]
fn resources_changed_and_status_drive_when_in_plan_and_apply() {
    let p = recipe("w1-changed", CHANGED);
    // Apply: `a` changed, so `b` runs and `c` is skipped.
    let r = run_recipe_fake(&p, Mode::Apply, false, host());
    assert_eq!(res(&r, "a").execution, Execution::Succeeded);
    assert_eq!(cond(&r, "b"), ConditionResult::True);
    assert_eq!(res(&r, "b").execution, Execution::Succeeded);
    assert_eq!(cond(&r, "c"), ConditionResult::False);
    assert_eq!(res(&r, "c").disposition, Disposition::SkippedByCondition);
    let j = json_res(&r, "apply", "b");
    assert_eq!(j["condition"]["result"], "true", "{j}");
    assert_eq!(
        j["condition"]["inputs"],
        serde_json::json!(["resources.a.changed"]),
        "{j}"
    );
    let j = json_res(&r, "apply", "c");
    assert_eq!(j["condition"]["result"], "false", "{j}");
    // A resource without `when` has no condition record (shape unchanged).
    assert!(json_res(&r, "apply", "a").get("condition").is_none());
}

#[test]
fn plan_reads_only_what_it_can_know_and_never_guesses() {
    let r = plan(CHANGED);
    // `changed` is the plan's prediction (the file is absent: true);
    // `status` of a resource that runs is known only after apply ran it.
    assert_eq!(res(&r, "a").execution, Execution::Succeeded);
    assert_eq!(cond(&r, "b"), ConditionResult::True);
    // `succeeded && !changed`: !changed is false, so the condition is false
    // although status is unknown (three-valued &&).
    assert_eq!(cond(&r, "c"), ConditionResult::False);
    let body = CHANGED.replace(
        "when: resources.a.status == \"succeeded\" && !resources.a.changed",
        "when: resources.a.status == \"succeeded\"",
    );
    let r = plan(&body);
    assert_eq!(cond(&r, "c"), ConditionResult::Unknown);
    assert!(res(&r, "c").unknown);
    let j = json_res(&r, "plan", "c");
    assert_eq!(j["condition"]["result"], "unknown", "{j}");
    assert_eq!(j["condition"]["reason"], "apply_time_value", "{j}");
    // A command is not run in plan: everything about it is unknown, and
    // the dependent's condition is unknown (never false, never a skip).
    let body = "version: 1
resources:
  - id: step
    type: command
    with: { program: /usr/bin/true }
  - id: b
    type: file
    depends_on: [step]
    when: resources.step.changed || resources.step.status == \"failed\"
    with: { path: /etc/app/b.conf, content: \"y\\n\" }
";
    let r = run_recipe_fake(
        &recipe("w1-unknown", body),
        Mode::Plan,
        false,
        host().with_executable("/usr/bin/true"),
    );
    assert!(res(&r, "step").unknown);
    assert_eq!(cond(&r, "b"), ConditionResult::Unknown);
    assert!(res(&r, "b").unknown);
    assert_ne!(res(&r, "b").disposition, Disposition::SkippedByCondition);
}

/// The condition is evaluated again in apply against what apply did: a
/// host that changed between plan and apply gives the apply-time result,
/// and an unknown in apply refuses to change.
#[test]
fn the_condition_follows_apply_when_the_host_changed_after_plan() {
    let p = recipe("w1-drift", CHANGED);
    let r = run_recipe_fake(&p, Mode::Plan, false, host());
    assert_eq!(cond(&r, "b"), ConditionResult::True);
    // Before apply someone wrote a.conf with the desired content: `a` does
    // not change, so `b` is skipped and `c` runs.
    let mut t = host();
    t.fs.as_mut()
        .unwrap()
        .put_file("/etc/app/a.conf", b"x\n", 0o644, 0, 0);
    let r = run_recipe_fake(&p, Mode::Apply, false, t);
    assert_eq!(res(&r, "a").execution, Execution::Succeeded);
    assert_eq!(cond(&r, "b"), ConditionResult::False);
    assert_eq!(res(&r, "b").disposition, Disposition::SkippedByCondition);
    assert_eq!(cond(&r, "c"), ConditionResult::True);
    assert_eq!(res(&r, "c").execution, Execution::Succeeded);
}

#[test]
fn a_skipped_dependency_is_read_through_skipped_reason() {
    let body = "version: 1
resources:
  - id: a
    type: file
    when: facts.os.family == \"debian\"
    with: { path: /etc/app/a.conf, content: \"x\\n\" }
  - id: b
    type: file
    depends_on: [{ id: a, allow_skipped: true }]
    when: resources.a.skipped_reason == \"when_false\" && resources.a.status == \"skipped\"
    with: { path: /etc/app/b.conf, content: \"y\\n\" }
  - id: c
    type: file
    depends_on: [{ id: a, allow_skipped: true }]
    when: resources.a.skipped_reason is null
    with: { path: /etc/app/c.conf, content: \"z\\n\" }
  - id: d
    type: file
    depends_on: [c]
    when: (resources.c.skipped_reason ?? \"\") == \"when_false\" && resources.c.changed == false
    with: { path: /etc/app/d.conf, content: \"w\\n\" }
";
    for mode in [Mode::Plan, Mode::Apply] {
        let r = run_recipe_fake(&recipe("w1-skipr", body), mode, false, host());
        assert_eq!(res(&r, "a").disposition, Disposition::SkippedByCondition);
        assert_eq!(cond(&r, "a"), ConditionResult::False);
        assert_eq!(cond(&r, "b"), ConditionResult::True, "{mode:?}");
        assert_eq!(res(&r, "b").disposition, Disposition::Normal, "{mode:?}");
        assert_eq!(cond(&r, "c"), ConditionResult::False, "{mode:?}");
        // null is not a string: `?? ""` reads "not skipped" safely; `d`
        // depends on a skipped `c` without allow_skipped, so it is blocked
        // after its condition was evaluated.
        assert_eq!(cond(&r, "d"), ConditionResult::True, "{mode:?}");
        assert_eq!(res(&r, "d").disposition, Disposition::BlockedByDependency);
    }
}

// ---------------------------------------------------------------------------
// §12.5: the table of skip and failure, plain and allow_skipped.
// ---------------------------------------------------------------------------

fn dep_body(dep_when: &str, dep_path: &str, allow: bool) -> String {
    let dep = if allow {
        "[{ id: a, allow_skipped: true }]".to_string()
    } else {
        "[a]".to_string()
    };
    format!(
        "version: 1
handlers:
  - {{ id: h, service: sshd, action: restart }}
resources:
  - id: a
    type: file
    when: {dep_when:?}
    notify: [h]
    with: {{ path: {dep_path}, content: \"x\\n\" }}
  - id: b
    type: file
    depends_on: {dep}
    with: {{ path: /etc/app/b.conf, content: \"y\\n\" }}
"
    )
}

#[test]
fn skip_and_failure_table_plain_and_allow_skipped() {
    let ok = "/etc/app/a.conf";
    // succeeded: the dependent runs either way.
    for allow in [false, true] {
        let r = apply(&dep_body("true", ok, allow));
        assert_eq!(res(&r, "b").execution, Execution::Succeeded, "{allow}");
        // A change notifies the handler (it runs; the scripted host has no
        // sshd unit, so its own result is not the point here).
        assert_eq!(r.handlers_run.len(), 1, "{allow}");
    }
    // skipped_by_condition: plain blocks, allow_skipped runs; the handler is
    // not notified by a skip.
    let r = apply(&dep_body("false", ok, false));
    assert_eq!(res(&r, "b").disposition, Disposition::BlockedByDependency);
    assert!(r.handlers_run.is_empty() && r.handlers_pending.is_empty());
    let r = apply(&dep_body("false", ok, true));
    assert_eq!(res(&r, "b").disposition, Disposition::Normal);
    assert_eq!(res(&r, "b").execution, Execution::Succeeded);
    assert!(r.handlers_run.is_empty() && r.handlers_pending.is_empty());
    // failed: blocked (apply stops) with or without allow_skipped.
    for allow in [false, true] {
        let r = apply(&dep_body("true", "/nonexistent/dir/a.conf", allow));
        assert_eq!(res(&r, "a").execution, Execution::Failed, "{allow}");
        assert_ne!(res(&r, "b").execution, Execution::Succeeded, "{allow}");
        assert!(
            matches!(
                res(&r, "b").disposition,
                Disposition::BlockedByDependency | Disposition::BlockedByFailFast
            ),
            "{allow}: {:?}",
            res(&r, "b")
        );
        assert_eq!(r.status, AggregateStatus::ApplyFailed, "{allow}");
    }
    // A `when` error of the dependency in apply: stops, never treated as a
    // skip by allow_skipped.
    let body = dep_body("vars.l[3] == 1", ok, true)
        .replace("version: 1\n", "version: 1\nvars:\n  l:\n    value: [1]\n");
    let r = apply(&body);
    assert_eq!(cond(&r, "a"), ConditionResult::Error);
    assert_eq!(res(&r, "a").execution, Execution::Failed);
    assert_ne!(res(&r, "b").execution, Execution::Succeeded);
    // blocked_by_dependency: a resource behind a blocked one stays blocked,
    // allow_skipped or not.
    let body = "version: 1
resources:
  - id: z
    type: file
    when: \"false\"
    with: { path: /etc/app/z.conf, content: \"x\\n\" }
  - id: a
    type: file
    depends_on: [z]
    with: { path: /etc/app/a.conf, content: \"x\\n\" }
  - id: b
    type: file
    depends_on: [{ id: a, allow_skipped: true }]
    with: { path: /etc/app/b.conf, content: \"y\\n\" }
";
    let r = apply(body);
    assert_eq!(res(&r, "a").disposition, Disposition::BlockedByDependency);
    assert_eq!(res(&r, "b").disposition, Disposition::BlockedByDependency);
}

#[test]
fn allow_skipped_is_closed_and_checked_when_loading() {
    let base = |dep: &str| {
        format!(
            "version: 1
resources:
  - id: a
    type: file
    with: {{ path: /etc/app/a.conf, content: x }}
  - id: b
    type: file
    depends_on: {dep}
    with: {{ path: /etc/app/b.conf, content: y }}
"
        )
    };
    // The plain form and a map without allow_skipped load.
    assert!(load_model(&recipe("w1-dep0", &base("[a]"))).is_ok());
    assert!(load_model(&recipe("w1-dep1", &base("[{ id: a }]"))).is_ok());
    assert!(load_model(&recipe(
        "w1-dep2",
        &base("[{ id: a, allow_skipped: false }]")
    ))
    .is_ok());
    for (dep, want) in [
        ("[{ id: a, allow_skipped: \"yes\" }]", "allow_skipped"),
        ("[{ id: a, allow_skiped: true }]", "allow_skiped"),
        ("[{ allow_skipped: true }]", "id"),
        ("[{ id: a, allow_skipped: true }, a]", "a"),
        ("[{ id: nope, allow_skipped: true }]", "nope"),
    ] {
        let e = load_err(&base(dep));
        assert!(e.contains(want), "{dep}: {e}");
    }
}

// ---------------------------------------------------------------------------
// §12.2: the reference rules.
// ---------------------------------------------------------------------------

#[test]
fn resources_references_are_checked_when_loading() {
    let with_when = |when: &str, deps: &str| {
        format!(
            "version: 1
vars:
  n:
    value: 5
  s:
    value: \"x\"
resources:
  - id: a
    type: file
    with: {{ path: /etc/app/a.conf, content: x }}
  - id: z
    type: file
    with: {{ path: /etc/app/z.conf, content: x }}
    depends_on: [a]
  - id: b
    type: file
    depends_on: {deps}
    when: {when:?}
    with: {{ path: /etc/app/b.conf, content: y }}
"
        )
    };
    for (when, deps, want) in [
        // Only a direct dependency (not a transitive one, not an unrelated one).
        (
            "resources.a.changed",
            "[z]",
            "must be listed directly in depends_on",
        ),
        (
            "resources.z.changed",
            "[]",
            "must be listed directly in depends_on",
        ),
        (
            "resources.nope.changed",
            "[a]",
            "must be listed directly in depends_on",
        ),
        // Closed fields; nothing after the field; never the whole result.
        ("resources.a.outputs == 1", "[a]", "unknown_field"),
        (
            "resources.a.status.x == 1",
            "[a]",
            "invalid resource reference",
        ),
        ("resources.a == 1", "[a]", ""),
        ("resources == 1", "[a]", ""),
        // OD-W3: a static type error is refused when loading.
        ("resources.a.changed == \"yes\"", "[a]", "cannot compare"),
        ("resources.a.status", "[a]", "boolean"),
        ("resources.a.status > 3", "[a]", ""),
        ("vars.n == \"5\"", "[a]", "cannot compare"),
        ("vars.s && true", "[a]", "boolean"),
        ("!vars.n", "[a]", "boolean"),
        ("vars.s", "[a]", "boolean"),
    ] {
        let e = load_err(&with_when(when, deps));
        assert!(e.contains(want), "{when}: {e}");
    }
    // changed_when may not read a resource result.
    let e = load_err(
        "version: 1
resources:
  - id: a
    type: file
    with: { path: /etc/app/a.conf, content: x }
  - id: c
    type: command
    depends_on: [a]
    changed_when: resources.a.changed
    with: { program: /usr/bin/true }
",
    );
    assert!(e.contains("resources"), "{e}");
    // The bracket form names the same field.
    assert!(load_model(&recipe(
        "w1-bracket",
        &with_when(
            "resources.a[\"changed\"] || resources.a.status == \"failed\"",
            "[a]"
        )
    ))
    .is_ok());
}

#[test]
fn old_recipes_and_safe_when_forms_load_and_run_as_before() {
    let body = "version: 1
vars:
  port:
    value: 8080
  names:
    value: [a, b]
resources:
  - id: a
    type: file
    when: facts.os.family == \"redhat\" && facts.os.version_major >= 9
    with: { path: /etc/app/a.conf, content: x }
  - id: b
    type: file
    depends_on: [a, a]
    when: vars.port > 1024 && \"a\" in vars.names && defined(vars.port)
    with: { path: /etc/app/b.conf, content: y }
  - id: c
    type: file
    when: facts.os.family == \"debian\"
    with: { path: /etc/app/c.conf, content: z }
";
    let m = load_model(&recipe("w1-old", body)).unwrap();
    assert!(m.resources.iter().all(|r| r.allow_skipped.is_empty()));
    assert!(m.resources.iter().all(|r| r.resource_refs.is_empty()));
    assert!(sinter::facts::binding_refusals(&m).is_empty());
    let r = apply(body);
    assert_eq!(r.status, AggregateStatus::Success);
    assert_eq!(cond(&r, "a"), ConditionResult::True);
    assert_eq!(cond(&r, "b"), ConditionResult::True);
    assert_eq!(cond(&r, "c"), ConditionResult::False);
}

// ---------------------------------------------------------------------------
// §12.3 / §4.5: the four results, short-circuit, undefined values and
// sensitive inputs.
// ---------------------------------------------------------------------------

#[test]
fn short_circuit_keeps_unknown_and_error_out_when_decided() {
    let body = "version: 1
vars:
  l:
    value: [1]
resources:
  - id: step
    type: command
    with: { program: /usr/bin/true }
  - id: f1
    type: file
    depends_on: [step]
    when: false && resources.step.changed
    with: { path: /etc/app/f1, content: x }
  - id: f2
    type: file
    depends_on: [step]
    when: true || resources.step.changed
    with: { path: /etc/app/f2, content: x }
  - id: f3
    type: file
    when: false && vars.l[5] == 1
    with: { path: /etc/app/f3, content: x }
";
    let r = run_recipe_fake(
        &recipe("w1-short", body),
        Mode::Plan,
        false,
        host().with_executable("/usr/bin/true"),
    );
    assert_eq!(cond(&r, "f1"), ConditionResult::False);
    assert_eq!(cond(&r, "f3"), ConditionResult::False);
    // `true || x`: true whatever x; f2 itself depends on step, so its
    // result follows step, but the condition is true.
    assert_eq!(cond(&r, "f2"), ConditionResult::True);
}

#[test]
fn undefined_values_are_errors_or_guarded() {
    let body = "version: 1
vars:
  l:
    value: [1]
  o:
    type: string
    optional: true
resources:
  - id: guarded
    type: file
    when: defined(vars.o) && vars.o == \"x\"
    with: { path: /etc/app/g, content: x }
  - id: coalesced
    type: file
    when: (vars.o ?? \"d\") == \"d\"
    with: { path: /etc/app/c, content: x }
  - id: idx
    type: file
    when: vars.l[4] == 1
    with: { path: /etc/app/i, content: x }
  - id: after
    type: file
    depends_on: [idx]
    with: { path: /etc/app/after, content: x }
  - id: other
    type: file
    with: { path: /etc/app/other, content: x }
";
    // OD-W2: plan records the error of `idx`, blocks `after`, still plans
    // `other`, and ends plan_error (exit 4).
    let r = plan(body);
    assert_eq!(cond(&r, "guarded"), ConditionResult::False);
    assert_eq!(cond(&r, "coalesced"), ConditionResult::True);
    assert_eq!(cond(&r, "idx"), ConditionResult::Error);
    assert_eq!(res(&r, "idx").execution, Execution::Failed);
    assert_eq!(
        res(&r, "after").disposition,
        Disposition::BlockedByDependency
    );
    assert_eq!(res(&r, "other").disposition, Disposition::Normal);
    assert_eq!(res(&r, "other").execution, Execution::Succeeded);
    // PlanError is exit 4 (main.rs report_status_code).
    assert_eq!(r.status, AggregateStatus::PlanError);
    let j = json_res(&r, "plan", "idx");
    assert_eq!(j["condition"]["result"], "error", "{j}");
    assert!(j["condition"]["reason"].is_string(), "{j}");
    // Apply stops at the error as before (nothing after it changes).
    let r = apply(body);
    assert_eq!(cond(&r, "idx"), ConditionResult::Error);
    assert_eq!(res(&r, "idx").execution, Execution::Failed);
    assert_ne!(res(&r, "other").execution, Execution::Succeeded);
}

#[test]
fn sensitive_condition_inputs_are_withheld() {
    let body = "version: 1
vars:
  token:
    value: \"W1_CANARY_NOT_A_REAL_VALUE\"
    sensitive: true
resources:
  - id: a
    type: file
    when: vars.token == \"W1_CANARY_NOT_A_REAL_VALUE\"
    with: { path: /etc/app/a.conf, content: x }
  - id: b
    type: file
    sensitive: true
    depends_on: [a]
    when: resources.a.changed
    with: { path: /etc/app/b.conf, content: y }
  - id: c
    type: file
    depends_on: [b]
    when: resources.b.changed
    with: { path: /etc/app/c.conf, content: y }
";
    let r = apply(body);
    for id in ["a", "b", "c"] {
        let j = json_res(&r, "apply", id);
        assert_eq!(j["condition"]["inputs"], "<redacted>", "{id}: {j}");
    }
    let text = sinter::output::run_report_json(&r, "apply").to_string();
    assert!(!text.contains("W1_CANARY_NOT_A_REAL_VALUE"), "{text}");
    assert!(!text.contains("vars.token"), "{text}");
}

// ---------------------------------------------------------------------------
// The limits of E0 hold for the new references.
// ---------------------------------------------------------------------------

#[test]
fn expression_limits_hold_for_resources_references() {
    let body = |when: &str| {
        format!(
            "version: 1
resources:
  - id: a
    type: file
    with: {{ path: /etc/app/a.conf, content: x }}
  - id: b
    type: file
    depends_on: [a]
    when: {when:?}
    with: {{ path: /etc/app/b.conf, content: y }}
"
        )
    };
    // Size: 4 KiB (a long literal: the size limit, not the depth limit).
    let head = "resources.a.status == \"";
    let fill = |n: usize| format!("{head}{}\"", "x".repeat(n));
    let ok = fill(4096 - head.len() - 1);
    assert_eq!(ok.len(), 4096);
    assert!(load_model(&recipe("w1-size-ok", &body(&ok))).is_ok());
    let e = load_err(&body(&fill(4096 - head.len())));
    assert!(
        e.contains("expression_too_long") || e.contains("4096"),
        "{e}"
    );
    // Depth: 32.
    let deep = |n: usize| format!("{}resources.a.changed{}", "(".repeat(n), ")".repeat(n));
    let e = load_err(&body(&deep(40)));
    assert!(e.contains("expression_too_deep"), "{e}");
    assert!(load_model(&recipe("w1-depth-ok", &body(&deep(20)))).is_ok());
    // Cost: the E0 run-wide budget stops a plan as before (not one error
    // per resource, OD-W2 is about one expression).
    let items = vec!["0"; 9_000].join(",");
    let mut m = format!("version: 1\nvars:\n  big:\n    value: [{items}]\nresources:\n  - id: a\n    type: file\n    with: {{ path: /etc/app/a.conf, content: x }}\n");
    for i in 0..1_000 {
        m.push_str(&format!(
            "  - id: r{i}\n    type: file\n    depends_on: [a]\n    when: \"resources.a.changed && \\\"zz\\\" in vars.big\"\n    with: {{ path: /etc/app/r{i}, content: x }}\n"
        ));
    }
    let Err(e) = try_run_recipe_fake(&recipe("w1-cost", &m), Mode::Plan, false, host()) else {
        panic!("the plan ran past the total budget")
    };
    assert!(e.message.contains("total evaluation work"), "{}", e.message);
}

// ---------------------------------------------------------------------------
// Approval paths: the engine guards refuse before contact (the CLI and
// tunnel paths refuse earlier still; see the module comment).
// ---------------------------------------------------------------------------

#[test]
fn the_engine_guards_refuse_resource_results_and_allow_skipped_on_approval_paths() {
    let skip = "version: 1
resources:
  - id: a
    type: file
    when: \"false\"
    with: { path: /etc/app/a.conf, content: x }
  - id: b
    type: file
    depends_on: [{ id: a, allow_skipped: true }]
    with: { path: /etc/app/b.conf, content: y }
";
    for body in [CHANGED, skip] {
        let model = load_model(&recipe("w1-guard", body)).unwrap();
        let why = sinter::facts::binding_refusals(&model);
        assert!(!why.is_empty());
        assert!(why
            .iter()
            .all(|w| w.starts_with("refused_until_approved_plan_binding: ")));
        let opts = || RunOptions {
            mode: Mode::Plan,
            sudo: false,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(host()),
        };
        let e = Engine::new(model.clone(), opts())
            .unwrap()
            .with_approval_binding(sinter::approved_plan::Binding::Unkeyed)
            .run()
            .err()
            .expect("a bound plan with W1 values ran");
        assert!(
            e.message.contains("refused_until_approved_plan_binding"),
            "{}",
            e.message
        );
        let e = Engine::new_approval_replan(model.clone(), opts())
            .err()
            .expect("an approval re-plan with W1 values connected");
        assert!(e.message.contains("refused_until_approved_plan_binding"));
        assert!(e.message.contains("nothing was contacted"), "{}", e.message);
        // Without an approval: plan runs.
        assert!(Engine::new(model, opts()).unwrap().run().is_ok());
    }
}

// ---------------------------------------------------------------------------
// Combinations: T1 syntax 2 template bodies, recipe includes, F3 probes,
// audit.
// ---------------------------------------------------------------------------

/// A recipe whose template `t.tmpl` is `body` (`syntax: 2` when `s2`).
fn template_recipe(label: &str, body: &str, s2: bool, deps: &str) -> PathBuf {
    let dir = trusted_root(label);
    std::fs::write(dir.join("t.tmpl"), body).unwrap();
    write_recipe(
        &dir,
        "r.yaml",
        &format!(
            "version: 1
resources:
  - id: a
    type: file
    with: {{ path: /etc/app/a.conf, content: x }}
  - id: t
    type: template
    depends_on: {deps}
    with:
      path: /etc/app/out.conf
      source: t.tmpl
{}",
            if s2 { "      syntax: 2\n" } else { "" }
        ),
    )
}

#[test]
fn template_bodies_that_read_resource_results_are_collected_and_refused_on_approval_paths() {
    for (label, body, s2) in [
        ("w1t-s1", "x={{ resources.a.changed }}\n", false),
        (
            "w1t-tag",
            "{% if resources.a.changed %}on\n{% endif %}",
            true,
        ),
        ("w1t-filter", "x={{ resources.a.status | upper }}\n", true),
        (
            "w1t-fn",
            "{% if length(resources.a.status) > 0 %}on\n{% endif %}",
            true,
        ),
    ] {
        let p = template_recipe(label, body, s2, "[a]");
        let m = load_model(&p).unwrap_or_else(|e| panic!("{label}: {}", e.message));
        let t = m.resources.iter().find(|r| r.id == "t").unwrap();
        assert!(
            t.resource_refs.contains("a"),
            "{label}: {:?}",
            t.resource_refs
        );
        let why = sinter::facts::binding_refusals(&m);
        assert!(
            why.iter()
                .any(|w| w.contains("t: it reads resources.{a}.*")),
            "{label}: {why:?}"
        );
        // Not a direct dependency: a load error, as in a `when`.
        let p = template_recipe(&format!("{label}-nodep"), body, s2, "[]");
        let Err(e) = load_model(&p) else {
            panic!("{label}: loaded without depends_on")
        };
        assert!(
            e.message.contains("must be listed directly in depends_on"),
            "{label}: {}",
            e.message
        );
        // Plain apply renders it with the apply-time result.
        let p = template_recipe(&format!("{label}-run"), body, s2, "[a]");
        let r = run_recipe_fake(&p, Mode::Apply, false, host());
        assert_eq!(res(&r, "t").execution, Execution::Succeeded, "{label}");
    }
    // `{% raw %}` and comments are text, not references.
    for (label, body) in [
        (
            "w1t-raw",
            "{% raw %}{{ resources.a.changed }}{% endraw %}\n",
        ),
        ("w1t-comment", "{# resources.a.changed #}x\n"),
    ] {
        let p = template_recipe(label, body, true, "[]");
        let m = load_model(&p).unwrap_or_else(|e| panic!("{label}: {}", e.message));
        assert!(
            m.resources.iter().all(|r| r.resource_refs.is_empty()),
            "{label}"
        );
        assert!(sinter::facts::binding_refusals(&m).is_empty(), "{label}");
    }
}

#[test]
fn an_included_recipe_follows_the_same_rules() {
    let dir = trusted_root("w1-incl");
    write_recipe(
        &dir,
        "inc.yaml",
        "version: 1
resources:
  - id: b
    type: file
    depends_on: [{ id: a, allow_skipped: true }]
    when: resources.a.skipped_reason is null
    with: { path: /etc/app/b.conf, content: y }
",
    );
    let p = write_recipe(
        &dir,
        "main.yaml",
        "version: 1
include:
  - inc.yaml
resources:
  - id: a
    type: file
    with: { path: /etc/app/a.conf, content: x }
",
    );
    let m = load_model(&p).unwrap();
    let why = sinter::facts::binding_refusals(&m);
    assert!(
        why.iter()
            .any(|w| w.contains("b: it reads resources.{a}.*")),
        "{why:?}"
    );
    assert!(
        why.iter()
            .any(|w| w.contains("b: depends_on lists a with allow_skipped")),
        "{why:?}"
    );
}

#[test]
fn probes_and_resource_results_in_one_when() {
    let body = "version: 1
probes:
  d: { type: directory, path: /srv }
resources:
  - id: a
    type: file
    with: { path: /etc/app/a.conf, content: x }
  - id: b
    type: file
    depends_on: [a]
    when: probes.d.kind == \"directory\" && resources.a.changed
    with: { path: /etc/app/b.conf, content: y }
";
    let m = load_model(&recipe("w1-f3", body)).unwrap();
    let why = sinter::facts::binding_refusals(&m);
    assert!(why.iter().any(|w| w.contains(": probes: ")), "{why:?}");
    assert!(
        why.iter()
            .any(|w| w.contains("b: it reads resources.{a}.*")),
        "{why:?}"
    );
    // Plain plan and apply use both (the probe does not overlap the file
    // `a` changes, so it stays fresh).
    let r = run_recipe_fake(
        &recipe("w1-f3-run", body),
        Mode::Apply,
        false,
        host().with_fs_dir("/srv"),
    );
    assert_eq!(cond(&r, "b"), ConditionResult::True);
    let j = json_res(&r, "apply", "b");
    assert_eq!(
        j["condition"]["inputs"],
        serde_json::json!(["probes.d.kind", "resources.a.changed"]),
        "{j}"
    );
}

#[test]
fn audit_reports_a_when_on_a_resource_result_as_not_auditable() {
    let p = recipe("w1-audit", CHANGED);
    let model = load_model(&p).unwrap();
    let engine = Engine::new(
        model,
        RunOptions {
            mode: Mode::Plan,
            sudo: false,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(host()),
        },
    )
    .unwrap();
    let a = sinter::audit::run_audit(engine).unwrap();
    let j = sinter::output::audit_report_json(&a);
    let by = |id: &str| {
        j["resources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .unwrap()
            .clone()
    };
    for id in ["b", "c"] {
        assert_eq!(by(id)["status"], "not_auditable", "{id}: {j}");
        assert!(
            by(id)["reason"]
                .as_str()
                .unwrap()
                .contains("it reads a resource result"),
            "{id}: {j}"
        );
    }
    assert_eq!(by("a")["status"], "drift", "{j}");
}
