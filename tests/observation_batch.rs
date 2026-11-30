//! Observation batching (DESIGN §69) end to end on the scripted target.
//!
//! The scripted target answers a batch by serving every item exactly as it
//! serves the item's own command (`FakeTarget::with_observation_batch`), so
//! these tests prove Sinter's side: which requests are batched, that an
//! accepted answer is used only for the identical request, once, that a plan
//! or audit with batching is identical to one without, and that every
//! anomaly of a batch falls back to the ordinary per-resource observation.
//! That the real shell script produces exactly the per-item output is proven
//! separately (`tests/obsbatch_shell.rs`).
#![cfg(unix)]

use sinter::audit::run_audit;
use sinter::engine::{Engine, Mode, RunOptions, TargetSpec};
use sinter::executor::{BatchTamper, FakeTarget};
use sinter::model::load_model;
use sinter::output::{render_audit, render_plan, OutputFormat, RenderOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

const SHARED: [(&str, u32); 3] = [("/var", 0o755), ("/var/tmp", 0o1777), ("/srv", 0o755)];

/// A Rocky 10 target, connecting user uid 1000, with a shared `/var/tmp` and
/// a root-owned `/srv/app`, packages, services, accounts and sysctls; some
/// present, some absent.
fn target(batch: bool) -> FakeTarget {
    let mut t = FakeTarget::rocky10().with_fake_fs();
    if batch {
        t = t.with_observation_batch();
    }
    {
        let fs = t.fs.as_mut().unwrap();
        for (p, m) in SHARED {
            fs.mkdir_node(p, m, 0, 0);
        }
        fs.mkdir_node("/srv/app", 0o755, 0, 0);
        fs.put_file("/var/tmp/present.conf", b"x\n", 0o644, 1000, 1000);
        fs.put_file("/srv/app/present.conf", b"y\n", 0o644, 0, 0);
        fs.mkdir_node("/srv/app/dir", 0o755, 0, 0);
        fs.put_symlink("/var/tmp/link", "/etc/hosts", 1000, 1000);
        fs.put_file("/var/tmp/foreign", b"z\n", 0o644, 4242, 4242);
    }
    t.with_package("alpha")
        .with_package("beta")
        .with_service("one.service", ("loaded", "active", "enabled"))
        .with_service("two.service", ("loaded", "inactive", "disabled"))
        .with_group("grp-a", 2001)
        .with_group("grp-b", 2002)
        .with_user("usr-a", 3001, 2001, "/home/usr-a", "/bin/bash")
        .with_user("usr-b", 3002, 2002, "/home/usr-b", "/bin/bash")
        .with_sysctl(&[("vm.swappiness", "60"), ("kernel.synth", "1")])
}

const MIXED: &str = r#"
  - id: f-present
    type: file
    with: { path: /var/tmp/present.conf, content: "x\n", mode: "0644" }
  - id: f-changed
    type: file
    with: { path: /srv/app/present.conf, content: "other\n", mode: "0644" }
  - id: f-absent
    type: file
    with: { path: /var/tmp/absent.conf, content: "n\n" }
  - id: f-absent2
    type: file
    with: { path: /srv/app/absent.conf, content: "n\n" }
  - id: d-present
    type: directory
    with: { path: /srv/app/dir, mode: "0755" }
  - id: d-absent
    type: directory
    with: { path: /var/tmp/newdir }
  - id: l-present
    type: link
    with: { path: /var/tmp/link, target: /etc/hosts }
  - id: l-absent
    type: link
    with: { path: /var/tmp/newlink, target: /etc/hosts }
  - id: p-alpha
    type: package
    with: { name: alpha, state: present }
  - id: p-beta
    type: package
    with: { name: beta, state: absent }
  - id: p-gamma
    type: package
    with: { name: gamma, state: present }
  - id: s-one
    type: service
    with: { name: one.service, state: running, enabled: true }
  - id: s-two
    type: service
    with: { name: two.service, state: running }
  - id: g-a
    type: group
    with: { name: grp-a }
  - id: g-new
    type: group
    with: { name: grp-new }
  - id: u-a
    type: user
    with: { name: usr-a }
  - id: u-b
    type: user
    with: { name: usr-b }
  - id: k-swap
    type: sysctl
    with: { name: vm.swappiness, value: "10", persist: false }
  - id: k-synth
    type: sysctl
    with: { name: kernel.synth, value: "1", persist: false }
    depends_on: [k-swap]
"#;

fn recipe(dir: &tempfile::TempDir, body: &str) -> PathBuf {
    let p = dir.path().join("r.yaml");
    std::fs::write(&p, format!("version: 1\nresources:\n{body}")).unwrap();
    p
}

fn engine(path: &Path, mode: Mode, t: FakeTarget) -> Engine {
    Engine::new(
        load_model(path).unwrap(),
        RunOptions {
            mode,
            sudo: false,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(t),
        },
    )
    .unwrap()
}

/// Plan output (text, JSON and the result structures) and the commands it ran.
fn plan(path: &Path, t: FakeTarget) -> (String, Vec<String>) {
    let e = engine(path, Mode::Plan, t);
    let r = e.run().unwrap();
    let mut shown = format!(
        "{:?}\n{:?}\n{:?}\n",
        r.status, r.resources, r.handlers_pending
    );
    for format in [OutputFormat::Text, OutputFormat::Json] {
        let mut out = Vec::new();
        let opts = RenderOptions {
            verbose: true,
            format,
            color: false,
        };
        render_plan(&r, &opts, &mut out).unwrap();
        shown.push_str(&String::from_utf8(out).unwrap());
    }
    let cmds = r.commands.iter().map(|c| c.program.clone()).collect();
    (shown, cmds)
}

fn audit(path: &Path, t: FakeTarget) -> (String, Vec<String>) {
    let r = run_audit(engine(path, Mode::Plan, t)).unwrap();
    let mut shown = format!("{:?}\n", r.resources);
    for format in [OutputFormat::Text, OutputFormat::Json] {
        let mut out = Vec::new();
        let opts = RenderOptions {
            verbose: true,
            format,
            color: false,
        };
        render_audit(&r, &opts, &mut out).unwrap();
        shown.push_str(&String::from_utf8(out).unwrap());
    }
    let cmds = r.commands.iter().map(|c| c.program.clone()).collect();
    (shown, cmds)
}

fn batches(cmds: &[String]) -> usize {
    cmds.iter().filter(|p| *p == "/bin/sh").count()
}

#[test]
fn batched_plan_and_audit_equal_unbatched_ones() {
    let dir = tempfile::tempdir().unwrap();
    let p = recipe(&dir, MIXED);
    let (plain, plain_cmds) = plan(&p, target(false));
    let (batched, batched_cmds) = plan(&p, target(true));
    assert_eq!(plain, batched, "plan output differs with batching");
    assert_eq!(batches(&plain_cmds), 0);
    assert!(batches(&batched_cmds) >= 4, "{batched_cmds:?}");
    assert!(
        batched_cmds.len() < plain_cmds.len(),
        "batching saved nothing: {} vs {}",
        batched_cmds.len(),
        plain_cmds.len()
    );
    let (plain, plain_cmds) = audit(&p, target(false));
    let (batched, batched_cmds) = audit(&p, target(true));
    assert_eq!(plain, batched, "audit output differs with batching");
    assert!(batched_cmds.len() < plain_cmds.len());
}

#[test]
fn the_plan_of_a_refused_entry_is_the_same_with_batching() {
    // An entry another account owns in a shared directory is refused, and
    // plan stops on it: the same error, batched or not.
    let dir = tempfile::tempdir().unwrap();
    let p = recipe(
        &dir,
        "  - id: f\n    type: file\n    with: { path: /var/tmp/foreign, content: \"z\\n\" }\n  - id: g\n    type: file\n    with: { path: /var/tmp/absent.conf, content: \"n\\n\" }\n",
    );
    let a = engine(&p, Mode::Plan, target(false)).run().err().unwrap();
    let b = engine(&p, Mode::Plan, target(true)).run().err().unwrap();
    assert_eq!(a.message, b.message);
    assert_eq!(a.kind, b.kind);
    let (x, _) = audit(&p, target(false));
    let (y, _) = audit(&p, target(true));
    assert_eq!(x, y);
}

#[test]
fn every_malformed_batch_response_falls_back_to_the_per_resource_observation() {
    let dir = tempfile::tempdir().unwrap();
    let p = recipe(&dir, MIXED);
    let (want, plain_cmds) = plan(&p, target(false));
    let (want_audit, _) = audit(&p, target(false));
    for tamper in [
        BatchTamper::DropLast,
        BatchTamper::DuplicateFirst,
        BatchTamper::SwapFirstTwo,
        BatchTamper::Truncate(10),
        BatchTamper::Exit(97),
        BatchTamper::Exit(1),
        BatchTamper::Stderr("sh: noise\n".to_string()),
        BatchTamper::Garble,
        BatchTamper::CaptureTruncated,
    ] {
        let t = target(false).with_batch_tamper(tamper.clone());
        let answered = t.batch.answered.clone();
        let (got, cmds) = plan(&p, t);
        assert_eq!(got, want, "{tamper:?}: plan differs");
        assert!(
            answered.load(Ordering::SeqCst) > 0,
            "{tamper:?}: no batch sent"
        );
        // Nothing of a rejected batch was used: every observation ran again
        // (`test -x` is asked once per run when batching is on, so it is
        // left out of the comparison).
        let singles = |c: &[String]| -> Vec<String> {
            c.iter()
                .filter(|p| *p != "/bin/sh" && *p != "/usr/bin/test")
                .cloned()
                .collect()
        };
        assert_eq!(singles(&cmds), singles(&plain_cmds), "{tamper:?}");
        let (got, _) = audit(&p, target(false).with_batch_tamper(tamper.clone()));
        assert_eq!(got, want_audit, "{tamper:?}: audit differs");
    }
}

#[test]
fn shell_reported_item_statuses_are_observed_again_individually() {
    // The first item of every batch reports 126, 127 or a signal status: only
    // that item runs again on its own; the plan is unchanged.
    let dir = tempfile::tempdir().unwrap();
    let p = recipe(&dir, MIXED);
    let (want, plain_cmds) = plan(&p, target(false));
    for code in [126, 127, 137, 255] {
        let (got, cmds) = plan(
            &p,
            target(false).with_batch_tamper(BatchTamper::ItemStatus(0, code)),
        );
        assert_eq!(got, want, "status {code}");
        let singles = cmds.iter().filter(|c| *c != "/bin/sh").count();
        assert!(
            singles < plain_cmds.len(),
            "status {code}: nothing was batched"
        );
    }
}

#[test]
fn a_failing_item_stays_a_failure() {
    // Every package query fails (exit 3): batched or not, the existing
    // classification refuses it the same way; nothing becomes success.
    let dir = tempfile::tempdir().unwrap();
    let p = recipe(
        &dir,
        "  - id: a\n    type: package\n    with: { name: alpha, state: present }\n  - id: b\n    type: package\n    with: { name: beta, state: present }\n",
    );
    let failing = |batch: bool| {
        let mut t = target(batch);
        t.query_completion = Some(sinter::executor::Completion::Exited(3));
        t
    };
    let a = engine(&p, Mode::Plan, failing(false)).run().err().unwrap();
    let e = engine(&p, Mode::Plan, failing(true));
    let stats = e.exec_stats();
    let b = e.run().err().unwrap();
    assert_eq!(a.message, b.message);
    assert_eq!(
        stats.snapshot().count_program("sh"),
        1,
        "the queries were batched"
    );
    let (x, _) = audit(&p, failing(false));
    let (y, _) = audit(&p, failing(true));
    assert_eq!(x, y);
}

#[test]
fn hostile_names_reach_the_target_as_data() {
    // Names with spaces, quotes, newlines and command substitutions are
    // carried as positional parameters; the scripted target receives each as
    // the exact item, and the plan equals the unbatched one.
    let dir = tempfile::tempdir().unwrap();
    let names = [
        "/var/tmp/a b",
        "/var/tmp/q'uote",
        "/var/tmp/d\"q",
        "/var/tmp/$(touch x)",
        "/var/tmp/`id`",
        "/var/tmp/semi;colon",
    ];
    let mut body = String::new();
    for (i, n) in names.iter().enumerate() {
        let yaml = serde_json::to_string(n).unwrap();
        body.push_str(&format!(
            "  - id: f{i}\n    type: file\n    with: {{ path: {yaml}, content: \"x\" }}\n"
        ));
    }
    let p = recipe(&dir, &body);
    let (want, _) = plan(&p, target(false));
    let e = engine(&p, Mode::Plan, target(true));
    let r = e.run().unwrap();
    let batch = r
        .commands
        .iter()
        .find(|c| c.program == "/bin/sh")
        .expect("a batch");
    for n in names {
        assert!(batch.args.iter().any(|a| a == n), "{n:?} is not an item");
        assert!(!batch.args[1].contains(n), "{n:?} inside the script");
    }
    let (got, _) = plan(&p, target(true));
    assert_eq!(got, want);
}

#[test]
fn sensitive_and_conditional_resources_are_never_batched() {
    let dir = tempfile::tempdir().unwrap();
    let p = recipe(
        &dir,
        "  - id: a\n    type: package\n    with: { name: alpha, state: present }\n  - id: b\n    type: package\n    with: { name: beta, state: present }\n  - id: s\n    type: package\n    sensitive: true\n    with: { name: SECRETPKG, state: present }\n  - id: w\n    type: package\n    when: \"false\"\n    with: { name: WHENPKG, state: present }\n",
    );
    let r = engine(&p, Mode::Plan, target(true)).run().unwrap();
    let batch = r
        .commands
        .iter()
        .find(|c| c.program == "/bin/sh")
        .expect("a batch");
    let shown = format!("{:?}", batch);
    assert!(!shown.contains("SECRETPKG") && !shown.contains("WHENPKG"));
    // The sensitive package is still observed, by its own redacted command.
    assert!(r.commands.iter().any(|c| c.sensitive));
    let all = format!("{:?}", r.commands);
    assert!(
        !all.contains("SECRETPKG") && !all.contains("WHENPKG"),
        "{all}"
    );
}

#[test]
fn apply_never_batches() {
    let dir = tempfile::tempdir().unwrap();
    let p = recipe(&dir, MIXED);
    let t = target(true);
    let answered = t.batch.answered.clone();
    let e = engine(&p, Mode::Apply, t);
    assert!(!e.observation_batching());
    let r = e.run().unwrap();
    assert_eq!(answered.load(Ordering::SeqCst), 0);
    assert!(!r
        .commands
        .iter()
        .any(|c| c.args.iter().any(|a| a == sinter::obsbatch::ARGV0)));
}

#[test]
fn batching_can_be_switched_off_and_is_off_with_fault_injection() {
    let dir = tempfile::tempdir().unwrap();
    let p = recipe(&dir, MIXED);
    let t = target(true);
    let answered = t.batch.answered.clone();
    let e = engine(&p, Mode::Plan, t).with_observation_batching(false);
    assert!(!e.observation_batching());
    e.run().unwrap();
    assert_eq!(answered.load(Ordering::SeqCst), 0);

    let t = target(true);
    let answered = t.batch.answered.clone();
    let e = Engine::new(
        load_model(&p).unwrap(),
        RunOptions {
            mode: Mode::Plan,
            sudo: false,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: Some("dpkg_observe_fail".to_string()),
            fake_target: Some(t),
        },
    )
    .unwrap();
    assert!(!e.observation_batching());
    let _ = e.run();
    assert_eq!(answered.load(Ordering::SeqCst), 0);
}

#[test]
fn an_answer_serves_one_identical_request_once() {
    // Two resources ask for the same package: the batch carries it once, the
    // first observation uses the answer, the second asks the target again.
    let dir = tempfile::tempdir().unwrap();
    let p = recipe(
        &dir,
        "  - id: a\n    type: package\n    with: { name: alpha, state: present }\n  - id: b\n    type: package\n    with: { name: beta, state: present }\n  - id: c\n    type: package\n    with: { name: alpha, state: present }\n",
    );
    let r = engine(&p, Mode::Plan, target(true)).run().unwrap();
    let batch = r.commands.iter().find(|c| c.program == "/bin/sh").unwrap();
    assert_eq!(batch.args.iter().filter(|a| *a == "alpha").count(), 1);
    let rpm: Vec<_> = r
        .commands
        .iter()
        .filter(|c| c.program == "/usr/bin/rpm")
        .collect();
    assert_eq!(rpm.len(), 1, "the repeated query runs on its own");
    assert_eq!(rpm[0].args.last().unwrap(), "alpha");
}

#[test]
fn dependency_order_of_the_report_is_unchanged() {
    // Report order follows dependency order with or without batching.
    let dir = tempfile::tempdir().unwrap();
    let p = recipe(
        &dir,
        "  - id: late\n    type: package\n    depends_on: [early]\n    with: { name: alpha, state: present }\n  - id: early\n    type: package\n    with: { name: beta, state: present }\n",
    );
    let order = |batch: bool| -> Vec<String> {
        engine(&p, Mode::Plan, target(batch))
            .run()
            .unwrap()
            .resources
            .iter()
            .map(|r| r.id.clone())
            .collect()
    };
    assert_eq!(order(false), order(true));
    assert_eq!(order(true), ["early", "late"]);
}

#[test]
fn large_recipes_are_split_into_bounded_batches() {
    // 300 package queries: at most MAX_ITEMS items per batch.
    let dir = tempfile::tempdir().unwrap();
    let mut body = String::new();
    let mut t = target(true);
    let mut plain = target(false);
    for i in 0..300 {
        body.push_str(&format!(
            "  - id: p{i}\n    type: package\n    with: {{ name: pkg{i}, state: present }}\n"
        ));
        if i % 2 == 0 {
            t = t.with_package(&format!("pkg{i}"));
            plain = plain.with_package(&format!("pkg{i}"));
        }
    }
    let p = recipe(&dir, &body);
    let r = engine(&p, Mode::Plan, t.clone()).run().unwrap();
    let sizes: Vec<usize> = r
        .commands
        .iter()
        .filter(|c| c.program == "/bin/sh")
        .map(|c| c.args.len() - 3)
        .collect();
    assert_eq!(sizes.iter().sum::<usize>(), 300);
    assert!(
        sizes.iter().all(|n| *n <= sinter::obsbatch::MAX_ITEMS),
        "{sizes:?}"
    );
    assert_eq!(sizes.len(), 300usize.div_ceil(sinter::obsbatch::MAX_ITEMS));
    assert!(r.commands.iter().all(|c| c.program != "/usr/bin/rpm"));
    let (a, _) = plan(&p, plain);
    let (b, _) = plan(&p, t);
    assert_eq!(a, b);

    // Long names: the command text of one batch stays within the bound.
    let mut body = String::new();
    for i in 0..100 {
        let name = format!("{}{i}", "n".repeat(1000));
        body.push_str(&format!(
            "  - id: q{i}\n    type: package\n    with: {{ name: {name}, state: absent }}\n"
        ));
    }
    let p = recipe(&dir, &body);
    let r = engine(&p, Mode::Plan, target(true)).run().unwrap();
    let batches: Vec<_> = r
        .commands
        .iter()
        .filter(|c| c.program == "/bin/sh")
        .collect();
    assert!(batches.len() >= 3, "{}", batches.len());
    for b in batches {
        let items: usize = b.args[3..].iter().map(|a| a.len() + 3).sum();
        assert!(items <= sinter::obsbatch::MAX_COMMAND_BYTES);
    }
}
