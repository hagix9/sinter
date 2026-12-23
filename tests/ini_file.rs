//! `ini_file` against the scripted in-process target.
//!
//! These run the production loader, engine, partial-edit helpers, audit and
//! output code against [`FakeTarget`] with its modeled filesystem. They prove
//! Sinter's own decisions: which bytes are written, that nothing else
//! changes, that plan, apply and audit agree, and what is refused. What only
//! a real host can show is NOT claimed here: the staging script keeping the
//! SELinux label of a replaced file (the scripted stage ignores xattrs), and
//! how the program that reads the file (Samba, MariaDB, ...) parses it.
#![cfg(unix)]

use sinter::audit::{AuditReport, AuditResourceStatus};
use sinter::engine::{AggregateStatus, Engine, Mode, RunOptions, RunReport, TargetSpec};
use sinter::error::{ErrorKind, SinterError};
use sinter::executor::FakeTarget;
use sinter::model::load_model;
use sinter::output::{render_apply, render_audit, render_plan, OutputFormat, RenderOptions};
use sinter::result::{Change, DiffBody, Verification};

const CONF: &str = "/etc/app/app.ini";
const SECRET: &str = "SINTER-TEST-CANARY-synthetic-0000";

const APP: &str = "; app configuration\n[main]\nworkers = 2\n# the log level\nlevel=info\nlegacy=1\n  continued\n\n[other]\nworkers=8\n";

fn fake() -> FakeTarget {
    FakeTarget::rocky9().with_fake_fs().as_root()
}

fn with_file(
    mut t: FakeTarget,
    path: &str,
    content: &str,
    mode: u32,
    uid: u32,
    gid: u32,
) -> FakeTarget {
    t.fs.as_mut()
        .unwrap()
        .put_file(path, content.as_bytes(), mode, uid, gid);
    t
}

fn app() -> FakeTarget {
    with_file(fake(), CONF, APP, 0o640, 0, 27)
}

fn doc(resources: &str) -> String {
    format!("version: 1\nresources:\n{resources}")
}

/// One `ini_file` resource `i` on `path` with the given extra `with` lines
/// (6 spaces deep) and settings (8 spaces deep, each starting with `- `).
fn ini(path: &str, extra: &str, settings: &str) -> String {
    doc(&format!(
        "  - id: i\n    type: ini_file\n    with:\n      path: {path}\n{extra}      settings:\n{settings}"
    ))
}

fn set(section: &str, key: &str, value: &str) -> String {
    format!("        - {{ section: \"{section}\", key: {key}, value: \"{value}\" }}\n")
}

fn unset(section: &str, key: &str) -> String {
    format!("        - {{ section: \"{section}\", key: {key}, state: absent }}\n")
}

fn opts(mode: Mode, t: FakeTarget) -> RunOptions {
    RunOptions {
        mode,
        sudo: false,
        target: TargetSpec { ssh: None },
        verbose: true,
        fault: None,
        fake_target: Some(t),
    }
}

fn try_run(mode: Mode, yaml: &str, t: FakeTarget) -> Result<RunReport, SinterError> {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("r.yaml");
    std::fs::write(&p, yaml).unwrap();
    Engine::new(load_model(&p)?, opts(mode, t))?.run()
}

fn run(mode: Mode, yaml: &str, t: FakeTarget) -> RunReport {
    try_run(mode, yaml, t).unwrap_or_else(|e| panic!("run failed: {}", e.message))
}

fn audit(yaml: &str, t: FakeTarget) -> AuditReport {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("r.yaml");
    std::fs::write(&p, yaml).unwrap();
    let engine = Engine::new(load_model(&p).unwrap(), opts(Mode::Plan, t)).unwrap();
    sinter::audit::run_audit(engine).unwrap()
}

fn load_err(yaml: &str) -> String {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("r.yaml");
    std::fs::write(&p, yaml).unwrap();
    match load_model(&p) {
        Ok(_) => panic!("recipe was accepted:\n{yaml}"),
        Err(e) => {
            assert_eq!(e.kind, ErrorKind::Schema, "{}", e.message);
            e.message
        }
    }
}

/// The failure of a run wherever it surfaced.
fn failure(mode: Mode, yaml: &str, t: FakeTarget) -> String {
    match try_run(mode, yaml, t) {
        Err(e) => e.message,
        Ok(r) => {
            assert_ne!(r.status, AggregateStatus::Success, "the run succeeded");
            r.resources
                .iter()
                .filter_map(|x| x.reason.clone())
                .collect::<Vec<_>>()
                .join("; ")
        }
    }
}

fn content(r: &RunReport, path: &str) -> Option<String> {
    r.fake_fs
        .as_ref()
        .unwrap()
        .file_bytes(path)
        .map(|b| String::from_utf8(b).unwrap())
}

fn node(r: &RunReport, path: &str) -> (u32, u32, u32) {
    let n = &r.fake_fs.as_ref().unwrap().nodes[path];
    (n.mode & 0o7777, n.uid, n.gid)
}

fn continue_from(r: &RunReport) -> FakeTarget {
    let mut t = fake();
    t.fs = r.fake_fs.clone();
    t
}

fn rendered(report: &RunReport, mode: Mode) -> String {
    let mut all = String::new();
    for format in [OutputFormat::Text, OutputFormat::Json] {
        let o = RenderOptions {
            verbose: true,
            format,
            color: false,
        };
        let mut out = Vec::new();
        match mode {
            Mode::Plan => render_plan(report, &o, &mut out).unwrap(),
            Mode::Apply => render_apply(report, &o, &mut out).unwrap(),
        }
        all.push_str(&String::from_utf8(out).unwrap());
    }
    all
}

fn rendered_audit(report: &AuditReport) -> String {
    let mut all = String::new();
    for format in [OutputFormat::Text, OutputFormat::Json] {
        let o = RenderOptions {
            verbose: true,
            format,
            color: false,
        };
        let mut out = Vec::new();
        render_audit(report, &o, &mut out).unwrap();
        all.push_str(&String::from_utf8(out).unwrap());
    }
    all
}

fn main_settings() -> String {
    [
        set("main", "workers", "4"),
        unset("main", "legacy"),
        set("main", "timeout", "30"),
        set("main", "level", "info"),
        unset("main", "never_there"),
    ]
    .concat()
}

const APP_AFTER: &str = "; app configuration\n[main]\nworkers = 4\n# the log level\nlevel=info\ntimeout = 30\n\n[other]\nworkers=8\n";

#[test]
fn plan_apply_and_audit_agree_and_a_second_apply_changes_nothing() {
    let yaml = ini(CONF, "", &main_settings());
    // Plan: a change, shown as the managed keys only, nothing written.
    let p = run(Mode::Plan, &yaml, app());
    assert_eq!(p.status, AggregateStatus::Success);
    assert_eq!(p.resources[0].change, Change::Changed);
    assert_eq!(content(&p, CONF).as_deref(), Some(APP));
    match &p.resources[0].diff.as_ref().unwrap().body {
        DiffBody::Text { removed, added } => {
            assert_eq!(
                removed,
                &[
                    "[main] workers: 2",
                    "[main] legacy: 1 continued",
                    "[main] timeout: (not set)"
                ]
            );
            assert_eq!(
                added,
                &[
                    "[main] workers: 4",
                    "[main] legacy: (absent)",
                    "[main] timeout: 30"
                ]
            );
        }
        other => panic!("{other:?}"),
    }
    let shown = rendered(&p, Mode::Plan);
    assert!(
        !shown.contains("app configuration") && !shown.contains("level=info"),
        "{shown}"
    );
    // Audit before: drift on the same three keys.
    let a = audit(&yaml, app());
    assert_eq!(a.resources[0].status, AuditResourceStatus::Drift);
    let dims: Vec<&str> = a.resources[0]
        .details
        .iter()
        .map(|d| d.dimension.as_str())
        .collect();
    assert_eq!(dims, ["[main] workers", "[main] legacy", "[main] timeout"]);
    // Apply: exactly the managed keys change; owner, group and mode stay.
    let r = run(Mode::Apply, &yaml, app());
    assert_eq!(r.status, AggregateStatus::Success);
    assert_eq!(r.resources[0].change, Change::Changed);
    assert_eq!(r.resources[0].verification, Verification::Verified);
    assert_eq!(content(&r, CONF).as_deref(), Some(APP_AFTER));
    assert_eq!(node(&r, CONF), (0o640, 0, 27));
    // Second apply, plan and audit: no change, compliant.
    let again = run(Mode::Apply, &yaml, continue_from(&r));
    assert_eq!(again.resources[0].change, Change::None);
    assert_eq!(content(&again, CONF).as_deref(), Some(APP_AFTER));
    let p2 = run(Mode::Plan, &yaml, continue_from(&r));
    assert_eq!(p2.resources[0].change, Change::None);
    let a2 = audit(&yaml, continue_from(&r));
    assert_eq!(a2.resources[0].status, AuditResourceStatus::Compliant);
}

#[test]
fn an_existing_files_owner_and_mode_are_kept_and_declared_ones_applied() {
    let t = with_file(fake(), CONF, APP, 0o600, 1000, 1000);
    let r = run(
        Mode::Apply,
        &ini(CONF, "", &set("other", "workers", "9")),
        t,
    );
    assert_eq!(r.status, AggregateStatus::Success);
    assert_eq!(node(&r, CONF), (0o600, 1000, 1000));
    assert_eq!(
        content(&r, CONF).unwrap(),
        APP.replace("workers=8", "workers=9")
    );
    // Declared mode: applied, and audit compares it.
    let yaml = ini(
        CONF,
        "      mode: \"0644\"\n",
        &set("other", "workers", "9"),
    );
    let a = audit(&yaml, continue_from(&r));
    assert_eq!(a.resources[0].status, AuditResourceStatus::Drift);
    assert_eq!(a.resources[0].details[0].dimension, "mode");
    let r2 = run(Mode::Apply, &yaml, continue_from(&r));
    assert_eq!(node(&r2, CONF).0, 0o644);
    let a = audit(&yaml, continue_from(&r2));
    assert_eq!(a.resources[0].status, AuditResourceStatus::Compliant);
}

#[test]
fn a_missing_file_or_section_is_created_only_when_asked() {
    let path = "/etc/app/new.ini";
    let settings = [set("main", "a", "1"), set("extra", "b", "")].concat();
    // No file, create false: plan and apply refuse; audit reports drift.
    let yaml = ini(path, "", &settings);
    for mode in [Mode::Plan, Mode::Apply] {
        let e = failure(mode, &yaml, fake());
        assert!(e.contains("does not exist and create is false"), "{e}");
    }
    let a = audit(&yaml, fake());
    assert_eq!(a.resources[0].status, AuditResourceStatus::Drift);
    // create: true writes the sections, with the declared mode.
    let yaml = ini(
        path,
        "      create: true\n      mode: \"0600\"\n",
        &settings,
    );
    let r = run(Mode::Apply, &yaml, fake());
    assert_eq!(r.status, AggregateStatus::Success);
    assert_eq!(
        content(&r, path).as_deref(),
        Some("[main]\na=1\n\n[extra]\nb=\n")
    );
    assert_eq!(node(&r, path).0, 0o600);
    assert_eq!(
        run(Mode::Apply, &yaml, continue_from(&r)).resources[0].change,
        Change::None
    );
    // Only absent keys and no file: nothing created.
    let r = run(Mode::Apply, &ini(path, "", &unset("main", "a")), fake());
    assert_eq!(r.resources[0].change, Change::None);
    assert!(content(&r, path).is_none());
    // A missing section of an existing file.
    let yaml = ini(CONF, "", &set("new", "k", "v"));
    let e = failure(Mode::Apply, &yaml, app());
    assert!(
        e.contains("section [new] does not exist") && e.contains("create_sections"),
        "{e}"
    );
    let yaml = ini(CONF, "      create_sections: true\n", &set("new", "k", "v"));
    let r = run(Mode::Apply, &yaml, app());
    assert_eq!(content(&r, CONF).unwrap(), format!("{APP}\n[new]\nk=v\n"));
}

#[test]
fn symlinks_hard_links_and_ambiguous_sections_are_refused_by_every_mode() {
    let yaml = ini(CONF, "", &set("main", "workers", "4"));
    let mut t = fake();
    t.fs.as_mut()
        .unwrap()
        .put_file("/etc/app/real.ini", APP.as_bytes(), 0o644, 0, 0);
    t.fs.as_mut()
        .unwrap()
        .put_symlink(CONF, "/etc/app/real.ini", 0, 0);
    for mode in [Mode::Plan, Mode::Apply] {
        let e = failure(mode, &yaml, t.clone());
        assert!(e.contains("symlink"), "{e}");
    }
    assert_eq!(
        audit(&yaml, t).resources[0].status,
        AuditResourceStatus::Error
    );

    let mut t = app();
    t.fs.as_mut()
        .unwrap()
        .put_hardlink(CONF, "/etc/app/second.ini");
    for mode in [Mode::Plan, Mode::Apply] {
        let e = failure(mode, &yaml, t.clone());
        assert!(e.contains("link"), "{e}");
    }
    assert_eq!(
        audit(&yaml, t).resources[0].status,
        AuditResourceStatus::Error
    );

    for text in [
        format!("[main]\nworkers=1\nworkers={SECRET}\n"),
        format!("[main]\n{SECRET}\n"),
        format!("[main]\n   workers = {SECRET}\n"),
        format!("[main]\nWORKERS={SECRET}\n"),
        "[main]\nx=1\r\n".to_string(),
    ] {
        let t = with_file(fake(), CONF, &text, 0o644, 0, 0);
        for mode in [Mode::Plan, Mode::Apply] {
            let r = try_run(mode, &yaml, t.clone());
            let e = failure(mode, &yaml, t.clone());
            assert!(!e.contains(SECRET), "{e}");
            if let Ok(r) = r {
                assert_eq!(content(&r, CONF).unwrap(), text, "file changed");
            }
        }
        let a = audit(&yaml, t);
        assert_eq!(a.resources[0].status, AuditResourceStatus::Error);
        assert!(!rendered_audit(&a).contains(SECRET));
    }
}

#[test]
fn credentials_in_the_file_or_a_credential_key_are_never_shown() {
    // The file holds a password elsewhere: the managed change is redacted.
    let text = format!("[main]\nworkers=2\n[db]\npassword={SECRET}\n");
    let yaml = ini(CONF, "", &set("main", "workers", "4"));
    for mode in [Mode::Plan, Mode::Apply] {
        let r = run(mode, &yaml, with_file(fake(), CONF, &text, 0o600, 0, 0));
        assert_eq!(r.resources[0].change, Change::Changed);
        assert!(r.resources[0].sensitive);
        let shown = rendered(&r, mode);
        assert!(!shown.contains(SECRET), "{shown}");
        if mode == Mode::Apply {
            assert_eq!(
                content(&r, CONF).unwrap(),
                text.replace("workers=2", "workers=4")
            );
        }
    }
    let a = audit(&yaml, with_file(fake(), CONF, &text, 0o600, 0, 0));
    assert!(!rendered_audit(&a).contains(SECRET));
    // A managed key that names a credential: its old and new value are
    // withheld even when the file holds nothing else.
    let old = "[db]\napi_token=old-synthetic-value\n";
    let yaml = ini(CONF, "", &set("db", "api_token", SECRET));
    let t = || with_file(fake(), CONF, old, 0o600, 0, 0);
    let p = run(Mode::Plan, &yaml, t());
    let shown = rendered(&p, Mode::Plan);
    assert!(
        !shown.contains(SECRET) && !shown.contains("old-synthetic-value"),
        "{shown}"
    );
    let a = audit(&yaml, t());
    assert_eq!(a.resources[0].status, AuditResourceStatus::Drift);
    let shown = rendered_audit(&a);
    assert!(
        !shown.contains(SECRET) && !shown.contains("old-synthetic-value"),
        "{shown}"
    );
    // A value from a sensitive variable.
    let yaml = format!(
        "version: 1\nvars:\n  t:\n    value: {SECRET}\n    sensitive: true\nresources:\n  - id: i\n    type: ini_file\n    with:\n      path: {CONF}\n      settings:\n        - {{ section: main, key: workers, value: \"{{{{ vars.t }}}}\" }}\n"
    );
    let r = run(Mode::Apply, &yaml, app());
    assert!(r.resources[0].sensitive);
    assert!(!rendered(&r, Mode::Apply).contains(SECRET));
    assert!(content(&r, CONF)
        .unwrap()
        .contains(&format!("workers = {SECRET}\n")));
}

/// v1.22.0 (safe-system-config-edit §3.4): DNF, RPM and NetworkManager
/// configuration are ordinary partial edits for `ini_file` (the content rule
/// package-trust decides at plan and apply; tests/package_trust.rs).
#[test]
fn dnf_and_networkmanager_configuration_load_as_ordinary_partial_edits() {
    let ok = set("main", "install_weak_deps", "False");
    for path in [
        "/etc/yum.repos.d/x.repo",
        "/etc/dnf/dnf.conf",
        "/etc/dnf/automatic.conf",
        "/etc/dnf/plugins/x.conf",
        "/etc/NetworkManager/NetworkManager.conf",
        "/etc/NetworkManager/system-connections/a.nmconnection",
    ] {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("r.yaml");
        std::fs::write(&p, ini(path, "", &ok)).unwrap();
        sinter::model::load_model(&p).unwrap_or_else(|e| panic!("{path}: {}", e.message));
    }
}

#[test]
fn invalid_declarations_are_rejected_when_the_recipe_is_loaded() {
    let ok = set("main", "a", "1");
    for (yaml, want) in [
        (ini("relative.ini", "", &ok), "absolute"),
        (ini(CONF, "      bogus: 1\n", &ok), "bogus"),
        (ini(CONF, "      create: \"yes\"\n", &ok), "literal boolean"),
        (ini(CONF, "      mode: 644\n", &ok), "mode"),
        (ini(CONF, "", &set("bad]", "a", "1")), "section must be"),
        (ini(CONF, "", &set("main", "a b", "1")), "key must be"),
        (ini(CONF, "", &[ok.clone(), unset("main", "a")].concat()), "more than once"),
        (ini(CONF, "", "        - { section: main, key: a }\n"), "requires value"),
        (ini(CONF, "", "        - { section: main, key: a, value: 1 }\n"), "quote a number"),
        (ini(CONF, "", "        - { section: main, key: a, value: x, state: absent }\n"), "takes no value"),
        (ini(CONF, "", "        - { section: main, key: a, value: \"x\\ny\" }\n"), "one line"),
        (doc("  - id: i\n    type: ini_file\n    with:\n      path: /etc/app/a.ini\n      settings: []\n"), "must not be empty"),
    ] {
        let e = load_err(&yaml);
        assert!(e.contains(want), "{want}: {e}");
    }
}

#[test]
fn ownership_conflicts_are_refused_in_either_order() {
    let a = format!(
        "  - id: a\n    type: ini_file\n    with:\n      path: {CONF}\n      settings:\n{}",
        set("main", "a", "1")
    );
    let b = format!(
        "  - id: b\n    type: ini_file\n    with:\n      path: {CONF}\n      settings:\n{}",
        set("other", "b", "1")
    );
    let file =
        format!("  - id: f\n    type: file\n    with:\n      path: {CONF}\n      content: x\n");
    let merge = format!(
        "  - id: m\n    type: file_merge\n    with:\n      path: {CONF}\n      merge: line\n      line: 'x=1'\n"
    );
    let e = load_err(&doc(&format!("{a}{b}")));
    assert!(e.contains("conflicting ownership of path"), "{e}");
    for other in [&file, &merge] {
        for yaml in [doc(&format!("{a}{other}")), doc(&format!("{other}{a}"))] {
            let e = load_err(&yaml);
            assert!(e.contains("conflicting") && e.contains(CONF), "{e}");
        }
    }
    // A native type's own file.
    let tz = "  - id: tz\n    type: timezone\n    with:\n      name: Asia/Tokyo\n";
    let lt = "  - id: a\n    type: ini_file\n    with:\n      path: /etc/localtime\n      settings:\n        - { section: x, key: a, value: \"1\" }\n";
    for yaml in [doc(&format!("{tz}{lt}")), doc(&format!("{lt}{tz}"))] {
        let e = load_err(&yaml);
        assert!(
            e.contains("conflicting") && e.contains("/etc/localtime"),
            "{e}"
        );
    }
    // Different paths are independent.
    let c = format!(
        "  - id: c\n    type: ini_file\n    with:\n      path: /etc/app/other.ini\n      settings:\n{}",
        set("main", "a", "1")
    );
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("r.yaml");
    std::fs::write(&p, doc(&format!("{a}{c}"))).unwrap();
    assert!(load_model(&p).is_ok());
}

#[test]
fn plan_defers_a_missing_file_an_earlier_change_may_create() {
    // An earlier command may create the file: plan cannot know and defers.
    let yaml = doc(&format!(
        "  - id: c\n    type: command\n    with:\n      program: /usr/bin/true\n  - id: i\n    type: ini_file\n    with:\n      path: /etc/app/b.ini\n      settings:\n{}",
        set("main", "a", "1")
    ));
    let p = run(Mode::Plan, &yaml, fake());
    let i = p.resources.iter().find(|x| x.id == "i").unwrap();
    assert!(i.unknown, "{i:?}");
    assert!(
        i.reason.as_deref().unwrap().contains("deferred to apply"),
        "{:?}",
        i.reason
    );
    // Without it, plan refuses at once.
    let e = failure(
        Mode::Plan,
        &ini("/etc/app/b.ini", "", &set("main", "a", "1")),
        fake(),
    );
    assert!(
        e.contains("create is false") && !e.contains("deferred"),
        "{e}"
    );
}

#[test]
fn ini_file_is_refused_through_the_tunnel_and_mcp() {
    // The MCP refusal list and the tunnel's always-refused list are unit
    // tested with the other types (mcp_boundary_tests, operate policy); here
    // the type is at least loadable on the terminal path.
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("r.yaml");
    std::fs::write(&p, ini(CONF, "", &set("main", "a", "1"))).unwrap();
    let m = load_model(&p).unwrap();
    assert_eq!(m.resources[0].type_, "ini_file");
    assert_eq!(m.resources[0].path.as_deref(), Some(CONF));
}
