//! `file` with `url` (v1.25.0): what plan, apply and audit do with a download,
//! against the scripted target, whose model of the script's `fetch` stands for
//! the network. The script itself and `curl` run in `fetch_script_real.rs`.
#![cfg(unix)]

use sinter::audit::{run_audit, AuditResourceStatus};
use sinter::engine::{Engine, Mode, RunOptions, RunReport, TargetSpec};
use sinter::executor::FakeTarget;
use sinter::fakesys::FakeKind;
use sinter::model::load_model;
use sinter::result::{Change, DiffBody, Execution, ResourceResult};

const URL: &str = "https://dl.example.com/app-1.0.tar.gz";
const PATH: &str = "/etc/app/app.tar.gz";
/// SHA-256 of `abc`.
const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

fn target() -> FakeTarget {
    let mut t = FakeTarget::rocky10()
        .with_fake_fs()
        .as_root()
        .with_executable("/usr/bin/curl");
    let fs = t.fs.as_mut().unwrap();
    fs.mkdir_node("/etc/app", 0o755, 0, 0);
    fs.downloads.insert(URL.into(), Ok(b"abc".to_vec()));
    t
}

fn with_file(mut t: FakeTarget, content: &[u8]) -> FakeTarget {
    t.fs.as_mut().unwrap().put_file(PATH, content, 0o640, 0, 0);
    t
}

fn answering(mut t: FakeTarget, answer: Result<Vec<u8>, String>) -> FakeTarget {
    t.fs.as_mut().unwrap().downloads.insert(URL.into(), answer);
    t
}

fn load(fields: &str) -> sinter::error::Result<sinter::model::Model> {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("r.yaml");
    std::fs::write(
        &p,
        format!("version: 1\nvars:\n  secret: {{ value: CANARY, sensitive: true }}\nresources:\n  - id: f\n    type: file\n    with: {{ {fields} }}\n"),
    )
    .unwrap();
    load_model(&p)
}

fn plain() -> String {
    format!("path: {PATH}, url: \"{URL}\", sha256: \"{ABC}\"")
}

fn run(fields: &str, t: FakeTarget, mode: Mode) -> RunReport {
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
    .run()
    .unwrap()
}

fn res(r: &RunReport) -> &ResourceResult {
    &r.resources[0]
}

fn content(r: &RunReport) -> Option<Vec<u8>> {
    match &r.fake_fs.as_ref().unwrap().nodes.get(PATH)?.kind {
        FakeKind::File(b) => Some(b.clone()),
        other => panic!("{other:?}"),
    }
}

fn fetches(r: &RunReport) -> usize {
    r.commands
        .iter()
        .filter(|c| c.args.get(3).is_some_and(|a| a == "fetch"))
        .count()
}

fn no_staging(r: &RunReport) {
    let fs = r.fake_fs.as_ref().unwrap();
    assert!(!fs.nodes.keys().any(|k| k.contains(".sinter-stage.")));
}

#[test]
fn a_download_gives_a_new_file_with_its_mode() {
    let r = run(
        &format!("{}, mode: \"0600\"", plain()),
        target(),
        Mode::Apply,
    );
    assert_eq!(res(&r).change, Change::Changed, "{:?}", res(&r).reason);
    assert_eq!(content(&r).as_deref(), Some(&b"abc"[..]));
    assert_eq!(r.fake_fs.as_ref().unwrap().nodes[PATH].mode & 0o7777, 0o600);
    assert_eq!(fetches(&r), 1);
    no_staging(&r);
}

#[test]
fn nothing_is_downloaded_when_the_file_has_the_digest() {
    // No server: a download would fail.
    let t = answering(with_file(target(), b"abc"), Err("curl:7:0".into()));
    let r = run(&plain(), t.clone(), Mode::Apply);
    assert_eq!(res(&r).change, Change::None, "{:?}", res(&r).reason);
    assert_eq!(res(&r).execution, Execution::Succeeded);
    // A digest in capitals is the same digest.
    let r = run(
        &plain().replace(ABC, &ABC.to_uppercase()),
        t.clone(),
        Mode::Apply,
    );
    assert_eq!(res(&r).change, Change::None);
    // Only the mode differs: changed without a download.
    let r = run(&format!("{}, mode: \"0600\"", plain()), t, Mode::Apply);
    assert_eq!(res(&r).change, Change::Changed);
    assert_eq!(fetches(&r), 0);
}

#[test]
fn plan_downloads_nothing_and_says_what_would_be_downloaded() {
    let r = run(&plain(), with_file(target(), b"old"), Mode::Plan);
    assert_eq!(fetches(&r), 0);
    assert_eq!(content(&r).as_deref(), Some(&b"old"[..]));
    match &res(&r).diff.as_ref().unwrap().body {
        DiffBody::Summary { desired, .. } => {
            assert!(desired.contains(URL) && desired.contains(ABC), "{desired}")
        }
        other => panic!("{other:?}"),
    }
    assert!(res(&r).reason.is_none(), "{:?}", res(&r).reason);
    // Without curl plan says so where nobody misses it.
    let mut t = target();
    t.executables.remove("/usr/bin/curl");
    let r = run(&plain(), t, Mode::Plan);
    let why = res(&r).reason.clone().unwrap_or_default();
    assert!(why.contains("/usr/bin/curl is not on"), "{why}");
}

#[test]
fn every_failure_keeps_the_present_file_and_leaves_nothing() {
    for (answer, want) in [
        (Ok(b"other".to_vec()), "not the one the recipe names"),
        (Ok(vec![b'x'; 200]), "larger than max_bytes (100)"),
        (Err("curl:22:404".to_string()), "HTTP status 404"),
        (Err("curl:60:0".to_string()), "not trusted"),
        (Err("curl:28:0".to_string()), "within 9 seconds"),
        (Err("no-curl".to_string()), "install the package curl"),
        (Err("write".to_string()), "could not be written"),
        (Err("CANARY".to_string()), "not understood"),
    ] {
        let fields = format!("{}, max_bytes: 100, timeout_seconds: 9", plain());
        for before in [None, Some(&b"old"[..])] {
            let mut t = answering(target(), answer.clone());
            if let Some(b) = before {
                t = with_file(t, b);
            }
            let r = run(&fields, t, Mode::Apply);
            let why = res(&r).reason.clone().unwrap_or_default();
            assert_eq!(res(&r).execution, Execution::Failed, "{why}");
            assert_eq!(res(&r).change, Change::None, "{why}");
            assert!(why.contains(want) && !why.contains("CANARY"), "{why}");
            assert_eq!(content(&r).as_deref(), before);
            no_staging(&r);
        }
    }
}

#[test]
fn a_sensitive_resource_shows_no_address() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("r.yaml");
    std::fs::write(&p, format!("version: 1\nresources:\n  - id: f\n    type: file\n    sensitive: true\n    with: {{ {} }}\n", plain())).unwrap();
    for (mode, answer) in [
        (Mode::Plan, Ok(b"abc".to_vec())),
        (Mode::Apply, Err("curl:22:404".to_string())),
    ] {
        let r = Engine::new(
            load_model(&p).unwrap(),
            RunOptions {
                mode,
                sudo: false,
                target: TargetSpec { ssh: None },
                verbose: true,
                fault: None,
                fake_target: Some(answering(target(), answer)),
            },
        )
        .unwrap()
        .run()
        .unwrap();
        let shown = format!("{:?} {:?}", r.resources, r.commands);
        assert!(!shown.contains("dl.example.com"), "{shown}");
    }
}

#[test]
fn audit_compares_the_digest() {
    for (t, want) in [
        (with_file(target(), b"abc"), AuditResourceStatus::Compliant),
        (with_file(target(), b"abd"), AuditResourceStatus::Drift),
        (target(), AuditResourceStatus::Drift),
    ] {
        let t = answering(t, Err("curl:7:0".into()));
        let opts = RunOptions {
            mode: Mode::Plan,
            sudo: false,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(t),
        };
        let r = run_audit(Engine::new(load(&plain()).unwrap(), opts).unwrap()).unwrap();
        assert_eq!(r.resources[0].status, want, "{:?}", r.resources[0]);
    }
}

#[test]
fn what_a_recipe_may_not_say() {
    let url = format!("path: {PATH}, url: \"{URL}\"");
    let sha = format!("sha256: \"{ABC}\"");
    for (fields, want) in [
        (url.clone(), "url needs sha256"),
        (format!("path: {PATH}, {sha}"), "need url"),
        (
            format!("path: {PATH}, content: x, timeout_seconds: 3"),
            "need url",
        ),
        (format!("{url}, {sha}, content: x"), "mutually exclusive"),
        (format!("{url}, {sha}, source: x"), "mutually exclusive"),
        (format!("{url}, sha256: \"abc\""), "64 hexadecimal digits"),
        (format!("{url}, {sha}, max_bytes: 0"), "max_bytes must be"),
        (
            format!("{url}, {sha}, max_bytes: \"9\""),
            "must be an integer",
        ),
        (
            format!("{url}, {sha}, timeout_seconds: 3601"),
            "must be 1 to 3600",
        ),
        (
            format!("path: {PATH}, url: \"http://h/x\", {sha}"),
            "begin with https",
        ),
        (
            format!("path: {PATH}, url: \"https://u:CANARY@h/x\", {sha}"),
            "user name",
        ),
        (
            format!("path: {PATH}, url: \"https://h/x?t=CANARY\", {sha}"),
            "query",
        ),
        (
            format!("path: {PATH}, url: \"https://h/{{{{ vars.secret }}}}\", {sha}"),
            "sensitive value",
        ),
        (
            format!("path: /etc/yum.repos.d/x.repo, url: \"{URL}\", {sha}"),
            "package manager",
        ),
        (
            format!("path: /etc/apt/sources.list, url: \"{URL}\", {sha}"),
            "package manager",
        ),
    ] {
        let e = load(&fields)
            .err()
            .unwrap_or_else(|| panic!("accepted: {fields}"));
        assert!(e.message.contains(want), "{fields}: {}", e.message);
        assert!(!e.message.contains("CANARY"), "{}", e.message);
    }
}
