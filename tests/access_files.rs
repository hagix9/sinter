//! sudoers files (DESIGN §40.14): the check an apply makes when the recipe
//! names none (scripted target), and the real check script (Linux, root,
//! ignored by default: it needs `visudo` and writes a private directory in
//! /run, never in /etc).
#![cfg(unix)]

use sinter::engine::{Engine, Mode, RunOptions, RunReport, TargetSpec};
use sinter::executor::{Completion, FakeTarget, Output};
use sinter::fakesys::FakeKind;
use sinter::model::load_model;

const OLD: &[u8] = b"# old\n";

fn visudo(code: i32) -> Output {
    Output {
        completion: Completion::Exited(code),
        stdout: Vec::new(),
        stderr: b"/x:1:4: syntax error\nQUOTED-LINE\n".to_vec(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

fn apply(resource: &str, code: i32) -> RunReport {
    let mut t = FakeTarget::ubuntu2404()
        .with_fake_fs()
        .as_root()
        .with_executable("/usr/sbin/visudo")
        .with_observations("visudo", vec![visudo(code)]);
    let fs = t.fs.as_mut().unwrap();
    fs.mkdir_node("/etc", 0o755, 0, 0);
    fs.mkdir_node("/etc/sudoers.d", 0o750, 0, 0);
    fs.put_file("/etc/sudoers", OLD, 0o440, 0, 0);
    fs.put_file("/etc/sudoers.d/admin", OLD, 0o440, 0, 0);
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("t.j2"), "# new\n").unwrap();
    let p = d.path().join("r.yaml");
    std::fs::write(
        &p,
        format!("version: 1\nresources:\n  - {{ id: s, {resource} }}\n"),
    )
    .unwrap();
    let options = RunOptions {
        mode: Mode::Apply,
        sudo: false,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(t),
    };
    Engine::new(load_model(&p).unwrap(), options)
        .unwrap()
        .run()
        .unwrap()
}

fn content(r: &RunReport, path: &str) -> Vec<u8> {
    match &r.fake_fs.as_ref().unwrap().nodes[path].kind {
        FakeKind::File(b) => b.to_vec(),
        _ => panic!("{path}"),
    }
}

fn checks(r: &RunReport) -> usize {
    r.commands
        .iter()
        .filter(|c| c.program.ends_with("visudo"))
        .count()
}

#[test]
fn a_sudoers_file_is_checked_without_a_declared_validate() {
    for (resource, path) in [
        ("type: file, with: { path: /etc/sudoers, content: \"# new\\n\", mode: \"0440\" }", "/etc/sudoers"),
        ("type: file, with: { path: /etc/sudoers.d/admin, content: \"# new\\n\", mode: \"0440\" }", "/etc/sudoers.d/admin"),
        ("type: template, with: { path: /etc/sudoers.d/admin, source: t.j2, mode: \"0440\" }", "/etc/sudoers.d/admin"),
        ("type: file_merge, with: { path: /etc/sudoers.d/admin, merge: line, line: \"# new\" }", "/etc/sudoers.d/admin"),
    ] {
        let refused = apply(resource, 1);
        assert_eq!(checks(&refused), 1, "{resource}");
        assert_eq!(content(&refused, path), OLD, "{resource}");
        let said = format!("{:?}", refused.resources);
        assert!(said.contains("validation command exited 1"), "{said}");
        assert!(!said.contains("QUOTED-LINE"), "{said}");
        let done = apply(resource, 0);
        assert_eq!(checks(&done), 1, "{resource}");
        assert_ne!(content(&done, path), OLD, "{resource}");
    }
}

#[test]
fn a_declared_validate_is_used_as_it_is_and_other_files_get_none() {
    let own = "type: file, with: { path: /etc/sudoers.d/admin, content: \"# new\\n\", validate: { program: /bin/true } }";
    assert_eq!(checks(&apply(own, 1)), 0);
    let other = "type: file, with: { path: /etc/sudoers.conf, content: \"# new\\n\" }";
    assert_eq!(checks(&apply(other, 1)), 0);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs root, visudo and a valid /etc/sudoers; run it in a disposable machine"]
fn the_real_check_judges_the_whole_configuration_and_changes_nothing() {
    let d = tempfile::tempdir().unwrap();
    let check = |text: &str, dest: &str| -> (Option<i32>, String) {
        let c = d.path().join("candidate");
        std::fs::write(&c, text).unwrap();
        let args = sinter::fsaccess::argv("check", &["sudoers", c.to_str().unwrap(), dest]);
        let o = std::process::Command::new(sinter::fsaccess::PROGRAM)
            .args(args)
            .output()
            .unwrap();
        let said = [o.stdout, o.stderr].concat();
        (o.status.code(), String::from_utf8(said).unwrap())
    };
    let new = "/etc/sudoers.d/sinter-test-not-there";
    for (text, dest, code, says) in [
        (
            "root ALL=(ALL) ALL\n",
            new,
            0,
            "the whole configuration with it",
        ),
        (
            "root ALL=(ALL) ALL\n",
            "/etc/sudoers",
            0,
            "the whole configuration with it",
        ),
        (
            "root ALL=(ALL SECRET-WORD\n",
            new,
            3,
            "does not accept the file",
        ),
        (
            "root ALL=(ALL SECRET-WORD\n",
            "/etc/sudoers",
            3,
            "whole configuration",
        ),
        (
            "#include /nonexistent/x\n",
            "/etc/sudoers",
            3,
            "cannot be read",
        ),
        (
            "@include \"/etc/x y\"\n",
            "/etc/sudoers",
            3,
            "cannot be followed",
        ),
        (
            "@include /etc/sudoers\n",
            "/etc/sudoers",
            3,
            "nested too deeply",
        ),
        // Without a newline at its end, and with a continued line.
        ("Defaults \\\n  !lecture", new, 0, "accepted"),
        (
            "Defaults !lecture\\\n@include /etc/x\n",
            "/etc/sudoers",
            3,
            "continued line",
        ),
    ] {
        let (c, said) = check(text, dest);
        assert_eq!(c, Some(code), "{text}: {said}");
        assert!(said.contains(says), "{text}: {said}");
        assert!(!said.contains("SECRET-WORD"), "{said}");
    }
    assert!(!std::path::Path::new(new).exists());
    let left = std::fs::read_dir("/run").unwrap().filter(|e| {
        let name = e.as_ref().unwrap().file_name();
        name.to_string_lossy().starts_with("sinter-check.")
    });
    assert_eq!(left.count(), 0);
}
