//! v1.20.0 S2 (DESIGN §7.10): the values a recipe takes from loop items and
//! variables are resolved and checked when it is loaded, before anything is
//! contacted, and `mode` may be written as an expression of them. D-01: a
//! `when` that only a run decides leaves a missing value to the run, one that
//! is true in every run does not, one that is false in every run judges no
//! value. Production loader and engine on the scripted target.
#![cfg(unix)]

mod common;

use common::*;
use sinter::engine::Mode;
use sinter::executor::FakeTarget;
use sinter::model::load_model;
use sinter::result::{Change, Disposition, Execution};

fn load(label: &str, name: &str, body: &str) -> Result<sinter::model::Model, String> {
    let dir = trusted_root(label);
    load_model(&write_recipe(&dir, name, body)).map_err(|e| {
        assert_eq!(e.kind.exit_code(), 2, "{}", e.message);
        e.message
    })
}

fn one(type_: &str, with: &str, item: &str, when: &str) -> String {
    let when = if when.is_empty() {
        String::new()
    } else {
        // Always a YAML string, also for `true` and `false`.
        format!("    when: \"{}\"\n", when.trim_matches('"'))
    };
    format!(
        "version: 1\nresources:\n  - id: r\n    type: {type_}\n{when}    with: {with}\n    loop: [{item}]\n"
    )
}

fn ok(body: &str) -> sinter::model::Model {
    load("sv-ok", "r.yaml", body).unwrap_or_else(|e| panic!("refused: {e}\n{body}"))
}

fn refused(body: &str) -> String {
    match load("sv-no", "r.yaml", body) {
        Ok(_) => panic!("accepted:\n{body}"),
        Err(e) => e,
    }
}

#[test]
fn mode_from_an_item_a_variable_or_a_default_is_applied() {
    let body = r#"version: 1
vars:
  m: { value: "0640" }
resources:
  - id: d
    type: directory
    with: { path: "/etc/app/{{ item.n }}", mode: "{{ item.m ?? '0755' }}" }
    loop: [{ n: a }, { n: b, m: "0700" }]
  - id: f
    type: file
    with: { path: /etc/app/f, content: "x\n", mode: "{{ vars.m }}" }
  - id: n
    type: file
    with: { path: /etc/app/n, content: "x\n", mode: "{{ item.m ?? null }}" }
    loop: [{ k: 1 }]
"#;
    let m = ok(body);
    let modes: Vec<Option<String>> = m
        .resources
        .iter()
        .map(|r| r.mode.as_ref().map(|v| format!("{v:?}")))
        .collect();
    assert!(modes[0].as_ref().unwrap().contains("0755"), "{modes:?}");
    assert!(modes[1].as_ref().unwrap().contains("0700"), "{modes:?}");
    assert!(modes[2].as_ref().unwrap().contains("0640"), "{modes:?}");
    assert!(modes[3].as_ref().unwrap().contains("Null"), "{modes:?}");

    // What a target has is compared with exactly those modes.
    let dir = trusted_root("sv-apply");
    let p = write_recipe(&dir, "r.yaml", body);
    let host = |b: u32, f: u32| {
        let mut t = FakeTarget::rocky9()
            .with_fake_fs()
            .as_root()
            .with_fs_dir("/etc")
            .with_fs_dir("/etc/app");
        let fs = t.fs.as_mut().unwrap();
        fs.mkdir_node("/etc/app/a", 0o755, 0, 0);
        fs.mkdir_node("/etc/app/b", b, 0, 0);
        fs.put_file("/etc/app/f", b"x\n", f, 0, 0);
        t
    };
    for (b, f, want) in [
        (0o700, 0o640, [Change::None; 3]),
        (0o755, 0o640, [Change::None, Change::Changed, Change::None]),
        (0o700, 0o644, [Change::None, Change::None, Change::Changed]),
    ] {
        for m in [Mode::Plan, Mode::Apply] {
            let r = run_recipe_fake(&p, m, false, host(b, f));
            for (id, change) in ["d[0]", "d[1]", "f"].iter().zip(want) {
                let x = find(&r, id);
                assert_eq!(x.execution, Execution::Succeeded, "{id}: {:?}", x.reason);
                assert_eq!(x.change, change, "{id} {b:o} {f:o}");
            }
        }
    }
}

#[test]
fn every_type_with_a_mode_takes_an_expression_and_checks_its_value() {
    for (type_, with) in [
        ("file", "{ path: /etc/a, content: x, mode: \"{{ item.m }}\" }"),
        ("directory", "{ path: /etc/a, mode: \"{{ item.m }}\" }"),
        (
            "ini_file",
            "{ path: /etc/a.ini, settings: [{ section: s, key: k, value: v }], mode: \"{{ item.m }}\" }",
        ),
        (
            "file_merge",
            "{ path: /etc/a.conf, merge: line, line: x, create: true, mode: \"{{ item.m }}\" }",
        ),
    ] {
        ok(&one(type_, with, "{ m: \"0600\" }", ""));
        ok(&one(type_, with, "{ m: \"4755\" }", ""));
        for bad in ["\"644\"", "\"0688\"", "\"rw-r--r--\"", "\"\"", "420", "true", "[a]"] {
            let e = refused(&one(type_, with, &format!("{{ m: {bad} }}"), ""));
            assert_eq!(
                e,
                "r[0]: mode must resolve to a four-digit octal string such as \"0644\"",
                "{type_} {bad}"
            );
        }
        let e = refused(&one(type_, with, "{ x: 1 }", ""));
        assert!(e.contains("r[0]: cannot evaluate with.mode: missing_key"), "{e}");
    }
}

#[test]
fn mode_is_never_built_from_what_only_a_run_knows_or_from_a_secret() {
    let f = |mode: &str, when: &str| {
        one(
            "file",
            &format!("{{ path: /etc/a, content: x, mode: \"{mode}\" }}"),
            "a",
            when,
        )
    };
    // Whatever the `when` says: the rule is about the text.
    for when in ["", "false", "facts.os.family == 'redhat'"] {
        let e = refused(&f("{{ facts.os.family }}", when));
        assert!(e.contains("mode may not be built from facts"), "{e}");
        let e = refused(&f("{{ registers.x.stdout }}", when));
        assert!(e.contains("register"), "{e}");
        let body = format!(
            "version: 1\nvars:\n  s: {{ value: \"0600\", sensitive: true }}\n{}",
            f("{{ vars.s }}", when)
                .strip_prefix("version: 1\n")
                .unwrap()
        );
        let e = refused(&body);
        assert!(e.contains("mode may not be built from sensitive"), "{e}");
        assert!(!e.contains("0600"), "{e}");
    }
    // The literal rule is unchanged.
    let e = refused("version: 1\nresources:\n  - id: r\n    type: file\n    with: { path: /etc/a, content: x, mode: \"644\" }\n");
    assert!(
        e.contains("mode must be a quoted four-digit octal string, got \"644\""),
        "{e}"
    );
}

#[test]
fn a_value_from_an_item_is_held_to_the_rules_of_a_literal() {
    for (type_, with, good, bad, why) in [
        (
            "service",
            "{ name: a, state: \"{{ item }}\" }",
            "running",
            "runing",
            "service state must resolve",
        ),
        (
            "service",
            "{ name: a, state: running, enabled: \"{{ item }}\" }",
            "true",
            "\"yes\"",
            "must be a boolean",
        ),
        (
            "package",
            "{ name: a, state: \"{{ item }}\" }",
            "absent",
            "latest",
            "package state is required",
        ),
        (
            "package",
            "{ name: a, state: \"{{ item }}\" }",
            "present",
            "null",
            "package state is required",
        ),
        (
            "file",
            "{ path: /etc/a, state: \"{{ item }}\" }",
            "absent",
            "gone",
            "file state must resolve",
        ),
        (
            "directory",
            "{ path: /etc/a, state: \"{{ item }}\" }",
            "present",
            "3",
            "must be a string",
        ),
        (
            "link",
            "{ path: /etc/a, target: \"{{ item }}\" }",
            "/etc/b",
            "null",
            "link target is required",
        ),
        (
            "directory",
            "{ path: /etc/a, owner: \"{{ item }}\" }",
            "app",
            "\"\"",
            "invalid owner",
        ),
        (
            "directory",
            "{ path: /etc/a, group: \"{{ item }}\" }",
            "\"1000\"",
            "1000",
            "must be a string",
        ),
        (
            "user",
            "{ name: app, state: \"{{ item }}\" }",
            "present",
            "here",
            "user state must resolve",
        ),
        (
            "user",
            "{ name: app, system: \"{{ item }}\" }",
            "true",
            "\"true\"",
            "must be a boolean",
        ),
        (
            "group",
            "{ name: app, gid: \"{{ item }}\" }",
            "2000",
            "0",
            "gid must be between",
        ),
        (
            "sysctl",
            "{ name: vm.swappiness, value: \"{{ item }}\", state: present }",
            "10",
            "\"a\\nb\"",
            "value",
        ),
        (
            "systemd_timer",
            "{ name: t, on_boot_sec: 5min, state: \"{{ item }}\" }",
            "running",
            "on",
            "state must be running",
        ),
    ] {
        ok(&one(type_, with, good, ""));
        let e = refused(&one(type_, with, bad, ""));
        assert!(e.starts_with("r[0]: ") && e.contains(why), "{type_}: {e}");
        // D-01: also when only a run decides the `when`; not when it is
        // false in every run.
        let e = refused(&one(type_, with, bad, "facts.os.family == 'redhat'"));
        assert!(e.contains(why), "{type_}: {e}");
        ok(&one(type_, with, bad, "false"));
    }
    // `absent` needs no owner, so one is not judged (as in a run).
    ok(&one(
        "directory",
        "{ path: /etc/a, state: absent, owner: \"{{ item }}\" }",
        "\"\"",
        "",
    ));
}

#[test]
fn d01_a_missing_value_follows_what_the_when_is_in_every_run() {
    let d = |when: &str| {
        one(
            "directory",
            "{ path: /etc/a, owner: \"{{ item.owner }}\" }",
            "{ name: a, on: true, off: false, opt: null }",
            when,
        )
    };
    // True in every run: refused.
    for when in [
        "",
        "true",
        "item.on",
        "\"!defined(item.owner)\"",
        "defined(item.opt)",
        "item.opt is null",
        "\"(item.owner ?? 'x') == 'x'\"",
        "\"item.on || facts.os.family == 'redhat'\"",
        "\"facts.os.family == 'redhat' || item.on\"",
    ] {
        let e = refused(&d(when));
        assert!(
            e.contains("r[0]: cannot evaluate with.owner: missing_key"),
            "{when}: {e}"
        );
    }
    // False in every run: the resource is skipped, as before.
    for when in [
        "false",
        "item.off",
        "defined(item.owner)",
        "\"item.off && facts.os.family == 'redhat'\"",
        "\"facts.os.family == 'redhat' && item.off\"",
        "\"defined(item.owner) && item.owner == 'x'\"",
    ] {
        ok(&d(when));
    }
    // Only a run decides, or the `when` itself fails there: left to the run.
    for when in [
        "facts.os.family == 'redhat'",
        "\"facts.os.family == 'redhat' && item.on\"",
        "\"defined(facts.os.family)\"",
        "item.nokey == 'a'",
    ] {
        ok(&d(when));
    }
}

#[test]
fn d01_a_when_never_hides_a_structural_error() {
    for when in ["false", "item.off", "facts.os.family == 'redhat'"] {
        for (with, why) in [
            ("{ path: /etc/a, ownr: x }", "unknown field with.ownr"),
            ("{ path: relative }", "r"),
            ("{ path: /etc/a, mode: \"9\" }", "mode must be"),
            (
                "{ path: /etc/a, state: gone }",
                "state must be present or absent",
            ),
            ("{ owner: x }", "missing required field path"),
        ] {
            let e = refused(&one("directory", with, "{ off: false }", when));
            assert!(e.contains(why), "{when} {with}: {e}");
        }
    }
    let e = refused(&one("directory", "{ path: /etc/a }", "a", "\"item ==\""));
    assert!(e.contains("invalid when expression"), "{e}");
    let e = refused(&one("directory", "{ path: /etc/a }", "a", "\"1 == 'a'\""));
    assert!(e.contains("invalid when expression"), "{e}");
}

#[test]
fn d01_the_run_keeps_its_own_check_when_only_it_can_decide() {
    let body = |family: &str| {
        one(
            "directory",
            "{ path: /etc/a, mode: \"{{ item.m }}\" }",
            "{ n: a }",
            &format!("facts.os.family == '{family}'"),
        )
    };
    let host = || {
        FakeTarget::rocky9()
            .with_fake_fs()
            .as_root()
            .with_fs_dir("/etc")
    };
    let dir = trusted_root("sv-open");
    // False on this host: skipped.
    let p = write_recipe(&dir, "skip.yaml", &body("debian"));
    let r = run_recipe_fake(&p, Mode::Apply, false, host());
    assert_eq!(
        find(&r, "r[0]").disposition,
        Disposition::SkippedByCondition
    );
    // True on this host: the run refuses, nothing is created.
    let p = write_recipe(&dir, "run.yaml", &body("redhat"));
    let r = run_recipe_fake(&p, Mode::Apply, false, host());
    let res = find(&r, "r[0]");
    assert_eq!(res.execution, Execution::Failed);
    assert!(
        res.reason.as_deref().unwrap_or("").contains("missing_key"),
        "{:?}",
        res.reason
    );
}

#[test]
fn a_value_that_reads_a_fact_is_left_to_the_run() {
    ok(&one(
        "service",
        "{ name: a, state: \"{{ facts.os.family }}\" }",
        "a",
        "",
    ));
    ok(&one(
        "directory",
        "{ path: /etc/a, owner: \"{{ facts.os.family ?? item.none }}\" }",
        "{ a: 1 }",
        "",
    ));
}

/// A component that another recipe includes is validated on its own, without
/// the variables its including recipe declares. A run refuses it as before,
/// also a `mode`.
#[test]
fn a_variable_the_recipe_does_not_declare_is_left_to_the_run() {
    for field in ["owner", "mode"] {
        let body = format!("version: 1\nresources:\n  - id: r\n    type: directory\n    with: {{ path: /etc/a, {field}: \"{{{{ vars.later }}}}\" }}\n");
        ok(&body);
        let dir = trusted_root("sv-undeclared");
        let p = write_recipe(&dir, "r.yaml", &body);
        let host = FakeTarget::rocky9()
            .with_fake_fs()
            .as_root()
            .with_fs_dir("/etc");
        let r = run_recipe_fake(&p, Mode::Apply, false, host);
        let x = find(&r, "r");
        assert_eq!(x.execution, Execution::Failed);
        assert_eq!(x.change, Change::None);
        assert!(
            x.reason
                .as_deref()
                .unwrap_or("")
                .contains("undefined variable"),
            "{:?}",
            x.reason
        );
    }
}

#[test]
fn several_problems_are_reported_together_up_to_twenty() {
    let items = |n: usize| {
        (0..n)
            .map(|i| format!("{{ n: a{i}, s: runing }}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let with = "{ name: \"{{ item.n }}\", state: \"{{ item.s }}\" }";
    let e = refused(&one("service", with, &items(1), ""));
    assert_eq!(e, "r[0]: service state must resolve to running or stopped");
    for n in [2, 20] {
        let e = refused(&one("service", with, &items(n), ""));
        assert!(
            e.starts_with(&format!(
                "{n} resources have values that are not accepted: (1) r[0]: service state"
            )),
            "{e}"
        );
        assert!(
            e.contains(&format!("; ({n}) r[{}]: service state", n - 1)),
            "{e}"
        );
    }
    let e = refused(&one("service", with, &items(21), ""));
    assert!(
        e.starts_with(
            "21 resources have values that are not accepted, the first 20 are listed: (1) "
        ),
        "{e}"
    );
    assert!(
        e.contains("; (20) r[19]: ") && !e.contains("r[20]: "),
        "{e}"
    );
    // What a user sees: the same text, no escaped line break in it.
    let dir = trusted_root("sv-cli");
    let p = write_recipe(&dir, "r.yaml", &one("service", with, &items(2), ""));
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sinter"))
        .arg("validate")
        .arg(&p)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        "sinter: 2 resources have values that are not accepted: \
         (1) r[0]: service state must resolve to running or stopped; \
         (2) r[1]: service state must resolve to running or stopped\n"
    );
}

#[test]
fn no_message_holds_a_sensitive_value_or_expression() {
    const CANARY: &str = "SV-CANARY-NOT-REAL";
    // A sensitive resource whose item holds the value.
    let cases = [
        format!("version: 1\nresources:\n  - id: r\n    type: service\n    sensitive: true\n    with: {{ name: a, state: \"{{{{ item.s }}}}\" }}\n    loop: [{{ s: {CANARY} }}]\n"),
        format!("version: 1\nresources:\n  - id: r\n    type: directory\n    sensitive: true\n    with: {{ path: /etc/a, mode: \"{{{{ item.s }}}}\" }}\n    loop: [{{ s: {CANARY} }}]\n"),
        format!("version: 1\nresources:\n  - id: r\n    type: directory\n    sensitive: true\n    with: {{ path: /etc/a, owner: \"{{{{ item['{CANARY}'] }}}}\" }}\n    loop: [{{ s: 1 }}]\n"),
        // A sensitive variable.
        format!("version: 1\nvars:\n  s: {{ value: {CANARY}, sensitive: true }}\nresources:\n  - id: r\n    type: service\n    with: {{ name: a, state: \"{{{{ vars.s }}}}\" }}\n"),
        format!("version: 1\nvars:\n  s: {{ value: {{ a: 1 }}, sensitive: true }}\nresources:\n  - id: r\n    type: directory\n    with: {{ path: /etc/a, owner: \"{{{{ vars.s['{CANARY}'] }}}}\" }}\n"),
    ];
    let dir = trusted_root("sv-canary");
    for body in cases {
        let e = refused(&body);
        assert!(!e.contains(CANARY), "{e}");
        // Nor does anything the command prints, as text or JSON.
        let p = write_recipe(&dir, "r.yaml", &body);
        for format in ["text", "json"] {
            let out = std::process::Command::new(env!("CARGO_BIN_EXE_sinter"))
                .args(["validate", "--format", format])
                .arg(&p)
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(2));
            let all = format!("{out:?}");
            assert!(!all.contains(CANARY), "{all}");
        }
    }
    // Not sensitive: the value itself is still not repeated.
    let e = refused(&one(
        "service",
        "{ name: a, state: \"{{ item }}\" }",
        CANARY,
        "",
    ));
    assert!(!e.contains(CANARY), "{e}");
}

#[test]
fn yaml_and_toml_are_held_to_the_same_rules() {
    let toml = |m: &str| {
        format!("version = 1\n\n[[resources]]\nid = \"r\"\ntype = \"directory\"\nloop = [{{ m = {m} }}]\n[resources.with]\npath = \"/etc/a\"\nmode = \"{{{{ item.m }}}}\"\n")
    };
    let a = load("sv-toml", "r.toml", &toml("\"0750\"")).expect("TOML");
    let b = ok(&one(
        "directory",
        "{ path: /etc/a, mode: \"{{ item.m }}\" }",
        "{ m: \"0750\" }",
        "",
    ));
    assert_eq!(
        format!("{:?}", a.resources[0].mode),
        format!("{:?}", b.resources[0].mode)
    );
    for bad in ["750", "\"750\""] {
        let Err(e) = load("sv-toml", "r.toml", &toml(bad)) else {
            panic!("accepted: {bad}");
        };
        assert!(e.contains("mode must resolve to a four-digit"), "{e}");
    }
}
