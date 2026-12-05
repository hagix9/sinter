//! v1.18.0 T1: the template control syntax (`syntax: 2`, DESIGN §26.4.1,
//! design `vars-facts-when-register-template.md` §14) through the real load,
//! plan, apply and audit. Engine unit tests: src/resources/template2_tests.rs;
//! approval paths: src/main.rs (`t1_cli_*`).
#![cfg(unix)]

mod common;

use common::{trusted_root, write_recipe};
use sinter::audit::{run_audit, AuditResourceStatus};
use sinter::engine::{Engine, Mode, RunOptions, RunReport, TargetSpec};
use sinter::error::ErrorKind;
use sinter::executor::FakeTarget;
use sinter::model::{load_model, Model};
use sinter::result::{Change, DiffBody, Execution};
use std::path::{Path, PathBuf};

const CANARY: &str = "T1CANARY-0c7e51";

/// A recipe with one `syntax: 2` template `t` at /etc/app/app.conf.
fn recipe(label: &str, body: &str, vars_yaml: &str, extra_with: &str) -> PathBuf {
    let dir = trusted_root(label);
    std::fs::write(dir.join("app.conf.tmpl"), body).unwrap();
    write_recipe(
        &dir,
        "r.yaml",
        &format!(
            "version: 1\n{vars_yaml}resources:\n  - id: t\n    type: template\n    with:\n      path: /etc/app/app.conf\n      source: app.conf.tmpl\n      syntax: 2\n{extra_with}"
        ),
    )
}

fn target() -> FakeTarget {
    FakeTarget::ubuntu2404().with_fake_fs()
}

fn run_on(model: Model, mode: Mode, target: FakeTarget) -> RunReport {
    Engine::new(
        model,
        RunOptions {
            mode,
            sudo: true,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(target),
        },
    )
    .unwrap()
    .run()
    .unwrap_or_else(|e| panic!("{}", e.message))
}

fn load(r: &Path) -> Model {
    load_model(r).unwrap_or_else(|e| panic!("{}", e.message))
}

fn applied(r: &Path) -> (RunReport, String) {
    let report = run_on(load(r), Mode::Apply, target());
    let x = &report.resources[0];
    assert_eq!(x.execution, Execution::Succeeded, "{:?}", x.reason);
    let bytes = report
        .fake_fs
        .as_ref()
        .and_then(|f| f.file_bytes("/etc/app/app.conf"))
        .expect("written");
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    (report, text)
}

/// The planned content against an existing file.
fn planned(r: &Path) -> (RunReport, String) {
    let mut t = target();
    t.fs.as_mut()
        .unwrap()
        .put_file("/etc/app/app.conf", b"old\n", 0o644, 0, 0);
    let report = run_on(load(r), Mode::Plan, t);
    let text = match &report.resources[0].diff.as_ref().expect("a diff").body {
        DiffBody::Text { added, .. } => added.join("\n"),
        other => panic!("expected a text diff, got {other:?}"),
    };
    (report, text)
}

fn load_err(r: &Path) -> sinter::error::SinterError {
    match load_model(r) {
        Err(e) => e,
        Ok(_) => panic!("expected a load error"),
    }
}

const NGINX_VARS: &str = "vars:\n  vhosts:\n    value:\n      - { server_name: a.example, aliases: [www.a.example], tls: { cert: /etc/a.pem } }\n      - { server_name: b.example, aliases: [], tls: null }\n";
const NGINX_BODY: &str = "# managed\n{% for v in template.vhosts %}\nserver {\n  server_name {{ v.server_name }}{% if length(v.aliases) > 0 %} {{ v.aliases | join(\" \") }}{% endif %};\n{%- if v.tls is not null %}\n  ssl_certificate {{ v.tls.cert }};\n{%- endif %}\n}\n{% endfor %}";
const NGINX_OUT: &str = "# managed\n\nserver {\n  server_name a.example www.a.example;\n  ssl_certificate /etc/a.pem;\n}\n\nserver {\n  server_name b.example;\n}\n";

fn nginx(label: &str) -> PathBuf {
    recipe(
        label,
        NGINX_BODY,
        NGINX_VARS,
        "      vars:\n        vhosts: \"{{ vars.vhosts }}\"\n",
    )
}

#[test]
fn renders_on_apply_and_plan_the_same_bytes_and_is_idempotent() {
    let r = nginx("t1-nginx");
    let (_, text) = applied(&r);
    assert_eq!(text, NGINX_OUT);
    // Plan and apply use the same rules: the planned content is the same.
    let (_, plan) = planned(&r);
    assert_eq!(format!("{plan}\n"), NGINX_OUT);
    // Twice the same bytes, and a second apply changes nothing.
    let (_, again) = applied(&r);
    assert_eq!(again, text);
    let mut t = target();
    t.fs.as_mut()
        .unwrap()
        .put_file("/etc/app/app.conf", NGINX_OUT.as_bytes(), 0o644, 0, 0);
    let report = run_on(load(&r), Mode::Apply, t);
    assert_eq!(
        report.resources[0].change,
        Change::None,
        "{:?}",
        report.resources[0].reason
    );
}

#[test]
fn syntax_1_still_refuses_the_same_body() {
    let r = nginx("t1-syn1");
    let text = std::fs::read_to_string(&r)
        .unwrap()
        .replace("      syntax: 2\n", "");
    std::fs::write(&r, text).unwrap();
    let e = load_err(&r);
    assert!(e.message.contains("Jinja statement tag"), "{}", e.message);
    // And syntax: 1 is the same as no syntax.
    let text = std::fs::read_to_string(&r).unwrap().replace(
        "      source: app.conf.tmpl\n",
        "      source: app.conf.tmpl\n      syntax: 1\n",
    );
    std::fs::write(&r, text).unwrap();
    assert!(load_err(&r).message.contains("Jinja statement tag"));
}

/// T1 fail-closed correction: a body that is one interpolation of a list or
/// a map is a failure in both syntaxes, never an empty file.
#[test]
fn a_list_or_map_interpolation_is_a_failure_never_an_empty_file() {
    let vars = "vars:\n  list:\n    type: list\n    value: [a, b]\n  m:\n    type: map\n    value: {k: v}\n";
    for syntax in ["      syntax: 2\n", ""] {
        for body in ["{{ vars.list }}", "{{ vars.m }}"] {
            let r = recipe("t1-scalar", body, vars, "");
            let text = std::fs::read_to_string(&r)
                .unwrap()
                .replace("      syntax: 2\n", syntax);
            std::fs::write(&r, text).unwrap();
            let report = run_on(load(&r), Mode::Apply, target());
            let x = &report.resources[0];
            assert_eq!(x.execution, Execution::Failed, "{syntax:?} {body}");
            let reason = x.reason.as_deref().unwrap_or("");
            assert!(
                reason.contains("scalar, got"),
                "{syntax:?} {body}: {reason}"
            );
            assert!(report
                .fake_fs
                .as_ref()
                .and_then(|f| f.file_bytes("/etc/app/app.conf"))
                .is_none());
        }
    }
}

#[test]
fn facts_in_conditions_are_collected_and_read() {
    // The facts a syntax-2 body reads in `if` are collected (F4 fact refs);
    // otherwise they would be Unknown.
    let r = recipe(
        "t1-facts",
        "{% if facts.os.family == \"debian\" %}user www-data{% elif facts.os.family == \"redhat\" %}user apache{% else %}user nobody{% endif %}\n",
        "",
        "",
    );
    let m = load(&r);
    assert!(
        m.resources[0].fact_refs.bound.contains("os.family"),
        "{:?}",
        m.resources[0].fact_refs
    );
    let (_, text) = applied(&r);
    assert_eq!(text, "user www-data\n");
}

#[test]
fn with_vars_are_evaluated_and_not_warned_in_syntax_2() {
    let r = recipe(
        "t1-withvars",
        "port={{ template.port }} name={{ template.name | upper }}\n",
        "vars:\n  port:\n    type: int\n    value: 8080\n",
        "      vars:\n        port: \"{{ vars.port }}\"\n        name: web\n",
    );
    let m = load(&r);
    assert!(m.warnings.is_empty(), "{:?}", m.warnings);
    let (_, text) = applied(&r);
    assert_eq!(text, "port=8080 name=WEB\n");
}

#[test]
fn bad_syntax_values_and_vars_keys_are_refused_at_load() {
    for (with, part) in [
        (
            "      syntax: 3\n",
            "template syntax must be the literal integer 1 or 2",
        ),
        (
            "      syntax: \"2\"\n",
            "template syntax must be the literal integer 1 or 2",
        ),
        (
            "      syntax: true\n",
            "template syntax must be the literal integer 1 or 2",
        ),
        (
            "      vars:\n        __x: 1\n",
            "reserved for loop variables",
        ),
        ("      vars: [a]\n", "template vars must be a map"),
    ] {
        let dir = trusted_root("t1-badsyntax");
        std::fs::write(dir.join("t.tmpl"), "x\n").unwrap();
        let body = format!(
            "version: 1\nresources:\n  - id: t\n    type: template\n    with:\n      path: /etc/a\n      source: t.tmpl\n{}{}",
            if with.contains("syntax:") { "" } else { "      syntax: 2\n" },
            with
        );
        let r = write_recipe(&dir, "r.yaml", &body);
        let e = load_err(&r);
        assert_eq!(e.kind, ErrorKind::Schema, "{with}");
        assert!(e.message.contains(part), "{with}: {}", e.message);
    }
}

#[test]
fn body_errors_are_load_errors_with_position() {
    for (body, part) in [
        ("{% if true %}x\n", "if has no endif"),
        (
            "a\n{% include \"x\" %}\n",
            "line 2, column 1: template_unsupported",
        ),
        ("{% macro m() %}{% endmacro %}", "template_unsupported"),
        ("{% set x = 1 %}", "template_unsupported"),
        ("{{ vars.x | shell }}", "template_unknown_filter"),
        (
            "{% for vars in template.l %}{% endfor %}",
            "template_loop_variable",
        ),
        ("{{ x }}", "bare names are not allowed"),
        (
            &format!(
                "{}x{}",
                "{% if true %}".repeat(17),
                "{% endif %}".repeat(17)
            ),
            "template_too_deep",
        ),
    ] {
        let r = recipe("t1-bodyerr", body, "", "");
        let e = load_err(&r);
        assert_eq!(e.kind.exit_code(), 2, "{body}");
        assert!(e.message.contains(part), "{body}: {}", e.message);
        assert!(e.message.contains("app.conf.tmpl"), "{}", e.message);
    }
    // 1 MiB + 1 is refused at load (syntax 1 keeps the 16 MiB file limit).
    let big = "a".repeat(1024 * 1024 + 1);
    let e = load_err(&recipe("t1-big", &big, "", ""));
    assert!(e.message.contains("template_too_large"), "{}", e.message);
    let ok = "a".repeat(1024 * 1024);
    let (_, text) = applied(&recipe("t1-big-ok", &ok, "", ""));
    assert_eq!(text.len(), 1024 * 1024);
}

#[test]
fn undefined_names_are_found_in_every_branch_and_loop() {
    for body in [
        "{% if false %}{{ vars.nope }}{% endif %}",
        "{% if true %}{% else %}{{ vars.nope }}{% endif %}",
        "{% for x in vars.list %}{{ vars.nope }}{% endfor %}",
        "{% for x in vars.list %}{% else %}{{ template.nope }}{% endfor %}",
        "{% if vars.nope == 1 %}{% endif %}",
        "{% for x in vars.nope %}{% endfor %}",
        "{{ vars.list | join(vars.nope) }}",
    ] {
        let r = recipe("t1-undef", body, "vars:\n  list:\n    value: [a]\n", "");
        let e = load_err(&r);
        assert!(
            e.message.contains("undefined variable"),
            "{body}: {}",
            e.message
        );
    }
    // An optional variable must be guarded, in any branch.
    let vars = "vars:\n  opt:\n    type: string\n    optional: true\n";
    for body in [
        "{% if false %}{{ vars.opt }}{% endif %}",
        // The guard of an if covers its own branch only.
        "{% if defined(vars.opt) %}{% else %}{{ vars.opt }}{% endif %}",
        "{% if defined(vars.opt) %}{% endif %}{{ vars.opt }}",
        "{% if !defined(vars.opt) %}{{ vars.opt }}{% endif %}",
        "{% if defined(vars.opt) || true %}{{ vars.opt }}{% endif %}",
    ] {
        let r = recipe("t1-opt", body, vars, "");
        assert!(load_err(&r).message.contains("absent_unguarded"), "{body}");
    }
    for body in [
        "{{ vars.opt | default(\"d\") }}",
        "{% if defined(vars.opt) %}{{ vars.opt }}{% endif %}",
        "{% if true && defined(vars.opt) %}{% for x in template.l %}{{ vars.opt }}{% endfor %}{% endif %}",
        "{{ vars.opt ?? \"d\" }}",
    ] {
        let r = recipe("t1-opt-ok", body, vars, "      vars:\n        l: [a]\n");
        let (_, text) = applied(&r);
        assert!(text == "d" || text.is_empty(), "{body}: {text:?}");
    }
}

#[test]
fn obvious_type_errors_are_load_errors() {
    let vars =
        "vars:\n  list:\n    type: list\n    value: [a]\n  s:\n    type: string\n    value: x\n";
    for (body, part) in [
        (
            "{% if vars.list %}x{% endif %}",
            "an if condition must be a boolean, got list",
        ),
        (
            "{% if \"yes\" %}x{% endif %}",
            "must be a boolean, got string",
        ),
        (
            "{% if length(vars.list) %}x{% endif %}",
            "must be a boolean, got integer",
        ),
        (
            "{% for x in vars.s %}{% endfor %}",
            "a for source must be a list, got string",
        ),
        ("{{ \"a\" in 3 }}", "type_error"),
    ] {
        let r = recipe("t1-types", body, vars, "");
        let e = load_err(&r);
        assert!(e.message.contains(part), "{body}: {}", e.message);
    }
    // The run checks the rest: a value of the wrong type is a failure, never
    // an empty output.
    let r = recipe(
        "t1-types-run",
        "{% if template.flag %}x{% endif %}",
        "",
        "      vars:\n        flag: \"no\"\n",
    );
    let report = run_on(load(&r), Mode::Apply, target());
    let x = &report.resources[0];
    assert_eq!(x.execution, Execution::Failed);
    assert!(
        x.reason
            .as_deref()
            .unwrap_or("")
            .contains("must be a boolean, got string"),
        "{:?}",
        x.reason
    );
    assert!(report
        .fake_fs
        .as_ref()
        .and_then(|f| f.file_bytes("/etc/app/app.conf"))
        .is_none());
}

#[test]
fn registers_need_a_direct_dependency() {
    let dir = trusted_root("t1-reg");
    std::fs::write(
        dir.join("t.tmpl"),
        "{% if registers.p.stdout == \"x\" %}yes{% endif %}\n",
    )
    .unwrap();
    let r = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: p\n    type: command\n    with: { program: /bin/echo, register: p }\n  - id: t\n    type: template\n    with: { path: /etc/a, source: t.tmpl, syntax: 2 }\n",
    );
    let e = load_err(&r);
    assert!(
        e.message.contains("must be listed directly in depends_on"),
        "{}",
        e.message
    );
}

#[test]
fn a_sensitive_value_redacts_the_diff_and_the_errors() {
    let vars = format!(
        "vars:\n  pw:\n    value: {CANARY}\n    sensitive: true\n  on:\n    type: bool\n    value: true\n    sensitive: true\n"
    );
    // A secret only in a condition still makes the output sensitive.
    let r = recipe(
        "t1-sens-cond",
        "{% if vars.on %}enabled{% endif %}\n",
        &vars,
        "",
    );
    let mut t = target();
    t.fs.as_mut()
        .unwrap()
        .put_file("/etc/app/app.conf", b"old\n", 0o644, 0, 0);
    let report = run_on(load(&r), Mode::Plan, t);
    let res = &report.resources[0];
    assert!(res.sensitive, "the result is sensitive");
    let diff = format!("{:?}", res.diff);
    assert!(
        matches!(res.diff.as_ref().map(|d| &d.body), Some(DiffBody::Redacted)),
        "{diff}"
    );
    assert!(!diff.contains("enabled"), "{diff}");
    // Errors carry no secret and no body text.
    let r = recipe(
        "t1-sens-err",
        &format!("{CANARY}\n{{{{ vars.pw | indent(2) | join }}}}\n"),
        &vars,
        "",
    );
    let report = run_on(load(&r), Mode::Apply, target());
    let reason = report.resources[0].reason.clone().unwrap_or_default();
    assert!(reason.contains("value redacted"), "{reason}");
    assert!(!reason.contains(CANARY), "{reason}");
    // A load error of a sensitive template names no file and no text
    // (as in syntax 1, a template is sensitive when it says so or a `with`
    // or `when` value reads a sensitive variable).
    let r = recipe(
        "t1-sens-load",
        &format!("{{{{ vars.pw | {CANARY} }}}}"),
        &vars,
        "      vars:\n        k: \"{{ vars.pw }}\"\n",
    );
    let e = load_err(&r);
    assert!(!e.message.contains(CANARY), "{}", e.message);
    assert!(!e.message.contains("app.conf.tmpl"), "{}", e.message);
}

#[test]
fn audit_uses_the_same_rendering() {
    let r = nginx("t1-audit");
    let model = load(&r);
    let mut t = FakeTarget::ubuntu2404().with_fake_fs();
    t.fs.as_mut()
        .unwrap()
        .put_file("/etc/app/app.conf", NGINX_OUT.as_bytes(), 0o644, 0, 0);
    let engine = Engine::new(
        model,
        RunOptions {
            mode: Mode::Plan,
            sudo: true,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(t),
        },
    )
    .unwrap();
    let report = run_audit(engine).unwrap_or_else(|e| panic!("{}", e.message));
    assert_eq!(
        report.resources[0].status,
        AuditResourceStatus::Compliant,
        "{:?}",
        report.resources[0].reason
    );
}

#[test]
fn japanese_text_and_names() {
    let r = recipe(
        "t1-ja",
        "# 設定\n{% for 項目 in template.l %}{% endfor %}",
        "",
        "      vars:\n        l: [a]\n",
    );
    // Loop variable names are ASCII; Japanese text and values are fine.
    assert!(load_err(&r).message.contains("template_loop_variable"));
    let r = recipe(
        "t1-ja-ok",
        "# 設定\n{% for x in template.l %}名前={{ x }}\n{% endfor %}",
        "",
        "      vars:\n        l: [太郎, 花子]\n",
    );
    let (_, text) = applied(&r);
    assert_eq!(text, "# 設定\n名前=太郎\n名前=花子\n");
}

#[test]
fn no_file_program_or_network_access_from_a_template() {
    // There is no include / import, no function that reads a file or runs a
    // program, and no environment namespace: all are refused at load.
    for body in [
        "{% include \"/etc/passwd\" %}",
        "{% import \"x\" as y %}",
        "{% extends \"base\" %}",
        "{{ lookup(\"file\", \"/etc/passwd\") }}",
        "{{ env.HOME }}",
        "{{ vars.x | shell }}",
        "{{ vars.x | pipe(\"id\") }}",
        "{{ url(\"http://example.invalid\") }}",
    ] {
        let r = recipe("t1-noaccess", body, "vars:\n  x:\n    value: a\n", "");
        let e = load_err(&r);
        assert_eq!(e.kind.exit_code(), 2, "{body}: {}", e.message);
    }
}

/// Design §14.8: the plugin platform cannot reach the syntax-2 engine
/// (its rendering is `pub(super)` in `resources`); its sources do not name
/// it either.
#[test]
fn the_plugin_platform_does_not_reach_the_engine() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let engine = std::fs::read_to_string(root.join("src/resources/template2.rs")).unwrap();
    assert!(engine.contains("pub(super) fn render("));
    for entry in std::fs::read_dir(root.join("src/plugin")).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(!text.contains("template2"), "{}", p.display());
        assert!(!text.contains("render_template_body"), "{}", p.display());
    }
}
