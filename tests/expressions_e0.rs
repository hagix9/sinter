//! v1.18.0 E0: values and expressions (DESIGN §7.9) through the loader and
//! the engine: compatibility of the existing syntax, load-time errors
//! (limits, reserved names, static type errors) with sensitive redaction,
//! sensitivity derived through the new syntax, and plan/apply behavior of
//! structured references, `in`, `??` and Unknown on a fake target.
mod common;

use common::*;
use sinter::model::load_model;

fn load(label: &str, recipe: &str) -> Result<sinter::model::Model, String> {
    let dir = trusted_root(label);
    let p = write_recipe(&dir, "r.yaml", recipe);
    load_model(&p).map_err(|e| e.message)
}

const VARS: &str = "vars:\n  port:\n    value: 8080\n  name:\n    value: Web\n  roles:\n    value: [web, db]\n  cfg:\n    value:\n      enabled: true\n      limits: { nofile: 1024 }\n      vhosts:\n        - { server_name: a.example, port: 80 }\n        - { server_name: b.example, port: 8443 }\n  secret:\n    value: { key: E0_SENTINEL_VALUE_q7 }\n    sensitive: true\n";

fn file_with_when(when: &str) -> String {
    format!(
        "version: 1\n{VARS}resources:\n  - id: f\n    type: file\n    when: {when:?}\n    with:\n      path: /etc/e0-test\n      content: x\n"
    )
}

#[test]
fn existing_when_syntax_still_loads() {
    for when in [
        "vars.port == 8080",
        "vars.port >= 80 && vars.port < 65536",
        "!(vars.name == \"x\") || false",
        "facts.os.family == \"debian\"",
        "facts.os.version_major >= 9",
        "(vars.port != 1) && (vars.name != \"\")",
    ] {
        load("e0-compat", &file_with_when(when)).unwrap_or_else(|e| panic!("{when}: {e}"));
    }
}

#[test]
fn new_syntax_loads() {
    for when in [
        "vars.cfg.enabled && \"web\" in vars.roles",
        "vars.cfg.limits[\"nofile\"] >= 1024",
        "vars.cfg.vhosts[1].port == 8443",
        "(vars.cfg.missing ?? 3) == 3",
        "defined(vars.cfg.limits.nofile) && \"limits\" in vars.cfg",
        "length(vars.roles) > 0 && lower(vars.name) == \"web\"",
        "version_compare(facts.os.version, \">=\", \"9\")",
        "starts_with(facts.hostname, \"web\") || vars.cfg.vhosts[0].server_name is not null",
    ] {
        load("e0-new", &file_with_when(when)).unwrap_or_else(|e| panic!("{when}: {e}"));
    }
}

#[test]
fn limits_and_reserved_names_are_load_errors() {
    for (when, want) in [
        (format!("{}true", "!".repeat(33)), "expression_too_deep"),
        (
            format!("{}true{}", "(".repeat(33), ")".repeat(33)),
            "expression_too_deep",
        ),
        (
            format!("vars.port == {}", "1".repeat(4090)),
            "expression_too_long",
        ),
        (
            "outputs.app.web.addr == \"x\"".to_string(),
            "reserved_namespace",
        ),
        // v1.18.0 F3: `probes.<name>.<field>` is a reference now; an
        // undeclared probe is still a load error.
        ("probes.data.empty".to_string(), "is not a declared probe"),
        // v1.18.0 W1: `resources.<id>.<field>` is a reference now; one that
        // is not a direct dependency is still a load error.
        (
            "resources.web.changed".to_string(),
            "must be listed directly in depends_on",
        ),
        ("exec(\"id\") == 0".to_string(), "unknown_function"),
        (
            "vars.roles[vars.port] == 1".to_string(),
            "invalid_subscript",
        ),
    ] {
        let e = load("e0-limits", &file_with_when(&when)).unwrap_err();
        assert!(e.contains(want), "{want}: {e}");
    }
    // A template body is checked at load too.
    let dir = trusted_root("e0-tmpl-limit");
    std::fs::write(
        dir.join("t.tmpl"),
        format!("x={{{{ {}true }}}}\n", "!".repeat(40)),
    )
    .unwrap();
    let p = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: t\n    type: template\n    with:\n      path: /etc/e0-t\n      source: t.tmpl\n",
    );
    let e = load_model(&p).unwrap_err().message;
    assert!(e.contains("expression_too_deep"), "{e}");
}

#[test]
fn static_type_errors_are_found_at_load() {
    for when in [
        "lower(vars.port) == \"x\"",
        "\"web\" in vars.port",
        "length(vars.port) > 0",
        "keys(vars.roles) == 1",
        "1 in vars.name",
        "length(5) > 0",
        "defined(1)",
    ] {
        let e = load("e0-types", &file_with_when(when)).unwrap_err();
        assert!(e.contains("type_error"), "{when}: {e}");
    }
    // In a `with` value too.
    let r = format!(
        "version: 1\n{VARS}resources:\n  - id: f\n    type: file\n    with:\n      path: /etc/e0-test\n      content: \"{{{{ upper(vars.roles) }}}}\"\n"
    );
    let e = load("e0-types-with", &r).unwrap_err();
    assert!(e.contains("type_error"), "{e}");
}

#[test]
fn errors_about_sensitive_values_are_redacted_at_load() {
    for when in [
        "lower(vars.secret) == \"E0_SENTINEL_TEXT\"",
        "\"E0_SENTINEL_TEXT\" in vars.secret.key ?? outputs.x.y.z",
        "vars.secret.key == E0_SENTINEL_TEXT",
    ] {
        let e = load("e0-redact", &file_with_when(when)).unwrap_err();
        assert!(!e.contains("E0_SENTINEL"), "{when}: {e}");
        assert!(e.contains("value redacted"), "{when}: {e}");
    }
}

#[test]
fn sensitivity_is_derived_through_the_new_syntax() {
    // `with` values.
    for content in [
        "{{ vars.secret.key }}",
        "{{ vars.secret[\"key\"] }}",
        "{{ lower(vars.secret.key) }}",
        "{{ vars.secret.nope ?? \"d\" }}",
        "{{ \"x\" in vars.secret.key }}",
        "{{ length(vars.secret) }}",
    ] {
        let r = format!(
            "version: 1\n{VARS}resources:\n  - id: f\n    type: file\n    with:\n      path: /etc/e0-test\n      content: {content:?}\n"
        );
        let m = load("e0-derived", &r).unwrap_or_else(|e| panic!("{content}: {e}"));
        let f = &m.resources[0];
        assert!(f.derived_sensitive, "{content}");
    }
    // A template body.
    let dir = trusted_root("e0-derived-tmpl");
    std::fs::write(
        dir.join("t.tmpl"),
        "k={{ vars.secret[\"key\"] ?? \"none\" }}\n",
    )
    .unwrap();
    let p = write_recipe(
        &dir,
        "r.yaml",
        &format!(
            "version: 1\n{VARS}resources:\n  - id: t\n    type: template\n    with:\n      path: /etc/e0-t\n      source: t.tmpl\n"
        ),
    );
    let m = load_model(&p).unwrap();
    assert!(m.resources[0].derived_sensitive);
}

#[test]
fn static_identifiers_still_refuse_facts_through_the_new_syntax() {
    // A path (a static identifier) may not be built from facts, also when
    // the fact sits inside a function or `??`.
    for path in [
        "/etc/{{ lower(facts.hostname) }}",
        "/etc/{{ vars.cfg.missing ?? facts.hostname }}",
    ] {
        let r = format!(
            "version: 1\n{VARS}resources:\n  - id: f\n    type: file\n    with:\n      path: {path:?}\n      content: x\n"
        );
        let e = load("e0-static", &r).unwrap_err();
        assert!(e.contains("facts"), "{path}: {e}");
    }
    // Static structured variables do form identifiers.
    let r = format!(
        "version: 1\n{VARS}resources:\n  - id: f\n    type: file\n    with:\n      path: \"/etc/{{{{ vars.cfg.vhosts[0].server_name }}}}.conf\"\n      content: x\n"
    );
    let m = load("e0-static-ok", &r).unwrap();
    assert_eq!(m.resources[0].path.as_deref(), Some("/etc/a.example.conf"));
}

#[test]
fn register_references_need_the_producer_in_depends_on_through_the_new_syntax() {
    let r = "version: 1\nresources:\n  - id: probe\n    type: command\n    with:\n      program: /bin/true\n      register: p\n  - id: f\n    type: file\n    when: \"(registers.p[\\\"exit_code\\\"] ?? 1) == 0\"\n    with:\n      path: /etc/e0-test\n      content: x\n";
    let e = load("e0-reg", r).unwrap_err();
    assert!(e.contains("depends_on"), "{e}");
}

#[cfg(target_os = "linux")]
mod run {
    use super::*;
    use sinter::engine::Mode;
    use sinter::result::Change;

    #[test]
    fn plan_and_apply_with_structured_values() {
        let dir = trusted_root("e0-run");
        let on = dir.join("on");
        let off = dir.join("off");
        std::fs::write(
            dir.join("t.tmpl"),
            "server_name {{ vars.cfg.vhosts[1].server_name }};\nnofile {{ vars.cfg.limits[\"nofile\"] }}\nmissing {{ vars.cfg.nope ?? \"default\" }}\n",
        )
        .unwrap();
        let recipe = write_recipe(
            &dir,
            "r.yaml",
            &format!(
                "version: 1\n{VARS}resources:\n  - id: on\n    type: template\n    when: \"vars.cfg.enabled && \\\"web\\\" in vars.roles\"\n    with:\n      path: {}\n      source: t.tmpl\n  - id: off\n    type: file\n    when: \"\\\"cache\\\" in vars.roles\"\n    with:\n      path: {}\n      content: x\n",
                on.display(),
                off.display()
            ),
        );
        let plan = run_recipe(&recipe, Mode::Plan, false);
        assert_eq!(
            find(&plan, "on").change,
            Change::Changed,
            "{:?}",
            find(&plan, "on")
        );
        let r = run_recipe(&recipe, Mode::Apply, false);
        assert_success(&r);
        assert_eq!(
            std::fs::read_to_string(&on).unwrap(),
            "server_name b.example;\nnofile 1024\nmissing default\n"
        );
        assert!(!off.exists(), "a false `in` skips the resource");
    }

    #[test]
    fn unknown_register_stays_unknown_through_coalesce_and_in() {
        // In plan a command is not run, so its register is Unknown: `??`
        // and `in` do not turn it into a default or false.
        let dir = trusted_root("e0-unknown");
        let out = dir.join("f");
        let recipe = write_recipe(
            &dir,
            "r.yaml",
            &format!(
                "version: 1\nresources:\n  - id: probe\n    type: command\n    with:\n      program: /bin/echo\n      args: [hello]\n      register: p\n  - id: f\n    type: file\n    depends_on: [probe]\n    when: \"(registers.p.stdout ?? \\\"\\\") != \\\"\\\" && \\\"hello\\\" in registers.p[\\\"stdout\\\"]\"\n    with:\n      path: {}\n      content: x\n",
                out.display()
            ),
        );
        let plan = run_recipe(&recipe, Mode::Plan, false);
        let f = find(&plan, "f");
        assert!(f.unknown, "{:?}", f);
        assert_eq!(f.change, Change::None, "{:?}", f);
        assert_eq!(
            f.reason.as_deref(),
            Some("condition is Unknown in plan"),
            "{:?}",
            f
        );
        assert!(!out.exists());
        let r = run_recipe(&recipe, Mode::Apply, false);
        assert_success(&r);
        assert!(out.exists(), "apply evaluates the real register");
    }
}

#[test]
fn many_unclosed_interpolation_openers_load_in_linear_time() {
    // M-2: 300,000 unclosed `{{` in one value. One scan to the end per
    // opener (as before) would be about 1.4e11 character visits per pass,
    // and the loader makes several passes; the closing table is one pass.
    let openers = "{{ ".repeat(300_000);
    assert!(sinter::model::extract_interpolation_exprs(&openers).is_empty());
    let r = format!(
        "version: 1\nresources:\n  - id: f\n    type: file\n    with:\n      path: /etc/e0-test\n      content: \"{openers}\"\n"
    );
    // An unclosed `{{` in content is plain text to the loader's scans;
    // evaluation reports it, since v1.20.0 (S2) already when the recipe is
    // loaded (a run always failed on it).
    let m = load("e0-unclosed", &r).unwrap_err();
    assert_eq!(
        m,
        "f: cannot evaluate with.content: unterminated interpolation {{ ... }}"
    );
}

/// RECHECK R-3: a loop of 16 instances whose total size is exactly the limit
/// loads; one byte more is refused before any instance is copied.
#[test]
fn loop_expansion_is_bounded_per_load() {
    use sinter::model::{loop_instance_bytes, MAX_LOOP_EXPANSION_BYTES};
    use sinter::value::Value;
    use std::collections::BTreeMap;
    let path = "/tmp/e0-loop-{{ item }}";
    let items: Vec<String> = (b'a'..=b'p').map(|c| (c as char).to_string()).collect();
    assert_eq!(items.len(), 16);
    // Size of one instance with an empty content and a one-byte item.
    let mut with = BTreeMap::new();
    with.insert("path".to_string(), Value::Str(path.to_string()));
    with.insert("content".to_string(), Value::Str(String::new()));
    let base = loop_instance_bytes(&with, &Value::Str("a".into()));
    let content_len = MAX_LOOP_EXPANSION_BYTES / 16 - base;
    let content = "x".repeat(content_len);
    with.insert("content".to_string(), Value::Str(content.clone()));
    assert_eq!(
        16 * loop_instance_bytes(&with, &Value::Str("a".into())),
        MAX_LOOP_EXPANSION_BYTES
    );
    let recipe = |items: &[String]| {
        format!(
            "version: 1\nresources:\n  - id: f\n    type: file\n    loop: [{}]\n    with:\n      path: \"{path}\"\n      content: {content}\n",
            items.join(", ")
        )
    };
    let m = load("e0-loop-at-limit", &recipe(&items)).unwrap();
    assert_eq!(m.resources.len(), 16);
    let mut over = items.clone();
    over[15] = "pq".to_string();
    let e = load("e0-loop-over", &recipe(&over)).unwrap_err();
    assert!(e.starts_with("f: loop_expansion_limit:"), "{e}");
    assert!(!e.contains("xxxx"), "the message carries no content: {e}");
}
