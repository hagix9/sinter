//! Unit tests of the `syntax: 2` template engine (v1.18.0 T1, design §14.9,
//! §14.10). End-to-end tests (load, plan, apply, audit, approval paths):
//! tests/template_control.rs and src/main.rs.

use super::*;
use crate::expressions::{EvalVal, Scope};
use crate::value::Value;
use std::collections::{BTreeMap, BTreeSet};

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

fn list(v: Vec<Value>) -> Value {
    Value::List(v)
}

fn map(kv: &[(&str, Value)]) -> Value {
    Value::Map(kv.iter().map(|(k, v)| (k.to_string(), v.clone())).collect())
}

struct Fx {
    vars: BTreeMap<String, EvalVal>,
    absent: BTreeSet<String>,
    tvars: BTreeMap<String, EvalVal>,
}

impl Fx {
    fn new() -> Fx {
        Fx {
            vars: BTreeMap::new(),
            absent: BTreeSet::new(),
            tvars: BTreeMap::new(),
        }
    }
    fn var(mut self, k: &str, v: Value) -> Fx {
        self.vars.insert(k.into(), EvalVal::known(v));
        self
    }
    fn secret(mut self, k: &str, v: Value) -> Fx {
        self.vars.insert(k.into(), EvalVal::known_sensitive(v));
        self
    }
    fn unknown(mut self, k: &str) -> Fx {
        self.vars.insert(k.into(), EvalVal::unknown());
        self
    }
    fn absent(mut self, k: &str) -> Fx {
        self.absent.insert(k.into());
        self
    }
    fn tvar(mut self, k: &str, v: Value) -> Fx {
        self.tvars.insert(k.into(), EvalVal::known(v));
        self
    }
    fn render_with(&self, body: &str, limits: Limits) -> Result<Rendered, TemplateError> {
        let t = parse(body)?;
        let scope = Scope {
            vars: Some(&self.vars),
            absent_vars: Some(&self.absent),
            facts: None,
            registers: None,
            resources: None,
            item: None,
            result: None,
            template: None,
            unresolved: None,
        };
        render(&t, &scope, self.tvars.clone(), limits)
    }
    fn render(&self, body: &str) -> Result<Rendered, TemplateError> {
        self.render_with(body, Limits::default())
    }
    fn text(&self, body: &str) -> String {
        match self.render(body) {
            Ok(Rendered::Text { text, .. }) => text,
            Ok(Rendered::Unknown) => panic!("unknown for {body:?}"),
            Err(e) => panic!("error for {body:?}: {}", e.message()),
        }
    }
    fn err(&self, body: &str) -> TemplateError {
        match self.render(body) {
            Err(e) => e,
            Ok(r) => panic!("expected an error for {body:?}, got {r:?}"),
        }
    }
    fn sensitive(&self, body: &str) -> bool {
        match self.render(body) {
            Ok(Rendered::Text { sensitive, .. }) => sensitive,
            other => panic!("{other:?}"),
        }
    }
}

fn parse_err(body: &str) -> TemplateError {
    match parse(body) {
        Err(e) => e,
        Ok(_) => panic!("expected a parse error for {body:?}"),
    }
}

// ---------------------------------------------------------------------------
// Normal templates (design §14.9)
// ---------------------------------------------------------------------------

#[test]
fn nginx_vhosts_for_if_join() {
    let fx = Fx::new().tvar(
        "vhosts",
        list(vec![
            map(&[
                ("server_name", s("a.example")),
                ("aliases", list(vec![s("www.a.example"), s("a2.example")])),
                ("tls", map(&[("cert", s("/etc/a.pem"))])),
            ]),
            map(&[
                ("server_name", s("b.example")),
                ("aliases", list(vec![])),
                ("tls", Value::Null),
            ]),
        ]),
    );
    let body = "{% for v in template.vhosts %}server {\n  server_name {{ v.server_name }} {{ v.aliases | join(\" \") }};\n{% if v.tls is not null %}  ssl_certificate {{ v.tls.cert }};\n{% endif %}}\n{% endfor %}";
    assert_eq!(
        fx.text(body),
        "server {\n  server_name a.example www.a.example a2.example;\n  ssl_certificate /etc/a.pem;\n}\nserver {\n  server_name b.example ;\n}\n"
    );
}

#[test]
fn os_branches_if_elif_else_and_indent() {
    for (fam, want) in [
        ("debian", "user www-data\n"),
        ("redhat", "user apache\n"),
        ("suse", "user nobody\n"),
    ] {
        let fx = Fx::new().var("family", s(fam));
        let body = "{% if vars.family == \"debian\" %}user www-data\n{% elif vars.family == \"redhat\" %}user apache\n{% else %}user nobody\n{% endif %}";
        assert_eq!(fx.text(body), want, "{fam}");
    }
    let fx = Fx::new().var("block", s("a\nb\n\nc"));
    assert_eq!(
        fx.text("x:\n  {{ vars.block | indent(2) }}"),
        "x:\n  a\n  b\n\n  c"
    );
    assert_eq!(
        fx.text("{{ vars.block | indent(4, first=true) }}"),
        "    a\n    b\n\n    c"
    );
    assert_eq!(
        fx.text("{{ vars.block | indent(1, true) }}"),
        " a\n b\n\n c"
    );
}

#[test]
fn chrony_whitespace_control_leaves_no_blank_lines() {
    let fx = Fx::new().var("ntp", list(vec![s("0.pool"), s("1.pool")]));
    let body = "# chrony\n{%- for srv in vars.ntp %}\nserver {{ srv }} iburst\n{%- endfor %}\n";
    assert_eq!(
        fx.text(body),
        "# chrony\nserver 0.pool iburst\nserver 1.pool iburst\n"
    );
    // Both markers and comments.
    assert_eq!(fx.text("a   {#- note -#}   b"), "ab");
    assert_eq!(fx.text("a  {{- \"x\" -}}  b"), "axb");
    assert_eq!(fx.text("a {# c #} b"), "a  b");
}

#[test]
fn samba_shares_items_pairs_and_default() {
    let fx = Fx::new().var(
        "shares",
        map(&[
            ("public", map(&[("path", s("/srv/pub")), ("ro", s("yes"))])),
            ("data", map(&[("path", s("/srv/data"))])),
        ]),
    );
    let body = "{% for name, share in items(vars.shares) %}[{{ name }}]\npath = {{ share.path }}\nread only = {{ share.ro | default(\"no\") }}\n{% endfor %}";
    // Keys in byte order: data before public (deterministic).
    assert_eq!(
        fx.text(body),
        "[data]\npath = /srv/data\nread only = no\n[public]\npath = /srv/pub\nread only = yes\n"
    );
}

#[test]
fn haproxy_nested_for_and_loop_fields() {
    let fx = Fx::new().var(
        "backends",
        list(vec![
            map(&[
                ("name", s("web")),
                ("servers", list(vec![s("192.0.2.1"), s("192.0.2.2")])),
            ]),
            map(&[("name", s("api")), ("servers", list(vec![s("192.0.2.11")]))]),
        ]),
    );
    let body = "{% for b in vars.backends %}backend {{ b.name }}\n{% for srv in b.servers %}  server s{{ loop.index }} {{ srv }}{% if loop.last %} # last of {{ loop.length }}{% endif %}\n{% endfor %}{% if !loop.last %}\n{% endif %}{% endfor %}";
    assert_eq!(
        fx.text(body),
        "backend web\n  server s1 192.0.2.1\n  server s2 192.0.2.2 # last of 2\n\nbackend api\n  server s1 192.0.2.11 # last of 1\n"
    );
    // The outer loop's fields come back after an inner loop.
    let fx = Fx::new().var("xs", list(vec![s("a"), s("b")]));
    assert_eq!(
        fx.text("{% for x in vars.xs %}{% for y in vars.xs %}{% endfor %}{{ loop.index0 }}{{ loop.first }}{% endfor %}"),
        "0true1false"
    );
}

#[test]
fn environment_difference_without_dynamic_subscripts() {
    // E0 subscripts are literals (design §4.2): `m[vars.environment]` is a
    // parse error, never a silent miss. The stg/prod difference is written
    // with a loop over items() and a comparison.
    let fx = Fx::new().var("environment", s("stg")).var(
        "workers_by_env",
        map(&[("stg", Value::Int(2)), ("prod", Value::Int(8))]),
    );
    let e = parse_err("workers {{ vars.workers_by_env[vars.environment] }}");
    assert!(e.message().contains("invalid_subscript"), "{}", e.message());
    assert_eq!(
        fx.text("workers {% for env, n in items(vars.workers_by_env) %}{% if env == vars.environment %}{{ n }}{% endif %}{% endfor %}"),
        "workers 2"
    );
    assert_eq!(fx.text("{{ vars.workers_by_env[\"prod\"] }}"), "8");
}

#[test]
fn for_else_and_raw() {
    let fx = Fx::new().var("xs", list(vec![]));
    assert_eq!(
        fx.text("{% for x in vars.xs %}{{ x }}{% else %}none{% endfor %}"),
        "none"
    );
    assert_eq!(
        fx.text("{% raw %}{{ not }} {% if %}{% endraw %}"),
        "{{ not }} {% if %}"
    );
    assert_eq!(fx.text("a {%- raw -%}  x  {%- endraw -%} b"), "axb");
    // Outside markers never trim raw content.
    assert_eq!(fx.text("{% raw %}x  {% endraw %}{{- \"y\" }}"), "x  y");
    // Syntax 1's escape stays.
    assert_eq!(fx.text("\\{{ x }}"), "{{ x }}");
}

#[test]
fn every_filter() {
    let fx = Fx::new()
        .var("n", Value::Int(3))
        .var("f", Value::Float(2.0))
        .var("b", Value::Bool(true))
        .var("name", s("  Web  "))
        .var("xs", list(vec![s("b"), s("a"), s("c")]))
        .var(
            "ns",
            list(vec![Value::Int(10), Value::Float(2.5), Value::Int(-1)]),
        )
        .var("m", map(&[("k2", Value::Int(2)), ("k1", Value::Int(1))]))
        .var("q", s("say \"hi\" \\ bye"))
        .var("nul", Value::Null);
    for (body, want) in [
        ("{{ vars.name | trim }}", "Web"),
        ("{{ vars.name | trim | lower }}", "web"),
        ("{{ vars.name | upper | trim }}", "WEB"),
        ("{{ vars.xs | length }}", "3"),
        ("{{ vars.xs | sort | join(\",\") }}", "a,b,c"),
        ("{{ vars.xs | join }}", "bac"),
        ("{{ vars.ns | sort | join(\" \") }}", "-1 2.5 10"),
        ("{{ vars.m | keys | join(\",\") }}", "k1,k2"),
        ("{{ vars.m | values | join(\",\") }}", "1,2"),
        ("{{ vars.m | items | length }}", "2"),
        ("{{ vars.q | quote }}", "\"say \\\"hi\\\" \\\\ bye\""),
        ("{{ vars.n | string | quote }}", "\"3\""),
        ("{{ vars.f | string }}", "2.0"),
        ("{{ vars.b }}", "true"),
        ("{{ vars.nul | default(\"d\") }}", "d"),
        ("{{ vars.n | default(\"d\") }}", "3"),
        ("{{ vars.xs | sort | join(\"-\") | upper }}", "A-B-C"),
        ("{{ vars.xs | join(\"\") | length }}", "3"),
        ("{{ vars.nul | string | default(\"x\") }}", "null"),
        (
            "{{ vars.xs | sort | join(\",\") | default(\"x\") }}",
            "a,b,c",
        ),
    ] {
        assert_eq!(fx.text(body), want, "{body}");
    }
}

#[test]
fn scalar_types_render_canonically() {
    let fx = Fx::new()
        .var("i", Value::Int(-42))
        .var("f", Value::Float(1.5))
        .var("g", Value::Float(3.0))
        .var("t", Value::Bool(false))
        .var("z", Value::Null);
    assert_eq!(
        fx.text("{{ vars.i }} {{ vars.f }} {{ vars.g }} {{ vars.t }} {{ vars.z }}"),
        "-42 1.5 3.0 false null"
    );
}

#[test]
fn optional_absent_and_unknown() {
    let fx = Fx::new().absent("opt").unknown("later").var("x", s("v"));
    assert_eq!(fx.text("{{ vars.opt ?? \"d\" }}"), "d");
    assert_eq!(fx.text("{{ vars.opt | default(\"d\") }}"), "d");
    assert_eq!(
        fx.text("{% if defined(vars.opt) %}set{% else %}unset{% endif %}"),
        "unset"
    );
    // Reading it unguarded is an error, never an empty string.
    let e = fx.err("[{{ vars.opt }}]");
    assert!(e.message().contains("absent_unguarded"), "{}", e.message());
    // Unknown anywhere makes the whole rendering Unknown.
    for body in [
        "{{ vars.later }}",
        "{% if vars.later == \"x\" %}a{% endif %}",
        "{% for x in vars.later %}{% endfor %}",
        "a{{ vars.x }}{{ vars.later | default(\"d\") }}",
        "{{ vars.x | join(vars.later) }}",
    ] {
        assert!(matches!(fx.render(body), Ok(Rendered::Unknown)), "{body}");
    }
    // An undefined name is an error (the load refuses it first).
    let e = fx.err("{{ vars.nope }}");
    assert!(
        e.message().contains("undefined variable"),
        "{}",
        e.message()
    );
}

#[test]
fn japanese_and_utf8() {
    let fx = Fx::new()
        .var("名前", s("値"))
        .var("xs", list(vec![s("一"), s("二")]));
    assert_eq!(
        fx.text("こんにちは {{ vars.名前 }}{% for x in vars.xs %}・{{ x }}{% endfor %}"),
        "こんにちは 値・一・二"
    );
    assert_eq!(fx.text("{{ \"日本語\" | length }}"), "3");
    // Positions count characters.
    let e = parse_err("日本語\nあい{% bogus %}");
    assert_eq!(e.pos, Some((2, 3)));
    // CRLF bodies keep their line ends.
    assert_eq!(fx.text("a\r\n{% if true %}b\r\n{% endif %}"), "a\r\nb\r\n");
}

#[test]
fn empty_input_and_plain_text() {
    let fx = Fx::new();
    assert_eq!(fx.text(""), "");
    assert_eq!(fx.text("plain\n"), "plain\n");
    assert_eq!(fx.text("no newline"), "no newline");
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[test]
fn bad_syntax_is_refused_at_parse() {
    for (body, code, part) in [
        ("{% if true %}x", "template_syntax", "if has no endif"),
        (
            "{% for x in vars.y %}",
            "template_syntax",
            "for has no endfor",
        ),
        ("{% endif %}", "template_syntax", "endif without"),
        ("{% else %}", "template_syntax", "else without"),
        (
            "{% if true %}{% endfor %}",
            "template_syntax",
            "endfor without",
        ),
        (
            "{% if true %}{% else %}{% elif true %}{% endif %}",
            "template_syntax",
            "elif without",
        ),
        (
            "{% if true %}{% else %}{% else %}{% endif %}",
            "template_syntax",
            "else without",
        ),
        (
            "{% if %}{% endif %}",
            "template_syntax",
            "needs a condition",
        ),
        ("{% endif x %}", "template_syntax", "takes nothing"),
        ("a {% if x", "template_syntax", "no closing `%}`"),
        ("a {{ x", "template_syntax", "no closing `}}`"),
        ("a {# x", "template_syntax", "no closing `#}`"),
        ("{% raw %}x", "template_syntax", "no `{% endraw %}`"),
        ("{% endraw %}", "template_syntax", "endraw without"),
        ("{% %}", "template_syntax", "empty statement"),
        ("{% while x %}", "template_syntax", "unknown statement"),
        (
            "{% for in xs %}{% endfor %}",
            "template_syntax",
            "expected `for NAME",
        ),
        (
            "{% for x xs %}{% endfor %}",
            "template_syntax",
            "expected `for NAME",
        ),
        (
            "{% for a, b, c in xs %}{% endfor %}",
            "template_syntax",
            "expected `for NAME",
        ),
        (
            "{{ vars.x | nope }}",
            "template_unknown_filter",
            "not a template filter",
        ),
        (
            "{{ vars.x | join(\",\", \".\") }}",
            "template_syntax",
            "takes 0 to 1",
        ),
        ("{{ vars.x | default }}", "template_syntax", "takes 1"),
        ("{{ vars.x | indent }}", "template_syntax", "takes 1 to 2"),
        ("{{ vars.x | lower( }}", "template_syntax", "expected )"),
        (
            "{{ vars.x | a | b | c | d | e | f | g | h | i }}",
            "template_syntax",
            "more than 8 filters",
        ),
        (
            "{{ x }}",
            "template_expression",
            "bare names are not allowed",
        ),
        (
            "{{ vars.x + 1 }}",
            "template_expression",
            "unexpected character",
        ),
        (
            "{% for x in vars.xs %}{{ loop.cycle }}{% endfor %}",
            "template_syntax",
            "loop has only",
        ),
        ("{{ loop.index }}", "template_expression", "bare names"),
        ("{{ template.__x }}", "template_reserved_name", "reserved"),
    ] {
        let e = parse_err(body);
        assert_eq!(e.code, code, "{body}: {}", e.message());
        assert!(e.message().contains(part), "{body}: {}", e.message());
        assert!(e.pos.is_some(), "{body}: a position");
    }
}

#[test]
fn include_macro_and_friends_are_refused() {
    for kw in [
        "include \"x\"",
        "import \"x\" as y",
        "from \"x\" import y",
        "extends \"base\"",
        "block b",
        "macro m()",
        "call m()",
        "set x = 1",
        "with x = 1",
        "filter upper",
        "autoescape true",
        "do x",
        "break",
        "continue",
    ] {
        let e = parse_err(&format!("a {{% {kw} %}} b"));
        assert_eq!(e.code, "template_unsupported", "{kw}");
        assert!(e.message().contains("not supported"), "{}", e.message());
    }
}

#[test]
fn loop_variables_cannot_shadow() {
    for (body, part) in [
        ("{% for vars in xs %}{% endfor %}", "namespace"),
        ("{% for facts in vars.xs %}{% endfor %}", "namespace"),
        ("{% for item in vars.xs %}{% endfor %}", "namespace"),
        ("{% for loop in vars.xs %}{% endfor %}", "namespace"),
        ("{% for length in vars.xs %}{% endfor %}", "namespace"),
        (
            "{% for x in vars.xs %}{% for x in vars.xs %}{% endfor %}{% endfor %}",
            "already bound",
        ),
        ("{% for k, k in vars.xs %}{% endfor %}", "must differ"),
        (
            "{% for __x in vars.xs %}{% endfor %}",
            "not a loop variable name",
        ),
        (
            "{% for 名前 in vars.xs %}{% endfor %}",
            "not a loop variable name",
        ),
        (
            "{% for 1x in vars.xs %}{% endfor %}",
            "not a loop variable name",
        ),
    ] {
        let e = parse_err(body);
        assert_eq!(e.code, "template_loop_variable", "{body}");
        assert!(e.message().contains(part), "{body}: {}", e.message());
    }
    // A loop variable is out of scope after its loop and in its else body.
    for body in [
        "{% for x in vars.xs %}{% endfor %}{{ x }}",
        "{% for x in vars.xs %}{% else %}{{ x }}{% endfor %}",
        "{% for x in vars.xs %}{% else %}{{ loop.index }}{% endfor %}",
    ] {
        let e = parse_err(body);
        assert!(
            e.message().contains("bare names"),
            "{body}: {}",
            e.message()
        );
    }
    // Sibling loops may reuse a name.
    let fx = Fx::new().var("xs", list(vec![s("a")]));
    assert_eq!(
        fx.text(
            "{% for x in vars.xs %}{{ x }}{% endfor %}{% for x in vars.xs %}{{ x }}{% endfor %}"
        ),
        "aa"
    );
}

#[test]
fn loop_name_rewrite_respects_strings_members_and_calls() {
    let fx = Fx::new()
        .var("xs", list(vec![map(&[("v", s("in")), ("name", s("N"))])]))
        .var("m", list(vec![map(&[("v", s("member"))])]));
    // A string literal that spells the name, a member `.v` after `]`, and
    // `vars.v` are not the loop variable.
    assert_eq!(
        fx.text("{% for v in vars.xs %}{{ \"v\" }} {{ 'v.name' }} {{ vars.m[0].v }} {{ v.v }} {{ v[\"name\"] }}{% endfor %}"),
        "v v.name member in N"
    );
    // A name that only starts like the loop variable is not it.
    let fx = Fx::new()
        .var("xs", list(vec![s("a")]))
        .var("v2", s("other"));
    assert_eq!(
        fx.text("{% for v in vars.xs %}{{ vars.v2 }}{{ v }}{% endfor %}"),
        "othera"
    );
}

#[test]
fn bad_types_are_errors_never_empty() {
    let fx = Fx::new()
        .var("xs", list(vec![s("a"), map(&[])]))
        .var("m", map(&[("a", Value::Int(1))]))
        .var("n", Value::Int(1))
        .var("str", s("x"))
        .var("mixed", list(vec![s("a"), Value::Int(1)]));
    for (body, part) in [
        ("{{ vars.xs }}", "must produce a scalar, got list"),
        ("{{ vars.m }}", "must produce a scalar, got map"),
        (
            "{% if vars.xs %}x{% endif %}",
            "must be a boolean, got list",
        ),
        (
            "{% if vars.str %}x{% endif %}",
            "must be a boolean, got string",
        ),
        (
            "{% if vars.n %}x{% endif %}",
            "must be a boolean, got integer",
        ),
        (
            "{% for x in vars.m %}{% endfor %}",
            "for needs a list, got map",
        ),
        (
            "{% for x in vars.str %}{% endfor %}",
            "for needs a list, got string",
        ),
        ("{% for k, v in vars.xs %}{% endfor %}", "items(m) entries"),
        ("{{ vars.xs | join(\",\") }}", "list of scalars"),
        ("{{ vars.m | join }}", "join() requires a list"),
        ("{{ vars.xs | join(1) }}", "string separator"),
        ("{{ vars.n | indent(2) }}", "indent() requires a string"),
        ("{{ vars.str | indent(65) }}", "width must be 0 to 64"),
        ("{{ vars.str | indent(\"2\") }}", "width must be an integer"),
        ("{{ vars.str | indent(2, 1) }}", "first must be a boolean"),
        ("{{ vars.mixed | sort }}", "strings or a list of numbers"),
        ("{{ vars.str | sort }}", "sort() requires a list"),
        ("{{ vars.n | quote }}", "quote() requires a string"),
        ("{{ vars.m | string }}", "string() requires a scalar"),
        ("{{ vars.n | lower }}", "type_error"),
        (
            "{{ vars.str | string | lower | length | upper }}",
            "type_error",
        ),
        ("{{ vars.n == \"1\" }}", "cannot compare"),
    ] {
        let e = fx.err(body);
        assert!(e.message().contains(part), "{body}: {}", e.message());
        assert!(e.pos.is_some(), "{body}");
    }
}

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------

#[test]
fn nesting_limit_16_and_17() {
    let nest = |n: usize| format!("{}x{}", "{% if true %}".repeat(n), "{% endif %}".repeat(n));
    assert_eq!(Fx::new().text(&nest(MAX_BLOCK_DEPTH)), "x");
    let e = parse_err(&nest(MAX_BLOCK_DEPTH + 1));
    assert_eq!(e.code, "template_too_deep");
    let fnest = |n: usize| {
        let mut b = String::new();
        for i in 0..n {
            b.push_str(&format!("{{% for x{i} in vars.one %}}"));
        }
        b.push('y');
        b.push_str(&"{% endfor %}".repeat(n));
        b
    };
    let fx = Fx::new().var("one", list(vec![Value::Int(1)]));
    assert_eq!(fx.text(&fnest(MAX_BLOCK_DEPTH)), "y");
    assert_eq!(
        parse_err(&fnest(MAX_BLOCK_DEPTH + 1)).code,
        "template_too_deep"
    );
    // Deep expressions stay E0's limit.
    let e = parse_err(&format!(
        "{{{{ {}true{} }}}}",
        "(".repeat(33),
        ")".repeat(33)
    ));
    assert!(
        e.message().contains("expression_too_deep"),
        "{}",
        e.message()
    );
}

#[test]
fn body_limit_1_mib() {
    let ok = "a".repeat(MAX_BODY_BYTES);
    assert_eq!(Fx::new().text(&ok).len(), MAX_BODY_BYTES);
    let e = parse_err(&"a".repeat(MAX_BODY_BYTES + 1));
    assert_eq!(e.code, "template_too_large");
    assert!(e.message().contains("1048577 bytes"), "{}", e.message());
}

#[test]
fn output_limit_4_mib() {
    // 4 x 1 MiB of text through a loop: exactly the limit passes.
    let chunk = "b".repeat(1024 * 1024 - 64);
    let body = format!("{{% for i in vars.four %}}{chunk}{{% endfor %}}");
    let four = list((0..4).map(Value::Int).collect());
    let fx = Fx::new().var("four", four.clone());
    assert_eq!(fx.text(&body).len(), 4 * chunk.len());
    let limits = Limits {
        output: 4 * chunk.len(),
        ..Limits::default()
    };
    assert!(fx.render_with(&body, limits).is_ok());
    let limits = Limits {
        output: 4 * chunk.len() - 1,
        ..Limits::default()
    };
    assert_eq!(
        fx.render_with(&body, limits).unwrap_err().code,
        "template_output_limit"
    );
    // The default limit: five chunks are more than 4 MiB.
    let fx = Fx::new().var("five", list((0..5).map(Value::Int).collect()));
    let body = format!("{{% for i in vars.five %}}{chunk}{{% endfor %}}");
    assert_eq!(fx.err(&body).code, "template_output_limit");
}

/// Audit T1 L-1: a loop variable may have the name of a filter's working
/// key (`pipe`, `pipe_default`); the filter neither reads nor removes it.
#[test]
fn loop_variables_named_like_the_filter_working_keys_survive() {
    let fx = Fx::new()
        .var("l", list(vec![s("a"), s("b")]))
        .var("w", s("X"));
    for name in ["pipe", "pipe_default", "p"] {
        let body = format!(
            "{{% for {name} in vars.l %}}{{{{ vars.w | quote | lower }}}}{{{{ {name} }}}};{{% endfor %}}"
        );
        assert_eq!(fx.text(&body), "\"x\"a;\"x\"b;", "{name}");
        // `default` after a native filter, and an absent value through it.
        let body = format!(
            "{{% for {name} in vars.l %}}{{{{ vars.w | string | default(\"d\") }}}}{{{{ {name} }}}};{{% endfor %}}"
        );
        assert_eq!(fx.text(&body), "Xa;Xb;", "{name}");
        // Nested loops with both names, and a filter inside each.
        let body = "{% for pipe in vars.l %}{% for pipe_default in vars.l %}{{ pipe | string | upper }}{{ pipe_default | string | lower }}{{ pipe }},{% endfor %}{% endfor %}";
        assert_eq!(fx.text(body), "Aaa,Aba,Bab,Bbb,", "{name}");
    }
}

/// Audit T1 L-2: `indent` and `join` check the length of their result
/// against the output limit before they build it; the limit and the error
/// are those of the rendered text.
#[test]
fn indent_and_join_check_the_output_limit_before_building() {
    // 1000 lines "a", indented by 4 including the first: 1999 + 4000 bytes.
    let text = vec!["a"; 1000].join("\n");
    let exact = text.len() + 1000 * 4;
    let fx = Fx::new().var("t", s(&text));
    let body = "{{ vars.t | indent(4, first=true) | length }}";
    let at = |n: usize| Limits {
        output: n,
        ..Limits::default()
    };
    match fx.render_with(body, at(exact)).unwrap() {
        Rendered::Text { text, .. } => assert_eq!(text, exact.to_string()),
        Rendered::Unknown => panic!("unknown"),
    }
    let e = fx.render_with(body, at(exact - 1)).unwrap_err();
    assert_eq!(e.code, "template_output_limit");
    assert!(e
        .message()
        .contains(&format!("larger than {} bytes", exact - 1)));
    // Blank lines get no pad and are not counted.
    let fx2 = Fx::new().var("t", s("a\n\n\r\nb"));
    let exact2 = "a\n\n\r\nb".len() + 2 * 3;
    assert!(fx2
        .render_with("{{ vars.t | indent(3, first=true) | length }}", at(exact2))
        .is_ok());
    assert_eq!(
        fx2.render_with(
            "{{ vars.t | indent(3, first=true) | length }}",
            at(exact2 - 1)
        )
        .unwrap_err()
        .code,
        "template_output_limit"
    );
    // The default limit: 2 MiB of short lines and the widest pad stops
    // before the text is built.
    let big = "a\n".repeat(1024 * 1024);
    let fx3 = Fx::new().var("t", s(&big));
    assert_eq!(
        fx3.err("{{ vars.t | indent(64, first=true) | length }}")
            .code,
        "template_output_limit"
    );
    // join: 100 items of 10 bytes and 99 two-byte separators.
    let items: Vec<Value> = (0..100).map(|i| s(&format!("{i:010}"))).collect();
    let exact = 100 * 10 + 99 * 2;
    let fx = Fx::new().var("xs", list(items));
    let body = "{{ vars.xs | join(\", \") | length }}";
    assert!(fx.render_with(body, at(exact)).is_ok());
    let e = fx.render_with(body, at(exact - 1)).unwrap_err();
    assert_eq!(e.code, "template_output_limit");
    // An empty list and one item have no separator.
    let fx = Fx::new().var("xs", list(vec![s("abc")]));
    assert!(fx.render_with(body, at(3)).is_ok());
    assert_eq!(
        fx.render_with(body, at(2)).unwrap_err().code,
        "template_output_limit"
    );
}

#[test]
fn iteration_limit_100000() {
    let n = MAX_ITERATIONS;
    let fx = Fx::new().var("xs", list((0..n as i64).map(Value::Int).collect()));
    assert_eq!(fx.text("{% for x in vars.xs %}{% endfor %}"), "");
    let fx = Fx::new().var("xs", list((0..=n as i64).map(Value::Int).collect()));
    assert_eq!(
        fx.err("{% for x in vars.xs %}{% endfor %}").code,
        "template_iteration_limit"
    );
    // Nested loops count together: 400 x 300 > 100,000.
    let fx = Fx::new()
        .var("a", list((0..400).map(Value::Int).collect()))
        .var("b", list((0..300).map(Value::Int).collect()));
    assert_eq!(
        fx.err("{% for x in vars.a %}{% for y in vars.b %}{% endfor %}{% endfor %}")
            .code,
        "template_iteration_limit"
    );
}

#[test]
fn fuel_limit_and_its_measured_time() {
    // About 10 fuel units per iteration; 100,000 iterations need ~1,000,000.
    let fx = Fx::new().var("xs", list((0..100_000).map(Value::Int).collect()));
    let body = "{% for x in vars.xs %}{% if x == 1 %}{% endif %}{% endfor %}";
    let slow_ok = Limits {
        time: std::time::Duration::from_secs(600),
        ..Limits::default()
    };
    let start = std::time::Instant::now();
    let r = fx.render_with(body, slow_ok);
    let took = start.elapsed();
    if let Err(e) = r {
        assert_eq!(e.code, "template_fuel_exhausted", "{}", e.message());
    }
    // The measurement recorded for OD-T4 (printed with --nocapture).
    let limits = Limits {
        fuel: usize::MAX,
        iterations: usize::MAX,
        time: std::time::Duration::from_secs(600),
        ..Limits::default()
    };
    let start = std::time::Instant::now();
    let _ = fx.render_with(body, limits);
    eprintln!(
        "T1-FUEL-MEASURE: 100000 iterations (about {} fuel per iteration) took {:?} unlimited; limited run took {:?}",
        1 + 1 + 1 + 4,
        start.elapsed(),
        took
    );
    // A lower fuel limit stops exactly when passed.
    let fx = Fx::new().var("xs", list((0..10).map(Value::Int).collect()));
    let body = "{% for x in vars.xs %}{{ x }}{% endfor %}";
    let need = {
        let mut lo = 1;
        let mut hi = 10_000;
        while lo < hi {
            let mid = (lo + hi) / 2;
            let l = Limits {
                fuel: mid,
                ..Limits::default()
            };
            if fx.render_with(body, l).is_ok() {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        lo
    };
    let ok = Limits {
        fuel: need,
        ..Limits::default()
    };
    let over = Limits {
        fuel: need - 1,
        ..Limits::default()
    };
    assert!(fx.render_with(body, ok).is_ok());
    assert_eq!(
        fx.render_with(body, over).unwrap_err().code,
        "template_fuel_exhausted"
    );
}

#[test]
fn the_default_fuel_stops_a_large_render() {
    // 3 nested loops of 46: 97,336 iterations (under the iteration limit),
    // each with several outputs: more than 1,000,000 fuel.
    let xs = list((0..46).map(Value::Int).collect());
    let fx = Fx::new().var("xs", xs);
    let body = "{% for a in vars.xs %}{% for b in vars.xs %}{% for c in vars.xs %}{{ a }}{{ b }}{{ c }}{{ a }}{{ b }}{{ c }}{% endfor %}{% endfor %}{% endfor %}";
    // The wall clock is a separate safety net (tested below); an
    // unoptimised test build is slower than a release controller.
    let limits = Limits {
        time: std::time::Duration::from_secs(600),
        ..Limits::default()
    };
    let start = std::time::Instant::now();
    let e = fx.render_with(body, limits).unwrap_err();
    assert_eq!(e.code, "template_fuel_exhausted", "{}", e.message());
    eprintln!(
        "T1-FUEL-DEFAULT: stopped at the default fuel after {:?}",
        start.elapsed()
    );
}

#[test]
fn the_timeout_is_a_named_non_deterministic_error() {
    let fx = Fx::new().var("xs", list((0..50_000).map(Value::Int).collect()));
    let limits = Limits {
        time: std::time::Duration::from_nanos(1),
        ..Limits::default()
    };
    let e = fx
        .render_with("{% for x in vars.xs %}{{ x }}{% endfor %}", limits)
        .unwrap_err();
    assert_eq!(e.code, "template_timeout");
    assert!(e.message().contains("non-deterministic"), "{}", e.message());
}

// ---------------------------------------------------------------------------
// Secrets, determinism, compatibility
// ---------------------------------------------------------------------------

const CANARY: &str = "CANARY-T1-7f3a9";

#[test]
fn sensitive_values_mark_the_result_and_never_reach_errors() {
    let fx = Fx::new()
        .secret("pw", s(CANARY))
        .secret("flag", Value::Bool(true))
        .secret("list", list(vec![s(CANARY)]))
        .secret("m", map(&[(CANARY, s(CANARY))]))
        .var("plain", s("p"));
    assert!(!fx.sensitive("{{ vars.plain }}"));
    assert!(fx.sensitive("{{ vars.pw }}"));
    // A condition or a loop over a secret makes the result sensitive even
    // when no secret text is written.
    assert!(fx.sensitive("{% if vars.flag %}on{% endif %}"));
    assert!(fx.sensitive("{% for x in vars.list %}.{% endfor %}"));
    assert!(fx.sensitive("{{ vars.list | length }}"));
    assert!(fx.sensitive("{{ vars.list | join(vars.pw) }}"));
    for body in [
        "{{ vars.m.nokey }}",
        "{{ vars.list[5] }}",
        "{{ vars.list }}",
        "{% if vars.pw %}x{% endif %}",
        "{% for x in vars.pw %}{% endfor %}",
        "{{ vars.pw | indent(2) | join }}",
        "{{ vars.m | join }}",
        "{{ vars.pw == 1 }}",
    ] {
        let e = fx.err(body);
        assert!(!e.message().contains(CANARY), "{body}: {}", e.message());
        assert!(!e.redacted().contains(CANARY), "{body}: {}", e.redacted());
    }
    // The redacted form carries no body text either.
    let e = parse_err(&format!("{CANARY}\n{{{{ vars.x | {CANARY} }}}}"));
    assert!(
        e.message().contains(CANARY),
        "the full form names the filter"
    );
    assert!(!e.redacted().contains(CANARY), "{}", e.redacted());
    assert_eq!(
        e.redacted(),
        "line 2, column 1: template_unknown_filter: unknown filter"
    );
}

#[test]
fn rendering_is_deterministic() {
    let fx = Fx::new().var(
        "m",
        map(&[
            ("zeta", Value::Float(0.1)),
            ("alpha", Value::Float(1e20)),
            ("mid", Value::Int(7)),
        ]),
    );
    let body = "{% for k, v in items(vars.m) %}{{ k }}={{ v }};{% endfor %}";
    let a = fx.text(body);
    for _ in 0..20 {
        assert_eq!(fx.text(body), a);
    }
    assert_eq!(a, "alpha=100000000000000000000;mid=7;zeta=0.1;");
}

#[test]
fn syntax1_compatible_bodies_render_the_same() {
    // Without `{%` / `{#`, a syntax 1 body renders the same under syntax 2.
    let fx = Fx::new()
        .var("a", s("x"))
        .var("n", Value::Int(5))
        .var("xs", list(vec![s("q")]));
    let scope_vars = fx.vars.clone();
    for body in [
        "",
        "plain",
        "{{ vars.a }}",
        "a={{ vars.a }} n={{ vars.n }}\n",
        "\\{{ literal }} {{ vars.xs[0] }}",
        "{{ \"}}\" }} {{ '{{' }}",
        "%} #} {",
        "{{ vars.a ?? \"d\" }}{{ length(vars.xs) }}",
    ] {
        let scope = Scope {
            vars: Some(&scope_vars),
            absent_vars: None,
            facts: None,
            registers: None,
            resources: None,
            item: None,
            result: None,
            template: None,
            unresolved: None,
        };
        let v1 = crate::expressions::eval_interpolated(body, &scope).unwrap();
        let v1 = v1.val.unwrap().canonical_scalar_string().unwrap();
        assert_eq!(fx.text(body), v1, "{body:?}");
    }
}

// ---------------------------------------------------------------------------
// Bounded deterministic fuzzing (design §14.10, Owner §5.3)
// ---------------------------------------------------------------------------

/// xorshift64*: a fixed, dependency-free generator so every run is the same.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn pick<'a>(&mut self, xs: &[&'a str]) -> &'a str {
        xs[(self.next() % xs.len() as u64) as usize]
    }
}

const FUZZ_SEED: u64 = 0x5EED_7151_2026_1206;
const FUZZ_CASES: usize = 4_000;
const FUZZ_MAX_SECONDS: u64 = 300;

const PIECES: &[&str] = &[
    "{{",
    "}}",
    "{%",
    "%}",
    "{#",
    "#}",
    "-",
    " ",
    "\n",
    "\r\n",
    "\\",
    "\"",
    "'",
    "|",
    "||",
    "(",
    ")",
    "[",
    "]",
    ",",
    ".",
    "=",
    "==",
    "!",
    "??",
    "if ",
    "elif ",
    "else",
    "endif",
    "for ",
    "endfor",
    " in ",
    "raw",
    "endraw",
    "include",
    "set",
    "macro",
    "loop.index",
    "loop.cycle",
    "x",
    "k, v",
    "vars.xs",
    "vars.m",
    "vars.s",
    "vars.n",
    "vars.opt",
    "vars.pw",
    "template.t",
    "template.__x",
    "items(vars.m)",
    "length(vars.xs)",
    "true",
    "false",
    "null",
    "0",
    "1",
    "99999999999999999999",
    "1.5e3",
    "join(\",\")",
    "default(\"d\")",
    "indent(2)",
    "sort",
    "quote",
    "string",
    "lower",
    "upper",
    "trim",
    "keys",
    "values",
    "日本",
    "é",
    "\u{0}",
    "\u{200b}",
    "{{ vars.s }}",
    "{% if true %}",
    "{% endif %}",
    "{% for x in vars.xs %}",
    "{% endfor %}",
    "{% raw %}",
    "{% endraw %}",
    "{#- c -#}",
    "{{- vars.n -}}",
];

/// A grammar-directed body: nested if / for / outputs with filters over
/// the fixture's names, then (sometimes) one random mutation.
fn gen_body(rng: &mut Rng) -> String {
    fn expr(rng: &mut Rng, names: &[String]) -> String {
        let mut base: Vec<String> = [
            "vars.s",
            "vars.n",
            "vars.xs",
            "vars.m.k",
            "vars.m",
            "vars.opt ?? \"d\"",
            "vars.pw",
            "length(vars.xs)",
            "template.t[0]",
            "\"lit\"",
            "1",
            "true",
            "null",
            "vars.xs[5]",
            "vars.opt",
            "keys(vars.m)",
            "items(vars.m)",
            "vars.m[\"j\"]",
            "facts.os.family",
            "vars.u",
        ]
        .iter()
        .map(|x| x.to_string())
        .collect();
        base.extend(names.iter().cloned());
        let e = base[(rng.next() % base.len() as u64) as usize].clone();
        let filters = [
            "",
            "| upper",
            "| lower",
            "| trim",
            "| length",
            "| join(\",\")",
            "| default(\"x\")",
            "| sort",
            "| quote",
            "| string",
            "| indent(2)",
            "| keys",
            "| items | length",
            "| string | quote",
            "| join | upper",
        ];
        format!("{} {}", e, rng.pick(&filters))
    }
    fn cond(rng: &mut Rng, names: &[String]) -> String {
        let mut c: Vec<String> = [
            "vars.n > 3",
            "defined(vars.opt)",
            "\"a\" in vars.xs",
            "vars.s == \"text\"",
            "vars.s",
            "vars.xs",
            "true",
            "!false",
            "vars.pw == \"x\"",
            "length(vars.m) == 2",
        ]
        .iter()
        .map(|x| x.to_string())
        .collect();
        if names.iter().any(|n| n == "loop.index") {
            c.push("loop.first".into());
            c.push("loop.index > 1".into());
        }
        c[(rng.next() % c.len() as u64) as usize].clone()
    }
    fn block(rng: &mut Rng, depth: usize, names: &mut Vec<String>, out: &mut String) {
        let n = 1 + rng.next() % 4;
        for _ in 0..n {
            match rng.next() % if depth >= 4 { 4 } else { 8 } {
                0 => out.push_str(rng.pick(&["text ", "\n", "日本 ", "  ", "a\r\n"])),
                1 => out.push_str(&format!(
                    "{}{} {}{}",
                    rng.pick(&["{{", "{{-"]),
                    "",
                    expr(rng, names),
                    rng.pick(&["}}", "-}}"])
                )),
                2 => out.push_str(rng.pick(&[
                    "{# c #}",
                    "{#- c -#}",
                    "{% raw %}{{ x }}{% endraw %}",
                ])),
                3 => out.push_str(&format!("{{{{ {} }}}}", expr(rng, names))),
                4 | 5 => {
                    out.push_str(&format!("{{% if {} %}}", cond(rng, names)));
                    block(rng, depth + 1, names, out);
                    if rng.next().is_multiple_of(2) {
                        out.push_str(&format!("{{% elif {} %}}", cond(rng, names)));
                        block(rng, depth + 1, names, out);
                    }
                    if rng.next().is_multiple_of(2) {
                        out.push_str("{% else %}");
                        block(rng, depth + 1, names, out);
                    }
                    out.push_str(rng.pick(&["{% endif %}", "{%- endif -%}"]));
                }
                _ => {
                    let v = format!("v{depth}");
                    let pair = rng.next().is_multiple_of(3);
                    if pair {
                        out.push_str(&format!("{{% for k{depth}, {v} in items(vars.m) %}}"));
                    } else {
                        let src = rng.pick(&[
                            "vars.xs",
                            "vars.m",
                            "keys(vars.m)",
                            "template.t",
                            "vars.s",
                        ]);
                        out.push_str(&format!("{{% for {v} in {src} %}}"));
                    }
                    let before = names.len();
                    names.push(v.clone());
                    names.push("loop.index".into());
                    if pair {
                        names.push(format!("k{depth}"));
                    }
                    block(rng, depth + 1, names, out);
                    names.truncate(before);
                    if rng.next().is_multiple_of(3) {
                        out.push_str("{% else %}");
                        block(rng, depth + 1, names, out);
                    }
                    out.push_str("{% endfor %}");
                }
            }
        }
    }
    let mut out = String::new();
    let mut names = Vec::new();
    block(rng, 0, &mut names, &mut out);
    if rng.next().is_multiple_of(3) && !out.is_empty() {
        // One mutation: drop a char, or insert a piece.
        let chars: Vec<char> = out.chars().collect();
        let at = (rng.next() % chars.len() as u64) as usize;
        let mut m: String = chars[..at].iter().collect();
        if rng.next().is_multiple_of(2) {
            m.push_str(rng.pick(PIECES));
            m.extend(&chars[at..]);
        } else {
            m.extend(&chars[at + 1..]);
        }
        out = m;
    }
    out
}

#[test]
fn fuzz_parser_and_renderer_bounded() {
    let fx = Fx::new()
        .var("xs", list(vec![s("a"), s("b"), Value::Int(3)]))
        .var("m", map(&[("k", s("v")), ("j", Value::Int(1))]))
        .var("s", s("text"))
        .var("n", Value::Int(7))
        .secret("pw", s(CANARY))
        .absent("opt")
        .unknown("u")
        .tvar("t", list(vec![s("t1")]));
    // The recorded run sets SINTER_T1_FUZZ_CASES (bounded by the time cap).
    let max_cases: usize = std::env::var("SINTER_T1_FUZZ_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(FUZZ_CASES);
    let mut rng = Rng(FUZZ_SEED);
    let start = std::time::Instant::now();
    let mut cases = 0usize;
    let (mut parsed, mut rendered, mut unknown, mut errors) = (0usize, 0usize, 0usize, 0usize);
    let limits = Limits {
        fuel: 20_000,
        iterations: 2_000,
        output: 64 * 1024,
        ..Limits::default()
    };
    while cases < max_cases && start.elapsed().as_secs() < FUZZ_MAX_SECONDS {
        cases += 1;
        // Half random pieces, half grammar-directed bodies.
        let body = if cases.is_multiple_of(2) {
            let len = 1 + (rng.next() % 40) as usize;
            let mut body = String::new();
            for _ in 0..len {
                body.push_str(rng.pick(PIECES));
            }
            body
        } else {
            gen_body(&mut rng)
        };
        let r = std::panic::catch_unwind(|| match parse(&body) {
            Err(e) => {
                let _ = (e.message(), e.redacted());
                (false, None)
            }
            Ok(t) => {
                let _ = t.expressions();
                let a = fx.render_with(&body, limits);
                let b = fx.render_with(&body, limits);
                // Deterministic: the same input gives the same result.
                let same = match (&a, &b) {
                    (
                        Ok(Rendered::Text {
                            text: x,
                            sensitive: p,
                        }),
                        Ok(Rendered::Text {
                            text: y,
                            sensitive: q,
                        }),
                    ) => x == y && p == q,
                    (Ok(Rendered::Unknown), Ok(Rendered::Unknown)) => true,
                    (Err(x), Err(y)) => x.message() == y.message(),
                    _ => false,
                };
                assert!(same, "non-deterministic: {body:?}");
                if let Err(e) = &a {
                    assert!(!e.message().contains(CANARY), "{body:?}");
                    assert!(!e.redacted().contains(CANARY), "{body:?}");
                }
                if let Ok(Rendered::Text { text, sensitive }) = &a {
                    assert!(text.len() <= limits.output);
                    if text.contains(CANARY) {
                        assert!(sensitive, "secret output not sensitive: {body:?}");
                    }
                }
                (true, Some(a.map(|r| matches!(r, Rendered::Unknown))))
            }
        });
        match r {
            Err(_) => panic!("panic for {body:?}"),
            Ok((p, outcome)) => {
                if p {
                    parsed += 1;
                }
                match outcome {
                    Some(Ok(true)) => unknown += 1,
                    Some(Ok(false)) => rendered += 1,
                    Some(Err(_)) => errors += 1,
                    None => {}
                }
            }
        }
    }
    eprintln!(
        "T1-FUZZ: seed={FUZZ_SEED:#x} cases={cases} parsed={parsed} rendered={rendered} unknown={unknown} render_errors={errors} elapsed={:?} stop=cases>={max_cases} or {FUZZ_MAX_SECONDS}s",
        start.elapsed()
    );
    assert!(parsed > 100, "the generator reaches the renderer");
    assert!(rendered > 10, "some cases render");
}

#[test]
fn pathological_bodies_stay_linear() {
    // Many unclosed openers inside a raw block, many comments with markers:
    // linear time (each would be quadratic without the linear scans).
    let n = 150_000;
    let body = format!("{{% raw %}}{}{{% endraw %}}", "{%".repeat(n));
    let start = std::time::Instant::now();
    assert_eq!(Fx::new().text(&body).len(), 2 * n);
    let body = "{#- c -#}".repeat(100_000);
    assert_eq!(Fx::new().text(&body), "");
    let body = format!("{}x", "{{- \"\" -}}  ".repeat(50_000));
    assert_eq!(Fx::new().text(&body), "x");
    eprintln!(
        "T1-LINEAR: three pathological bodies took {:?}",
        start.elapsed()
    );
    assert!(start.elapsed() < std::time::Duration::from_secs(60));
}
