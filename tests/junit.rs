//! `sinter audit --format junit` (DESIGN §72.6): the mapping of every result,
//! the counts, what cannot stand in XML, and that errors before or during the
//! run never become an empty, green document. The document is read back with
//! the small strict parser below.
#![cfg(unix)]

mod common;

use common::*;
use serde_json::{json, Value};
use sinter::junit::{render, Execution};
use std::process::{Command, Output};

#[derive(Debug, Default)]
struct El {
    tag: String,
    attrs: Vec<(String, String)>,
    kids: Vec<El>,
    text: String,
}

impl El {
    fn get(&self, k: &str) -> &str {
        self.attrs
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
            .unwrap_or_else(|| panic!("no attribute {k} in {self:?}"))
    }
    fn all<'a>(&'a self, tag: &str) -> Vec<&'a El> {
        let mut v: Vec<&El> = self.kids.iter().filter(|e| e.tag == tag).collect();
        for k in &self.kids {
            v.extend(k.all(tag));
        }
        v
    }
}

fn unescape(s: &str) -> String {
    assert!(!s.contains('<') && !s.contains('>'), "raw markup in {s:?}");
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let (e, r) = rest[i + 1..].split_once(';').expect("entity");
        out.push(match e {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            e => panic!("entity {e}"),
        });
        rest = r;
    }
    out + rest
}

/// Exactly one well-formed document of the subset the writer uses, with no
/// character outside XML 1.0.
fn parse(doc: &str) -> El {
    assert!(doc.chars().all(|c| matches!(c, '\n' | ' '..='\u{7e}')
        || (c >= '\u{a0}' && !matches!(c, '\u{fffe}' | '\u{ffff}'))));
    let mut rest = doc
        .strip_prefix("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
        .expect("declaration first");
    let mut stack = vec![El::default()];
    while let Some(i) = rest.find('<') {
        stack.last_mut().unwrap().text += &unescape(&rest[..i]);
        let (tag, r) = rest[i + 1..].split_once('>').expect("tag end");
        rest = r;
        if let Some(name) = tag.strip_prefix('/') {
            let done = stack.pop().unwrap();
            assert_eq!(done.tag, name);
            stack.last_mut().unwrap().kids.push(done);
            continue;
        }
        let (tag, empty) = match tag.strip_suffix('/') {
            Some(t) => (t, true),
            None => (tag, false),
        };
        let (name, mut a) = tag.split_once(' ').unwrap_or((tag, ""));
        let mut el = El {
            tag: name.into(),
            ..El::default()
        };
        while !a.is_empty() {
            let (k, r) = a.split_once("=\"").expect("attribute");
            let (v, r) = r.split_once('"').expect("quote");
            assert!(el.attrs.iter().all(|(n, _)| n != k), "{k} twice");
            el.attrs.push((k.into(), unescape(v)));
            a = r.trim_start();
        }
        if empty {
            stack.last_mut().unwrap().kids.push(el);
        } else {
            stack.push(el);
        }
    }
    assert_eq!(rest.trim(), "");
    assert_eq!(stack.len(), 1, "unclosed element");
    let mut top = stack.pop().unwrap();
    assert_eq!(top.kids.len(), 1, "one root");
    let root = top.kids.pop().unwrap();
    assert_eq!(root.tag, "testsuites");
    let n = |e: &El, k: &str| e.get(k).parse::<usize>().unwrap();
    for (k, tag) in [
        ("tests", "testcase"),
        ("failures", "failure"),
        ("errors", "error"),
        ("skipped", "skipped"),
    ] {
        // The schema that Jenkins' xunit plugin checks has no `skipped` here.
        if k == "skipped" {
            assert!(!root.attrs.iter().any(|(a, _)| a == k));
        } else {
            assert_eq!(n(&root, k), root.all(tag).len(), "{k}");
        }
        for s in root.all("testsuite") {
            assert_eq!(n(s, k), s.all(tag).len(), "{k}");
        }
    }
    root
}

fn doc() -> Value {
    let res = |id: &str, status: &str| json!({"id": id, "type": "file", "status": status, "reason": null, "details": []});
    let check = |name: &str, status: &str| {
        json!({"name": name, "type": "port", "status": status, "subject": "443/tcp",
               "expected": "listening", "observed": "seen", "reason": null})
    };
    let mut drift = res("d", "drift");
    drift["details"] = json!([{"dimension": "mode", "observed": "0600", "desired": "0644"}]);
    let mut loaded = check("web", "not_confirmed");
    loaded["type"] = json!("loaded_config");
    loaded["reason"] = json!("written after the last start");
    json!({"result": {"status": "indeterminate",
        "resources": [res("ok", "compliant"), drift, res("na", "not_auditable"),
                      res("off", "not_applicable"), res("e", "error"), res("new", "some_new_word")],
        "checks": [check("p", "pass"), check("u", "unhealthy"), loaded, check("x", "error")]}})
}

fn verdicts(strict: bool) -> Vec<(String, String)> {
    let d = doc();
    let x = parse(&render(
        &[Execution {
            recipe: "site.v2",
            host: "web01.example.com",
            exit_code: Some(6),
            doc: &d,
        }],
        strict,
        None,
    ));
    let suite = x.all("testsuite")[0];
    assert_eq!(suite.get("name"), "site.v2 @ web01.example.com");
    assert_eq!(suite.get("hostname"), "web01.example.com");
    x.all("testcase")
        .iter()
        .map(|c| {
            assert_eq!(c.get("classname"), "web01.example.com.site_v2");
            let v = c.kids.iter().find(|k| k.tag != "system-out");
            (
                c.get("name").to_string(),
                v.map(|v| format!("{} {}", v.tag, v.get("message")))
                    .unwrap_or_default(),
            )
        })
        .collect()
}

#[test]
fn every_result_has_its_counterpart() {
    let row = |n: &str, v: &str| (n.to_string(), v.to_string());
    let seen = "443/tcp: expected=listening observed=seen";
    let mut want = vec![
        row("file ok", ""),
        row("file d", "failure DRIFT: mode: expected=0644 observed=0600"),
        row("file na", "skipped NOT_AUDITABLE: "),
        row("file off", "skipped NOT_APPLICABLE: "),
        row("file e", "error ERROR: "),
        // Never a success only because this version does not know it.
        row("file new", "error SOME_NEW_WORD: "),
        row("check port p", ""),
        row("check port u", &format!("failure UNHEALTHY: {seen}")),
        row(
            "check loaded_config web",
            &format!("skipped NOT_CONFIRMED: {seen}; reason: written after the last start"),
        ),
        row("check port x", &format!("error ERROR: {seen}")),
    ];
    let trim = |v: Vec<(String, String)>| -> Vec<(String, String)> {
        v.into_iter().map(|(a, b)| (a, b.trim().into())).collect()
    };
    assert_eq!(trim(verdicts(false)), trim(want.clone()));
    // Strict: what is not confirmed fails; what does not apply stays skipped.
    for i in [2, 8] {
        want[i].1 = want[i].1.replacen("skipped", "failure", 1);
    }
    assert_eq!(trim(verdicts(true)), trim(want));
}

#[test]
fn hosts_are_suites_and_a_failed_host_is_an_error() {
    let ok = json!({"result": {"status": "no_drift", "resources": [
        {"id": "a", "type": "file", "status": "compliant", "reason": null, "details": []}]}});
    let bad = json!({"error": {"kind": "connect", "message": "cannot connect"}});
    // Whatever is neither a result nor an error is not a success either.
    let odd = json!({});
    let e = |host, code, doc| Execution {
        recipe: "r",
        host,
        exit_code: code,
        doc,
    };
    let text = render(
        &[
            e("h1", Some(0), &ok),
            e("h2", Some(3), &bad),
            e("h3", None, &odd),
        ],
        false,
        Some("1 resource excluded"),
    );
    let x = parse(&text);
    assert_eq!(
        (x.get("tests"), x.get("errors"), x.get("failures")),
        ("3", "2", "0")
    );
    let err = x.all("testsuite")[1].all("error")[0];
    assert_eq!(
        (err.get("type"), err.text.as_str()),
        ("connect", "cannot connect")
    );
    let p: Vec<(&str, &str)> = x.all("testsuite")[1]
        .all("property")
        .iter()
        .map(|p| (p.get("name"), p.get("value")))
        .collect();
    assert!(p.contains(&("sinter.exit_code", "3")), "{p:?}");
    assert!(
        p.contains(&("sinter.excluded", "1 resource excluded")),
        "{p:?}"
    );
    // No time was measured per result, so none is claimed.
    assert!(!text.contains(" time=") && !text.contains("timestamp"));
}

#[test]
fn text_that_xml_cannot_hold_is_escaped() {
    let nasty = "a<b>&\"'c]]>\u{1b}[31m\u{0}\u{9b}\u{fffe}日本語 é 😀\nline2";
    let d = json!({"result": {"status": "drift", "resources": [
        {"id": nasty, "type": "file", "status": "drift", "reason": nasty,
         "details": [{"dimension": "content", "observed": nasty, "desired": "x"}]}]}});
    let x = parse(&render(
        &[Execution {
            recipe: nasty,
            host: "h",
            exit_code: Some(7),
            doc: &d,
        }],
        false,
        None,
    ));
    let shown = "a<b>&\"'c]]>\\x1b[31m\\x00\\u{9b}\\u{fffe}日本語 é 😀";
    assert_eq!(
        x.all("testcase")[0].get("name"),
        format!("file {shown} line2")
    );
    assert!(x.all("failure")[0]
        .text
        .contains(&format!("reason: {shown}\nline2")));
}

fn sinter(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sinter"))
        .args(args)
        .output()
        .unwrap()
}

fn junit(args: &[&str]) -> (El, Option<i32>) {
    let mut a = vec!["audit", "--format", "junit"];
    a.extend(args);
    let o = sinter(&a);
    (
        parse(&String::from_utf8(o.stdout).unwrap()),
        o.status.code(),
    )
}

#[test]
fn only_audit_takes_the_format() {
    let dir = trusted_root("junit-other");
    let r = write_recipe(&dir, "r.yaml", "version: 1\n");
    for cmd in ["validate", "plan", "apply"] {
        let o = sinter(&[cmd, r.to_str().unwrap(), "--format", "junit"]);
        assert_eq!(o.status.code(), Some(2), "{cmd}");
        assert!(o.stdout.is_empty());
        assert!(String::from_utf8_lossy(&o.stderr).contains("unsupported output format: junit"));
    }
}

#[test]
fn a_run_that_never_reached_a_host_is_one_error() {
    let dir = trusted_root("junit-errors");
    let bad = write_recipe(&dir, "bad.yaml", "version: 2\n");
    let (x, code) = junit(&[bad.to_str().unwrap()]);
    assert_eq!((code, x.get("tests"), x.get("errors")), (Some(2), "1", "1"));
    assert_eq!(x.all("error")[0].get("type"), "schema");

    let good = write_recipe(
        &dir,
        "good.yaml",
        "version: 1\nresources:\n  - id: c\n    type: command\n    with:\n      program: /bin/true\n",
    );
    let known = write_recipe(&dir, "kh", "");
    let port = common::ClosedPorts::reserve(1).ports()[0].to_string();
    let (x, code) = junit(&[
        good.to_str().unwrap(),
        "--host",
        "127.0.0.1",
        "--port",
        &port,
        "--user",
        "nobody",
        "--no-ssh-config",
        "--known-hosts",
        known.to_str().unwrap(),
    ]);
    assert_eq!((code, x.get("errors")), (Some(3), "1"));
    assert_eq!(x.all("testcase")[0].get("classname"), "127.0.0.1.good");
    assert_eq!(x.all("error")[0].get("type"), "connect");
}

/// The three formats of one real audit on this machine say the same, and
/// nothing on it changes.
#[cfg(target_os = "linux")]
#[test]
fn a_real_audit_agrees_with_json_and_text() {
    let dir = trusted_root("junit-real");
    let secret = "JUNIT-SECRET-4711";
    std::fs::write(dir.join("ok"), "x").unwrap();
    std::fs::write(dir.join("bad"), "other").unwrap();
    std::fs::write(dir.join("s"), "old").unwrap();
    let r = write_recipe(
        &dir,
        "r.yaml",
        &format!(
            "version: 1
vars:
  token: {{value: {secret}, sensitive: true}}
checks:
  gone: {{type: process, program: /usr/bin/sinter-no-such-program}}
resources:
  - {{id: ok, type: file, with: {{path: {d}/ok, content: x}}}}
  - {{id: bad, type: file, with: {{path: {d}/bad, content: \"<日本語 & x>\"}}}}
  - {{id: s, type: file, sensitive: true, with: {{path: {d}/s, content: \"{{{{ vars.token }}}}\"}}}}
  - {{id: cmd, type: command, with: {{program: /bin/true}}}}
  - {{id: off, type: file, when: \"false\", with: {{path: {d}/off, content: x}}}}
",
            d = dir.display()
        ),
    );
    let r = r.to_str().unwrap();
    for policy in ["default", "strict"] {
        for level in [&[][..], &["-d"], &["-dd"]] {
            let mut args = vec![r, "--audit-policy", policy];
            args.extend(level);
            let o = sinter(&[&["audit", "--format", "junit"][..], &args].concat());
            let x = parse(std::str::from_utf8(&o.stdout).unwrap());
            assert_eq!(o.status.code(), Some(7));
            assert!(!String::from_utf8_lossy(&o.stdout).contains(secret));
            let j = sinter(&[&["audit", "--format", "json"][..], &args].concat());
            assert_eq!(j.status.code(), Some(7));
            let v: Value = serde_json::from_slice(&j.stdout).unwrap();
            let t = sinter(&[&["audit"][..], &args].concat());
            assert_eq!(t.status.code(), Some(7));
            let open = v["summary"]["not_auditable"].as_u64().unwrap()
                + v["check_summary"]["not_confirmed"].as_u64().unwrap();
            let fail = v["summary"]["drifted"].as_u64().unwrap()
                + v["check_summary"]["unhealthy"].as_u64().unwrap();
            let strict = policy == "strict";
            assert_eq!(
                x.get("failures"),
                (fail + if strict { open } else { 0 }).to_string()
            );
            assert_eq!(
                x.kids[0].get("skipped"),
                (v["summary"]["not_applicable"].as_u64().unwrap() + if strict { 0 } else { open })
                    .to_string()
            );
            assert_eq!(
                x.get("tests"),
                (v["summary"]["total"].as_u64().unwrap()
                    + v["check_summary"]["total"].as_u64().unwrap())
                .to_string()
            );
        }
    }
    assert_eq!(std::fs::read(dir.join("bad")).unwrap(), b"other");
    assert!(!dir.join("off").exists());
}
