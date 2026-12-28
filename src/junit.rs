//! `sinter audit --format junit`: the audit result as JUnit XML, the format CI
//! systems read as test results (v1.23.0; DESIGN §72.6).
//!
//! It is written from the JSON documents of the run and from nothing else, so
//! it cannot judge differently, observe more or show a value that JSON does
//! not show. One suite is one recipe on one host, one case one resource or
//! check. A status this module does not know is an error, never a success.

use crate::diff::sanitize_line;
use serde_json::Value;

/// One recipe on one host.
pub struct Execution<'a> {
    pub recipe: &'a str,
    pub host: &'a str,
    pub exit_code: Option<u8>,
    /// The execution's part of the JSON document: an object with `result`
    /// (an audit document), or with `error` (`kind`, `message`).
    pub doc: &'a Value,
}

enum Verdict {
    Success,
    Failure,
    Error,
    Skipped,
}

struct Case {
    name: String,
    verdict: Verdict,
    /// The word of the text output (`DRIFT`), as the `type` attribute.
    status: String,
    message: String,
    body: Vec<String>,
}

/// The document. `excluded` is the line about what the user left out with
/// `--skip-recipe` or `--skip-resource`.
pub fn render(executions: &[Execution], strict: bool, excluded: Option<&str>) -> String {
    let mut totals = [0usize; 4];
    let mut suites = String::new();
    for e in executions {
        let cases = cases(e.doc, strict);
        let n = count(&cases);
        for (t, c) in totals.iter_mut().zip(n) {
            *t += c;
        }
        suites.push_str(&format!(
            "  <testsuite name=\"{}\" hostname=\"{}\" {}>\n    <properties>\n",
            attr(&format!("{} @ {}", e.recipe, e.host)),
            attr(e.host),
            counts(n)
        ));
        let mut property = |name: &str, value: &str| {
            suites.push_str(&format!(
                "      <property name=\"sinter.{name}\" value=\"{}\"/>\n",
                attr(value)
            ))
        };
        property("recipe", e.recipe);
        property("host", e.host);
        property(
            "status",
            e.doc["result"]["status"].as_str().unwrap_or("error"),
        );
        if let Some(c) = e.exit_code {
            property("exit_code", &c.to_string());
        }
        property("audit_policy", if strict { "strict" } else { "default" });
        if let Some(x) = excluded {
            property("excluded", x);
        }
        for t in list(&e.doc["result"]["target_notices"]) {
            property(
                "missing_tool",
                &format!("{} (package {})", text(&t["tool"]), text(&t["package"])),
            );
        }
        suites.push_str("    </properties>\n");
        // CI systems take what is before the last dot as the package: the
        // host. The recipe label therefore has no dot of its own.
        let class = attr(&format!("{}.{}", e.host, e.recipe.replace('.', "_")));
        for c in &cases {
            c.write(&class, &mut suites);
        }
        suites.push_str("  </testsuite>\n");
    }
    // The schema of Jenkins (xunit plugin, junit-10.xsd) knows no `skipped`
    // here, only on each suite.
    let [tests, failures, errors, _] = totals;
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuites name=\"sinter audit\" tests=\"{tests}\" failures=\"{failures}\" errors=\"{errors}\">\n{suites}</testsuites>\n"
    )
}

/// tests, failures, errors, skipped.
fn count(cases: &[Case]) -> [usize; 4] {
    let mut n = [cases.len(), 0, 0, 0];
    for c in cases {
        match c.verdict {
            Verdict::Success => {}
            Verdict::Failure => n[1] += 1,
            Verdict::Error => n[2] += 1,
            Verdict::Skipped => n[3] += 1,
        }
    }
    n
}

fn counts(n: [usize; 4]) -> String {
    format!(
        "tests=\"{}\" failures=\"{}\" errors=\"{}\" skipped=\"{}\"",
        n[0], n[1], n[2], n[3]
    )
}

fn cases(doc: &Value, strict: bool) -> Vec<Case> {
    let Some(result) = doc.get("result") else {
        // The host was not audited: never an empty, green suite.
        let message = doc["error"]["message"]
            .as_str()
            .unwrap_or("this host was not audited");
        return vec![Case {
            name: "audit".into(),
            verdict: Verdict::Error,
            status: doc["error"]["kind"].as_str().unwrap_or("unknown").into(),
            message: message.into(),
            body: vec![message.into()],
        }];
    };
    let resources = list(&result["resources"]).iter().map(|r| {
        let mut body: Vec<String> = Vec::new();
        for d in list(&r["details"]) {
            body.push(format!(
                "{}: expected={} observed={}",
                text(&d["dimension"]),
                text(&d["desired"]),
                text(&d["observed"])
            ));
        }
        case(
            format!("{} {}", text(&r["type"]), text(&r["id"])),
            &r["status"],
            body,
            &r["reason"],
            strict,
        )
    });
    let checks = list(&result["checks"]).iter().map(|c| {
        case(
            format!("check {} {}", text(&c["type"]), text(&c["name"])),
            &c["status"],
            vec![format!(
                "{}: expected={} observed={}",
                text(&c["subject"]),
                text(&c["expected"]),
                text(&c["observed"])
            )],
            &c["reason"],
            // Exit 8 with every policy.
            strict || crate::owed::is_open(&text(&c["type"]), &text(&c["observed"])),
        )
    });
    resources.chain(checks).collect()
}

fn case(name: String, status: &Value, mut body: Vec<String>, reason: &Value, strict: bool) -> Case {
    let status = text(status);
    let verdict = match status.as_str() {
        "compliant" | "pass" => Verdict::Success,
        "drift" | "unhealthy" => Verdict::Failure,
        // What strict answers with exit 8 is a failure, not a skipped test.
        "not_auditable" | "not_confirmed" if strict => Verdict::Failure,
        "not_auditable" | "not_confirmed" | "not_applicable" => Verdict::Skipped,
        _ => Verdict::Error,
    };
    if let Some(r) = reason.as_str() {
        body.push(format!("reason: {r}"));
    }
    Case {
        name,
        verdict,
        status: status.to_uppercase(),
        message: body.join("; "),
        body,
    }
}

impl Case {
    fn write(&self, class: &str, out: &mut String) {
        out.push_str(&format!(
            "    <testcase classname=\"{class}\" name=\"{}\"",
            attr(&self.name)
        ));
        let body = self
            .body
            .iter()
            .map(|l| content(l))
            .collect::<Vec<_>>()
            .join("\n");
        let tag = match self.verdict {
            Verdict::Success if body.is_empty() => {
                out.push_str("/>\n");
                return;
            }
            Verdict::Success => {
                out.push_str(&format!(
                    ">\n      <system-out>{body}</system-out>\n    </testcase>\n"
                ));
                return;
            }
            Verdict::Failure => "failure",
            Verdict::Error => "error",
            Verdict::Skipped => "skipped",
        };
        let status = attr(&self.status);
        let message = attr(&format!("{}: {}", self.status, self.message));
        out.push_str(&if tag == "skipped" {
            format!(">\n      <skipped message=\"{message}\"/>\n    </testcase>\n")
        } else {
            format!(
                ">\n      <{tag} type=\"{status}\" message=\"{message}\">{body}</{tag}>\n    </testcase>\n"
            )
        });
    }
}

fn list(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}

fn text(v: &Value) -> String {
    v.as_str().unwrap_or("?").to_string()
}

/// Character data. Control characters are shown escaped, as in the text
/// output; most of them cannot stand in XML 1.0 at all, not even as a
/// character reference.
fn content(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s
        .split('\n')
        .map(sanitize_line)
        .collect::<Vec<_>>()
        .join("\n")
        .chars()
    {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\u{fffe}' | '\u{ffff}' => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// An attribute value, on one line.
fn attr(s: &str) -> String {
    content(&s.split_whitespace().collect::<Vec<_>>().join(" "))
}
