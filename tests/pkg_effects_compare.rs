//! v1.22.0 Phase 2-D-R1 (audit finding P2D-F01): the prediction made right
//! before a `package` install is compared with the actual changes by kind,
//! name, architecture, version before and version after; the requested
//! package is part of the comparison; a field that is not known on one side
//! makes the result `partial`, never `match`; the three moments (plan
//! preview, prediction right before the change, actual) are labelled apart.
//!
//! Everything is read from the JSON and text reports, as a user or a check
//! script does. A dependency change is displayed, never refused.

mod common;

use common::*;
use serde_json::{json, Value};
use sinter::engine::{Engine, Mode, RunOptions, RunReport, TargetSpec};
use sinter::executor::{Completion, FakeTarget, Output};
use sinter::fakepkg::FakePkg;
use sinter::model::load_model;
use sinter::output::Head;

fn run_as(tag: &str, name: &str, extra: &str, mode: Mode, fake: FakeTarget) -> RunReport {
    let dir = trusted_root(tag);
    let path = write_recipe(
        &dir,
        "r.yaml",
        &format!(
            "version: 1\nresources:\n  - id: p\n    type: package\n{extra}    with:\n      name: {name}\n      state: present\n"
        ),
    );
    let opts = RunOptions {
        mode,
        sudo: true,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(fake),
    };
    let r = Engine::new(load_model(&path).unwrap(), opts)
        .unwrap()
        .with_plan_package_simulation(true)
        .run()
        .unwrap();
    // Whatever else the install changes, it is displayed and never refused.
    assert_success(&r);
    r
}

fn effects(r: &RunReport, command: &str) -> Value {
    sinter::output::run_report_json(r, command)["resources"][0]["package_side_effects"].clone()
}

fn apply(tag: &str, name: &str, fake: FakeTarget) -> Value {
    effects(&run_as(tag, name, "", Mode::Apply, fake), "apply")
}

fn text(r: &RunReport, mode: Mode) -> String {
    let mut out = Vec::new();
    let o = sinter::output::RenderOptions {
        verbose: false,
        format: sinter::output::OutputFormat::Text,
        color: false,
    };
    match mode {
        Mode::Plan => sinter::output::render_plan_detail(r, &o, 1, Head::Plain, &mut out),
        Mode::Apply => sinter::output::render_apply_detail(r, &o, 1, Head::Plain, &mut out),
    }
    .unwrap();
    String::from_utf8(out).unwrap()
}

fn out(code: i32, stdout: &str, stderr: &str) -> Output {
    Output {
        completion: Completion::Exited(code),
        stdout: stdout.as_bytes().to_vec(),
        stderr: stderr.as_bytes().to_vec(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

/// The dnf transaction table of `sections` (rows `name arch version`, a row
/// starting with `replacing` is dnf's obsoletes line) and `summary`.
fn table(sections: &[(&str, &[&str])], summary: &[&str]) -> Output {
    let line = "=".repeat(80);
    let mut t = format!(
        "Dependencies resolved.\n{line}\n Package                Architecture     Version                 Repository        Size\n{line}\n"
    );
    for (section, rows) in sections {
        t.push_str(&format!("{section}\n"));
        for r in *rows {
            if r.starts_with("replacing") {
                t.push_str(&format!("     {r}\n"));
            } else {
                t.push_str(&format!(" {r} baseos 1 k\n"));
            }
        }
    }
    t.push_str(&format!("\nTransaction Summary\n{line}\n"));
    for s in summary {
        t.push_str(&format!("{s}\n"));
    }
    t.push_str("\nTotal download size: 1 k\nInstalled size: 2 k\n");
    out(1, &t, "Operation aborted.\n")
}

fn meta(version: &str, release: &str, arch: &str) -> FakePkg {
    FakePkg {
        version: Some(version.into()),
        release: Some(release.into()),
        arch: Some(arch.into()),
        ..Default::default()
    }
}

/// An EL 9 target whose dnf resolves `httpd` 2.4.62-1.el9 and `apr`
/// 1.7.0-12.el9, and which then installs exactly these.
fn httpd() -> FakeTarget {
    let mut t = FakeTarget::rocky9();
    t.dnf_dry_run_output = Some(table(
        &[
            ("Installing:", &["httpd x86_64 2.4.62-1.el9"]),
            ("Installing dependencies:", &["apr x86_64 1.7.0-12.el9"]),
        ],
        &["Install  2 Packages"],
    ));
    t.pkgdb.install_adds.push("apr".into());
    t.pkgdb
        .meta
        .insert("httpd".into(), meta("2.4.62", "1.el9", "x86_64"));
    t.pkgdb
        .meta
        .insert("apr".into(), meta("1.7.0", "12.el9", "x86_64"));
    t
}

#[test]
fn dnf_everything_known_and_equal_is_a_match() {
    let j = apply("cmp-dnf-match", "httpd", httpd());
    assert_eq!(j["comparison"], json!({"result": "match"}), "{j}");
    for side in ["preview", "actual"] {
        assert_eq!(
            j[side]["requested_package"],
            json!({"name": "httpd", "arch": "x86_64", "to": "2.4.62-1.el9"}),
            "{j}"
        );
    }
}

#[test]
fn another_version_of_a_dependency_is_a_difference() {
    let mut t = httpd();
    t.pkgdb
        .meta
        .insert("apr".into(), meta("1.7.0", "13.el9", "x86_64"));
    let j = apply("cmp-dep-version", "httpd", t);
    assert_eq!(
        j["comparison"],
        json!({
            "result": "differs",
            "only_in_preview": [{"kind": "install", "name": "apr", "arch": "x86_64", "to": "1.7.0-12.el9"}],
            "only_in_actual": [{"kind": "install", "name": "apr", "arch": "x86_64", "to": "1.7.0-13.el9"}],
        }),
        "{j}"
    );
}

#[test]
fn another_architecture_of_a_dependency_is_a_difference() {
    let mut t = httpd();
    t.pkgdb
        .meta
        .insert("apr".into(), meta("1.7.0", "12.el9", "i686"));
    let r = run_as("cmp-dep-arch", "httpd", "", Mode::Apply, t);
    let c = effects(&r, "apply")["comparison"].clone();
    assert_eq!(c["result"], "differs", "{c}");
    assert_eq!(c["only_in_preview"][0]["arch"], "x86_64");
    assert_eq!(c["only_in_actual"][0]["arch"], "i686");
    // The text tells the two apart too.
    let t = text(&r, Mode::Apply);
    assert!(
        t.contains("      predicted, not done: install apr 1.7.0-12.el9 [x86_64]\n      done, not predicted: install apr 1.7.0-12.el9 [i686]\n"),
        "{t}"
    );
}

#[test]
fn another_version_of_the_requested_package_is_a_difference() {
    let mut t = httpd();
    t.pkgdb
        .meta
        .insert("httpd".into(), meta("2.4.63", "1.el9", "x86_64"));
    let c = apply("cmp-req-version", "httpd", t)["comparison"].clone();
    assert_eq!(
        c["only_in_preview"],
        json!([{"kind": "install", "name": "httpd", "arch": "x86_64", "to": "2.4.62-1.el9"}]),
        "{c}"
    );
    assert_eq!(c["only_in_actual"][0]["to"], "2.4.63-1.el9");
}

/// Two architectures of one name were installed, one was predicted.
#[test]
fn one_of_two_architectures_of_a_name_is_a_difference() {
    let mut t = httpd();
    t.pkgdb
        .meta
        .get_mut("apr")
        .unwrap()
        .duplicates
        .push(("i686".into(), "1.7.0".into()));
    let c = apply("cmp-one-of-two", "httpd", t)["comparison"].clone();
    assert_eq!(c["result"], "differs", "{c}");
    assert_eq!(c["only_in_preview"], json!([]));
    assert_eq!(
        c["only_in_actual"],
        json!([{"kind": "install", "name": "apr", "arch": "i686", "to": "1.7.0-1.el9"}])
    );
}

/// `glibc.i686` requested beside an installed `glibc.x86_64`, which the
/// transaction also upgrades: the two are told apart by architecture.
#[test]
fn an_arch_qualified_request_and_the_other_architecture() {
    // The fake installs the i686 instance with the version installed before.
    let target = |installed: &str| {
        let mut t = FakeTarget::rocky9().with_package("glibc");
        t.dnf_dry_run_output = Some(table(
            &[
                ("Installing:", &["glibc i686 2.34-1.el9"]),
                ("Upgrading:", &["glibc x86_64 2.34-1.el9"]),
            ],
            &["Install  1 Package", "Upgrade  1 Package"],
        ));
        t.pkgdb
            .meta
            .insert("glibc".into(), meta(installed, "1.el9", "x86_64"));
        t.pkgdb
            .install_changes
            .push(("glibc".into(), "2.34".into()));
        t
    };
    // The i686 is as predicted, but no x86_64 upgrade happened: the i686
    // install never stands in for it.
    let c = apply("cmp-glibc-same", "glibc.i686", target("2.34"))["comparison"].clone();
    assert_eq!(c["result"], "differs", "{c}");
    assert_eq!(c["only_in_actual"], json!([]));
    assert_eq!(
        c["only_in_preview"],
        json!([{"kind": "change", "name": "glibc", "arch": "x86_64", "to": "2.34-1.el9"}])
    );
    // The requested i686 has another version than predicted, the x86_64
    // upgrade is as predicted.
    let j = apply("cmp-glibc-old", "glibc.i686", target("2.33"));
    let c = &j["comparison"];
    assert_eq!(j["requested"], "glibc.i686");
    assert_eq!(
        j["actual"]["requested_package"],
        json!({"name": "glibc", "arch": "i686", "to": "2.33-1.el9"}),
        "{j}"
    );
    assert_eq!(
        *c,
        json!({
            "result": "differs",
            "only_in_preview": [{"kind": "install", "name": "glibc", "arch": "i686", "to": "2.34-1.el9"}],
            "only_in_actual": [{"kind": "install", "name": "glibc", "arch": "i686", "to": "2.33-1.el9"}],
            "not_compared": [{"kind": "change", "name": "glibc", "arch": "x86_64", "fields": ["from"]}],
        }),
        "{j}"
    );
}

#[test]
fn a_dnf_upgrade_is_partial_because_the_table_has_no_old_version() {
    let mut t = httpd().with_package("libgcc");
    t.dnf_dry_run_output = Some(table(
        &[
            ("Installing:", &["httpd x86_64 2.4.62-1.el9"]),
            ("Installing dependencies:", &["apr x86_64 1.7.0-12.el9"]),
            ("Upgrading:", &["libgcc x86_64 11.5.0-5.el9"]),
        ],
        &["Install  2 Packages", "Upgrade  1 Package"],
    ));
    t.pkgdb
        .meta
        .insert("libgcc".into(), meta("11.4.1", "5.el9", "x86_64"));
    t.pkgdb
        .install_changes
        .push(("libgcc".into(), "11.5.0".into()));
    let r = run_as("cmp-dnf-upgrade", "httpd", "", Mode::Apply, t);
    let j = effects(&r, "apply");
    assert_eq!(
        j["comparison"],
        json!({
            "result": "partial",
            "not_compared": [{"kind": "change", "name": "libgcc", "arch": "x86_64", "fields": ["from"]}],
        }),
        "{j}"
    );
    let t = text(&r, Mode::Apply);
    assert!(
        t.contains("    package side effects: no difference found from the prediction made right before the change, but not everything could be compared\n      not compared: change libgcc [x86_64]: version before\n"),
        "{t}"
    );
    assert!(!t.contains("actual changes match"), "{t}");
}

/// The packages an install obsoletes: the table's `replacing` line names
/// version and architecture; epoch 0 and no epoch are the same version,
/// another epoch is not.
#[test]
fn a_dnf_replaced_package_is_compared_by_version_and_architecture() {
    let target = |line: &str| {
        let mut t = httpd().with_package("httpd-old");
        t.dnf_dry_run_output = Some(table(
            &[
                ("Installing:", &["httpd x86_64 2.4.62-1.el9", line]),
                ("Installing dependencies:", &["apr x86_64 1.7.0-12.el9"]),
            ],
            &["Install  2 Packages"],
        ));
        t.pkgdb.install_removes.push("httpd-old".into());
        t.pkgdb
            .meta
            .insert("httpd-old".into(), meta("2.2", "1.el9", "noarch"));
        t
    };
    for (i, (line, want)) in [
        ("replacing  httpd-old.noarch 2.2-1.el9", "match"),
        ("replacing  httpd-old.noarch 0:2.2-1.el9", "match"),
        ("replacing  httpd-old.noarch 1:2.2-1.el9", "differs"),
        ("replacing  httpd-old.noarch 2.20-1.el9", "differs"),
        ("replacing  httpd-old.x86_64 2.2-1.el9", "differs"),
    ]
    .into_iter()
    .enumerate()
    {
        let j = apply(&format!("cmp-replaced-{i}"), "httpd", target(line));
        assert_eq!(j["comparison"]["result"], want, "{line}: {j}");
        assert_eq!(j["actual"]["removals"][0]["name"], "httpd-old");
    }
}

/// apt names no architecture for a package it removes, so a removal is never
/// fully compared; installs and upgrades are.
#[test]
fn apt_removals_are_partial_and_other_changes_match() {
    let mut t = FakeTarget::ubuntu2404().with_package("libold");
    t.pkgdb.install_adds.push("libdep1".into());
    t.pkgdb
        .install_changes
        .push(("libold".into(), "2.0-1".into()));
    let j = apply("cmp-apt-match", "nano", t.clone());
    assert_eq!(j["comparison"], json!({"result": "match"}), "{j}");

    let mut t = t.with_package("systemd-timesyncd");
    t.pkgdb.install_removes.push("systemd-timesyncd".into());
    let j = apply("cmp-apt-partial", "nano", t);
    assert_eq!(
        j["comparison"],
        json!({
            "result": "partial",
            "not_compared": [{"kind": "remove", "name": "systemd-timesyncd", "arch": "amd64", "fields": ["arch"]}],
        }),
        "{j}"
    );
}

#[test]
fn the_three_moments_are_labelled_apart() {
    let plan = run_as(
        "cmp-moment-plan",
        "nano",
        "",
        Mode::Plan,
        FakeTarget::ubuntu2404(),
    );
    let j = effects(&plan, "plan");
    assert_eq!(j["stage"], "plan");
    assert_eq!(j["preview"]["moment"], "plan");
    let t = text(&plan, Mode::Plan);
    assert!(
        t.contains("package side effects (plan preview, apt-get -s simulation)"),
        "{t}"
    );
    let r = run_as(
        "cmp-moment-apply",
        "nano",
        "",
        Mode::Apply,
        FakeTarget::ubuntu2404(),
    );
    let j = effects(&r, "apply");
    assert_eq!(j["stage"], "apply");
    assert_eq!(j["preview"]["moment"], "before_change");
    assert_eq!(j["actual"]["moment"], "after_change");
    let t = text(&r, Mode::Apply);
    assert!(t.contains("package side effects (predicted by apply right before the change, apt-get -s simulation)"), "{t}");
    assert!(t.contains("package side effects (actual, "), "{t}");
    assert!(!t.contains("plan preview"), "{t}");
}

#[test]
fn a_sensitive_resource_shows_no_name_version_or_architecture_in_any_result() {
    let mut differs = httpd();
    differs
        .pkgdb
        .meta
        .insert("apr".into(), meta("1.7.0", "13.el9", "i686"));
    let mut partial = FakeTarget::ubuntu2404().with_package("oldpkg");
    partial.pkgdb.install_removes.push("oldpkg".into());
    for (tag, fake, want) in [
        ("cmp-sens-match", httpd(), "match"),
        ("cmp-sens-differs", differs, "differs"),
        ("cmp-sens-partial", partial, "partial"),
    ] {
        let r = run_as(tag, "httpd", "    sensitive: true\n", Mode::Apply, fake);
        let j = effects(&r, "apply");
        assert_eq!(j["comparison"]["result"], want, "{j}");
        let lines: Vec<String> = text(&r, Mode::Apply)
            .lines()
            .skip_while(|l| !l.contains("package side effects"))
            .take_while(|l| l.starts_with("    "))
            .map(String::from)
            .collect();
        for shown in [j.to_string(), lines.join("\n")] {
            assert!(shown.contains("[redacted]") || want == "match", "{shown}");
            for secret in [
                "httpd", "apr", "oldpkg", "2.4.62", "1.7.0", "1.0-1", "x86_64", "i686", "amd64",
            ] {
                assert!(!shown.contains(secret), "{secret}: {shown}");
            }
        }
    }
}
