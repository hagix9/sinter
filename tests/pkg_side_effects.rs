//! v1.22.0 Phase 2-D (OD-V0-1, audit finding P2C-F02): the side effects of a
//! `package` install are shown, never refused (design
//! `docs/design/v1.22.0/package-side-effects.md`).
//!
//! Through the scripted target this pins: the requested package apart from
//! dependency installs, removals and version changes; plan shows what it can
//! establish read-only (APT simulation; DNF "determined at apply"); apply
//! records the preview right before the change and the actual changes from
//! the installed-package list, and compares them; an unfinished mutation sends
//! nothing more and leaves the actual changes not determined; idempotency;
//! the install-resolution argv in the simulation; redaction; text and JSON
//! agree.

mod common;

use common::*;
use sinter::engine::{AggregateStatus, Engine, Mode, RunOptions, RunReport, TargetSpec};
use sinter::executor::{CommandRecord, Completion, FakeTarget, Output};
use sinter::model::load_model;
use sinter::output::Head;
use sinter::package_effects::{
    Comparison, EffectKind, EffectSource, Knowledge, PackageSideEffects, REASON_DNF_AT_APPLY,
    REASON_MUTATION_UNFINISHED,
};
use sinter::platform::PackageBackend;
use std::path::{Path, PathBuf};

fn pkg(dir: &Path, file: &str, name: &str, extra: &str) -> PathBuf {
    write_recipe(
        dir,
        file,
        &format!(
            "version: 1\nresources:\n  - id: p\n    type: package\n{extra}    with:\n      name: {name}\n      state: present\n"
        ),
    )
}

/// A run as the terminal CLI makes it (`sinter plan` may run the APT
/// simulation).
fn run(path: &Path, mode: Mode, fake: FakeTarget) -> RunReport {
    run_with(path, mode, fake, true)
}

fn run_with(path: &Path, mode: Mode, fake: FakeTarget, cli_plan_simulation: bool) -> RunReport {
    let model = load_model(path).unwrap();
    let opts = RunOptions {
        mode,
        sudo: true,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(fake),
    };
    Engine::new(model, opts)
        .unwrap()
        .with_plan_package_simulation(cli_plan_simulation)
        .run()
        .unwrap()
}

fn fx(r: &RunReport) -> &PackageSideEffects {
    r.package_effects
        .get(&("p".to_string(), None))
        .expect("a side-effect report for the install")
}

fn set_of(k: &Knowledge) -> &sinter::package_effects::EffectSet {
    match k {
        Knowledge::Determined { set, .. } => set,
        other => panic!("not determined: {other:?}"),
    }
}

fn names(k: &Knowledge, kind: EffectKind) -> Vec<String> {
    set_of(k)
        .of_kind(kind)
        .into_iter()
        .map(|e| e.name.clone())
        .collect()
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

/// The text without an option.
fn normal(r: &RunReport, mode: Mode) -> String {
    let mut out = Vec::new();
    let o = sinter::output::RenderOptions {
        verbose: false,
        format: sinter::output::OutputFormat::Text,
        color: false,
    };
    match mode {
        Mode::Plan => sinter::output::render_plan(r, &o, &mut out),
        Mode::Apply => sinter::output::render_apply(r, &o, &mut out),
    }
    .unwrap();
    String::from_utf8(out).unwrap()
}

fn side_effect_lines(t: &str) -> Vec<String> {
    t.lines()
        .filter(|l| l.starts_with("    package side effects") || l.starts_with("      "))
        .map(|l| l.to_string())
        .collect()
}

fn is_sim(c: &CommandRecord) -> bool {
    c.program == "/usr/bin/apt-get" && PackageBackend::is_apt_install_simulation(&c.args)
}

fn is_mutation(c: &CommandRecord) -> bool {
    matches!(c.program.as_str(), "/usr/bin/apt-get" | "/usr/bin/dnf")
        && c.args.iter().any(|a| a == "-y")
        && c.args.iter().any(|a| a == "install")
        && !c.args.iter().any(|a| a == "--downloadonly")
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

/// Modeled on `apt-get -s install chrony` on Ubuntu 24.04 (V0): chrony
/// conflicts with systemd-timesyncd, which apt removes.
const CHRONY_SIM: &str = "\
NOTE: This is only a simulation!
      apt-get needs root privileges for real execution.
      Keep also in mind that locking is deactivated,
      so don't depend on the relevance to the real current situation!
Reading package lists...
Building dependency tree...
Reading state information...
The following packages will be REMOVED:
  systemd-timesyncd
The following NEW packages will be installed:
  chrony
0 upgraded, 1 newly installed, 1 to remove and 0 not upgraded.
Remv systemd-timesyncd [255.4-1ubuntu8]
Inst chrony (4.5-1ubuntu4.1 Ubuntu:24.04/noble-updates [amd64])
Conf chrony (4.5-1ubuntu4.1 Ubuntu:24.04/noble-updates [amd64])
";

/// An Ubuntu 24.04 target where installing chrony removes
/// systemd-timesyncd, and the simulation answers with the real output.
fn chrony_target() -> FakeTarget {
    let mut t = FakeTarget::ubuntu2404().with_package("systemd-timesyncd");
    t.pkgdb.install_removes.push("systemd-timesyncd".into());
    t.pkgdb
        .meta
        .entry("systemd-timesyncd".into())
        .or_default()
        .version = Some("255.4-1ubuntu8".into());
    t.pkgdb.meta.entry("chrony".into()).or_default().version = Some("4.5-1ubuntu4.1".into());
    t.pkgdb.force("apt-install-sim", out(0, CHRONY_SIM, ""));
    t.pkgdb.force("apt-install-sim", out(0, CHRONY_SIM, ""));
    t
}

// ------------------------------------------------------------------- APT

#[test]
fn apt_install_without_dependencies_reports_nothing_else_and_matches() {
    let dir = trusted_root("pkgfx-apt-plain");
    let r = run(
        &pkg(&dir, "r.yaml", "nano", ""),
        Mode::Apply,
        FakeTarget::ubuntu2404(),
    );
    assert_success(&r);
    let f = fx(&r);
    let p = set_of(&f.preview);
    assert!(p.requested.is_some() && p.others.is_empty());
    let a = set_of(f.actual.as_ref().unwrap());
    assert!(a.requested.is_some() && a.others.is_empty());
    assert_eq!(f.comparison(), Some(Comparison::Match));
    assert_eq!(
        side_effect_lines(&text(&r, Mode::Apply)),
        vec![
            "    package side effects (predicted by apply right before the change, apt-get -s simulation): remove 0, install 0 other, change version 0",
            "    package side effects (actual, installed-package list before and after): remove 0, install 0 other, change version 0",
            "    package side effects: the actual changes match the prediction made right before the change",
        ]
    );
    // Nothing in it for the normal output.
    assert!(side_effect_lines(&normal(&r, Mode::Apply)).is_empty());
}

#[test]
fn apt_plan_and_apply_show_the_conflict_removal() {
    let dir = trusted_root("pkgfx-apt-chrony");
    let recipe = pkg(&dir, "r.yaml", "chrony", "");
    // Plan: the read-only simulation, nothing else new, no mutation.
    let plan = run(&recipe, Mode::Plan, chrony_target());
    assert_success(&plan);
    let f = fx(&plan);
    assert!(f.actual.is_none());
    assert!(matches!(
        f.preview,
        Knowledge::Determined {
            source: EffectSource::AptSimulation,
            ..
        }
    ));
    assert_eq!(
        names(&f.preview, EffectKind::Remove),
        vec!["systemd-timesyncd"]
    );
    assert!(set_of(&f.preview).requested.is_some());
    let sims: Vec<&CommandRecord> = plan.commands.iter().filter(|c| is_sim(c)).collect();
    assert_eq!(sims.len(), 1);
    assert_eq!(
        sims[0].args,
        PackageBackend::apt_install_simulation_args("chrony", None)
    );
    assert!(!plan.commands.iter().any(is_mutation));
    assert!(!plan
        .commands
        .iter()
        .any(|c| c.program == "/usr/bin/dpkg-query"
            && c.args.iter().any(|a| a.contains("binary:Package"))));
    let t = text(&plan, Mode::Plan);
    assert_eq!(
        side_effect_lines(&t),
        vec![
            "    package side effects (plan preview, apt-get -s simulation): remove 1, install 0 other, change version 0",
            "      remove systemd-timesyncd 255.4-1ubuntu8",
        ],
        "{t}"
    );
    let j = sinter::output::run_report_json(&plan, "plan");
    let pj = &j["resources"][0]["package_side_effects"];
    assert_eq!(pj["stage"], "plan");
    assert_eq!(pj["requested"], "chrony");
    assert_eq!(pj["preview"]["status"], "determined");
    assert_eq!(pj["preview"]["source"], "apt_simulation");
    assert_eq!(pj["preview"]["requested_installed"], true);
    assert_eq!(pj["preview"]["removals"][0]["name"], "systemd-timesyncd");
    assert_eq!(pj["preview"]["removals"][0]["from"], "255.4-1ubuntu8");
    assert_eq!(pj["preview"]["counts"]["removals"], 1);
    assert!(pj.get("actual").is_none() && pj.get("comparison").is_none());

    // Apply: the same simulation right before the install, the actual
    // changes from the installed-package list, and they match.
    let apply = run(&recipe, Mode::Apply, chrony_target());
    assert_success(&apply);
    let f = fx(&apply);
    assert_eq!(
        names(&f.preview, EffectKind::Remove),
        vec!["systemd-timesyncd"]
    );
    assert_eq!(
        names(f.actual.as_ref().unwrap(), EffectKind::Remove),
        vec!["systemd-timesyncd"]
    );
    // apt's removal record names no architecture, so this is never a full
    // match.
    assert!(matches!(f.comparison(), Some(Comparison::Partial { .. })));
    let sim_at = apply.commands.iter().position(is_sim).unwrap();
    let mutation_at = apply.commands.iter().position(is_mutation).unwrap();
    assert!(sim_at < mutation_at);
    let t = text(&apply, Mode::Apply);
    assert_eq!(
        side_effect_lines(&t),
        vec![
            "    package side effects (predicted by apply right before the change, apt-get -s simulation): remove 1, install 0 other, change version 0",
            "      remove systemd-timesyncd 255.4-1ubuntu8",
            "    package side effects (actual, installed-package list before and after): remove 1, install 0 other, change version 0",
            "      remove systemd-timesyncd 255.4-1ubuntu8 [amd64]",
            "    package side effects: no difference found from the prediction made right before the change, but not everything could be compared",
            "      not compared: remove systemd-timesyncd [amd64]: architecture",
        ],
        "{t}"
    );
    // The normal output keeps what was really removed.
    assert_eq!(
        side_effect_lines(&normal(&apply, Mode::Apply)),
        vec![
            "    package side effects (actual, installed-package list before and after): remove 1, install 0 other, change version 0",
            "      remove systemd-timesyncd 255.4-1ubuntu8 [amd64]",
        ]
    );
    let j = sinter::output::run_report_json(&apply, "apply");
    let aj = &j["resources"][0]["package_side_effects"];
    assert_eq!(aj["stage"], "apply");
    assert_eq!(aj["actual"]["source"], "package_inventory");
    assert_eq!(aj["actual"]["removals"][0]["name"], "systemd-timesyncd");
    assert_eq!(aj["actual"]["removals"][0]["arch"], "amd64");
    assert_eq!(
        aj["comparison"],
        serde_json::json!({
            "result": "partial",
            "not_compared": [{"kind": "remove", "name": "systemd-timesyncd", "arch": "amd64", "fields": ["arch"]}],
        })
    );
    // The result itself is unchanged by the report: changed and verified.
    assert_eq!(apply.resources[0].change.label(), "changed");
}

/// MCP, the tunnel and the operate runner build their engines without the
/// CLI's plan simulation: their plan sends no package-manager command at all
/// (the MCP boundary), and says the changes are shown by apply.
#[test]
fn a_plan_outside_the_terminal_cli_runs_no_package_manager() {
    let dir = trusted_root("pkgfx-apt-mcp");
    let r = run_with(
        &pkg(&dir, "r.yaml", "chrony", ""),
        Mode::Plan,
        chrony_target(),
        false,
    );
    assert_success(&r);
    assert!(!r.commands.iter().any(|c| c.program == "/usr/bin/apt-get"));
    assert_eq!(
        fx(&r).preview,
        Knowledge::NotDetermined {
            reason: sinter::package_effects::REASON_PLAN_NO_SIMULATION
        }
    );
    let t = text(&r, Mode::Plan);
    assert!(t.contains("    package side effects (plan preview): not determined: this plan (MCP, tunnel) runs no package-manager command; apply shows the changes\n"), "{t}");
}

#[test]
fn apt_dependencies_and_version_changes_are_told_apart() {
    let dir = trusted_root("pkgfx-apt-deps");
    let mut t = FakeTarget::ubuntu2404().with_package("libold");
    t.pkgdb.install_adds.push("libdep1".into());
    t.pkgdb
        .install_changes
        .push(("libold".into(), "2.0-1".into()));
    let r = run(&pkg(&dir, "r.yaml", "nano", ""), Mode::Apply, t);
    assert_success(&r);
    let f = fx(&r);
    for k in [&f.preview, f.actual.as_ref().unwrap()] {
        assert!(set_of(k).requested.is_some());
        assert_eq!(names(k, EffectKind::Install), vec!["libdep1"]);
        assert_eq!(names(k, EffectKind::Change), vec!["libold"]);
        assert!(names(k, EffectKind::Remove).is_empty());
    }
    let change = set_of(f.actual.as_ref().unwrap()).of_kind(EffectKind::Change)[0].clone();
    assert_eq!(change.from.as_deref(), Some("1.0-1"));
    assert_eq!(change.to.as_deref(), Some("2.0-1"));
    assert_eq!(f.comparison(), Some(Comparison::Match));
}

#[test]
fn already_installed_sends_nothing_and_reports_no_section() {
    let dir = trusted_root("pkgfx-idem");
    for mode in [Mode::Plan, Mode::Apply] {
        for t in [
            FakeTarget::ubuntu2404().with_package("nano"),
            FakeTarget::rocky9().with_package("nano"),
        ] {
            let r = run(&pkg(&dir, "r.yaml", "nano", ""), mode, t);
            assert_success(&r);
            assert!(r.package_effects.is_empty());
            assert!(!r
                .commands
                .iter()
                .any(|c| matches!(c.program.as_str(), "/usr/bin/apt-get" | "/usr/bin/dnf")));
            assert!(!r.commands.iter().any(|c| c
                .args
                .iter()
                .any(|a| a.contains("binary:Package") || a.contains("EPOCHNUM"))));
            let j = sinter::output::run_report_json(&r, "apply");
            assert!(j["resources"][0].get("package_side_effects").is_none());
            assert!(!text(&r, mode).contains("side effects"));
        }
    }
}

#[test]
fn install_recommends_is_in_the_simulation_too() {
    let dir = trusted_root("pkgfx-irec");
    for v in [false, true] {
        let recipe = write_recipe(
            &dir,
            "r.yaml",
            &format!("version: 1\nresources:\n  - id: p\n    type: package\n    with:\n      name: nano\n      state: present\n      install_recommends: {v}\n"),
        );
        let want = format!("APT::Install-Recommends={v}");
        for mode in [Mode::Plan, Mode::Apply] {
            let r = run(&recipe, mode, FakeTarget::ubuntu2404());
            assert_success(&r);
            let sim = r.commands.iter().find(|c| is_sim(c)).unwrap();
            assert_eq!(
                sim.args,
                PackageBackend::apt_install_simulation_args("nano", Some(v))
            );
            assert_eq!(sim.args[0..2], ["-o".to_string(), want.clone()]);
            if mode == Mode::Apply {
                // The install argv is exactly the one of before.
                let m = r.commands.iter().find(|c| is_mutation(c)).unwrap();
                assert_eq!(
                    m.args,
                    PackageBackend::Apt.mutate_args(true, "nano", None, Some(v))
                );
            }
        }
    }
}

#[test]
fn a_resolver_change_between_preview_and_install_is_shown_as_a_difference() {
    let dir = trusted_root("pkgfx-differs");
    // The simulation says nothing else changes, but the install also removes
    // a package (the mirror changed between the two, for example).
    let mut t = FakeTarget::ubuntu2404().with_package("systemd-timesyncd");
    t.pkgdb.install_removes.push("systemd-timesyncd".into());
    t.pkgdb.meta.entry("chrony".into()).or_default().version = Some("4.5-1ubuntu4.1".into());
    t.pkgdb.force(
        "apt-install-sim",
        out(
            0,
            "0 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.\nInst chrony (4.5-1ubuntu4.1 Ubuntu:24.04/noble-updates [amd64])\nConf chrony (4.5-1ubuntu4.1 Ubuntu:24.04/noble-updates [amd64])\n",
            "",
        ),
    );
    let r = run(&pkg(&dir, "r.yaml", "chrony", ""), Mode::Apply, t);
    assert_success(&r);
    match fx(&r).comparison().unwrap() {
        Comparison::Differs {
            only_in_preview,
            only_in_actual,
            not_compared,
        } => {
            assert!(only_in_preview.is_empty());
            assert_eq!(only_in_actual.len(), 1);
            assert_eq!(only_in_actual[0].name, "systemd-timesyncd");
            assert_eq!(only_in_actual[0].kind, EffectKind::Remove);
            assert!(not_compared.is_empty());
        }
        other => panic!("{other:?}"),
    }
    let t = text(&r, Mode::Apply);
    assert!(t.contains("    package side effects: the actual changes differ from the prediction made right before the change\n      done, not predicted: remove systemd-timesyncd 1.0-1 [amd64]\n"), "{t}");
    let j = sinter::output::run_report_json(&r, "apply");
    let c = &j["resources"][0]["package_side_effects"]["comparison"];
    assert_eq!(c["result"], "differs");
    assert_eq!(c["only_in_actual"][0]["name"], "systemd-timesyncd");
    assert_eq!(c["only_in_actual"][0]["kind"], "remove");
}

#[test]
fn an_unrecognized_simulation_is_not_determined_and_never_empty() {
    let dir = trusted_root("pkgfx-unrec");
    let mut t = FakeTarget::ubuntu2404();
    t.pkgdb.force(
        "apt-install-sim",
        out(100, "", "E: Unable to locate package nano\n"),
    );
    let r = run(&pkg(&dir, "r.yaml", "nano", ""), Mode::Plan, t);
    assert_success(&r);
    assert!(matches!(fx(&r).preview, Knowledge::NotDetermined { .. }));
    let t = normal(&r, Mode::Plan);
    assert!(
        t.contains(
            "    package side effects (plan preview): not determined: the apt simulation did not succeed\n"
        ),
        "{t}"
    );
    // The plan result itself is the same as without the report.
    assert_eq!(r.resources[0].change.label(), "changed");
}

/// R2-02: after an unfinished mutation nothing more is sent to the target,
/// and the actual changes are not determined (never "none").
#[test]
fn an_unfinished_install_sends_nothing_more_and_leaves_the_changes_unknown() {
    let dir = trusted_root("pkgfx-indet");
    for base in [FakeTarget::ubuntu2404(), FakeTarget::rocky9()] {
        let mut t = base;
        t.manager_completion = Some(Completion::Indeterminate {
            started: true,
            reason: "timed out".into(),
        });
        let r = run(&pkg(&dir, "r.yaml", "nano", ""), Mode::Apply, t);
        assert_eq!(r.status, AggregateStatus::Indeterminate);
        let last = r.commands.last().unwrap();
        assert!(is_mutation(last), "{:?}", last);
        let f = fx(&r);
        assert_eq!(
            f.actual,
            Some(Knowledge::NotDetermined {
                reason: REASON_MUTATION_UNFINISHED
            })
        );
        assert_eq!(f.comparison(), Some(Comparison::Unknown));
        let t = text(&r, Mode::Apply);
        assert!(t.contains("    package side effects (actual): not determined: the package manager did not finish; nothing more was sent to the target\n"), "{t}");
        let j = sinter::output::run_report_json(&r, "apply");
        let pj = &j["resources"][0]["package_side_effects"];
        assert_eq!(pj["actual"]["status"], "not_determined");
        assert_eq!(pj["comparison"]["result"], "unknown");
    }
}

/// A finished but failed install (for example the dpkg lock held by another
/// process): the installed-package list is read again (read-only) and shows
/// that nothing changed, which differs from the preview.
#[test]
fn a_failed_install_reports_what_actually_changed() {
    let dir = trusted_root("pkgfx-lock");
    let mut t = FakeTarget::ubuntu2404();
    t.manager_output = Some(out(
        100,
        "",
        "E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 4242 (apt)\n",
    ));
    let r = run(&pkg(&dir, "r.yaml", "nano", ""), Mode::Apply, t);
    assert_eq!(r.status, AggregateStatus::ApplyFailed);
    let f = fx(&r);
    let a = set_of(f.actual.as_ref().unwrap());
    assert!(a.requested.is_none() && a.others.is_empty());
    match f.comparison().unwrap() {
        Comparison::Differs {
            only_in_preview, ..
        } => {
            assert_eq!(only_in_preview.len(), 1);
            assert_eq!(only_in_preview[0].name, "nano");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_sensitive_install_shows_counts_but_no_names() {
    let dir = trusted_root("pkgfx-sensitive");
    let recipe = pkg(&dir, "r.yaml", "chrony", "    sensitive: true\n");
    for mode in [Mode::Plan, Mode::Apply] {
        let r = run(&recipe, mode, chrony_target());
        assert_success(&r);
        let t = text(&r, mode);
        let lines = side_effect_lines(&t);
        assert!(!lines.is_empty(), "{t}");
        let joined = lines.join("\n");
        assert!(joined.contains("remove 1, install 0 other"), "{joined}");
        assert!(joined.contains("      remove [redacted]"), "{joined}");
        let j =
            sinter::output::run_report_json(&r, if mode == Mode::Plan { "plan" } else { "apply" });
        let s = j["resources"][0]["package_side_effects"].to_string();
        assert!(s.contains("\"removals\":1"), "{s}");
        for secret in ["chrony", "systemd-timesyncd", "255.4", "4.5-1"] {
            assert!(!joined.contains(secret), "{joined}");
            assert!(!s.contains(secret), "{s}");
        }
    }
}

// ------------------------------------------------------------------- DNF

const HTTPD_TABLE: &str = "\
Last metadata expiration check: 0:30:00 ago on Wed Sep 16 10:28:01 2026.
Dependencies resolved.
================================================================================
 Package                Architecture     Version                 Repository        Size
================================================================================
Installing:
 httpd                  x86_64           2.4.62-1.el9            baseos           47 k
Installing dependencies:
 apr                    x86_64           1.7.0-12.el9            baseos          122 k
Installing weak dependencies:
 mod_http2              x86_64           2.0.26-2.el9            baseos          163 k

Transaction Summary
================================================================================
Install  3 Packages

Total download size: 332 k
Installed size: 900 k
";

fn httpd_target() -> FakeTarget {
    let mut t = FakeTarget::rocky9();
    t.dnf_dry_run_output = Some(out(1, HTTPD_TABLE, "Operation aborted.\n"));
    t.pkgdb
        .install_adds
        .extend(["apr".into(), "mod_http2".into()]);
    // The host installs exactly what the table names.
    for (name, version, release) in [
        ("httpd", "2.4.62", "1.el9"),
        ("apr", "1.7.0", "12.el9"),
        ("mod_http2", "2.0.26", "2.el9"),
    ] {
        let m = t.pkgdb.meta.entry(name.into()).or_default();
        m.version = Some(version.into());
        m.release = Some(release.into());
    }
    t
}

#[test]
fn dnf_plan_says_determined_at_apply_and_runs_nothing_new() {
    let dir = trusted_root("pkgfx-dnf-plan");
    let r = run(
        &pkg(&dir, "r.yaml", "httpd", ""),
        Mode::Plan,
        httpd_target(),
    );
    assert_success(&r);
    assert_eq!(
        fx(&r).preview,
        Knowledge::NotDetermined {
            reason: REASON_DNF_AT_APPLY
        }
    );
    assert!(!r
        .commands
        .iter()
        .any(|c| c.program == "/usr/bin/dnf" || c.args.iter().any(|a| a.contains("EPOCHNUM"))));
    let t = text(&r, Mode::Plan);
    assert_eq!(
        side_effect_lines(&t),
        vec!["    package side effects (plan preview): not determined: dnf resolves the transaction only at apply (plan adds no metadata refresh and no resolution); apply shows the changes"],
        "{t}"
    );
    let j = sinter::output::run_report_json(&r, "plan");
    assert_eq!(
        j["resources"][0]["package_side_effects"]["preview"]["status"],
        "not_determined"
    );
}

#[test]
fn dnf_apply_reports_dependencies_from_the_resolved_table() {
    let dir = trusted_root("pkgfx-dnf-apply");
    let r = run(
        &pkg(&dir, "r.yaml", "httpd", ""),
        Mode::Apply,
        httpd_target(),
    );
    assert_success(&r);
    let f = fx(&r);
    assert!(matches!(
        f.preview,
        Knowledge::Determined {
            source: EffectSource::DnfResolution,
            ..
        }
    ));
    for k in [&f.preview, f.actual.as_ref().unwrap()] {
        assert!(set_of(k).requested.is_some());
        assert_eq!(names(k, EffectKind::Install), vec!["apr", "mod_http2"]);
    }
    assert_eq!(f.comparison(), Some(Comparison::Match));
    // No resolution beyond the one the install already runs.
    let dry_runs = r
        .commands
        .iter()
        .filter(|c| c.program == "/usr/bin/dnf" && c.args.iter().any(|a| a == "--assumeno"))
        .count();
    assert_eq!(dry_runs, 1);
    let t = text(&r, Mode::Apply);
    assert_eq!(
        side_effect_lines(&t),
        vec![
            "    package side effects (predicted by apply right before the change, dnf transaction resolved for the install): remove 0, install 2 other, change version 0",
            "      install apr 1.7.0-12.el9 [x86_64]",
            "      install mod_http2 2.0.26-2.el9 [x86_64]",
            "    package side effects (actual, installed-package list before and after): remove 0, install 2 other, change version 0",
            "      install apr 1.7.0-12.el9 [x86_64]",
            "      install mod_http2 2.0.26-2.el9 [x86_64]",
            "    package side effects: the actual changes match the prediction made right before the change",
        ],
        "{t}"
    );
    let j = sinter::output::run_report_json(&r, "apply");
    let pj = &j["resources"][0]["package_side_effects"];
    assert_eq!(pj["preview"]["source"], "dnf_resolution");
    assert_eq!(pj["preview"]["installs"][0]["name"], "apr");
    assert_eq!(pj["preview"]["installs"][0]["arch"], "x86_64");
    assert_eq!(pj["actual"]["counts"]["installs"], 2);
}

/// The removal path is unchanged: no side-effect report, no new command.
#[test]
fn removal_is_unchanged() {
    let dir = trusted_root("pkgfx-absent");
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: p\n    type: package\n    with:\n      name: vim\n      state: absent\n",
    );
    for t in [
        FakeTarget::ubuntu2404().with_package("vim"),
        FakeTarget::rocky9().with_package("vim"),
    ] {
        let r = run(&recipe, Mode::Apply, t);
        assert_success(&r);
        assert!(r.package_effects.is_empty());
        assert!(!r.commands.iter().any(is_sim));
    }
}
