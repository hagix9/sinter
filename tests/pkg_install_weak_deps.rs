//! v1.22.0 P2A-01 / P2A-07: `package` `install_weak_deps` (DNF),
//! `install_recommends` (APT) and `--install-weak-deps` (plan/apply).
//!
//! Through the scripted target this pins (design
//! `docs/design/v1.22.0/package-install-weak-deps.md` §11 and the Owner
//! decisions OD-W1..OD-W4): strict literal-boolean validation; one value in
//! every argv of one install (DNF dry run, payload download, install; the one
//! APT install); argv byte-identical without a value; precedence command line
//! over recipe over host; nothing installed is removed and an installed package is
//! not touched; the cross-backend refusals both ways (before any resource,
//! exit 2; at the resource when it has `when`); `--install-weak-deps` not
//! applied on APT targets, and the per-host plan line and JSON.

mod common;

use common::*;
use sinter::engine::{AggregateStatus, Engine, Mode, RunOptions, RunReport, TargetSpec};
use sinter::error::{ErrorKind, SinterError};
use sinter::executor::{CommandRecord, FakeTarget};
use sinter::model::load_model;
use sinter::result::{Change, InstallOptionSource, InstallOptionStatus};
use std::path::{Path, PathBuf};

const WEAK: &str = "--setopt=install_weak_deps=";

fn pkg(dir: &Path, file: &str, extra: &str) -> PathBuf {
    write_recipe(
        dir,
        file,
        &format!(
            "version: 1\nresources:\n  - id: p\n    type: package\n    with:\n      name: nano\n      state: present\n{extra}"
        ),
    )
}

fn try_run(
    path: &Path,
    mode: Mode,
    fake: FakeTarget,
    cli: Option<bool>,
) -> Result<RunReport, SinterError> {
    let model = load_model(path)?;
    let opts = RunOptions {
        mode,
        sudo: true,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(fake),
    };
    Engine::new(model, opts)?.with_install_weak_deps(cli).run()
}

fn run(path: &Path, mode: Mode, fake: FakeTarget, cli: Option<bool>) -> RunReport {
    try_run(path, mode, fake, cli).unwrap_or_else(|e| panic!("run failed: {}", e.message))
}

fn has(c: &CommandRecord, w: &str) -> bool {
    c.args.iter().any(|a| a == w)
}

/// The DNF install commands of one install: dry run, payload download,
/// install mutation (in that order).
fn dnf_install_chain(r: &RunReport) -> Vec<&CommandRecord> {
    r.commands
        .iter()
        .filter(|c| c.program == "/usr/bin/dnf" && has(c, "install"))
        .collect()
}

fn mutations(r: &RunReport) -> Vec<&CommandRecord> {
    r.commands
        .iter()
        .filter(|c| {
            matches!(c.program.as_str(), "/usr/bin/dnf" | "/usr/bin/apt-get")
                && (has(c, "install") || has(c, "remove"))
                && !has(c, "--assumeno")
                && !has(c, "--downloadonly")
                // v1.22.0 Phase 2-D: the read-only `apt-get -s install`
                // side-effect simulation is not a mutation.
                && !has(c, "-s")
        })
        .collect()
}

fn weak_opts(c: &CommandRecord) -> Vec<&String> {
    c.args.iter().filter(|a| a.starts_with(WEAK)).collect()
}

/// Every argv the run sent, the install-resolution argv removed.
fn argv_without_option(r: &RunReport) -> Vec<(String, Vec<String>)> {
    r.commands
        .iter()
        .map(|c| {
            let mut a = c.args.clone();
            a.retain(|x| !x.starts_with(WEAK));
            // `-o APT::Install-Recommends=…` is two tokens.
            let mut out = Vec::new();
            let mut i = 0;
            while i < a.len() {
                if a[i] == "-o"
                    && a.get(i + 1)
                        .is_some_and(|n| n.starts_with("APT::Install-Recommends="))
                {
                    i += 2;
                    continue;
                }
                out.push(a[i].clone());
                i += 1;
            }
            (c.program.clone(), out)
        })
        .collect()
}

fn all_argv(r: &RunReport) -> Vec<(String, Vec<String>)> {
    r.commands
        .iter()
        .map(|c| (c.program.clone(), c.args.clone()))
        .collect()
}

// ---------------------------------------------------------------- 1. load

#[test]
fn install_weak_deps_and_install_recommends_are_literal_booleans() {
    let dir = trusted_root("pkg-iwd-load");
    for key in ["install_weak_deps", "install_recommends"] {
        // YAML 1.2 core-schema booleans (`True`, `FALSE` are booleans too).
        for good in ["true", "false", "True", "FALSE"] {
            let p = pkg(&dir, "ok.yaml", &format!("      {key}: {good}\n"));
            assert!(load_model(&p).is_ok(), "{key}: {good}");
        }
        for bad in [
            "\"false\"",
            "'true'",
            "yes",
            "no",
            "on",
            "0",
            "1",
            "null",
            "~",
            "[]",
            "{}",
            "\"{{ vars.w }}\"",
        ] {
            let p = write_recipe(
                &dir,
                "bad.yaml",
                &format!(
                    "version: 1\nvars:\n  w: {{ value: false }}\nresources:\n  - id: p\n    type: package\n    with:\n      name: nano\n      state: present\n      {key}: {bad}\n"
                ),
            );
            let e = match load_model(&p) {
                Ok(_) => panic!("{key}: {bad} must be refused"),
                Err(e) => e,
            };
            assert_eq!(e.kind, ErrorKind::Schema, "{key}: {bad}");
            assert!(
                e.message
                    .contains(&format!("{key} must be the literal true or false")),
                "{key}: {bad}: {}",
                e.message
            );
        }
        // Only an install: never with state absent.
        let p = write_recipe(
            &dir,
            "absent.yaml",
            &format!(
                "version: 1\nresources:\n  - id: p\n    type: package\n    with:\n      name: nano\n      state: absent\n      {key}: false\n"
            ),
        );
        let e = load_model(&p).expect_err("absent refused");
        assert_eq!(e.kind, ErrorKind::Schema);
        assert!(
            e.message
                .contains(&format!("{key} only affects an install")),
            "{}",
            e.message
        );
        // A looped resource cannot smuggle a value past validation.
        let p = write_recipe(
            &dir,
            "loop.yaml",
            &format!(
                "version: 1\nresources:\n  - id: p\n    type: package\n    loop: [a, b]\n    with:\n      name: \"{{{{ item }}}}\"\n      state: present\n      {key}: \"no\"\n"
            ),
        );
        assert!(load_model(&p).is_err(), "{key} in a loop");
    }
    // Not both on one resource (no target could take both).
    let p = pkg(
        &dir,
        "both.yaml",
        "      install_weak_deps: false\n      install_recommends: false\n",
    );
    let e = load_model(&p).expect_err("both refused");
    assert!(e.message.contains("cannot both be set"), "{}", e.message);
    // An unknown neighbour is still an unknown field (no generic passthrough).
    let p = pkg(
        &dir,
        "x.yaml",
        "      install_options: [\"--nogpgcheck\"]\n",
    );
    let e = load_model(&p).expect_err("unknown refused");
    assert!(
        e.message.contains("unknown field with.install_options"),
        "{}",
        e.message
    );
}

#[test]
fn a_state_written_as_an_expression_is_checked_when_the_resource_runs() {
    let dir = trusted_root("pkg-iwd-dynstate");
    let p = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nvars:\n  s: { value: absent }\nresources:\n  - id: p\n    type: package\n    with:\n      name: nano\n      state: \"{{ vars.s }}\"\n      install_weak_deps: false\n",
    );
    let fake = FakeTarget::rocky9().with_package("nano");
    let e = try_run(&p, Mode::Plan, fake.clone(), None)
        .err()
        .expect("plan refused");
    assert!(
        e.message
            .contains("install_weak_deps only affects an install"),
        "{}",
        e.message
    );
    let r = run(&p, Mode::Apply, fake, None);
    assert_ne!(r.status, AggregateStatus::Success);
    assert!(mutations(&r).is_empty(), "nothing removed");
    assert!(!r.commands.iter().any(|c| c.program == "/usr/bin/sh"));
}

// ---------------------------------------------------------------- 2. argv

#[test]
fn the_recipe_value_reaches_the_dry_run_the_download_and_the_install_identically() {
    let dir = trusted_root("pkg-iwd-argv");
    let base = run(
        &pkg(&dir, "none.yaml", ""),
        Mode::Apply,
        FakeTarget::rocky9(),
        None,
    );
    assert_success(&base);
    // Unset: no command of the run carries the option at all.
    assert!(base
        .commands
        .iter()
        .all(|c| !c.args.iter().any(|a| a.contains("install_weak_deps"))));
    let chain = dnf_install_chain(&base);
    assert_eq!(chain.len(), 3, "dry run, download, install");
    for (v, want) in [(false, "False"), (true, "True")] {
        let r = run(
            &pkg(&dir, "v.yaml", &format!("      install_weak_deps: {v}\n")),
            Mode::Apply,
            FakeTarget::rocky9(),
            None,
        );
        assert_success(&r);
        let chain = dnf_install_chain(&r);
        assert_eq!(chain.len(), 3);
        assert!(has(chain[0], "--assumeno"));
        assert!(has(chain[1], "--downloadonly"));
        assert_eq!(mutations(&r).len(), 1);
        assert!(std::ptr::eq(chain[2], mutations(&r)[0]));
        for c in &chain {
            assert_eq!(weak_opts(c), vec![&format!("{WEAK}{want}")], "{:?}", c.args);
        }
        // No other command of the run takes it, and with it removed the run
        // sent exactly the argv of the run without it.
        let with_opt: usize = r.commands.iter().map(|c| weak_opts(c).len()).sum();
        assert_eq!(with_opt, 3);
        assert_eq!(argv_without_option(&r), all_argv(&base));
    }
}

#[test]
fn install_recommends_reaches_the_one_apt_install() {
    let dir = trusted_root("pkg-irec-argv");
    let base = run(
        &pkg(&dir, "none.yaml", ""),
        Mode::Apply,
        FakeTarget::ubuntu2404(),
        None,
    );
    assert_success(&base);
    assert!(base
        .commands
        .iter()
        .all(|c| !c.args.iter().any(|a| a.contains("Install-Recommends"))));
    for v in [false, true] {
        let r = run(
            &pkg(&dir, "v.yaml", &format!("      install_recommends: {v}\n")),
            Mode::Apply,
            FakeTarget::ubuntu2404(),
            None,
        );
        assert_success(&r);
        let apt: Vec<&CommandRecord> = r
            .commands
            .iter()
            .filter(|c| c.program == "/usr/bin/apt-get")
            .collect();
        // v1.22.0 Phase 2-D: the read-only side-effect simulation right
        // before the install, then the one install; both carry the option
        // exactly once, before `install`.
        assert_eq!(apt.len(), 2, "one simulation and one install");
        assert!(has(apt[0], "-s") && !has(apt[1], "-s"));
        let want = format!("APT::Install-Recommends={v}");
        for c in &apt {
            let at = c.args.iter().position(|a| *a == want).unwrap();
            assert_eq!(c.args[at - 1], "-o");
            assert_eq!(
                c.args.iter().filter(|a| a.contains("Recommends")).count(),
                1
            );
            let install = c.args.iter().position(|a| a == "install").unwrap();
            assert!(at < install);
        }
        assert_eq!(argv_without_option(&r), all_argv(&base));
        let o = r.install_options["p"].install_recommends.unwrap();
        assert_eq!(o.effective, Some(v));
        assert_eq!(o.source, InstallOptionSource::Recipe);
        assert_eq!(o.status, InstallOptionStatus::Applies);
    }
}

// ------------------------------------------------------------ 3. precedence

#[test]
fn the_command_line_wins_over_the_recipe_which_wins_over_the_host() {
    let dir = trusted_root("pkg-iwd-precedence");
    let recipe_true = pkg(&dir, "t.yaml", "      install_weak_deps: true\n");
    let none = pkg(&dir, "n.yaml", "");
    // CLI over recipe.
    let r = run(&recipe_true, Mode::Apply, FakeTarget::rocky9(), Some(false));
    assert_success(&r);
    for c in dnf_install_chain(&r) {
        assert_eq!(weak_opts(c), vec![&format!("{WEAK}False")]);
    }
    let u = r.install_options["p"].install_weak_deps.unwrap();
    assert_eq!(
        (u.effective, u.source, u.recipe, u.status),
        (
            Some(false),
            InstallOptionSource::CommandLine,
            Some(true),
            InstallOptionStatus::Applies
        )
    );
    let j = sinter::output::run_report_json(&r, "apply");
    assert_eq!(
        j["resources"][0]["install_weak_deps"],
        serde_json::json!({"effective": false, "source": "command_line", "recipe": true, "status": "applies"})
    );
    // Recipe alone.
    let r = run(&recipe_true, Mode::Plan, FakeTarget::rocky9(), None);
    let j = sinter::output::run_report_json(&r, "plan");
    assert_eq!(
        j["resources"][0]["install_weak_deps"],
        serde_json::json!({"effective": true, "source": "recipe", "recipe": true, "status": "applies"})
    );
    assert!(
        j.get("install_weak_deps").is_none(),
        "no CLI, no host block"
    );
    // CLI alone.
    let r = run(&none, Mode::Plan, FakeTarget::rocky9(), Some(true));
    let j = sinter::output::run_report_json(&r, "plan");
    assert_eq!(
        j["resources"][0]["install_weak_deps"],
        serde_json::json!({"effective": true, "source": "command_line", "status": "applies"})
    );
    assert_eq!(
        j["install_weak_deps"],
        serde_json::json!({"command_line": true, "applied_to": ["p"], "nothing_to_install": [], "not_applied": []})
    );
    // Neither: no key anywhere (the JSON of earlier releases).
    let r = run(&none, Mode::Plan, FakeTarget::rocky9(), None);
    let j = sinter::output::run_report_json(&r, "plan");
    assert!(j["resources"][0].get("install_weak_deps").is_none());
    assert!(j.get("install_weak_deps").is_none());
    assert!(r.install_options.is_empty());
}

// ------------------------------------------------ 7. installed: no mutation

#[test]
fn an_installed_package_is_not_touched_whatever_the_value() {
    let dir = trusted_root("pkg-iwd-installed");
    for (extra, cli) in [
        ("      install_weak_deps: false\n", None),
        ("      install_weak_deps: true\n", None),
        ("", Some(false)),
        ("", Some(true)),
    ] {
        let p = pkg(&dir, "r.yaml", extra);
        let r = run(
            &p,
            Mode::Apply,
            FakeTarget::rocky9().with_package("nano"),
            cli,
        );
        assert_success(&r);
        assert_eq!(find(&r, "p").change, Change::None);
        assert!(mutations(&r).is_empty());
        assert!(dnf_install_chain(&r).is_empty());
        assert!(!r.commands.iter().any(|c| c.program == "/usr/bin/sh"));
        let u = r.install_options["p"].install_weak_deps.unwrap();
        assert_eq!(u.status, InstallOptionStatus::NothingToInstall);
    }
    // A removal with the command-line value only: the exact removal, which
    // never asks the resolver, and the value has no effect.
    let p = write_recipe(
        &dir,
        "absent.yaml",
        "version: 1\nresources:\n  - id: p\n    type: package\n    with:\n      name: nano\n      state: absent\n",
    );
    let r = run(
        &p,
        Mode::Plan,
        FakeTarget::rocky9().with_package("nano"),
        Some(false),
    );
    let u = r.install_options["p"].install_weak_deps.unwrap();
    assert_eq!(u.status, InstallOptionStatus::NothingToInstall);
}

// ------------------------------------------ 6. backends: refusals and notes

#[test]
fn a_dnf_option_on_apt_and_an_apt_option_on_dnf_are_refused_before_any_resource() {
    let dir = trusted_root("pkg-iwd-crossbackend");
    let cases = [
        (
            "      install_weak_deps: false\n",
            FakeTarget::ubuntu2404(),
            "install_weak_deps is a DNF option and this target uses APT",
        ),
        (
            "      install_recommends: false\n",
            FakeTarget::rocky9(),
            "install_recommends is an APT option and this target uses DNF",
        ),
        (
            "      install_recommends: true\n",
            FakeTarget::rocky10(),
            "install_recommends is an APT option and this target uses DNF",
        ),
        (
            "      install_weak_deps: true\n",
            FakeTarget::ubuntu2604(),
            "install_weak_deps is a DNF option and this target uses APT",
        ),
    ];
    for (extra, fake, want) in cases {
        // A first resource that would change something, to show nothing ran.
        let p = write_recipe(
            &dir,
            "r.yaml",
            &format!(
                "version: 1\nresources:\n  - id: first\n    type: package\n    with:\n      name: tree\n      state: present\n  - id: p\n    type: package\n    with:\n      name: nano\n      state: present\n{extra}"
            ),
        );
        for mode in [Mode::Plan, Mode::Apply] {
            let e = try_run(&p, mode, fake.clone(), None)
                .err()
                .unwrap_or_else(|| panic!("{want}: {mode:?} must be refused"));
            assert_eq!(e.kind, ErrorKind::Schema, "exit 2: {}", e.message);
            assert!(e.message.contains(want), "{}", e.message);
            assert!(e.message.contains("never maps one onto the other"));
            assert!(e.message.contains("nothing was changed"));
        }
    }
}

#[test]
fn behind_when_the_cross_backend_option_is_left_out_or_refused_at_the_resource() {
    let dir = trusted_root("pkg-iwd-when");
    // The mixed-fleet pattern of the design: one resource per family.
    let p = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: el\n    type: package\n    when: \"facts.os.family == 'redhat'\"\n    with:\n      name: nano\n      state: present\n      install_weak_deps: false\n  - id: deb\n    type: package\n    when: \"facts.os.family == 'debian'\"\n    with:\n      name: nano\n      state: present\n      install_recommends: false\n",
    );
    let el = run(&p, Mode::Apply, FakeTarget::rocky9(), None);
    assert_success(&el);
    assert!(el.install_options.contains_key("el") && !el.install_options.contains_key("deb"));
    let deb = run(&p, Mode::Apply, FakeTarget::ubuntu2404(), None);
    assert_success(&deb);
    assert!(deb.install_options.contains_key("deb") && !deb.install_options.contains_key("el"));
    // A `when` that admits the wrong family: refused when the resource runs,
    // before anything is observed for it or changed.
    let p = write_recipe(
        &dir,
        "wrong.yaml",
        "version: 1\nresources:\n  - id: p\n    type: package\n    when: \"facts.os.family == 'debian'\"\n    with:\n      name: nano\n      state: present\n      install_weak_deps: false\n",
    );
    let e = try_run(&p, Mode::Plan, FakeTarget::ubuntu2404(), None)
        .err()
        .expect("plan error");
    assert!(
        e.message
            .contains("install_weak_deps is a DNF option and this target uses APT"),
        "{}",
        e.message
    );
    let r = run(&p, Mode::Apply, FakeTarget::ubuntu2404(), None);
    assert_ne!(r.status, AggregateStatus::Success);
    assert_eq!(find(&r, "p").change, Change::None);
    assert!(mutations(&r).is_empty());
    assert!(!r
        .commands
        .iter()
        .any(|c| c.program == "/usr/bin/dpkg-query"));
}

#[test]
fn the_command_line_is_not_applied_on_apt_and_plan_says_so_per_host() {
    let dir = trusted_root("pkg-iwd-mixed");
    let p = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: a\n    type: package\n    with: { name: nano, state: present }\n  - id: b\n    type: package\n    with: { name: tree, state: present }\n  - id: f\n    type: file\n    with: { path: /etc/x, content: \"x\\n\" }\n",
    );
    let apt_base = run(
        &p,
        Mode::Apply,
        FakeTarget::ubuntu2404().with_fake_fs().with_fs_dir("/etc"),
        None,
    );
    let apt = run(
        &p,
        Mode::Apply,
        FakeTarget::ubuntu2404().with_fake_fs().with_fs_dir("/etc"),
        Some(false),
    );
    assert_success(&apt);
    // APT: no error, argv unchanged.
    assert_eq!(all_argv(&apt), all_argv(&apt_base));
    for id in ["a", "b"] {
        assert_eq!(
            apt.install_options[id].install_weak_deps.unwrap().status,
            InstallOptionStatus::NotAppliedAptTarget
        );
    }
    assert!(!apt.install_options.contains_key("f"));
    let plan_apt = run(
        &p,
        Mode::Plan,
        FakeTarget::ubuntu2404().with_fake_fs().with_fs_dir("/etc"),
        Some(false),
    );
    let plan_el = run(
        &p,
        Mode::Plan,
        FakeTarget::rocky9()
            .with_fake_fs()
            .with_fs_dir("/etc")
            .with_package("tree"),
        Some(false),
    );
    let text = |r: &RunReport| {
        let mut out = Vec::new();
        sinter::output::render_plan_detail(
            r,
            &sinter::output::RenderOptions {
                verbose: false,
                format: sinter::output::OutputFormat::Text,
                color: false,
            },
            1,
            sinter::output::Head::Plain,
            &mut out,
        )
        .unwrap();
        String::from_utf8(out).unwrap()
    };
    let t = text(&plan_apt);
    let lines: Vec<&str> = t
        .lines()
        .filter(|l| l.contains("--install-weak-deps"))
        .collect();
    assert_eq!(
        lines,
        vec!["--install-weak-deps=false: not applied: a (APT target, use install_recommends), b (APT target, use install_recommends)"],
        "{t}"
    );
    let t = text(&plan_el);
    let lines: Vec<&str> = t
        .lines()
        .filter(|l| l.contains("--install-weak-deps"))
        .collect();
    assert_eq!(
        lines,
        vec!["--install-weak-deps=false: applies to a; no effect (nothing to install): b"],
        "{t}"
    );
    let j = sinter::output::run_report_json(&plan_apt, "plan");
    assert_eq!(
        j["install_weak_deps"],
        serde_json::json!({
            "command_line": false,
            "applied_to": [],
            "nothing_to_install": [],
            "not_applied": [{"id": "a", "reason": "apt_target"}, {"id": "b", "reason": "apt_target"}],
        })
    );
    assert_eq!(
        j["resources"][0]["install_weak_deps"],
        serde_json::json!({"effective": null, "source": "command_line", "status": "not_applied_apt_target"})
    );
    assert!(j["resources"][2].get("install_weak_deps").is_none());
    let j = sinter::output::run_report_json(&plan_el, "plan");
    assert_eq!(
        j["install_weak_deps"]["applied_to"],
        serde_json::json!(["a"])
    );
    assert_eq!(
        j["install_weak_deps"]["nothing_to_install"],
        serde_json::json!(["b"])
    );
    // Without the option: no host line and no host block.
    let r = run(
        &p,
        Mode::Plan,
        FakeTarget::ubuntu2404().with_fake_fs().with_fs_dir("/etc"),
        None,
    );
    assert!(!text(&r).contains("install-weak-deps"));
    assert!(!text(&r).contains("install_weak_deps"));
    assert!(sinter::output::run_report_json(&r, "plan")
        .get("install_weak_deps")
        .is_none());
}

#[test]
fn per_resource_lines_show_recipe_values_and_overrides() {
    let dir = trusted_root("pkg-iwd-lines");
    let p = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: a\n    type: package\n    with: { name: nano, state: present, install_weak_deps: true }\n  - id: b\n    type: package\n    with: { name: tree, state: present, install_weak_deps: false }\n",
    );
    let text = |r: &RunReport| {
        let mut out = Vec::new();
        sinter::output::render_plan_detail(
            r,
            &sinter::output::RenderOptions {
                verbose: false,
                format: sinter::output::OutputFormat::Text,
                color: false,
            },
            1,
            sinter::output::Head::Plain,
            &mut out,
        )
        .unwrap();
        String::from_utf8(out).unwrap()
    };
    let t = text(&run(
        &p,
        Mode::Plan,
        FakeTarget::rocky9().with_package("tree"),
        None,
    ));
    assert!(
        t.contains("\n    install_weak_deps: true (recipe)\n"),
        "{t}"
    );
    assert!(
        t.contains("\n    install_weak_deps: false (recipe); no effect: nothing to install\n"),
        "{t}"
    );
    let t = text(&run(&p, Mode::Plan, FakeTarget::rocky9(), Some(false)));
    assert!(
        t.contains(
            "\n    install_weak_deps: false (--install-weak-deps, overrides the recipe's true)\n"
        ),
        "{t}"
    );
    // b's recipe value equals the command line: only the host line names it.
    assert_eq!(t.matches("install_weak_deps: false").count(), 1, "{t}");
    assert!(
        t.contains("--install-weak-deps=false: applies to a, b"),
        "{t}"
    );
}

// --------------------------------------------------- 10. tunnel (operate)

fn policy() -> sinter::operate::policy::TargetPolicy {
    toml::from_str(
        "read_ssh_user = \"sinter-read\"\nwrite_ssh_user = \"sinter-write\"\nresource_types = [\"package\"]\npackages = [\"nano\"]\n",
    )
    .expect("target policy")
}

/// The tunnel has no `--install-weak-deps` (no operate tool takes such an
/// argument). A recipe field is a benign literal install option of an
/// allowed package: the operate policy treats the resource exactly as
/// without it (same refusals, same class), and the tunnel's model digest
/// and desired state bind its value.
#[test]
fn the_tunnel_takes_the_recipe_field_under_the_existing_package_policy() {
    use sinter::operate::plan::{desired, model_digest};
    use sinter::operate::policy::{class_of, refusals};
    for t in sinter::operate::tools::definitions() {
        let schema = t["inputSchema"].to_string().to_ascii_lowercase();
        assert!(
            !schema.contains("weak") && !schema.contains("recommend"),
            "{}: {schema}",
            t["name"]
        );
        assert_eq!(t["inputSchema"]["additionalProperties"], false);
    }
    let dir = trusted_root("pkg-iwd-tunnel");
    let tp = policy();
    let none = load_model(&pkg(&dir, "n.yaml", "")).unwrap();
    let weak = load_model(&pkg(&dir, "w.yaml", "      install_weak_deps: false\n")).unwrap();
    let weak_t = load_model(&pkg(&dir, "t.yaml", "      install_weak_deps: true\n")).unwrap();
    let rec = load_model(&pkg(&dir, "r.yaml", "      install_recommends: false\n")).unwrap();
    for m in [&none, &weak, &weak_t, &rec] {
        assert!(
            refusals(m, "t", &tp).is_empty(),
            "{:?}",
            refusals(m, "t", &tp)
        );
        assert_eq!(class_of(&m.resources[0]), class_of(&none.resources[0]));
    }
    let digests: std::collections::BTreeSet<String> = [&none, &weak, &weak_t, &rec]
        .iter()
        .map(|m| model_digest(m))
        .collect();
    assert_eq!(digests.len(), 4, "each value is its own tunnel digest");
    assert_eq!(
        desired(&weak.resources[0])["with"]["install_weak_deps"],
        false
    );
    // The existing refusals stay: a package outside the allow-list, and env.
    let other = write_recipe(
        &dir,
        "o.yaml",
        "version: 1\nresources:\n  - id: p\n    type: package\n    with: { name: vim, state: present, install_weak_deps: false }\n",
    );
    assert!(refusals(&load_model(&other).unwrap(), "t", &tp)
        .iter()
        .any(|r| r.contains("not in the allow-list")));
    let env = pkg(
        &dir,
        "e.yaml",
        "      install_weak_deps: false\n      env: { LD_PRELOAD: /x.so }\n",
    );
    assert!(!refusals(&load_model(&env).unwrap(), "t", &tp).is_empty());
}
