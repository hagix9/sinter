//! v1.22.0 (safe-system-config-edit §3, §6): the content rule package-trust
//! on every writer (`file`, `template`, `file_merge`, `ini_file`,
//! `dnf_repository`) and every format (DNF INI, RPM macros, APT one-line,
//! deb822, apt.conf), with the production loader and engine against the
//! scripted in-process target.
//!
//! What these show is Sinter's own decision: which changes are refused
//! without the allowance, applied with both halves of it, and that ordinary
//! partial edits of these files need none. What only a real host can show
//! (DNF and APT reading the result, SELinux labels of edited files) is NOT
//! verified here.
#![cfg(unix)]

mod common;

use common::*;
use sinter::allowance::RiskRule;
use sinter::engine::{AggregateStatus, Mode, RunReport};
use sinter::executor::FakeTarget;
use sinter::output::{OutputFormat, RenderOptions};
use sinter::result::Change;
use std::path::{Path, PathBuf};

const RULE: &[RiskRule] = &[RiskRule::PackageTrust];
/// A value that must never appear in a refusal or a listing.
const CANARY: &str = "SYNTHETIC-MIRROR-CANARY";

fn target() -> FakeTarget {
    let mut t = FakeTarget::rocky9().with_fake_fs().as_root();
    for d in [
        "/etc/dnf",
        "/etc/dnf/plugins",
        "/etc/dnf/libdnf5.conf.d",
        "/etc/yum.repos.d",
        "/etc/rpm",
        "/etc/apt",
        "/etc/apt/sources.list.d",
        "/etc/apt/apt.conf.d",
        "/etc/NetworkManager",
        "/usr/bin",
    ] {
        t = t.with_fs_dir(d);
    }
    // DNF 4, which dnf_repository requires.
    t.fs.as_mut()
        .unwrap()
        .put_symlink("/usr/bin/dnf", "dnf-3", 0, 0);
    t
}

fn with_files(mut t: FakeTarget, files: &[(&str, &str)]) -> FakeTarget {
    for (p, c) in files {
        t = t.with_fs_file(p, c);
    }
    t
}

/// A recipe with one resource `r`; `declare` adds `accept_risk:
/// [package-trust]`. A template's source is written beside it.
fn recipe(label: &str, ty: &str, with: &str, declare: bool) -> PathBuf {
    let dir = trusted_root(label);
    let decl = if declare {
        "    accept_risk: [package-trust]\n"
    } else {
        ""
    };
    if ty == "template" {
        std::fs::write(dir.join("t.tmpl"), with.split("\u{0}").nth(1).unwrap_or("")).unwrap();
    }
    let with = with.split("\u{0}").next().unwrap();
    write_recipe(
        &dir,
        "r.yaml",
        &format!("version: 1\nresources:\n  - id: r\n    type: {ty}\n{decl}    with:\n{with}"),
    )
}

fn run(p: &Path, mode: Mode, t: FakeTarget, flags: &[RiskRule]) -> Result<RunReport, String> {
    try_run_recipe_fake_accepting(p, mode, false, t, flags).map_err(|e| e.message)
}

/// Why a plan or apply was refused (the run's error or the resource's
/// reason); panics on success.
fn refusal(p: &Path, mode: Mode, t: FakeTarget, flags: &[RiskRule]) -> (String, Option<RunReport>) {
    match run(p, mode, t, flags) {
        Err(e) => (e, None),
        Ok(r) => {
            assert_ne!(r.status, AggregateStatus::Success, "{:?}", r.resources);
            let why = find(&r, "r").reason.clone().unwrap_or_default();
            (why, Some(r))
        }
    }
}

fn file_text(r: &RunReport, path: &str) -> Option<String> {
    r.fake_fs
        .as_ref()
        .and_then(|f| f.file_bytes(path))
        .map(|b| String::from_utf8(b).unwrap())
}

fn rendered(r: &RunReport, mode: Mode) -> String {
    let mut out = String::new();
    for format in [OutputFormat::Text, OutputFormat::Json] {
        let ro = RenderOptions {
            verbose: true,
            format,
            color: false,
        };
        let mut b = Vec::new();
        if mode == Mode::Plan {
            sinter::output::render_plan(r, &ro, &mut b).unwrap();
        } else {
            sinter::output::render_apply(r, &ro, &mut b).unwrap();
        }
        out.push_str(&String::from_utf8_lossy(&b));
    }
    out
}

/// One weakening change: refused without the allowance (plan with the plan
/// wording, apply leaves the file as it was), refused with either half
/// only, applied and listed with both, and a second apply is no change.
#[allow(clippy::too_many_arguments)]
fn weakening(
    label: &str,
    ty: &str,
    with: &str,
    path: &str,
    before: Option<&str>,
    location: &str,
    must_contain_after: &str,
) {
    let t = || match before {
        Some(b) => with_files(target(), &[(path, b)]),
        None => target(),
    };
    let undeclared = recipe(&format!("{label}-u"), ty, with, false);
    let declared = recipe(&format!("{label}-d"), ty, with, true);
    // Neither half.
    let (e, _) = refusal(&undeclared, Mode::Plan, t(), &[]);
    assert!(
        e.contains(location) && e.contains("(rule package-trust)"),
        "{label} plan: {e}"
    );
    assert!(
        e.contains("Declare accept_risk: [package-trust] on this resource and run with --accept-risk package-trust if you mean it."),
        "{label}: {e}"
    );
    assert!(
        e.contains("Sinter's package trust check would refuse this change at apply"),
        "{label}: {e}"
    );
    assert!(!e.contains(CANARY), "{label}: {e}");
    let (e, rep) = refusal(&undeclared, Mode::Apply, t(), &[]);
    assert!(e.contains("(rule package-trust)"), "{label} apply: {e}");
    assert!(
        !e.contains("would refuse this change at apply"),
        "{label}: {e}"
    );
    if let Some(rep) = rep {
        assert_eq!(file_text(&rep, path).as_deref(), before, "{label}: changed");
        assert_eq!(find(&rep, "r").change, Change::None);
    }
    // One half only.
    let (e, _) = refusal(&declared, Mode::Plan, t(), &[]);
    assert!(
        e.contains("this run does not enable it: run with --accept-risk package-trust"),
        "{label}: {e}"
    );
    let (e, _) = refusal(&undeclared, Mode::Plan, t(), RULE);
    assert!(
        e.contains("this resource does not declare it: declare accept_risk: [package-trust]"),
        "{label}: {e}"
    );
    // Both halves.
    let p = run(&declared, Mode::Plan, t(), RULE).unwrap_or_else(|e| panic!("{label}: {e}"));
    assert_eq!(
        p.status,
        AggregateStatus::Success,
        "{label}: {:?}",
        p.resources
    );
    assert_eq!(p.allowances.len(), 1, "{label}: {:?}", p.allowances);
    assert_eq!(p.allowances[0].rule, RiskRule::PackageTrust);
    assert_eq!(p.allowances[0].resource, "r");
    let shown = rendered(&p, Mode::Plan);
    assert!(
        shown.contains("allowance package-trust on r (host "),
        "{label}: {shown}"
    );
    assert!(shown.contains(location), "{label}: {shown}");
    let a = run(&declared, Mode::Apply, t(), RULE).unwrap_or_else(|e| panic!("{label}: {e}"));
    assert_success(&a);
    assert_eq!(a.allowances.len(), 1, "{label}");
    let after = file_text(&a, path).unwrap();
    assert!(after.contains(must_contain_after), "{label}: {after}");
    // Idempotent: nothing changes, nothing is listed.
    let mut again = target();
    again.fs = a.fake_fs.clone();
    let second = run(&declared, Mode::Apply, again, RULE).unwrap();
    assert_success(&second);
    assert_eq!(find(&second, "r").change, Change::None, "{label}");
    assert!(second.allowances.is_empty(), "{label}");
}

#[test]
fn dnf_ini_with_every_writer() {
    let conf = "/etc/dnf/dnf.conf";
    let before = "[main]\ngpgcheck=1\ninstall_weak_deps=True\n";
    weakening(
        "pt-file-dnf",
        "file",
        &format!("      path: {conf}\n      content: \"[main]\\ngpgcheck=0\\n\"\n"),
        conf,
        Some(before),
        "file /etc/dnf/dnf.conf: [main] gpgcheck",
        "gpgcheck=0",
    );
    weakening(
        "pt-template-dnf",
        "template",
        &format!("      path: {conf}\n      source: t.tmpl\n\u{0}[main]\nsslverify=off\n"),
        conf,
        Some(before),
        "template /etc/dnf/dnf.conf: [main] sslverify",
        "sslverify=off",
    );
    weakening(
        "pt-ini-dnf",
        "ini_file",
        &format!(
            "      path: {conf}\n      settings:\n        - {{ section: main, key: gpgcheck, value: \"False\" }}\n"
        ),
        conf,
        Some(before),
        "ini_file /etc/dnf/dnf.conf: [main] gpgcheck",
        "gpgcheck=False",
    );
    // (key_value does not edit files with sections: it is shown on a DNF
    // file without one in rpm_and_apt_formats.)
    for (mode, extra) in [
        ("line", "      line: 'repo_gpgcheck=0'\n"),
        (
            "block",
            "      marker: m\n      content: \"pkg_gpgcheck=no\\n\"\n",
        ),
    ] {
        let key = if mode == "line" {
            "repo_gpgcheck"
        } else {
            "pkg_gpgcheck"
        };
        weakening(
            &format!("pt-merge-dnf-{mode}"),
            "file_merge",
            &format!("      path: {conf}\n      merge: {mode}\n{extra}"),
            conf,
            Some(before),
            &format!("file_merge /etc/dnf/dnf.conf: [main] {key}"),
            key,
        );
    }
}

#[test]
fn a_repo_file_and_dnf_repository() {
    let repo = "/etc/yum.repos.d/lab.repo";
    // A whole file that writes gpgcheck=0 was accepted silently before.
    weakening(
        "pt-file-repo",
        "file",
        &format!(
            "      path: {repo}\n      content: \"[lab]\\nbaseurl=https://{CANARY}.invalid/\\ngpgcheck=0\\n\"\n"
        ),
        repo,
        None,
        "file /etc/yum.repos.d/lab.repo: [lab] gpgcheck",
        "gpgcheck=0",
    );
}

/// dnf_repository's generated content: a `gpgcheck` false from a variable is
/// decided by the content rule at plan and apply (a literal one at load:
/// below).
#[test]
fn dnf_repository_generated_content() {
    let repo = "/etc/yum.repos.d/lab.repo";
    let body = |declare: bool| {
        format!(
            "version: 1\nvars:\n  g:\n    value: false\nresources:\n  - id: r\n    type: dnf_repository\n{}    with:\n      name: lab\n      baseurl: https://{CANARY}.invalid/\n      gpgcheck: \"{{{{ vars.g }}}}\"\n",
            if declare { "    accept_risk: [package-trust]\n" } else { "" }
        )
    };
    let dir = trusted_root("pt-repo-var");
    let u = write_recipe(&dir, "u.yaml", &body(false));
    let d = write_recipe(&dir, "d.yaml", &body(true));
    for mode in [Mode::Plan, Mode::Apply] {
        let (e, _) = refusal(&u, mode, target(), &[]);
        assert!(
            e.contains("dnf_repository /etc/yum.repos.d/lab.repo: [lab] gpgcheck would switch")
                && e.contains("(rule package-trust)"),
            "{e}"
        );
        assert!(!e.contains(CANARY), "{e}");
        let (e, _) = refusal(&d, mode, target(), &[]);
        assert!(e.contains("run with --accept-risk package-trust"), "{e}");
    }
    let a = run(&d, Mode::Apply, target(), RULE).unwrap();
    assert_success(&a);
    assert!(file_text(&a, repo).unwrap().contains("gpgcheck=0"));
    assert_eq!(a.allowances.len(), 1);
}

#[test]
fn dnf_repository_literal_false_is_decided_at_load() {
    let with =
        "      name: lab\n      baseurl: https://repo.example.invalid/\n      gpgcheck: false\n";
    let p = recipe("pt-repo-load", "dnf_repository", with, false);
    let e = sinter::model::load_model(&p).unwrap_err();
    assert_eq!(e.kind, sinter::error::ErrorKind::Schema);
    assert!(
        e.message.contains("gpgcheck false would switch package signature checking off (rule package-trust). Declare accept_risk: [package-trust]"),
        "{}",
        e.message
    );
    // Declared: loads (plan and apply decide with the run flag).
    let p = recipe("pt-repo-load-d", "dnf_repository", with, true);
    sinter::model::load_model(&p).unwrap();
}

#[test]
fn dnf_repository_enabling_an_unchecked_repository_needs_the_allowance() {
    let repo = "/etc/yum.repos.d/lab.repo";
    let section = "[lab]\nbaseurl=https://repo.example.invalid/\nenabled=0\ngpgcheck=0\n";
    let with = "      name: lab\n      enabled: true\n";
    let t = || with_files(target(), &[(repo, section)]);
    let undeclared = recipe("pt-enable-u", "dnf_repository", with, false);
    for mode in [Mode::Plan, Mode::Apply] {
        let (e, _) = refusal(&undeclared, mode, t(), &[]);
        assert!(
            e.contains("refusing to enable the repository lab")
                && e.contains("(rule package-trust). Declare accept_risk: [package-trust]"),
            "{e}"
        );
    }
    let declared = recipe("pt-enable-d", "dnf_repository", with, true);
    let (e, _) = refusal(&declared, Mode::Apply, t(), &[]);
    assert!(e.contains("run with --accept-risk package-trust"), "{e}");
    let a = run(&declared, Mode::Apply, t(), RULE).unwrap();
    assert_success(&a);
    assert!(file_text(&a, repo).unwrap().contains("enabled=1"));
    assert_eq!(a.allowances.len(), 1, "{:?}", a.allowances);
    assert!(
        a.allowances[0]
            .reason
            .contains("would enable a repository whose section has no gpgcheck=1"),
        "{:?}",
        a.allowances
    );
}

#[test]
fn rpm_and_apt_formats() {
    weakening(
        "pt-dnf-kv",
        "file_merge",
        "      path: /etc/yum.conf\n      merge: key_value\n      key: gpgcheck\n      separator: \"=\"\n      value: \"0\"\n",
        "/etc/yum.conf",
        Some("# no section yet\n"),
        "file_merge /etc/yum.conf: the lines before the first section",
        "gpgcheck=0",
    );
    weakening(
        "pt-rpm",
        "file",
        "      path: /etc/rpm/macros.verify\n      content: \"%_pkgverify_level digest\\n\"\n",
        "/etc/rpm/macros.verify",
        None,
        "file /etc/rpm/macros.verify: %_pkgverify_level",
        "digest",
    );
    weakening(
        "pt-apt-list",
        "file_merge",
        &format!(
            "      path: /etc/apt/sources.list.d/lab.list\n      merge: line\n      line: 'deb [trusted=yes] http://{CANARY}.invalid/ubuntu noble main'\n"
        ),
        "/etc/apt/sources.list.d/lab.list",
        Some("deb http://archive.example.invalid/ubuntu noble main\n"),
        "file_merge /etc/apt/sources.list.d/lab.list: line 2 trusted",
        "trusted=yes",
    );
    weakening(
        "pt-apt-sources",
        "file",
        &format!(
            "      path: /etc/apt/sources.list.d/lab.sources\n      content: \"Types: deb\\nURIs: http://{CANARY}.invalid/\\nSuites: noble\\nComponents: main\\nAllow-Insecure: yes\\n\"\n"
        ),
        "/etc/apt/sources.list.d/lab.sources",
        None,
        "file /etc/apt/sources.list.d/lab.sources: stanza 1 Allow-Insecure",
        "Allow-Insecure",
    );
    weakening(
        "pt-apt-conf",
        "file_merge",
        "      path: /etc/apt/apt.conf.d/99lab\n      merge: block\n      marker: lab\n      content: \"Acquire { https { Verify-Peer \\\"false\\\"; }; };\\n\"\n",
        "/etc/apt/apt.conf.d/99lab",
        Some("APT::Install-Recommends \"0\";\n"),
        "file_merge /etc/apt/apt.conf.d/99lab: Acquire::https::Verify-Peer",
        "Verify-Peer",
    );
}

#[test]
fn unparsable_apt_configuration_naming_a_trust_key_needs_the_allowance() {
    weakening(
        "pt-apt-broken",
        "file",
        "      path: /etc/apt/apt.conf.d/50broken\n      content: \"Acquire { AllowInsecureRepositories \\\"true\\\";\\n\"\n",
        "/etc/apt/apt.conf.d/50broken",
        None,
        "file /etc/apt/apt.conf.d/50broken: the file",
        "AllowInsecure",
    );
}

/// §6.2: ordinary partial edits of these files need no allowance (the r1
/// refusals are gone), and existing weak settings the change does not touch
/// never block it.
#[test]
fn ordinary_edits_need_no_allowance() {
    let cases: Vec<(&str, &str, String, &str, &str)> = vec![
        (
            "pt-ok-weak-deps",
            "ini_file",
            "      path: /etc/dnf/dnf.conf\n      settings:\n        - { section: main, key: install_weak_deps, value: \"False\" }\n".to_string(),
            "/etc/dnf/dnf.conf",
            "[main]\ngpgcheck=1\n",
        ),
        (
            "pt-ok-automatic",
            "ini_file",
            "      path: /etc/dnf/automatic.conf\n      settings:\n        - { section: commands, key: apply_updates, value: \"yes\" }\n".to_string(),
            "/etc/dnf/automatic.conf",
            "[commands]\napply_updates = no\n",
        ),
        (
            "pt-ok-plugin",
            "ini_file",
            "      path: /etc/dnf/plugins/lab.conf\n      settings:\n        - { section: main, key: enabled, value: \"0\" }\n".to_string(),
            "/etc/dnf/plugins/lab.conf",
            "[main]\nenabled=1\n",
        ),
        (
            "pt-ok-nm",
            "ini_file",
            "      path: /etc/NetworkManager/NetworkManager.conf\n      settings:\n        - { section: main, key: dns, value: \"none\" }\n".to_string(),
            "/etc/NetworkManager/NetworkManager.conf",
            "[main]\nplugins=keyfile\n",
        ),
        (
            "pt-ok-repo",
            "ini_file",
            "      path: /etc/yum.repos.d/lab.repo\n      settings:\n        - { section: lab, key: metadata_expire, value: \"6h\" }\n".to_string(),
            "/etc/yum.repos.d/lab.repo",
            "[lab]\nbaseurl=https://repo.example.invalid/\ngpgcheck=0\n",
        ),
        (
            "pt-ok-apt",
            "file_merge",
            "      path: /etc/apt/apt.conf.d/99lab\n      merge: line\n      line: 'APT::Install-Recommends \"0\";'\n".to_string(),
            "/etc/apt/apt.conf.d/99lab",
            "Acquire::AllowInsecureRepositories \"true\";\n",
        ),
        (
            "pt-ok-strengthen",
            "ini_file",
            "      path: /etc/dnf/dnf.conf\n      settings:\n        - { section: main, key: gpgcheck, value: \"1\" }\n".to_string(),
            "/etc/dnf/dnf.conf",
            "[main]\ngpgcheck=0\n",
        ),
    ];
    for (label, ty, with, path, before) in cases {
        let p = recipe(label, ty, &with, false);
        let t = || with_files(target(), &[(path, before)]);
        let plan = run(&p, Mode::Plan, t(), &[]).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(
            plan.status,
            AggregateStatus::Success,
            "{label}: {:?}",
            plan.resources
        );
        assert_eq!(find(&plan, "r").change, Change::Changed, "{label}");
        let a = run(&p, Mode::Apply, t(), &[]).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_success(&a);
        assert!(a.allowances.is_empty(), "{label}");
        assert_ne!(file_text(&a, path).as_deref(), Some(before), "{label}");
    }
}

/// §6.9: a sensitive resource's refusal names the key and the rule, never
/// the path or a value; with the allowance nothing more is shown.
#[test]
fn a_sensitive_resource_shows_the_key_only() {
    let with = format!(
        "      path: /etc/yum.repos.d/lab.repo\n      content: \"[lab]\\nbaseurl=https://{CANARY}.invalid/\\ngpgcheck=0\\n\"\n"
    );
    let dir = trusted_root("pt-sensitive");
    let body = format!(
        "version: 1\nresources:\n  - id: r\n    type: file\n    sensitive: true\n    with:\n{with}"
    );
    let p = write_recipe(&dir, "r.yaml", &body);
    for mode in [Mode::Plan, Mode::Apply] {
        let (e, _) = refusal(&p, mode, target(), &[]);
        assert!(
            e.contains("[lab] gpgcheck") && e.contains("(rule package-trust)"),
            "{e}"
        );
        assert!(
            !e.contains("/etc/yum.repos.d") && !e.contains(CANARY),
            "{e}"
        );
    }
    let p = write_recipe(
        &dir,
        "d.yaml",
        &body.replace(
            "    sensitive: true\n",
            "    sensitive: true\n    accept_risk: [package-trust]\n",
        ),
    );
    let r = run(&p, Mode::Plan, target(), RULE).unwrap();
    let shown = rendered(&r, Mode::Plan);
    assert!(shown.contains("allowance package-trust on r"), "{shown}");
    assert!(!shown.contains("/etc/yum.repos.d/lab.repo: [lab]") && !shown.contains(CANARY));
}

// ---------------------------------------------------------------------------
// Phase 2-B-R1 (P2B-F01, P2B-F02): the gaps of the safety mapping
// (docs/design/v1.22.0/phase2b-r1-safety-mapping.md).
// ---------------------------------------------------------------------------

/// F01-3/F01-5: removing a DNF trust key that was true is decided alike by
/// the whole-file writer and every partial writer (the key removed from its
/// section, and the whole `[main]` section removed).
#[test]
fn removing_a_true_key_is_decided_alike_by_every_writer() {
    let conf = "/etc/dnf/dnf.conf";
    let before = "[main]\ngpgcheck=1\ninstall_weak_deps=True\n";
    weakening(
        "pt-rm-file",
        "file",
        &format!("      path: {conf}\n      content: \"[main]\\ninstall_weak_deps=True\\n\"\n"),
        conf,
        Some(before),
        "file /etc/dnf/dnf.conf: [main] gpgcheck would be removed",
        "install_weak_deps",
    );
    weakening(
        "pt-rm-template",
        "template",
        &format!("      path: {conf}\n      source: t.tmpl\n\u{0}[main]\ninstall_weak_deps=True\n"),
        conf,
        Some(before),
        "template /etc/dnf/dnf.conf: [main] gpgcheck would be removed",
        "install_weak_deps",
    );
    weakening(
        "pt-rm-ini",
        "ini_file",
        &format!(
            "      path: {conf}\n      settings:\n        - {{ section: main, key: gpgcheck, state: absent }}\n"
        ),
        conf,
        Some(before),
        "ini_file /etc/dnf/dnf.conf: [main] gpgcheck would be removed",
        "install_weak_deps",
    );
    weakening(
        "pt-rm-merge-line",
        "file_merge",
        &format!("      path: {conf}\n      merge: line\n      line: 'gpgcheck=1'\n      state: absent\n"),
        conf,
        Some(before),
        "file_merge /etc/dnf/dnf.conf: [main] gpgcheck would be removed",
        "install_weak_deps",
    );
    // The whole [main] section removed (a file that keeps only a comment).
    weakening(
        "pt-rm-main",
        "file",
        &format!("      path: {conf}\n      content: \"# emptied\\n\"\n"),
        conf,
        Some(before),
        "file /etc/dnf/dnf.conf: [main] gpgcheck would be removed",
        "emptied",
    );
}

/// F01-1: ordinary edits of the RPM and APT formats (and a whole-file write
/// that keeps an existing weak entry and adds an ordinary one) need no
/// allowance.
#[test]
fn ordinary_edits_of_the_other_formats_need_no_allowance() {
    let cases: Vec<(&str, &str, String, &str, &str)> = vec![
        (
            "pt-ok-rpm",
            "file_merge",
            "      path: /etc/rpm/macros.local\n      merge: line\n      line: '%_smp_mflags -j4'\n".to_string(),
            "/etc/rpm/macros.local",
            "%_pkgverify_level digest\n",
        ),
        (
            "pt-ok-list",
            "file_merge",
            "      path: /etc/apt/sources.list.d/lab.list\n      merge: line\n      line: 'deb [arch=amd64] http://archive.example.invalid/ubuntu noble main'\n".to_string(),
            "/etc/apt/sources.list.d/lab.list",
            "deb [trusted=yes] http://old.example.invalid/ubuntu noble main\n",
        ),
        (
            "pt-ok-deb822",
            "file",
            "      path: /etc/apt/sources.list.d/lab.sources\n      content: \"Types: deb\\nURIs: http://old.example.invalid/\\nSuites: noble\\nTrusted: yes\\n\\nTypes: deb\\nURIs: http://new.example.invalid/\\nSuites: noble\\nComponents: main\\n\"\n".to_string(),
            "/etc/apt/sources.list.d/lab.sources",
            "Types: deb\nURIs: http://old.example.invalid/\nSuites: noble\nTrusted: yes\n",
        ),
        (
            "pt-ok-template-dnf",
            "template",
            "      path: /etc/dnf/dnf.conf\n      source: t.tmpl\n\u{0}[main]\ngpgcheck=1\nmax_parallel_downloads=10\n".to_string(),
            "/etc/dnf/dnf.conf",
            "[main]\ngpgcheck=1\n",
        ),
        (
            "pt-ok-apt-conf-nested",
            "file",
            "      path: /etc/apt/apt.conf.d/99lab\n      content: \"Acquire { Retries \\\"3\\\"; https { Verify-Peer \\\"true\\\"; }; };\\n\"\n".to_string(),
            "/etc/apt/apt.conf.d/99lab",
            "Acquire::Retries \"1\";\n",
        ),
    ];
    for (label, ty, with, path, before) in cases {
        let p = recipe(label, ty, &with, false);
        let t = || with_files(target(), &[(path, before)]);
        let plan = run(&p, Mode::Plan, t(), &[]).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(
            plan.status,
            AggregateStatus::Success,
            "{label}: {:?}",
            plan.resources
        );
        assert_eq!(find(&plan, "r").change, Change::Changed, "{label}");
        let a = run(&p, Mode::Apply, t(), &[]).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_success(&a);
        assert!(a.allowances.is_empty(), "{label}");
        assert_ne!(file_text(&a, path).as_deref(), Some(before), "{label}");
    }
}

/// F01-4: a content before the change that cannot be read for the check
/// (too large, unreadable) counts as empty: an existing weak setting the
/// whole-file write keeps is then new, so the change is refused (the safe
/// side for additions; that the removal of a true key is then not seen is
/// a documented limit). An indeterminate read is an error. The control (the
/// same change on a readable file) needs no allowance.
#[test]
fn a_content_before_that_cannot_be_read_counts_as_empty() {
    let repo = "/etc/yum.repos.d/lab.repo";
    let small = "[lab]\nbaseurl=https://repo.example.invalid/\ngpgcheck=0\n";
    let with = format!(
        "      path: {repo}\n      content: \"[lab]\\nbaseurl=https://repo.example.invalid/\\ngpgcheck=0\\nmetadata_expire=6h\\n\"\n"
    );
    let p = recipe("pt-before-unread", "file", &with, false);
    // Control: readable, the weak key is existing, no allowance needed.
    for mode in [Mode::Plan, Mode::Apply] {
        let r = run(&p, mode, with_files(target(), &[(repo, small)]), &[]).unwrap();
        assert_eq!(r.status, AggregateStatus::Success, "{:?}", r.resources);
    }
    // Too large to be read for the check (> 256 KiB).
    let large = format!(
        "{small}{}",
        "# padding line for the size limit\n".repeat(9000)
    );
    assert!(large.len() > 256 * 1024);
    for mode in [Mode::Plan, Mode::Apply] {
        let (e, rep) = refusal(&p, mode, with_files(target(), &[(repo, &large)]), &[]);
        assert!(
            e.contains("[lab] gpgcheck") && e.contains("(rule package-trust)"),
            "{e}"
        );
        if let Some(rep) = rep {
            assert_eq!(file_text(&rep, repo).as_deref(), Some(large.as_str()));
        }
    }
    // Unreadable (the read fails; the digest observation before it works).
    let failed = sinter::executor::Output {
        completion: sinter::executor::Completion::Exited(1),
        stdout: Vec::new(),
        stderr: b"cat: read error: Input/output error\n".to_vec(),
        stdout_truncated: false,
        stderr_truncated: false,
    };
    let t = with_files(target(), &[(repo, small)]).with_observations_at("cat", repo, vec![failed]);
    let (e, rep) = refusal(&p, Mode::Apply, t, &[]);
    assert!(
        e.contains("[lab] gpgcheck") && e.contains("(rule package-trust)"),
        "{e}"
    );
    if let Some(rep) = rep {
        assert_eq!(file_text(&rep, repo).as_deref(), Some(small));
    }
    // Indeterminate: an error, not "empty"; nothing written.
    let lost = sinter::executor::Output {
        completion: sinter::executor::Completion::Indeterminate {
            started: true,
            reason: "injected lost read".to_string(),
        },
        stdout: Vec::new(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
    };
    let t = with_files(target(), &[(repo, small)]).with_observations_at("cat", repo, vec![lost]);
    let (e, rep) = refusal(&p, Mode::Apply, t, &[]);
    assert!(e.contains("injected lost read"), "{e}");
    assert!(!e.contains("rule package-trust"), "{e}");
    if let Some(rep) = rep {
        assert_eq!(file_text(&rep, repo).as_deref(), Some(small));
    }
}

/// F01-5: a trust path is decided as written. A spelling that is not
/// normalised is refused at load for every writer (no other spelling of the
/// same file escapes the rule), and the case and suffix of a name are the
/// package manager's own (`A.REPO` is not read by DNF).
#[test]
fn trust_paths_that_are_not_normalised_are_refused_at_load() {
    for path in [
        "/etc/yum.repos.d//lab.repo",
        "/etc/yum.repos.d/./lab.repo",
        "/etc/dnf/../dnf/dnf.conf",
        "/etc/apt/sources.list.d/lab.list/",
    ] {
        for (ty, with) in [
            ("file", format!("      path: {path}\n      content: x\n")),
            (
                "template",
                format!("      path: {path}\n      source: t.tmpl\n\u{0}x\n"),
            ),
            (
                "file_merge",
                format!("      path: {path}\n      merge: line\n      line: x\n"),
            ),
            (
                "ini_file",
                format!(
                    "      path: {path}\n      settings:\n        - {{ section: s, key: k, value: v }}\n"
                ),
            ),
        ] {
            let p = recipe("pt-norm", ty, &with, true);
            let e = sinter::model::load_model(&p).unwrap_err();
            assert_eq!(e.kind, sinter::error::ErrorKind::Schema, "{ty} {path}");
            assert!(e.message.contains("path"), "{ty} {path}: {}", e.message);
        }
    }
    // dnf_repository's file field: directly in /etc/yum.repos.d only.
    for file in [
        "/etc/yum.repos.d//lab.repo",
        "/etc/yum.repos.d/sub/lab.repo",
    ] {
        let with = format!(
            "      name: lab\n      file: {file}\n      baseurl: https://repo.example.invalid/\n"
        );
        let p = recipe("pt-norm-repo", "dnf_repository", &with, false);
        assert!(sinter::model::load_model(&p).is_err(), "{file}");
    }
}

/// F01-5: a trust directory that is a symbolic link is not followed (the
/// write is refused, nothing is written at the link's target). Writing the
/// link's target path directly is outside the rule (documented limit: the
/// rule decides by the declared path, not by what DNF reaches through a
/// link).
#[test]
fn a_symlinked_trust_directory_is_not_followed() {
    let with = "      path: /etc/yum.repos.d/lab.repo\n      content: \"[lab]\\ngpgcheck=0\\n\"\n";
    let p = recipe("pt-link-dir", "file", with, true);
    let t = || {
        let mut t = FakeTarget::rocky9().with_fake_fs().as_root();
        for d in ["/etc", "/srv", "/srv/repos"] {
            t = t.with_fs_dir(d);
        }
        t.fs.as_mut()
            .unwrap()
            .put_symlink("/etc/yum.repos.d", "/srv/repos", 0, 0);
        t
    };
    for mode in [Mode::Plan, Mode::Apply] {
        match run(&p, mode, t(), RULE) {
            Err(e) => {
                assert!(e.contains("is a symlink; refusing to follow it"), "{e}");
                // OD-R1-2: never point at the resolved path for a trust directory.
                assert!(e.contains("outside Sinter's package trust check"), "{e}");
                assert!(!e.contains("use the path the symlink resolves to"), "{e}");
            }
            Ok(r) => {
                assert_ne!(r.status, AggregateStatus::Success, "{:?}", r.resources);
                let why = find(&r, "r").reason.clone().unwrap_or_default();
                assert!(why.contains("is a symlink; refusing to follow it"), "{why}");
                assert!(
                    why.contains("outside Sinter's package trust check"),
                    "{why}"
                );
                assert!(
                    !why.contains("use the path the symlink resolves to"),
                    "{why}"
                );
                assert!(file_text(&r, "/srv/repos/lab.repo").is_none());
            }
        }
    }
    // The documented limit: the target path itself is ordinary configuration.
    let direct = recipe(
        "pt-link-direct",
        "file",
        "      path: /srv/repos/lab.repo\n      content: \"[lab]\\ngpgcheck=0\\n\"\n",
        false,
    );
    let r = run(&direct, Mode::Plan, t(), &[]).unwrap();
    assert_eq!(r.status, AggregateStatus::Success, "{:?}", r.resources);
}

/// F01-6: apply decides on the content it publishes, not on what plan saw:
/// a setting that plan found already in place (no change) and that the
/// file no longer holds at apply is refused there, and nothing is written.
#[test]
fn apply_decides_on_the_content_it_publishes() {
    let conf = "/etc/dnf/dnf.conf";
    let p = recipe(
        "pt-apply-recheck",
        "ini_file",
        &format!(
            "      path: {conf}\n      settings:\n        - {{ section: main, key: gpgcheck, value: \"0\" }}\n"
        ),
        false,
    );
    let plan = run(
        &p,
        Mode::Plan,
        with_files(target(), &[(conf, "[main]\ngpgcheck=0\n")]),
        &[],
    )
    .unwrap();
    assert_eq!(plan.status, AggregateStatus::Success);
    assert_eq!(find(&plan, "r").change, Change::None);
    let now = "[main]\ngpgcheck=1\n";
    let (e, rep) = refusal(&p, Mode::Apply, with_files(target(), &[(conf, now)]), &[]);
    assert!(
        e.contains("ini_file /etc/dnf/dnf.conf: [main] gpgcheck would switch")
            && e.contains("(rule package-trust)"),
        "{e}"
    );
    if let Some(rep) = rep {
        assert_eq!(file_text(&rep, conf).as_deref(), Some(now));
    }
}

/// F02: an allowance is scoped to the resource that declares it and to the
/// rule it names. With every rule enabled for the run, a resource that
/// declares another rule is refused (naming the missing declaration) while
/// the resource that declares package-trust is applied, and only that use
/// is listed.
#[test]
fn the_allowance_is_scoped_to_its_resource_and_rule() {
    let dir = trusted_root("pt-scope");
    let p = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: a\n    type: file\n    accept_risk: [package-trust]\n    with:\n      path: /etc/yum.repos.d/a.repo\n      content: \"[a]\\ngpgcheck=0\\n\"\n  - id: b\n    type: file\n    accept_risk: [writable-parent]\n    with:\n      path: /etc/yum.repos.d/b.repo\n      content: \"[b]\\ngpgcheck=0\\n\"\n  - id: c\n    type: file\n    with:\n      path: /etc/yum.repos.d/c.repo\n      content: \"[c]\\ngpgcheck=0\\n\"\n",
    );
    let all = &[
        RiskRule::PackageTrust,
        RiskRule::CryptoPolicyWeaker,
        RiskRule::WritableParent,
    ];
    let r = run(&p, Mode::Apply, target(), all).unwrap();
    assert_ne!(r.status, AggregateStatus::Success);
    assert!(file_text(&r, "/etc/yum.repos.d/a.repo").is_some());
    // `c` (no declaration) comes after the refused `b`: whether it is
    // refused itself or stopped by `b`'s failure, it is not written.
    assert!(file_text(&r, "/etc/yum.repos.d/c.repo").is_none());
    let why = find(&r, "b").reason.clone().unwrap_or_default();
    assert!(
        why.contains("[b] gpgcheck")
            && why.contains(
                "this resource does not declare it: declare accept_risk: [package-trust]"
            ),
        "{why}"
    );
    assert!(file_text(&r, "/etc/yum.repos.d/b.repo").is_none());
    assert_eq!(r.allowances.len(), 1, "{:?}", r.allowances);
    assert_eq!(r.allowances[0].resource, "a");
    assert_eq!(r.allowances[0].rule, RiskRule::PackageTrust);
    assert!(
        r.allowance_notes.iter().any(|n| n
            .contains("--accept-risk crypto-policy-weaker is enabled but no resource declares it")),
        "{:?}",
        r.allowance_notes
    );
}
