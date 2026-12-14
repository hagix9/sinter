//! v1.19.0 batch 2: the RPM side of the package-config association
//! (MIG-03, behind the `RPM_FORM_MEASURED` gate) and the exclusion report
//! of plain discover (MIG-23), against the scripted target. Synthetic data
//! only.

use super::assoc::Association;
use super::hints::{exclusion_report, hint_class, HintClass, MAX_NAMED_PATHS};
use super::rpm::*;
use super::*;
use crate::engine::{Engine, Mode, RunOptions, TargetSpec};
use crate::executor::{FakeTarget, Output};

/// Synthetic canary (never a real credential).
const CANARY: &str = "SINTERCANARYb2c1q7";

fn out(code: i32, stdout: &str, stderr: &str) -> Output {
    Output {
        completion: Completion::Exited(code),
        stdout: stdout.as_bytes().to_vec(),
        stderr: stderr.as_bytes().to_vec(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

fn opts(t: FakeTarget) -> RunOptions {
    RunOptions {
        mode: Mode::Plan,
        sudo: false,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(t),
    }
}

fn cfg(profiles: &[Profile], paths: &[&str]) -> DiscoverConfig {
    DiscoverConfig {
        profiles: profiles.iter().copied().collect(),
        include_paths: paths.iter().map(|s| s.to_string()).collect(),
        host_label: "web01".into(),
        collected_at: "2026-12-15T00:00:00Z".into(),
    }
}

fn collect(t: FakeTarget, c: &DiscoverConfig) -> (Discovery, Vec<crate::executor::CommandRecord>) {
    let mut e = Engine::new(empty_model(), opts(t)).unwrap();
    let d = e.discover(c).unwrap();
    (d, e.fs.log())
}

/// A test-only measured tuple, removed again on drop (also on panic).
struct MeasuredTuple;
impl MeasuredTuple {
    fn on(id: &str, major: &str, arch: &str) -> Self {
        TEST_RPM_MEASURED_TUPLES.with(|t| {
            t.borrow_mut()
                .push((id.to_string(), major.to_string(), arch.to_string()))
        });
        MeasuredTuple
    }
}
impl Drop for MeasuredTuple {
    fn drop(&mut self) {
        TEST_RPM_MEASURED_TUPLES.with(|t| t.borrow_mut().clear());
    }
}

/// Every rpm command is one of the three read-only forms, exactly.
fn rpm_read_only(log: &[crate::executor::CommandRecord]) -> usize {
    let mut n = 0;
    for c in log {
        if c.program.rsplit('/').next() != Some("rpm") {
            continue;
        }
        n += 1;
        assert_eq!(c.program, "/usr/bin/rpm");
        let a: Vec<&str> = c.args.iter().map(|s| s.as_str()).collect();
        let ok = matches!(
            a.as_slice(),
            ["-qf", "--qf", "%{NAME}\\n", "--", p] if p.starts_with('/')
        ) || matches!(a.as_slice(), ["-qc", "--", p] if valid_package_name(p))
            || matches!(
                a.as_slice(),
                ["-V", "--nodeps", "--noscripts", "--nomtime", "--", p] if valid_package_name(p)
            );
        assert!(ok, "not a read-only rpm form: {:?}", a);
    }
    n
}

fn assoc<'a>(d: &'a Discovery, role: &str, path: &str) -> &'a Association {
    d.associations
        .iter()
        .find(|a| a.role == role && a.path == path)
        .unwrap_or_else(|| panic!("no {role} {path}: {:#?}", d.associations))
}

fn has_resource(d: &Discovery, key: &str) -> bool {
    d.resources.iter().any(|r| r.source_key == key)
}

const HTTPD_QC: &str = "/etc/httpd/conf/httpd.conf\n/etc/httpd/conf.d/welcome.conf\n\
/etc/httpd/conf.d/missing.conf\n/etc/httpd/conf.d/site.key\n/etc/httpd/conf.d/private.conf\n\
/etc/httpd/conf.d/meta.conf\n/etc/httpd/conf.d/unknown.conf\n/etc/httpd/conf.d/gone.conf\n";

const HTTPD_V: &str = "S.5......  c /etc/httpd/conf/httpd.conf\n\
missing   c /etc/httpd/conf.d/missing.conf\n\
S.5......  c /etc/httpd/conf.d/site.key\n\
S.5......  c /etc/httpd/conf.d/private.conf\n\
.M.......  c /etc/httpd/conf.d/meta.conf\n\
..?......  c /etc/httpd/conf.d/unknown.conf\n\
S.5......    /usr/sbin/httpd\n";

/// Rocky Linux 10 with the manual packages httpd and chrony (dnf answer)
/// and httpd's configuration on the scripted filesystem.
fn rocky() -> FakeTarget {
    let mut t = FakeTarget::rocky10()
        .as_root()
        .with_fake_fs()
        .with_fs_dir("/etc/app");
    for p in ["httpd", "chrony"] {
        t.packages.insert(p.to_string());
    }
    t.dnf_probe_output = Some(out(0, "httpd\nchrony\n", ""));
    if let Some(fs) = t.fs.as_mut() {
        fs.put_file(
            "/etc/httpd/conf/httpd.conf",
            b"Listen 8080\nServerName web01.example.test\n",
            0o644,
            0,
            0,
        );
        fs.put_file(
            "/etc/httpd/conf.d/welcome.conf",
            b"# shipped\n",
            0o644,
            0,
            0,
        );
        fs.put_file("/etc/httpd/conf.d/site.key", CANARY.as_bytes(), 0o644, 0, 0);
        fs.put_file("/etc/httpd/conf.d/private.conf", b"a = 1\n", 0o640, 0, 0);
        fs.put_file("/etc/httpd/conf.d/meta.conf", b"b = 2\n", 0o600, 0, 0);
        fs.put_file("/etc/httpd/conf.d/unknown.conf", b"c = 3\n", 0o644, 0, 0);
        fs.put_file("/etc/app/app.conf", b"listen = 8080\n", 0o644, 0, 0);
    }
    t
}

// ---------------------------------------------------------------------------
// MIG-03 RPM side: the gate
// ---------------------------------------------------------------------------

#[test]
fn rpm_gate_refuses_every_os_version_today() {
    assert!(RPM_FORM_MEASURED.is_empty(), "no tuple may be added here");
    for (t, arch) in [
        (FakeTarget::rocky9(), "x86_64"),
        (FakeTarget::rocky9(), "aarch64"),
        (FakeTarget::rocky10(), "x86_64"),
        (FakeTarget::rocky10(), "aarch64"),
    ] {
        let mut t = t.as_root().with_fake_fs();
        t.arch = arch.into();
        t.dnf_probe_output = Some(out(0, "httpd\n", ""));
        let c = cfg(
            &[Profile::Packages, Profile::Files, Profile::PackageConfig],
            &["/etc/motd"],
        );
        let (d, log) = collect(t, &c);
        let u = d
            .unsupported
            .iter()
            .find(|u| u.kind == "profile" && u.key == "package-config")
            .expect("package-config refused");
        // Cause and next action, and the OS version it was decided for.
        assert!(u.reason.contains("not enabled yet"), "{}", u.reason);
        assert!(u.reason.contains(&format!(" {}", arch)), "{}", u.reason);
        assert!(u.reason.contains("no rpm command was run"));
        assert!(u.reason.contains("--include-path PATH"));
        // The packages profile says what to do instead, too.
        assert!(d.unsupported.iter().any(|u| u.key == "packages"
            && u.reason.contains("not measured")
            && u.reason.contains("package resources")));
        assert!(d
            .warnings
            .iter()
            .any(|w| w.contains("package-config")
                && w.contains("does not mean that nothing changed")));
        assert!(d.associations.is_empty());
        assert_eq!(rpm_read_only(&log), 0);
        assert!(!log.iter().any(|c| c.program.ends_with("/dnf")));
        // The provenance shows an empty association list next to the
        // refusal and the warning (never "nothing changed" on its own).
        let p = provenance(&d, &c);
        assert_eq!(p["associations"], serde_json::json!([]));
    }
}

#[test]
fn rpm_gate_matches_id_major_and_arch_exactly() {
    for (id, major, arch) in [
        ("rocky", "10", "aarch64"),
        ("rocky", "9", "x86_64"),
        ("almalinux", "10", "x86_64"),
        ("rocky", "10.2", "x86_64"),
    ] {
        let _m = MeasuredTuple::on(id, major, arch);
        let (d, log) = collect(
            rocky(),
            &cfg(&[Profile::Packages, Profile::PackageConfig], &[]),
        );
        assert_eq!(rpm_read_only(&log), 0, "{id} {major} {arch}");
        assert!(d
            .unsupported
            .iter()
            .any(|u| u.key == "package-config" && u.reason.contains("not enabled yet")));
    }
}

// ---------------------------------------------------------------------------
// MIG-03 RPM side: the enabled path (test-only measured tuple)
// ---------------------------------------------------------------------------

#[test]
fn rpm_enabled_path_proposes_only_changed_configuration() {
    let _m = MeasuredTuple::on("rocky", "10", "x86_64");
    let mut t = rocky();
    t.query_results = vec![
        out(0, HTTPD_QC, ""), // rpm -qc httpd
        out(1, HTTPD_V, ""),  // rpm -V httpd
        out(0, "", ""),       // rpm -qc chrony: no configuration files
        // --include-path /etc/app/app.conf: owned by no package.
        out(
            1,
            "file /etc/app/app.conf is not owned by any package\n",
            "",
        ),
        // --include-path /etc/httpd/conf.d/welcome.conf: httpd (two
        // architecture instances), answered from the cache afterwards.
        out(0, "httpd\nhttpd\n", ""),
    ]
    .into();
    let c = cfg(
        &[Profile::Packages, Profile::Files, Profile::PackageConfig],
        &[
            "/etc/app/app.conf",
            "/etc/httpd/conf.d/welcome.conf",
            "/etc/app/*.conf",
        ],
    );
    let (d, log) = collect(t, &c);
    // 2 x -qc, 1 x -V (chrony has none to verify), 2 x -qf; no glob sent.
    assert_eq!(rpm_read_only(&log), 5);
    assert!(!log
        .iter()
        .any(|c| c.program.ends_with("/rpm") && c.args.iter().any(|a| a.contains('*'))));
    let st = |p: &str| assoc(&d, "conffile", p).state.clone();
    assert_eq!(st("/etc/httpd/conf/httpd.conf"), "package_modified");
    assert_eq!(st("/etc/httpd/conf.d/welcome.conf"), "package_default");
    assert_eq!(st("/etc/httpd/conf.d/missing.conf"), "package_file_missing");
    assert_eq!(st("/etc/httpd/conf.d/meta.conf"), "unconfirmed"); // 0600
    assert_eq!(st("/etc/httpd/conf.d/unknown.conf"), "unconfirmed");
    // Absent, but rpm -V did not say "missing": never "unchanged".
    let a = assoc(&d, "conffile", "/etc/httpd/conf.d/gone.conf");
    assert_eq!(a.state, "unconfirmed");
    assert!(a
        .reason
        .as_deref()
        .unwrap()
        .contains("did not report it missing"));
    // Secret-like name and a file only its owner can read: no verdict, not
    // read, not emitted.
    let a = assoc(&d, "conffile", "/etc/httpd/conf.d/site.key");
    assert_eq!(a.state, "unconfirmed");
    assert!(a.reason.as_deref().unwrap().contains("secret-bearing name"));
    let a = assoc(&d, "conffile", "/etc/httpd/conf.d/private.conf");
    assert_eq!(a.state, "unconfirmed");
    assert!(a
        .reason
        .as_deref()
        .unwrap()
        .contains("not readable by others"));
    for p in ["site.key", "private.conf", "meta.conf"] {
        assert!(!log
            .iter()
            .any(|c| c.program.ends_with("dd") && c.args.iter().any(|a| a.ends_with(p))));
    }
    // Only the changed, readable, plain file is proposed.
    let a = assoc(&d, "conffile", "/etc/httpd/conf/httpd.conf");
    assert_eq!(
        a.source_key.as_deref(),
        Some("file:/etc/httpd/conf/httpd.conf")
    );
    assert!(a.reason.as_deref().unwrap().contains("content digest"));
    assert!(has_resource(&d, "file:/etc/httpd/conf/httpd.conf"));
    assert!(!has_resource(&d, "file:/etc/httpd/conf.d/unknown.conf"));
    assert!(!has_resource(&d, "file:/etc/httpd/conf.d/missing.conf"));
    // A non-configuration file rpm -V reported is not associated.
    assert!(!d.associations.iter().any(|a| a.path == "/usr/sbin/httpd"));
    // Explicit paths.
    let a = assoc(&d, "included_path", "/etc/app/app.conf");
    assert_eq!((a.state.as_str(), a.owner.as_str()), ("admin_added", ""));
    assert_eq!(a.source_key.as_deref(), Some("file:/etc/app/app.conf"));
    let a = assoc(&d, "included_path", "/etc/httpd/conf.d/welcome.conf");
    assert_eq!(
        (a.state.as_str(), a.owner.as_str()),
        ("package_default", "httpd")
    );
    assert_eq!(
        assoc(&d, "included_path", "/etc/app/*.conf").state,
        "unconfirmed"
    );
    // Provenance: the fixed argv, digest only of the configuration list.
    let qc = d
        .collectors
        .iter()
        .find(|c| c.id == "package-config.rpm-qc:httpd")
        .unwrap();
    assert_eq!(qc.argv, ["/usr/bin/rpm", "-qc", "--", "httpd"]);
    assert!(qc.output_sha256.is_some());
    let v = d
        .collectors
        .iter()
        .find(|c| c.id == "package-config.rpm-verify:httpd")
        .unwrap();
    assert_eq!(
        v.argv,
        [
            "/usr/bin/rpm",
            "-V",
            "--nodeps",
            "--noscripts",
            "--nomtime",
            "--",
            "httpd"
        ]
    );
    assert_eq!(v.exit_status, Some(1));
    assert!(v.output_sha256.is_none());
    // No secret content anywhere; the recipe loads back.
    let text = format!(
        "{}{}",
        render_yaml(&d, &c),
        serde_json::to_string(&provenance(&d, &c)).unwrap()
    );
    assert!(!text.contains(CANARY));
    assert!(text.contains("\"associations\""));
    let dir = tempfile::tempdir().unwrap();
    round_trip(&render_yaml(&d, &c), &d, dir.path()).unwrap();
}

#[test]
fn rpm_undeterminable_answers_are_unconfirmed_never_unchanged() {
    let _m = MeasuredTuple::on("rocky", "10", "x86_64");
    let mut t = rocky();
    let mut truncated = out(0, HTTPD_QC, "");
    truncated.stdout_truncated = true;
    t.query_results = vec![
        truncated,                                 // rpm -qc httpd
        out(0, "/etc/chrony.conf\n", ""),          // rpm -qc chrony
        out(2, "", "error: rpmdb open failed\n"),  // rpm -V chrony
        out(0, "httpd\n", "warning: something\n"), // -qf app.conf
        out(0, "httpd\nmod_ssl\n", ""),            // -qf welcome.conf
    ]
    .into();
    if let Some(fs) = t.fs.as_mut() {
        fs.put_file(
            "/etc/chrony.conf",
            b"pool 2.pool.example.test\n",
            0o644,
            0,
            0,
        );
    }
    let c = cfg(
        &[Profile::Packages, Profile::Files, Profile::PackageConfig],
        &["/etc/app/app.conf", "/etc/httpd/conf.d/welcome.conf"],
    );
    let (d, log) = collect(t, &c);
    rpm_read_only(&log);
    assert!(d.unsupported.iter().any(|u| u.kind == "package-config"
        && u.key == "httpd"
        && u.reason.contains("unconfirmed")
        && u.reason.contains("--include-path")));
    assert!(!d.associations.iter().any(|a| a.owner == "httpd"));
    let a = assoc(&d, "conffile", "/etc/chrony.conf");
    assert_eq!(a.state, "unconfirmed");
    assert!(a.source_key.is_none());
    for p in ["/etc/app/app.conf", "/etc/httpd/conf.d/welcome.conf"] {
        assert_eq!(assoc(&d, "included_path", p).state, "unconfirmed");
    }
    assert!(!has_resource(&d, "file:/etc/chrony.conf"));
}

#[test]
fn rpm_owner_parser() {
    let p = "/etc/a.conf";
    assert_eq!(
        parse_rpm_owner(p, Some(0), "pkg\n", ""),
        RpmOwner::Package("pkg".into())
    );
    assert_eq!(
        parse_rpm_owner(p, Some(0), "pkg\npkg\n", ""),
        RpmOwner::Package("pkg".into())
    );
    assert_eq!(
        parse_rpm_owner(
            p,
            Some(1),
            "file /etc/a.conf is not owned by any package\n",
            ""
        ),
        RpmOwner::NotOwned
    );
    for (code, so, se) in [
        (Some(0), "a\nb\n", ""),            // two owners
        (Some(0), "", ""),                  // none
        (Some(0), "pkg", ""),               // no line end
        (Some(0), "bad name\n", ""),        // not a name
        (Some(0), "pkg\n", "warning: x\n"), // diagnostic
        (
            Some(1),
            "file /etc/b.conf is not owned by any package\n",
            "",
        ), // other path
        (
            Some(1),
            "",
            "error: file /etc/a.conf: No such file or directory\n",
        ),
        (
            Some(1),
            "file /etc/a.conf is not owned by any package\n",
            "x\n",
        ),
        (Some(2), "", ""),
        (None, "pkg\n", ""),
    ] {
        assert!(
            matches!(parse_rpm_owner(p, code, so, se), RpmOwner::Unconfirmed(_)),
            "{code:?} {so:?} {se:?}"
        );
    }
    assert!(!rpm_qf_path_ok("/etc/a[1].conf"));
    assert!(!rpm_qf_path_ok("etc/a.conf"));
    assert!(rpm_qf_path_ok("/etc/a.conf"));
}

#[test]
fn rpm_config_files_parser() {
    assert_eq!(
        parse_rpm_config_files("/etc/b\n/etc/a\n/etc/b\n").unwrap(),
        ["/etc/a", "/etc/b"]
    );
    assert!(parse_rpm_config_files("").unwrap().is_empty());
    assert!(parse_rpm_config_files("(contains no files)\n")
        .unwrap()
        .is_empty());
    for bad in [
        "/etc/a",                        // no line end
        "etc/a\n",                       // relative
        "/etc/a b\n",                    // space
        "/etc/a\n(contains no files)\n", // marker among paths
        "package x is not installed\n",
        "/etc/../a\n",
    ] {
        assert!(parse_rpm_config_files(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn rpm_verify_parser() {
    let m = parse_rpm_verify(
        Some(1),
        "S.5......  c /etc/a\nmissing   c /etc/b\n.M...UG..  c /etc/c\n..?......  c /etc/d\n\
         ....L....    /etc/e\nmissing     /usr/share/f\nS.5......  c /etc/a\n",
        "",
    )
    .unwrap();
    assert!(
        matches!(&m["/etc/a"], RpmVerdict::Modified(r) if r.contains("size") && r.contains("content digest"))
    );
    assert_eq!(m["/etc/b"], RpmVerdict::Missing);
    assert!(
        matches!(&m["/etc/c"], RpmVerdict::Modified(r) if r.contains("content unchanged") && r.contains("owner"))
    );
    assert!(matches!(&m["/etc/d"], RpmVerdict::Unconfirmed(_)));
    assert!(matches!(&m["/etc/e"], RpmVerdict::Modified(r) if r.contains("link target")));
    assert_eq!(m["/usr/share/f"], RpmVerdict::Missing);
    // Nothing differs.
    assert!(parse_rpm_verify(Some(0), "", "").unwrap().is_empty());
    for (code, so, se) in [
        (Some(0), "S.5......  c /etc/a\n", ""),   // lines with exit 0
        (Some(1), "", ""),                        // exit 1 without lines
        (Some(1), "S.5....T.  c /etc/a\n", ""),   // mtime despite --nomtime
        (Some(1), "X.5......  c /etc/a\n", ""),   // unknown attribute
        (Some(1), "5S.......  c /etc/a\n", ""),   // letter in the wrong column
        (Some(1), "S.5......c /etc/a\n", ""),     // no separator
        (Some(1), "S.5......  c etc/a\n", ""),    // relative path
        (Some(1), "S.5......  c /etc/a b\n", ""), // space in the path
        (Some(1), "S.5......  c /etc/a", ""),     // no line end
        (Some(1), "Unsatisfied dependencies\n", ""), // other text
        (Some(1), "S.5......  c /etc/a\nmissing   c /etc/a\n", ""), // two verdicts
        (Some(1), "S.5......  c /etc/a\n", "error: x\n"), // diagnostic
        (Some(2), "", ""),
        (None, "", ""),
    ] {
        assert!(
            parse_rpm_verify(code, so, se).is_err(),
            "{code:?} {so:?} {se:?}"
        );
    }
}

#[test]
fn rpm_argv_is_fixed_and_refuses_unusable_operands() {
    use crate::targetfs::DiscoverQuery as Q;
    assert_eq!(
        Q::RpmOwner("/etc/a.conf".into()).rpm_argv().unwrap(),
        [
            "/usr/bin/rpm",
            "-qf",
            "--qf",
            "%{NAME}\\n",
            "--",
            "/etc/a.conf"
        ]
    );
    assert_eq!(
        Q::RpmConfigFiles("httpd".into()).rpm_argv().unwrap(),
        ["/usr/bin/rpm", "-qc", "--", "httpd"]
    );
    for bad in [
        "/etc/*.conf",
        "/etc/a?",
        "/etc/[a]",
        "etc/a",
        "/etc/../a",
        "/etc/a b",
    ] {
        assert!(Q::RpmOwner(bad.into()).rpm_argv().is_none(), "{bad}");
    }
    for bad in ["-e", "--rebuilddb", "a b", "", "x;y"] {
        assert!(Q::RpmConfigFiles(bad.into()).rpm_argv().is_none(), "{bad}");
        assert!(Q::RpmVerify(bad.into()).rpm_argv().is_none(), "{bad}");
    }
    assert!(Q::AptMarkShowmanual.rpm_argv().is_none());
    // The target side refuses them as well, without running anything.
    let mut e = Engine::new(empty_model(), opts(rocky())).unwrap();
    let before = e.fs.log().len();
    assert!(e.fs.discover_observe(&Q::RpmVerify("-e".into())).is_err());
    assert!(e
        .fs
        .discover_observe(&Q::RpmOwner("/etc/*".into()))
        .is_err());
    assert_eq!(e.fs.log().len(), before);
}

// ---------------------------------------------------------------------------
// MIG-23: exclusion report of plain discover
// ---------------------------------------------------------------------------

fn ubuntu_with(files: &[(&str, &[u8], u32)]) -> FakeTarget {
    let mut t = FakeTarget::ubuntu2404()
        .as_root()
        .with_fake_fs()
        .with_fs_dir("/etc/app");
    if let Some(fs) = t.fs.as_mut() {
        for (p, b, m) in files {
            fs.put_file(p, b, *m, 0, 0);
        }
    }
    t
}

#[test]
fn exclusion_report_names_reasons_paths_and_next_steps() {
    let db = format!("password = {}\n", CANARY);
    let t = ubuntu_with(&[
        ("/etc/app/app.conf", b"listen = 8080\n", 0o644),
        ("/etc/app/db.conf", db.as_bytes(), 0o644),
        ("/etc/app/local.conf", b"workers = 4\n", 0o600),
        ("/etc/app/api.key", CANARY.as_bytes(), 0o644),
        ("/etc/ssh/ssh_host_ed25519_key", CANARY.as_bytes(), 0o600),
        ("/etc/shadow", CANARY.as_bytes(), 0o000),
    ]);
    let c = cfg(
        &[Profile::Files],
        &[
            "/etc/app/app.conf",
            "/etc/app/db.conf",
            "/etc/app/local.conf",
            "/etc/app/api.key",
            "/etc/ssh/ssh_host_ed25519_key",
            "/etc/shadow",
        ],
    );
    let (d, _) = collect(t, &c);
    assert!(has_resource(&d, "file:/etc/app/app.conf"));
    let w = &d.warnings;
    let summary = &w[0];
    assert!(
        summary.starts_with("excluded 5 file(s) from the plain recipe"),
        "{summary}"
    );
    assert!(summary.contains("secret-bearing name 3"));
    assert!(summary.contains("credential assignment 1"));
    assert!(summary.contains("not readable by others 1"));
    let line = |needle: &str| {
        w.iter()
            .find(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("no line with {needle}: {w:#?}"))
    };
    let plain = line("/etc/app/db.conf");
    assert!(plain.contains("/etc/app/local.conf"));
    assert!(plain.contains("--secrets preview"));
    assert!(plain.contains("--include-secret PATH"));
    assert!(plain.contains("--secrets encrypt"));
    assert!(!plain.contains("--allow-private-keys"));
    let key = line("/etc/app/api.key");
    assert!(key.contains("--allow-private-keys") && !key.contains("--allow-host-keys"));
    let host = line("/etc/ssh/ssh_host_ed25519_key");
    assert!(host.contains("--allow-host-keys") && host.contains("--secret-purpose restore"));
    let shadow = line("/etc/shadow");
    assert!(shadow.contains("never collected") && shadow.contains("--include-password-hash"));
    assert_eq!(w.len(), 5);
    // No content, and every line survives the secret classifier (so
    // `snapshot explain` shows it instead of withholding it).
    let text = format!(
        "{}{}",
        serde_json::to_string(&provenance(&d, &c)).unwrap(),
        render_yaml(&d, &c)
    );
    assert!(!text.contains(CANARY));
    for l in w {
        assert!(classify_content(l.as_bytes()).is_ok(), "{l}");
    }
    assert!(text.contains("--include-secret PATH"));
}

#[test]
fn exclusion_report_is_empty_without_exclusions_and_withholds_secret_like_paths() {
    let (d, _) = collect(
        ubuntu_with(&[("/etc/app/app.conf", b"listen = 8080\n", 0o644)]),
        &cfg(
            &[Profile::Files],
            &["/etc/app/app.conf", "/etc/app/absent.conf"],
        ),
    );
    // "absent" is not an exclusion of content: no report.
    assert!(d.warnings.is_empty(), "{:?}", d.warnings);
    // A path that itself looks like a token is withheld.
    let tokenish = "/etc/app/Zq8XwP3rLm7KtV2nBy6HcJ4dFs9GaE1u.key";
    let mut d = Discovery::default();
    d.unsupported.push(Unsupported {
        kind: "file".into(),
        key: tokenish.into(),
        reason: "excluded: secret-bearing name".into(),
    });
    let r = exclusion_report(&d);
    assert!(r
        .iter()
        .all(|l| !l.contains("Zq8XwP3rLm7KtV2nBy6HcJ4dFs9GaE1u")));
    assert!(r.iter().any(|l| l.contains("<withheld path>")));
    // Long lists are cut and point at the unsupported list.
    let mut d = Discovery::default();
    for i in 0..(MAX_NAMED_PATHS + 3) {
        d.unsupported.push(Unsupported {
            kind: "file".into(),
            key: format!("/etc/app/f{}.conf", i),
            reason: "excluded: not readable by others".into(),
        });
    }
    let r = exclusion_report(&d);
    assert!(
        r[1].contains("and 3 more (see the unsupported list)"),
        "{}",
        r[1]
    );
    assert!(!r[1].contains("/etc/app/f10.conf"));
    // Very long paths are not named; every line stays far below the 8 KiB
    // text limit of the snapshot reader.
    let mut d = Discovery::default();
    for i in 0..(MAX_NAMED_PATHS + 1) {
        d.unsupported.push(Unsupported {
            kind: "file".into(),
            key: format!("/etc/{}/f{}.conf", "d".repeat(4000), i),
            reason: "excluded: not readable by others".into(),
        });
    }
    let r = exclusion_report(&d);
    assert!(r[1].contains("<long path>"));
    assert!(
        r.iter().all(|l| l.len() < 4096),
        "{:?}",
        r.iter().map(|l| l.len()).collect::<Vec<_>>()
    );
    // Non-file and non-exclusion entries are not reported.
    let mut d = Discovery::default();
    for (kind, reason) in [
        ("file", "larger than 64 KiB"),
        ("conffile", "excluded: secret-bearing name"),
        ("package", "unreadable package name"),
    ] {
        d.unsupported.push(Unsupported {
            kind: kind.into(),
            key: "/etc/x".into(),
            reason: reason.into(),
        });
    }
    assert!(exclusion_report(&d).is_empty());
}

#[test]
fn hint_classes_follow_the_collection_path_rules() {
    assert_eq!(hint_class("/etc/app/app.conf"), HintClass::Plain);
    assert_eq!(
        hint_class("/etc/pki/tls/private/web.key"),
        HintClass::PrivateKey
    );
    assert_eq!(hint_class("/root/.ssh/id_ed25519"), HintClass::PrivateKey);
    assert_eq!(
        hint_class("/etc/ssh/ssh_host_rsa_key"),
        HintClass::HostIdentity
    );
    assert_eq!(hint_class("/etc/shadow"), HintClass::Shadow);
    assert_eq!(hint_class("/etc/gshadow-"), HintClass::Shadow);
    assert_eq!(
        hint_class("/var/lib/samba/private/passdb.tdb"),
        HintClass::Never
    );
    assert_eq!(hint_class("/run/app/token"), HintClass::Never);
}
