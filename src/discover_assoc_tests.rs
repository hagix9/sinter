//! v1.19.0 batch 1: unit/package configuration associations (MIG-03
//! Debian, MIG-04), the RPM fence (MIG-02) and the inventory candidate
//! (MIG-18), against the scripted target. Synthetic data only.

use super::assoc::*;
use super::inventory_candidate::{candidate_name, HostRequest, FALLBACK_NAME};
use super::*;
use crate::engine::{Engine, Mode, RunOptions, TargetSpec};
use crate::executor::{FakeTarget, Output};

/// Synthetic canary (never a real credential).
const CANARY: &str = "SINTERCANARYb1a2x9";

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
        collected_at: "2026-12-14T00:00:00Z".into(),
    }
}

fn collect(t: FakeTarget, c: &DiscoverConfig) -> (Discovery, Vec<crate::executor::CommandRecord>) {
    let mut e = Engine::new(empty_model(), opts(t)).unwrap();
    let d = e.discover(c).unwrap();
    (d, e.fs.log())
}

fn facts() -> crate::facts::Facts {
    Engine::new(empty_model(), opts(host()))
        .unwrap()
        .facts
        .clone()
}

fn md5(b: &[u8]) -> String {
    super::md5::md5_hex(b)
}

const NGINX_CONF: &[u8] = b"user www-data;\nworker_processes auto;\n";
const SITE_SHIPPED: &[u8] = b"server { listen 80; }\n";
const SITE_NOW: &[u8] = b"server { listen 8080; }\n";

/// Ubuntu: manual packages curl and nginx; nginx.service (vendor unit with
/// an admin drop-in) and backup.timer (admin unit), plus configuration.
fn host() -> FakeTarget {
    let mut t = FakeTarget::ubuntu2404()
        .as_root()
        .with_fake_fs()
        .with_fs_dir("/etc/app");
    for p in ["nginx", "curl"] {
        t.packages.insert(p.to_string());
    }
    t.program_outputs
        .insert("/usr/bin/apt-mark".into(), out(0, "curl\nnginx\n", ""));
    for (u, preset) in [
        ("nginx.service", "disabled"),
        ("backup.timer", "disabled"),
        ("ssh.service", "enabled"),
    ] {
        t.services.insert(
            u.into(),
            ("loaded".into(), "active".into(), "enabled".into()),
        );
        t.manager.presets.insert(u.into(), preset.into());
    }
    t.manager.dropin_paths.insert(
        "nginx.service".into(),
        [
            "/etc/systemd/system/nginx.service.d/override.conf",
            "/usr/lib/systemd/system/nginx.service.d/vendor.conf",
            "/run/systemd/system/nginx.service.d/runtime.conf",
            "/etc/systemd/system/service.d/all.conf",
        ]
        .join(" "),
    );
    t.manager.fragment_paths.insert(
        "backup.timer".into(),
        "/etc/systemd/system/backup.timer".into(),
    );
    if let Some(fs) = t.fs.as_mut() {
        fs.put_file(
            "/etc/systemd/system/nginx.service.d/override.conf",
            b"[Service]\nLimitNOFILE=65536\n",
            0o644,
            0,
            0,
        );
        fs.put_file(
            "/etc/systemd/system/backup.timer",
            b"[Timer]\nOnCalendar=daily\n",
            0o644,
            0,
            0,
        );
        fs.put_file("/etc/nginx/nginx.conf", NGINX_CONF, 0o644, 0, 0);
        fs.put_file("/etc/nginx/sites-available/default", SITE_NOW, 0o644, 0, 0);
        fs.put_file("/etc/nginx/old.conf", b"x\n", 0o644, 0, 0);
        fs.put_file(
            "/etc/app/app.conf",
            b"listen = 8080\nworkers = 4\n",
            0o644,
            0,
            0,
        );
    }
    t
}

/// The scripted dpkg-query answers, in the order the collector asks.
fn script_dpkg(t: &mut FakeTarget, answers: Vec<Output>) {
    t.query_results = answers.into();
}

fn nginx_conffiles() -> String {
    format!(
        " /etc/nginx/nginx.conf {}\n /etc/nginx/sites-available/default {}\n /etc/nginx/missing.conf {}\n /etc/nginx/old.conf {} obsolete\n /etc/nginx/fresh.conf newconffile\n",
        md5(NGINX_CONF),
        md5(SITE_SHIPPED),
        md5(b"gone"),
        md5(b"x\n"),
    )
}

/// Every command is a read-only discover form, the new ones included.
fn read_only(log: &[crate::executor::CommandRecord]) {
    for c in log {
        let prog = c.program.rsplit('/').next().unwrap_or("");
        let fact = crate::facts::FactQuery::from_argv(&c.program, &c.args).is_some();
        let a: Vec<&str> = c.args.iter().map(|s| s.as_str()).collect();
        let ok = fact
            || match prog {
                "test" | "cat" | "uname" | "hostname" | "id" | "stat" | "readlink" | "getfattr" => {
                    true
                }
                "getent" => !a.contains(&"shadow") && !a.contains(&"gshadow"),
                "dd" => {
                    a.contains(&"iflag=nofollow,nonblock")
                        && !a.iter().any(|x| x.starts_with("of="))
                }
                "apt-mark" => a == ["showmanual"],
                "systemctl" => {
                    a.first() == Some(&"list-unit-files")
                        || (a.len() == 4
                            && a[0] == "show"
                            && a[1] == "--property=FragmentPath,DropInPaths"
                            && a[2] == "--")
                }
                "dpkg-query" => {
                    (a.len() == 3 && a[0] == "-S" && a[1] == "--")
                        || (a.len() == 4
                            && a[0] == "-W"
                            && a[1] == "-f=${Conffiles}\\n"
                            && a[2] == "--")
                }
                _ => false,
            };
        assert!(
            ok,
            "not a read-only discover command: {} {:?}",
            c.program, c.args
        );
    }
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

// ---------------------------------------------------------------------------
// profiles
// ---------------------------------------------------------------------------

#[test]
fn association_profiles_are_opt_in_and_need_their_collectors() {
    assert!(!Profile::all().contains(&Profile::UnitConfig));
    assert!(!Profile::all().contains(&Profile::PackageConfig));
    assert!(Profile::parse_list("units,unit-config").is_ok());
    assert!(Profile::parse_list("unit-config").is_err());
    assert!(Profile::parse_list("accounts,package-config").is_err());
    assert!(Profile::parse_list("packages,package-config").is_ok());
    assert!(Profile::parse_list("files,package-config").is_ok());
    // The engine refuses the same sets (a caller that bypasses the parser).
    let mut e = Engine::new(empty_model(), opts(host())).unwrap();
    let before = e.fs.log().len();
    assert!(e.discover(&cfg(&[Profile::UnitConfig], &[])).is_err());
    assert_eq!(e.fs.log().len(), before, "nothing ran");
}

#[test]
fn default_run_is_unchanged_no_new_command_no_new_key() {
    let (d, log) = collect(
        host(),
        &cfg(&Profile::all().into_iter().collect::<Vec<_>>(), &[]),
    );
    assert!(d.associations.is_empty());
    assert!(!log.iter().any(|c| c.program.ends_with("dpkg-query")));
    assert!(!log
        .iter()
        .any(|c| c.program.ends_with("systemctl")
            && c.args.first().map(|s| s.as_str()) == Some("show")));
    let c = cfg(&Profile::all().into_iter().collect::<Vec<_>>(), &[]);
    let p = provenance(&d, &c);
    assert!(p.get("associations").is_none());
    let f = facts();
    assert!(snapshot(&d, &c, &f, &[]).get("associations").is_none());
}

// ---------------------------------------------------------------------------
// MIG-04 unit-config
// ---------------------------------------------------------------------------

#[test]
fn unit_files_and_dropins_are_associated_and_only_admin_ones_proposed() {
    let c = cfg(&[Profile::Units, Profile::UnitConfig], &[]);
    let (d, log) = collect(host(), &c);
    read_only(&log);
    // Vendor fragment: reported, not proposed.
    let a = assoc(&d, "unit_file", "/usr/lib/systemd/system/nginx.service");
    assert_eq!((a.state.as_str(), a.source_key.is_none()), ("vendor", true));
    // Admin drop-in: proposed as a file, with a handler suggestion.
    let a = assoc(
        &d,
        "drop_in",
        "/etc/systemd/system/nginx.service.d/override.conf",
    );
    assert_eq!(a.state, "confirmed");
    assert_eq!(
        a.source_key.as_deref(),
        Some("file:/etc/systemd/system/nginx.service.d/override.conf")
    );
    assert!(a
        .handler_candidate
        .as_deref()
        .unwrap()
        .contains("daemon-reload"));
    assert!(has_resource(
        &d,
        "file:/etc/systemd/system/nginx.service.d/override.conf"
    ));
    // Vendor, runtime and shared drop-ins: never proposed.
    assert_eq!(
        assoc(
            &d,
            "drop_in",
            "/usr/lib/systemd/system/nginx.service.d/vendor.conf"
        )
        .state,
        "vendor"
    );
    assert_eq!(
        assoc(
            &d,
            "drop_in",
            "/run/systemd/system/nginx.service.d/runtime.conf"
        )
        .state,
        "runtime"
    );
    let shared = assoc(&d, "drop_in", "/etc/systemd/system/service.d/all.conf");
    assert_eq!(
        (shared.state.as_str(), shared.source_key.is_none()),
        ("unconfirmed", true)
    );
    assert!(d
        .unsupported
        .iter()
        .any(|u| u.key == "/etc/systemd/system/service.d/all.conf"));
    // Admin unit file of the timer: proposed.
    let a = assoc(&d, "unit_file", "/etc/systemd/system/backup.timer");
    assert_eq!(a.state, "confirmed");
    assert!(has_resource(&d, "file:/etc/systemd/system/backup.timer"));
    // EnvironmentFile= is a reported gap for every unit, never parsed.
    for u in ["nginx.service", "backup.timer"] {
        assert!(d
            .associations
            .iter()
            .any(|a| a.owner == u && a.role == "environment_file" && a.state == "unconfirmed"));
    }
    assert!(d.warnings.iter().any(|w| w.contains("EnvironmentFile=")));
    // ssh.service is at its preset (not collected): not shown.
    assert!(!log
        .iter()
        .any(|c| c.args.iter().any(|a| a == "ssh.service")));
    // Nothing of the vendor/runtime/shared drop-ins was read.
    for p in ["vendor.conf", "runtime.conf", "all.conf"] {
        assert!(!log
            .iter()
            .any(|c| c.program.ends_with("dd") && c.args.iter().any(|a| a.ends_with(p))));
    }
    // The candidate recipe loads back with the proposed files.
    let yaml = render_yaml(&d, &c);
    let dir = tempfile::tempdir().unwrap();
    round_trip(&yaml, &d, dir.path()).unwrap();
    let p = provenance(&d, &c);
    assert!(p["associations"].as_array().unwrap().len() >= 7);
}

#[test]
fn unusable_dropin_lists_and_secret_dropins_are_not_taken_in() {
    let mut t = host();
    // A space inside a path splits it: the whole list is refused.
    t.manager.dropin_paths.insert(
        "nginx.service".into(),
        "/etc/systemd/system/nginx.service.d/my file.conf".into(),
    );
    // An admin drop-in holding a credential is classified like any file.
    t.manager.dropin_paths.insert(
        "backup.timer".into(),
        "/etc/systemd/system/backup.timer.d/env.conf".into(),
    );
    if let Some(fs) = t.fs.as_mut() {
        fs.put_file(
            "/etc/systemd/system/backup.timer.d/env.conf",
            format!("[Service]\nEnvironment=password={}\n", CANARY).as_bytes(),
            0o644,
            0,
            0,
        );
    }
    let c = cfg(&[Profile::Units, Profile::UnitConfig], &[]);
    let (d, log) = collect(t, &c);
    read_only(&log);
    assert!(!d.associations.iter().any(|a| a.path.contains("my")));
    assert!(d.unsupported.iter().any(|u| u.key == "nginx.service"
        && u.reason
            .contains("drop-in paths Sinter cannot read exactly")));
    let a = assoc(&d, "drop_in", "/etc/systemd/system/backup.timer.d/env.conf");
    assert_eq!(a.state, "confirmed");
    assert!(a.source_key.is_none(), "excluded content is not proposed");
    assert!(a.handler_candidate.is_none());
    let text = format!(
        "{}{}",
        render_yaml(&d, &c),
        serde_json::to_string(&provenance(&d, &c)).unwrap()
    );
    assert!(!text.contains(CANARY));
}

#[test]
fn unit_file_outside_the_known_directories_is_unconfirmed() {
    let mut t = host();
    t.manager
        .fragment_paths
        .insert("backup.timer".into(), "/opt/vendor/backup.timer".into());
    let (d, _) = collect(t, &cfg(&[Profile::Units, Profile::UnitConfig], &[]));
    let a = assoc(&d, "unit_file", "/opt/vendor/backup.timer");
    assert_eq!(
        (a.state.as_str(), a.source_key.is_none()),
        ("unconfirmed", true)
    );
    assert_eq!(
        fragment_place("a.service", "/etc/systemd/system/b.service"),
        UnitPlace::Other
    );
    assert_eq!(
        fragment_place("a.service", "/etc/systemd/system/x/a.service"),
        UnitPlace::Other
    );
    assert_eq!(
        fragment_place("a.service", "/lib/systemd/system/a.service"),
        UnitPlace::Vendor
    );
    assert_eq!(
        dropin_place("a.service", "/etc/systemd/system/a.service.d/x.txt"),
        UnitPlace::Other
    );
    assert_eq!(
        dropin_place("a.service", "/etc/systemd/system/a-.service.d/x.conf"),
        UnitPlace::Other
    );
}

// ---------------------------------------------------------------------------
// MIG-03 package-config (Debian)
// ---------------------------------------------------------------------------

#[test]
fn only_changed_conffiles_become_candidates() {
    let mut t = host();
    script_dpkg(
        &mut t,
        vec![
            out(0, "", ""),                 // curl: no conffiles
            out(0, &nginx_conffiles(), ""), // nginx
            // --include-path /etc/app/app.conf: owned by no package.
            out(
                1,
                "",
                "dpkg-query: no path found matching pattern /etc/app/app.conf\n",
            ),
            // --include-path /etc/nginx/nginx.conf: nginx's conffile.
            out(0, "nginx: /etc/nginx/nginx.conf\n", ""),
        ],
    );
    let c = cfg(
        &[Profile::Packages, Profile::Files, Profile::PackageConfig],
        &["/etc/app/app.conf", "/etc/nginx/nginx.conf"],
    );
    let (d, log) = collect(t, &c);
    read_only(&log);
    let st = |role: &str, p: &str| assoc(&d, role, p).state.clone();
    assert_eq!(st("conffile", "/etc/nginx/nginx.conf"), "package_default");
    assert_eq!(
        st("conffile", "/etc/nginx/sites-available/default"),
        "package_modified"
    );
    assert_eq!(
        st("conffile", "/etc/nginx/missing.conf"),
        "package_file_missing"
    );
    assert_eq!(st("conffile", "/etc/nginx/old.conf"), "unconfirmed");
    assert_eq!(st("conffile", "/etc/nginx/fresh.conf"), "unconfirmed");
    // Only the changed one is proposed; the unchanged one is not added.
    assert!(has_resource(&d, "file:/etc/nginx/sites-available/default"));
    assert_eq!(
        assoc(&d, "conffile", "/etc/nginx/sites-available/default")
            .source_key
            .as_deref(),
        Some("file:/etc/nginx/sites-available/default")
    );
    assert!(assoc(&d, "conffile", "/etc/nginx/nginx.conf")
        .source_key
        .is_none());
    assert!(!has_resource(&d, "file:/etc/nginx/missing.conf"));
    // Explicit paths: taken in as before, with owner and state recorded.
    let a = assoc(&d, "included_path", "/etc/app/app.conf");
    assert_eq!((a.state.as_str(), a.owner.as_str()), ("admin_added", ""));
    assert_eq!(a.source_key.as_deref(), Some("file:/etc/app/app.conf"));
    let a = assoc(&d, "included_path", "/etc/nginx/nginx.conf");
    assert_eq!(
        (a.state.as_str(), a.owner.as_str()),
        ("package_default", "nginx")
    );
    assert!(has_resource(&d, "file:/etc/nginx/nginx.conf"));
    // nginx's conffiles were listed once (cache), unchanged files read once
    // for the comparison only.
    let conffile_queries = log
        .iter()
        .filter(|c| c.program.ends_with("dpkg-query") && c.args[0] == "-W")
        .count();
    assert_eq!(conffile_queries, 2);
    // No digest of file content anywhere in the outputs.
    let text = serde_json::to_string(&provenance(&d, &c)).unwrap()
        + &serde_json::to_string(&snapshot(&d, &c, &facts(), &[])).unwrap();
    for b in [NGINX_CONF, SITE_NOW, SITE_SHIPPED] {
        assert!(!text.contains(&md5(b)), "an MD5 reached an output");
    }
    assert!(text.contains("\"associations\""));
    let dir = tempfile::tempdir().unwrap();
    round_trip(&render_yaml(&d, &c), &d, dir.path()).unwrap();
}

#[test]
fn secret_like_and_unreadable_conffiles_are_never_read_or_emitted() {
    let mut t = host();
    if let Some(fs) = t.fs.as_mut() {
        fs.put_file("/etc/nginx/ssl/site.key", CANARY.as_bytes(), 0o644, 0, 0);
        fs.put_file("/etc/nginx/private.conf", b"a = 1\n", 0o640, 0, 0);
        fs.put_file(
            "/etc/nginx/db.conf",
            format!("password = {}\n", CANARY).as_bytes(),
            0o644,
            0,
            0,
        );
    }
    script_dpkg(
        &mut t,
        vec![
            out(0, "", ""),
            out(
                0,
                &format!(
                    " /etc/nginx/ssl/site.key {}\n /etc/nginx/private.conf {}\n /etc/nginx/db.conf {}\n",
                    md5(b"other"),
                    md5(b"other"),
                    md5(b"password = shipped\n")
                ),
                "",
            ),
        ],
    );
    let c = cfg(&[Profile::Packages, Profile::PackageConfig], &[]);
    let (d, log) = collect(t, &c);
    read_only(&log);
    let a = assoc(&d, "conffile", "/etc/nginx/ssl/site.key");
    assert_eq!(a.state, "unconfirmed");
    assert!(a.reason.as_deref().unwrap().contains("secret-bearing name"));
    let a = assoc(&d, "conffile", "/etc/nginx/private.conf");
    assert_eq!(a.state, "unconfirmed");
    assert!(a
        .reason
        .as_deref()
        .unwrap()
        .contains("not readable by others"));
    // Neither was read at all.
    for p in ["site.key", "private.conf"] {
        assert!(!log
            .iter()
            .any(|c| c.program.ends_with("dd") && c.args.iter().any(|a| a.ends_with(p))));
    }
    // Changed, but the content holds a credential: state recorded, nothing
    // emitted.
    let a = assoc(&d, "conffile", "/etc/nginx/db.conf");
    assert_eq!(a.state, "package_modified");
    assert!(a.source_key.is_none());
    assert!(!has_resource(&d, "file:/etc/nginx/db.conf"));
    let text = format!(
        "{}{}{}",
        render_yaml(&d, &c),
        serde_json::to_string(&provenance(&d, &c)).unwrap(),
        serde_json::to_string(&snapshot(&d, &c, &facts(), &[])).unwrap()
    );
    assert!(!text.contains(CANARY));
}

#[test]
fn undeterminable_answers_are_unconfirmed_never_unchanged() {
    let mut t = host();
    let mut truncated = out(0, &nginx_conffiles(), "");
    truncated.stdout_truncated = true;
    script_dpkg(
        &mut t,
        vec![
            out(2, "", "dpkg-query: error\n"), // curl: failure
            truncated,                         // nginx: truncated
            // include path: diverted
            out(
                0,
                "diversion by foo from: /etc/app/app.conf\nfoo: /etc/app/app.conf\n",
                "",
            ),
        ],
    );
    let c = cfg(
        &[Profile::Packages, Profile::Files, Profile::PackageConfig],
        &["/etc/app/app.conf", "/etc/app/*.conf"],
    );
    let (d, log) = collect(t, &c);
    read_only(&log);
    for p in ["curl", "nginx"] {
        assert!(d
            .unsupported
            .iter()
            .any(|u| u.key == p && u.reason.contains("conffiles unconfirmed")));
    }
    assert!(!d.associations.iter().any(|a| a.role == "conffile"));
    let a = assoc(&d, "included_path", "/etc/app/app.conf");
    assert_eq!(a.state, "unconfirmed");
    // A glob character is never sent to dpkg-query -S.
    let a = assoc(&d, "included_path", "/etc/app/*.conf");
    assert_eq!(a.state, "unconfirmed");
    assert!(!log
        .iter()
        .any(|c| c.program.ends_with("dpkg-query") && c.args.iter().any(|a| a.contains('*'))));
}

#[test]
fn conffiles_parser() {
    let h = "0123456789abcdef0123456789abcdef";
    let ok = parse_conffiles(&format!(
        " /etc/a {h}\n /etc/b newconffile\n /etc/c {h} obsolete\n /etc/d {h} remove-on-upgrade\n\n"
    ))
    .unwrap();
    assert_eq!(ok.len(), 4);
    assert!(ok.iter().any(|c| c.path == "/etc/b" && c.md5.is_none()));
    assert!(ok.iter().any(|c| c.path == "/etc/c" && c.obsolete));
    // Architecture instances repeat the same lines: merged.
    assert_eq!(
        parse_conffiles(&format!(" /etc/a {h}\n /etc/a {h}\n"))
            .unwrap()
            .len(),
        1
    );
    for bad in [
        format!("/etc/a {h}\n"),                    // no leading space
        format!(" /etc/a {}\n", &h[..31]),          // short digest
        format!(" /etc/a {}\n", h.to_uppercase()),  // upper case
        format!(" /etc/a {h} weird\n"),             // unknown flag
        format!(" /etc/a {h} obsolete obsolete\n"), // repeated flag
        format!(" etc/a {h}\n"),                    // relative
        format!(" /etc/a {h}\n /etc/a 1123456789abcdef0123456789abcdef\n"), // two digests
        " /etc/a\n".to_string(),
    ] {
        assert!(parse_conffiles(&bad).is_err(), "{bad:?}");
    }
}

#[test]
fn dpkg_owner_parser() {
    let p = "/etc/a.conf";
    assert_eq!(
        parse_dpkg_owner(p, Some(0), "pkg: /etc/a.conf\n", ""),
        PathOwner::Package("pkg".into())
    );
    assert_eq!(
        parse_dpkg_owner(p, Some(0), "pkg:amd64, pkg:i386: /etc/a.conf\n", ""),
        PathOwner::Package("pkg".into())
    );
    assert!(matches!(
        parse_dpkg_owner(p, Some(0), "a, b: /etc/a.conf\n", ""),
        PathOwner::Unconfirmed(_)
    ));
    assert!(matches!(
        parse_dpkg_owner(p, Some(0), "pkg: /etc/a.conf.d\n", ""),
        PathOwner::Unconfirmed(_)
    ));
    assert!(matches!(
        parse_dpkg_owner(p, Some(0), "local diversion from: /etc/a.conf\n", ""),
        PathOwner::Unconfirmed(_)
    ));
    assert!(matches!(
        parse_dpkg_owner(p, Some(0), "", ""),
        PathOwner::Unconfirmed(_)
    ));
    assert_eq!(
        parse_dpkg_owner(
            p,
            Some(1),
            "",
            "dpkg-query: no path found matching pattern /etc/a.conf\n"
        ),
        PathOwner::NotOwned
    );
    // Any other failure is unconfirmed, never "not owned".
    for (code, err) in [
        (Some(1), "dpkg-query: error: something\n"),
        (Some(2), ""),
        (None, ""),
    ] {
        assert!(matches!(
            parse_dpkg_owner(p, code, "", err),
            PathOwner::Unconfirmed(_)
        ));
    }
    assert!(!dpkg_s_path_ok("/etc/a[1].conf"));
    assert!(dpkg_s_path_ok("/etc/a.conf"));
}

// ---------------------------------------------------------------------------
// MIG-02 RPM fence
// ---------------------------------------------------------------------------

#[test]
fn rpm_hosts_get_no_package_config_and_no_rpm_command() {
    assert!(
        RPM_FORM_MEASURED.is_empty(),
        "RPM_FORM_MEASURED stays empty until the Owner-approved measurement"
    );
    // Batch 2: the RPM association exists but is gated; with the gate off
    // (every OS version today) nothing runs. The enabled path is tested in
    // `discover_b2_tests.rs` with a test-only measured tuple.
    for t in [FakeTarget::rocky9(), FakeTarget::rocky10()] {
        let mut t = t.as_root().with_fake_fs();
        t.dnf_probe_output = Some(out(0, "httpd\n", ""));
        let (d, log) = collect(
            t,
            &cfg(
                &[Profile::Packages, Profile::Files, Profile::PackageConfig],
                &["/etc/motd"],
            ),
        );
        assert!(d.unsupported.iter().any(|u| u.kind == "profile"
            && u.key == "package-config"
            && u.reason.contains("not enabled yet")
            && u.reason.contains("not measured")
            && u.reason.contains("--include-path")));
        assert!(d.associations.is_empty());
        assert!(d
            .warnings
            .iter()
            .any(|w| w.contains("does not mean that nothing changed")));
        assert!(!log.iter().any(|c| {
            let p = c.program.rsplit('/').next().unwrap_or("");
            p == "rpm" || p == "dpkg-query" || p == "debsums"
        }));
    }
}

// ---------------------------------------------------------------------------
// MIG-18 inventory candidate
// ---------------------------------------------------------------------------

fn private_dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    d
}

#[test]
fn inventory_candidate_names() {
    assert_eq!(candidate_name("web01", "x.test"), "web01");
    assert_eq!(candidate_name("cli-host", "db7.example.test"), "db7");
    assert_eq!(candidate_name("inventory-host", "10.0.0.1"), FALLBACK_NAME);
    assert_eq!(candidate_name("cli-host", "2001:db8::1"), FALLBACK_NAME);
    assert_eq!(candidate_name("cli-host", ""), FALLBACK_NAME);
    assert_eq!(candidate_name("cli-host", "-bad"), FALLBACK_NAME);
}

#[test]
fn inventory_candidate_is_written_once_and_loads() {
    let dir = private_dir();
    let recipe = dir.path().join("web01.yaml");
    let inv = dir.path().join("hosts.candidate.yaml");
    let req = HostRequest {
        address: "192.0.2.10".into(),
        port: Some(2222),
        user: Some("admin".into()),
    };
    let all = run_all_with(
        opts(host()),
        &cfg(&[Profile::Units], &[]),
        Some(&recipe),
        None,
        None,
        None,
        ExtraOutputs {
            inventory_candidate: Some((&inv, req.clone())),
        },
    )
    .unwrap();
    assert_eq!(all.inventory_candidate.as_deref(), Some(inv.as_path()));
    use std::os::unix::fs::MetadataExt;
    assert_eq!(std::fs::metadata(&inv).unwrap().mode() & 0o777, 0o600);
    let text = std::fs::read_to_string(&inv).unwrap();
    assert!(text.contains("NOT USED by any command automatically"));
    assert!(!text.contains("identity_files:") && !text.contains("known_hosts:"));
    let loaded = crate::inventory::load_inventory(&inv).unwrap();
    let h = &loaded.hosts["web01"];
    assert_eq!(
        (h.address.as_str(), h.port, h.user.as_deref()),
        ("192.0.2.10", Some(2222), Some("admin"))
    );
    // Never overwritten: refused before contact, nothing else written.
    let recipe2 = dir.path().join("b.yaml");
    let e = run_all_with(
        opts(host()),
        &cfg(&[Profile::Units], &[]),
        Some(&recipe2),
        None,
        None,
        None,
        ExtraOutputs {
            inventory_candidate: Some((&inv, req)),
        },
    )
    .unwrap_err();
    assert_eq!(e.kind, crate::error::ErrorKind::Schema);
    assert!(!recipe2.exists());
    assert_eq!(std::fs::read_to_string(&inv).unwrap(), text);
}

#[test]
fn inventory_candidate_with_generic_label_and_bad_address() {
    let dir = private_dir();
    let inv = dir.path().join("c.yaml");
    let mut c = cfg(&[Profile::Units], &[]);
    c.host_label = "cli-host".into();
    run_all_with(
        opts(host()),
        &c,
        None,
        None,
        Some(&dir.path().join("s.json")),
        None,
        ExtraOutputs {
            inventory_candidate: Some((
                &inv,
                HostRequest {
                    address: "server.example.test".into(),
                    port: None,
                    user: None,
                },
            )),
        },
    )
    .unwrap();
    let loaded = crate::inventory::load_inventory(&inv).unwrap();
    assert!(
        loaded.hosts.contains_key("ubuntu2404"),
        "{:?}",
        loaded.hosts
    );
    assert!(std::fs::read_to_string(&inv)
        .unwrap()
        .contains("taken from the name the host reported"));
    // An address the inventory refuses: nothing at all is written.
    let dir2 = private_dir();
    let e = run_all_with(
        opts(host()),
        &c,
        Some(&dir2.path().join("r.yaml")),
        None,
        None,
        None,
        ExtraOutputs {
            inventory_candidate: Some((
                &dir2.path().join("c.yaml"),
                HostRequest {
                    address: "-oProxyCommand=x".into(),
                    port: None,
                    user: None,
                },
            )),
        },
    )
    .unwrap_err();
    assert_eq!(e.kind, crate::error::ErrorKind::Plan);
    assert_eq!(std::fs::read_dir(dir2.path()).unwrap().count(), 0);
}

/// v1.21.1 G2-PEM: a `.pem` conffile is compared when its whole content is
/// public certificates or public keys, and stays unconfirmed (not compared,
/// never emitted) when it holds a private key or anything else.
#[test]
fn pem_conffiles_are_compared_only_when_public() {
    use crate::collect_class::pem_fixtures::{cert, pem};
    let public = pem("CERTIFICATE", &cert(1));
    let private =
        format!("{public}-----BEGIN PRIVATE KEY-----\n{CANARY}\n-----END PRIVATE KEY-----\n");
    let mut t = host();
    if let Some(fs) = t.fs.as_mut() {
        fs.put_file("/etc/nginx/ssl/ca.pem", public.as_bytes(), 0o644, 0, 0);
        fs.put_file("/etc/nginx/ssl/site.pem", private.as_bytes(), 0o644, 0, 0);
    }
    script_dpkg(
        &mut t,
        vec![
            out(0, "", ""),
            out(
                0,
                &format!(
                    " /etc/nginx/ssl/ca.pem {}\n /etc/nginx/ssl/site.pem {}\n",
                    md5(public.as_bytes()),
                    md5(b"other")
                ),
                "",
            ),
        ],
    );
    let c = cfg(&[Profile::Packages, Profile::PackageConfig], &[]);
    let (d, log) = collect(t, &c);
    read_only(&log);
    let a = assoc(&d, "conffile", "/etc/nginx/ssl/ca.pem");
    assert_eq!(a.state, "package_default", "{:?}", a.reason);
    let a = assoc(&d, "conffile", "/etc/nginx/ssl/site.pem");
    assert_eq!(a.state, "unconfirmed");
    assert!(a.reason.as_deref().unwrap().contains("secret-bearing name"));
    assert!(a.source_key.is_none());
    let text = format!(
        "{}{}",
        render_yaml(&d, &c),
        serde_json::to_string(&provenance(&d, &c)).unwrap()
    );
    assert!(!text.contains(CANARY), "private content reached an output");
}
