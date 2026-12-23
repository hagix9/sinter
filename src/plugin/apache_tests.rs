//! v1.18.0 P4 tests: the Apache HTTP Server official plugin (format 2,
//! `[type.config]`, renderer `apache.vhost`, probe `child_generation`) on the
//! scripted target: load-time rules, C1, OS gating (Debian/Ubuntu fail
//! closed), the ServerRoot/PidFile rules of the main file (RECHECK-P2 R-L1),
//! plan and audit without side effects, apply through the
//! managed-publication pipeline, the graceful-restart probe, the OD-P4
//! restore classes including a parent that exits after a graceful restart
//! (WA-10, `needs_start`), the stale pidfile, the cross-run load check and
//! the resource reasons of restored publications (RECHECK-P3 R-L1).
//!
//! The plugin files are the shipped first-party files; they are registered
//! here in a test format-2 registry (`PluginContext::TestV2`). Every test
//! here is a FakeTarget test: none of them runs httpd.

use super::protect::sha256_hex;
use super::v2::V2Registry;
use super::*;
use crate::audit::{run_audit, AuditResourceStatus};
use crate::engine::{Engine, Mode, RunOptions, RunReport, TargetSpec};
use crate::executor::{Completion, FakeTarget, Output};
use crate::model::{load_model_with_plugins, Model};
use crate::result::{Change, Execution, HandlerOutcomeState, Verification};
use std::os::unix::fs::PermissionsExt;

const CATALOG: &str = include_str!("../../plugins/first-party/catalogs/apache-0.2.0.catalog.toml");
const PLUGIN: &str = include_str!("../../plugins/first-party/plugins/apache-0.2.0.plugin.toml");
const PROFILE: &str = include_str!("../../plugins/first-party/profiles/apache-0.2.0.profile.toml");
const PROFILE_FILE: &str = "profiles/apache-0.2.0.profile.toml";

const MAIN: &str = "/etc/httpd/conf/httpd.conf";
const CONFD: &str = "/etc/httpd/conf.d";
const SITE: &str = "/etc/httpd/conf.d/sinter-docs.conf";
const PIDFILE: &str = "/run/httpd/httpd.pid";
const ERROR_LOG: &str = "/var/log/httpd/error_log";
/// The parts of the EL10 package's httpd.conf the plugin relies on
/// (measured on Rocky Linux 10, httpd 2.4.63).
const MAIN_CONF: &str = "ServerRoot \"/etc/httpd\"\nListen 80\nInclude conf.modules.d/*.conf\nUser apache\nGroup apache\n<Directory />\n    AllowOverride none\n    Require all denied\n</Directory>\nDocumentRoot \"/var/www/html\"\nErrorLog \"logs/error_log\"\nIncludeOptional conf.d/*.conf\n";

struct Setup {
    _tmp: tempfile::TempDir,
    boundary: PathBuf,
    root: PathBuf,
    plugin: String,
    profile: String,
    validator: bool,
    handler: bool,
}

fn write_mode(p: &Path, body: &str, mode: u32) {
    std::fs::write(p, body).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

impl Setup {
    fn new() -> Setup {
        Setup::with(|b| b, true, true)
    }

    fn with(edit: impl Fn(String) -> String, validator: bool, handler: bool) -> Setup {
        Setup::full(edit, PROFILE.to_string(), validator, handler)
    }

    /// The shipped plugin (optionally edited) with the given profile data;
    /// the plugin's registry digest is rewritten to the profile's.
    fn full(
        edit: impl Fn(String) -> String,
        profile: String,
        validator: bool,
        handler: bool,
    ) -> Setup {
        let tmp = tempfile::tempdir().unwrap();
        let boundary = tmp.path().to_path_buf();
        let root = boundary.join("plugins-root");
        for d in [&root, &root.join("catalogs"), &root.join("plugins")] {
            std::fs::create_dir(d).unwrap();
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        write_mode(
            &root.join("catalogs/apache-0.2.0.catalog.toml"),
            CATALOG,
            0o644,
        );
        let plugin = edit(PLUGIN.to_string()).replace(
            &sha256_hex(PROFILE.as_bytes()),
            &sha256_hex(profile.as_bytes()),
        );
        write_mode(
            &root.join("plugins/apache-0.2.0.plugin.toml"),
            &plugin,
            0o644,
        );
        let s = Setup {
            _tmp: tmp,
            boundary,
            root,
            plugin,
            profile,
            validator,
            handler,
        };
        s.write_trust();
        s
    }

    fn write_trust(&self) {
        let t = format!(
            "format = 1\n\n[[catalog]]\nid = \"apache\"\nversion = \"0.2.0\"\nsha256 = \"{}\"\nattested_observe = []\nattested_validator = {}\nallowed_mutate = {}\n\n[[plugin]]\nid = \"apache\"\nversion = \"0.2.0\"\nsha256 = \"{}\"\n",
            sha256_hex(CATALOG.as_bytes()),
            if self.validator { "[\"check\", \"check_apache2\"]" } else { "[]" },
            if self.handler { "[\"reload\", \"reload_apache2\"]" } else { "[]" },
            sha256_hex(self.plugin.as_bytes())
        );
        write_mode(&self.root.join("trust.toml"), &t, 0o600);
    }

    fn ctx(&self) -> PluginContext {
        PluginContext::TestV2 {
            root: self.root.clone(),
            boundary: self.boundary.clone(),
            registry: FIRST_PARTY_CATALOGS.to_vec(),
            v2: V2Registry {
                plugins: vec![(
                    "apache".into(),
                    "0.2.0".into(),
                    sha256_hex(self.plugin.as_bytes()),
                )],
                data: vec![(
                    PROFILE_FILE.into(),
                    sha256_hex(self.profile.as_bytes()),
                    self.profile.as_bytes().to_vec(),
                )],
            },
        }
    }

    fn model(&self, body: &str) -> crate::error::Result<Model> {
        let p = self.boundary.join("r.yml");
        std::fs::write(&p, body).unwrap();
        load_model_with_plugins(&p, &self.ctx())
    }
}

const HEAD: &str = "version: 1\nplugins:\n  - { id: apache, version: 0.2.0 }\n";
const HANDLER: &str =
    "handlers:\n  - { id: reload-httpd, type: plugin, plugin: apache, op: reload }\n";

fn site(with: &str) -> String {
    format!(
        "{}{}resources:\n  - id: docs\n    type: apache.vhost\n    with: {}\n    notify: [reload-httpd]\n",
        HEAD, HANDLER, with
    )
}

const DOCS: &str =
    "{ name: docs, port: [80], server_name: [docs.example.org], document_root: /var/www/docs }";

fn rendered() -> String {
    format!(
        "{}<VirtualHost *:80>\n    ServerName docs.example.org\n    DocumentRoot /var/www/docs\n    <Directory /var/www/docs>\n        Options None\n        AllowOverride None\n        Require all granted\n    </Directory>\n</VirtualHost>\n",
        super::apache::HEADER
    )
}

fn msg(r: crate::error::Result<impl std::fmt::Debug>) -> String {
    r.expect_err("must be refused").message
}

fn exited(code: i32, out: &str) -> Output {
    Output {
        completion: Completion::Exited(code),
        stdout: out.as_bytes().to_vec(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

/// v1.18.0 P4-R1: a `systemctl show` answer of the plugin's property list
/// for the EL unit as the profile expects it, with the given state.
#[allow(clippy::too_many_arguments)]
fn el_show(
    active: &str,
    sub: &str,
    main: u32,
    inv: &str,
    result: &str,
    exec_main: u32,
    code: u32,
    status: u32,
) -> Output {
    show_with(active, sub, main, inv, result, exec_main, code, status, &[])
}

#[allow(clippy::too_many_arguments)]
fn show_with(
    active: &str,
    sub: &str,
    main: u32,
    inv: &str,
    result: &str,
    exec_main: u32,
    code: u32,
    status: u32,
    over: &[(&str, &str)],
) -> Output {
    let mut m: std::collections::BTreeMap<&str, String> = [
        ("LoadState", "loaded".to_string()),
        ("ActiveState", active.to_string()),
        ("SubState", sub.to_string()),
        ("Result", result.to_string()),
        ("InvocationID", inv.to_string()),
        ("MainPID", main.to_string()),
        ("ExecMainPID", exec_main.to_string()),
        ("ExecMainCode", code.to_string()),
        ("ExecMainStatus", status.to_string()),
        ("NRestarts", "0".to_string()),
        ("FragmentPath", "/usr/lib/systemd/system/httpd.service".to_string()),
        ("DropInPaths", String::new()),
        ("ExecStart", "{ path=/usr/sbin/httpd ; argv[]=/usr/sbin/httpd $OPTIONS -DFOREGROUND ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }".to_string()),
        ("ExecReload", "{ path=/usr/sbin/httpd ; argv[]=/usr/sbin/httpd $OPTIONS -k graceful ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }".to_string()),
        ("Environment", "LANG=C".to_string()),
        ("EnvironmentFiles", String::new()),
        ("RootDirectory", String::new()),
        ("RootImage", String::new()),
    ]
    .into_iter()
    .collect();
    for (k, v) in over {
        m.insert(k, v.to_string());
    }
    // systemd leaves EnvironmentFiles out when the unit has none (measured
    // on the six targets in P4-R1); the answers here do the same.
    if m.get("EnvironmentFiles").is_some_and(|v| v.is_empty()) {
        m.remove("EnvironmentFiles");
    }
    exited(
        0,
        &m.iter()
            .map(|(k, v)| format!("{}={}\n", k, v))
            .collect::<String>(),
    )
}

/// The unit running with master 100 (invocation `inv-a`).
fn el_running() -> Output {
    el_show("active", "running", 100, "inv-a", "success", 100, 0, 0)
}

/// Rocky Linux 10 aarch64 with the httpd package's files, the unit active.
fn host() -> FakeTarget {
    let mut t = FakeTarget::rocky10()
        .as_root()
        .with_fake_fs()
        .with_fs_dir("/etc/httpd")
        .with_fs_dir("/etc/sysconfig")
        .with_fs_dir("/etc/httpd/conf")
        .with_fs_dir("/etc/httpd/conf.modules.d")
        .with_fs_dir(CONFD)
        .with_fs_file(MAIN, MAIN_CONF)
        .with_fs_dir("/var")
        .with_fs_dir("/var/www")
        .with_fs_dir("/var/log")
        .with_fs_dir("/var/log/httpd")
        .with_fs_dir("/run")
        .with_fs_dir("/run/httpd")
        .with_fs_file(
            ERROR_LOG,
            "[Wed Oct 02 00:00:00.000000 2026] [mpm_event:notice] [pid 100:tid 100] AH00489: Apache/2.4.63 configured -- resuming normal operations\n",
        )
        .with_service("httpd.service", ("loaded", "active", "enabled"))
        // v1.18.0 P4-R1: the runtime check (OD-A4) reads the unit; by
        // default it is not running (no MainPID cross-check, no safe start).
        .with_unit_show(
            "httpd.service",
            vec![el_show("inactive", "dead", 0, "", "success", 0, 0, 0)],
        );
    t.arch = "aarch64".into();
    t
}

fn opts(mode: Mode, fake: FakeTarget) -> RunOptions {
    RunOptions {
        mode,
        sudo: false,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(fake),
    }
}

fn run(m: &Model, mode: Mode, fake: FakeTarget) -> RunReport {
    Engine::new(m.clone(), opts(mode, fake))
        .unwrap()
        .run()
        .unwrap()
}

fn run_err(m: &Model, mode: Mode, fake: FakeTarget) -> crate::error::SinterError {
    match Engine::new(m.clone(), opts(mode, fake)).unwrap().run() {
        Err(e) => e,
        Ok(r) => panic!("expected a run error: {:?}", r.resources),
    }
}

fn audit_docs(m: &Model, fake: FakeTarget) -> crate::audit::AuditResourceResult {
    let rep = run_audit(Engine::new(m.clone(), opts(Mode::Plan, fake)).unwrap()).unwrap();
    rep.resources.into_iter().find(|r| r.id == "docs").unwrap()
}

fn docs(r: &RunReport) -> &crate::result::ResourceResult {
    r.resources.iter().find(|r| r.id == "docs").unwrap()
}

/// `ps -o pid=,ppid=,etimes=` rows (the children).
fn ps(rows: &[(u32, u32, u64)]) -> Output {
    let text: String = rows
        .iter()
        .map(|(p, pp, e)| format!("{:>7} {:>7} {:>7}\n", p, pp, e))
        .collect();
    exited(0, &text)
}

/// `ps -o pid=,ppid=,etimes=,comm= -p <pid>`: one named row.
fn named(pid: u32, comm: &str) -> Output {
    exited(0, &format!("{:>7} {:>7} {:>7} {}\n", pid, 1, 9000, comm))
}

/// No such process (`ps` exit 1, no output).
fn gone() -> Output {
    exited(1, "")
}

fn fake_epoch(t: u64) -> i64 {
    super::probe::timestamp_epoch("2026-10-02 00:00:00.000000000 +0000").unwrap() + t as i64
}

fn reloads(r: &RunReport) -> usize {
    r.commands
        .iter()
        .filter(|c| c.program.ends_with("systemctl") && c.args.iter().any(|a| a == "reload"))
        .count()
}

fn validations(r: &RunReport) -> Vec<&crate::executor::CommandRecord> {
    r.commands
        .iter()
        .filter(|c| c.program == "/usr/sbin/httpd")
        .collect()
}

// ---------------------------------------------------------------------------
// Load-time rules
// ---------------------------------------------------------------------------

#[test]
fn the_shipped_plugin_loads_and_its_examples_check() {
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let r = m.resources.iter().find(|r| r.id == "docs").unwrap();
    assert_eq!(r.type_, "apache.vhost");
    let set = m.plugins.as_deref().unwrap();
    let (_, t) = set.config_type("apache.vhost").unwrap();
    for e in &t.examples {
        t.check_values(&e.with, "example").unwrap();
    }
    let spec = t.config.as_ref().unwrap();
    assert_eq!(spec.render, "apache.vhost");
    assert_eq!(spec.probe, super::probe::ProbeKind::ChildGeneration);
    assert_eq!(spec.process.as_deref(), Some("httpd"));
    assert_eq!(spec.server_root.as_deref(), Some("server_root"));
    let (_, i) = set.expansion_type("apache.install").unwrap();
    for e in &i.examples {
        i.check_values(&e.with, "example").unwrap();
    }
}

#[test]
fn describe_and_list_show_the_embedded_apache_plugin() {
    let src = super::describe::Sources::release();
    let r = super::describe::describe(&src, "apache", "0.2.0", None).unwrap();
    assert_eq!(r.plugin.format, 2);
    let names: Vec<&str> = r.plugin.types.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, ["apache.install", "apache.vhost"]);
    let ops: Vec<String> = r
        .plugin
        .catalog
        .as_ref()
        .unwrap()
        .operations
        .iter()
        .map(|o| format!("{}:{}", o.id, o.class))
        .collect();
    assert_eq!(
        ops,
        [
            "check:validator",
            "check_apache2:validator",
            "reload:mutate",
            "reload_apache2:mutate",
            "start:mutate",
            "start_apache2:mutate"
        ]
    );
}

#[test]
fn a_vhost_must_notify_the_reload_handler() {
    let s = Setup::new();
    let none = format!(
        "{}{}resources:\n  - id: docs\n    type: apache.vhost\n    with: {}\n",
        HEAD, HANDLER, DOCS
    );
    let e = msg(s.model(&none));
    assert!(
        e.contains("must notify a plugin handler of operation reload"),
        "{}",
        e
    );
}

#[test]
fn templates_and_values_outside_the_profile_are_refused_at_load() {
    let s = Setup::new();
    for (with, field) in [
        (
            "{ name: docs, port: [80], server_name: [a.example.org], document_root: \"{{ docroot }}\" }",
            "docroot",
        ),
        (
            "{ name: docs, port: [80], server_name: [a.example.org], document_root: /etc/httpd }",
            "document_root",
        ),
        (
            "{ name: docs, port: [0], server_name: [a.example.org], document_root: /var/www/docs }",
            "port",
        ),
        (
            "{ name: docs, port: [80], server_name: [\"a>b\"], document_root: /var/www/docs }",
            "server_name",
        ),
        (
            "{ name: docs, port: [80], document_root: /var/www/docs }",
            "server_name",
        ),
        (
            "{ name: docs, port: [80], server_name: [a.example.org], document_root: /var/www/docs, listen: [8080] }",
            "listen",
        ),
    ] {
        let e = msg(s.model(&site(with)));
        assert!(e.contains(field), "{}: {}", with, e);
    }
}

#[test]
fn an_unattested_validator_or_unallowed_handler_is_refused_before_contact() {
    for (v, h, want) in [
        (false, true, "check (validator: attested_validator)"),
        (true, false, "reload (handler: allowed_mutate)"),
    ] {
        let s = Setup::with(|b| b, v, h);
        let m = s.model(&site(DOCS)).unwrap();
        let Err(e) = Engine::new(m, opts(Mode::Plan, host())).unwrap().run() else {
            panic!("C1 refuses");
        };
        assert!(e.message.contains(want), "{}", e.message);
    }
}

#[test]
fn the_config_keys_are_bound_to_their_renderer_and_probe() {
    // server_root belongs to apache.vhost, process to child_generation;
    // either missing or misplaced refuses the plugin.
    for (from, to, want) in [
        ("server_root = \"server_root\"\n", "", "needs server_root"),
        ("process = \"httpd\"\n", "", "needs process"),
        (
            "process = \"httpd\"\n",
            "process = \"Httpd Main\"\n",
            "needs process",
        ),
        (
            "probe = \"child_generation\"\n",
            "probe = \"worker_generation\"\n",
            "process is a key of the child_generation probe only",
        ),
    ] {
        let s = Setup::with(
            |b| {
                b.replace(from, to).replace(
                    "probe.child_generation@1",
                    "probe.child_generation@1\", \"probe.worker_generation@1",
                )
            },
            true,
            true,
        );
        let e = msg(s.model(&site(DOCS)));
        assert!(e.contains(want), "{}: {}", from, e);
    }
}

// ---------------------------------------------------------------------------
// OS gating: only the measured (OS, version, architecture) profile rows of
// apache 0.2.0 run; every other combination fails closed
// ---------------------------------------------------------------------------

#[test]
fn an_unsupported_os_or_architecture_is_refused() {
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    // P4-R1: only measured (os, version, arch) rows are profiles. An OS
    // name on a measured row with another architecture or version, or an
    // OS that was never measured, stays refused.
    let mut rocky9_arm = FakeTarget::rocky9().as_root().with_fake_fs();
    rocky9_arm.arch = "aarch64".into();
    let mut alma10_arm = host();
    alma10_arm.os_release = alma10_arm
        .os_release
        .replace("ID=\"rocky\"", "ID=\"almalinux\"");
    let mut ubuntu = FakeTarget::ubuntu2404().as_root().with_fake_fs();
    ubuntu.arch = "aarch64".into();
    let mut ubuntu2604 = FakeTarget::ubuntu2604().as_root().with_fake_fs();
    ubuntu2604.arch = "aarch64".into();
    let mut rocky8 = FakeTarget::rocky9().as_root().with_fake_fs();
    rocky8.os_release = rocky8
        .os_release
        .replace("VERSION_ID=\"9.4\"", "VERSION_ID=\"8.10\"");
    let mut debian = FakeTarget::ubuntu2404().as_root().with_fake_fs();
    debian.os_release = "ID=debian\nVERSION_ID=\"13\"\n".into();
    let mut centos = host();
    centos.os_release = centos.os_release.replace("ID=\"rocky\"", "ID=\"centos\"");
    for fake in [
        rocky9_arm, alma10_arm, ubuntu, ubuntu2604, rocky8, debian, centos,
    ] {
        let r = run(&m, Mode::Plan, fake);
        let d = docs(&r);
        assert_eq!(d.execution, Execution::Failed);
        assert!(
            d.reason.as_deref().unwrap().contains("os_unsupported: "),
            "{:?}",
            d.reason
        );
    }
}

/// A test-only Debian/Ubuntu profile (not shipped, not measured): the
/// package's layout as documented by Debian (`apache2`, `sites-enabled`
/// entries that are symbolic links into `sites-available`, `PidFile` from
/// the envvars wrapper).
const UBUNTU_PROFILE: &str = "format = 2\nkind = \"os_profiles\"\nid = \"apache\"\n\n[profile.el10]\nfamily = \"redhat\"\nos_id = [\"rocky\"]\nversion_major = [10, 10]\narch = [\"aarch64\"]\npaths = { conf_root = \"/etc/httpd\", main_conf = \"/etc/httpd/conf/httpd.conf\", confd = \"/etc/httpd/conf.d\", server_root = \"/etc/httpd\", pidfile = \"/run/httpd/httpd.pid\", error_log = \"/var/log/httpd/error_log\", web_root = \"/var/www\" }\nunits = { httpd = \"httpd.service\" }\npackages = { httpd = \"httpd\" }\n\n[profile.ubuntu2404]\nfamily = \"debian\"\nos_id = [\"ubuntu\"]\nversion_major = [24, 24]\narch = [\"aarch64\"]\npaths = { conf_root = \"/etc/apache2\", main_conf = \"/etc/apache2/apache2.conf\", confd = \"/etc/apache2/sites-enabled\", server_root = \"/etc/apache2\", pidfile = \"/run/apache2/apache2.pid\", error_log = \"/var/log/apache2/error.log\", web_root = \"/var/www\" }\nunits = { httpd = \"apache2.service\" }\npackages = { httpd = \"apache2\" }\n";

const DEBIAN_MAIN: &str = "DefaultRuntimeDir ${APACHE_RUN_DIR}\nPidFile ${APACHE_PID_FILE}\nTimeout 300\nUser ${APACHE_RUN_USER}\nIncludeOptional mods-enabled/*.load\nInclude ports.conf\nIncludeOptional conf-enabled/*.conf\nIncludeOptional sites-enabled/*.conf\n";

fn ubuntu_host() -> FakeTarget {
    let mut t = FakeTarget::ubuntu2404()
        .as_root()
        .with_fake_fs()
        .with_fs_dir("/etc/apache2")
        .with_fs_dir("/etc/apache2/sites-available")
        .with_fs_dir("/etc/apache2/sites-enabled")
        .with_fs_file("/etc/apache2/apache2.conf", DEBIAN_MAIN)
        .with_fs_dir("/var")
        .with_fs_dir("/var/www")
        .with_service("apache2.service", ("loaded", "active", "enabled"));
    t.arch = "aarch64".into();
    t
}

#[test]
fn the_os_split_is_data_and_the_debian_layout_fails_closed() {
    // The profile maps the package and unit per OS: on the test Ubuntu
    // profile apache.install expands to apache2 / apache2.service.
    let s = Setup::full(|b| b, UBUNTU_PROFILE.to_string(), true, true);
    let recipe = format!(
        "{}{}resources:\n  - id: web\n    type: apache.install\n    with: {{}}\n  - id: docs\n    type: apache.vhost\n    with: {}\n    notify: [reload-httpd]\n    depends_on: [web]\n",
        HEAD, HANDLER, DOCS
    );
    let m = s.model(&recipe).unwrap();
    let install = s
        .model(&format!(
            "{}resources:\n  - id: web\n    type: apache.install\n    with: {{}}\n",
            HEAD
        ))
        .unwrap();
    let r = run(&install, Mode::Plan, ubuntu_host());
    let asked = |r: &RunReport, name: &str| {
        r.commands.iter().any(|c| {
            c.args.iter().any(|a| {
                a == name
                    || a.starts_with(&format!("{}=", name))
                    || a.ends_with(&format!(" {}", name))
            })
        })
    };
    assert!(asked(&r, "apache2"), "{:?}", r.commands);
    assert!(!asked(&r, "httpd"), "{:?}", r.commands);
    let r = run(&install, Mode::Plan, host());
    assert!(asked(&r, "httpd"), "{:?}", r.commands);
    assert!(!asked(&r, "apache2"), "{:?}", r.commands);
    // The Debian main file takes its PidFile from the envvars wrapper
    // (`${APACHE_PID_FILE}`): the probe could not know the pidfile, so the
    // vhost is refused (path_refused), never guessed.
    let e = run_err(&m, Mode::Plan, ubuntu_host());
    assert!(e.message.contains("path_refused: "), "{}", e.message);
    assert!(e.message.contains("PidFile"), "{}", e.message);
    // Even with a literal PidFile, an enabled site is a symbolic link into
    // sites-available, which the staged-tree mirror refuses (fail closed):
    // apply publishes nothing.
    let lit = DEBIAN_MAIN.replace(
        "PidFile ${APACHE_PID_FILE}",
        "PidFile /run/apache2/apache2.pid",
    );
    let mut fake = ubuntu_host()
        .with_fs_file("/etc/apache2/apache2.conf", &lit)
        .with_fs_file(
            "/etc/apache2/sites-available/000-default.conf",
            "<VirtualHost *:80>\n</VirtualHost>\n",
        );
    fake.fs.as_mut().unwrap().put_symlink(
        "/etc/apache2/sites-enabled/000-default.conf",
        "../sites-available/000-default.conf",
        0,
        0,
    );
    let r = run(
        &m,
        Mode::Apply,
        fake.with_observations("httpd", vec![exited(0, "")]),
    );
    let d = docs(&r);
    assert_ne!(d.execution, Execution::Succeeded, "{:?}", d);
    assert!(r
        .fake_fs
        .as_ref()
        .unwrap()
        .file_bytes("/etc/apache2/sites-enabled/sinter-docs.conf")
        .is_none());
    assert_eq!(reloads(&r), 0);
}

// ---------------------------------------------------------------------------
// The main file: managed include, ServerRoot and PidFile (R-L1)
// ---------------------------------------------------------------------------

#[test]
fn the_main_file_must_keep_the_profiles_server_root_pidfile_and_include() {
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    for (main, want) in [
        (
            MAIN_CONF.replace("IncludeOptional conf.d/*.conf\n", ""),
            "no include of the managed directory",
        ),
        (
            MAIN_CONF.replace("ServerRoot \"/etc/httpd\"", "ServerRoot \"/srv/httpd\""),
            "the ServerRoot directive (line 1) is not /etc/httpd",
        ),
        (
            format!(
                "<IfDefine X>\nServerRoot \"/etc/httpd\"\n</IfDefine>\n{}",
                MAIN_CONF
            ),
            "a ServerRoot directive inside a container",
        ),
        (
            format!("{}PidFile run/httpd.pid\n", MAIN_CONF),
            "the PidFile directive",
        ),
        (
            MAIN_CONF.replace("IncludeOptional conf.d/*.conf", "IncludeOptional conf.d/"),
            "path_refused: ",
        ),
        (
            MAIN_CONF.replace(
                "IncludeOptional conf.d/*.conf",
                "IncludeOptional /etc/httpd",
            ),
            "path_refused: ",
        ),
    ] {
        let e = run_err(&m, Mode::Plan, host().with_fs_file(MAIN, &main));
        assert!(e.message.contains("path_refused: "), "{}", e.message);
        assert!(e.message.contains(want), "{}: {}", want, e.message);
    }
    // A literal PidFile equal to the profile's is accepted.
    let ok = format!("{}PidFile /run/httpd/httpd.pid\n", MAIN_CONF);
    let r = run(&m, Mode::Plan, host().with_fs_file(MAIN, &ok));
    assert_eq!(docs(&r).execution, Execution::Succeeded, "{:?}", docs(&r));
}

// ---------------------------------------------------------------------------
// Plan and audit: read only
// ---------------------------------------------------------------------------

#[test]
fn plan_shows_a_new_file_and_changes_nothing() {
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let r = run(&m, Mode::Plan, host());
    let d = docs(&r);
    assert_eq!(d.execution, Execution::Succeeded, "{:?}", d.reason);
    assert_eq!(d.change, Change::Changed);
    assert!(
        d.notes.iter().any(|n| n.contains("would_publish=new")),
        "{:?}",
        d.notes
    );
    assert!(
        d.notes.iter().any(|n| n.contains("plugin=apache@0.2.0")),
        "{:?}",
        d.notes
    );
    assert!(format!("{:?}", d.diff).contains("ServerName docs.example.org"));
    assert!(r.fake_fs.as_ref().unwrap().file_bytes(SITE).is_none());
    assert!(validations(&r).is_empty());
    assert_eq!(reloads(&r), 0);
    assert!(r.handlers_run.is_empty());
    let audit = audit_docs(&m, host());
    assert_eq!(audit.status, AuditResourceStatus::Drift, "{:?}", audit);
}

/// A host whose site file is desired and whose master 100 (`httpd`) has
/// children of age `child_age`; the target clock is 50 s after the file.
/// `pidfile_after`: the pidfile was (re)written after the file.
fn loaded_host(child_age: u64, pidfile_after: bool) -> FakeTarget {
    let mut fake = if pidfile_after {
        host()
            .with_fs_file(SITE, &rendered())
            .with_fs_file(PIDFILE, "100\n")
    } else {
        host()
            .with_fs_file(PIDFILE, "100\n")
            .with_fs_file(SITE, &rendered())
    };
    let mtime = fake_epoch(fake.fs.as_ref().unwrap().mtime_tick(SITE).unwrap());
    fake = fake
        .with_observations(
            "ps",
            vec![
                named(100, "httpd"),
                ps(&[(101, 100, child_age), (102, 100, child_age)]),
            ],
        )
        .with_observations("date", vec![exited(0, &format!("{}\n", mtime + 50))]);
    fake
}

#[test]
fn audit_and_plan_use_both_load_criteria() {
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    // Children younger than the file and the pidfile rewritten after it:
    // loaded, compliant, no change.
    let a = audit_docs(&m, loaded_host(40, true));
    assert_eq!(a.status, AuditResourceStatus::Compliant, "{:?}", a);
    let d = docs(&run(&m, Mode::Plan, loaded_host(40, true))).clone();
    assert_eq!(d.change, Change::None, "{:?}", d.reason);
    // Children older than the file: not loaded.
    let a = audit_docs(&m, loaded_host(60, true));
    assert_eq!(a.status, AuditResourceStatus::Drift, "{:?}", a);
    assert_eq!(a.details[0].dimension, "runtime");
    // Children younger, but the pidfile last written before the file (the
    // children were replaced without a restart): not loaded, never
    // compliant (Apache-specific second criterion).
    let a = audit_docs(&m, loaded_host(40, false));
    assert_eq!(a.status, AuditResourceStatus::Drift, "{:?}", a);
    let d = docs(&run(&m, Mode::Plan, loaded_host(40, false))).clone();
    assert_eq!(d.change, Change::Changed, "{:?}", d.reason);
    assert!(
        d.reason.as_deref().unwrap().starts_with("reload pending: "),
        "{:?}",
        d.reason
    );
}

#[test]
fn a_stale_pidfile_is_a_stopped_service_never_loaded_or_verified() {
    // WA-10 leaves the pidfile behind; its process id may be reused by an
    // unrelated process (here a shell): not the master.
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    for answer in [gone(), named(100, "bash")] {
        let fake = || {
            host()
                .with_fs_file(SITE, &rendered())
                .with_fs_file(PIDFILE, "100\n")
                .with_observations("ps", vec![answer.clone()])
        };
        let a = audit_docs(&m, fake());
        assert_eq!(a.status, AuditResourceStatus::Drift, "{:?}", a);
        assert!(
            a.details[0]
                .observed
                .contains("which is not a running process of the service"),
            "{:?}",
            a
        );
        // M-3: apply changes nothing and verifies nothing.
        let r = run(&m, Mode::Apply, fake());
        let d = docs(&r);
        assert_eq!(d.change, Change::None, "{:?}", d.reason);
        assert_eq!(d.verification, Verification::NotPerformed, "{:?}", d);
        assert_eq!(reloads(&r), 0);
    }
}

// ---------------------------------------------------------------------------
// Apply: pipeline, graceful restart, effect probe
// ---------------------------------------------------------------------------

/// Master 100 (`httpd`): before the handler children 101/102, after it a new
/// generation 201/202 (or, `reloaded = false`, the old children).
fn running(fake: FakeTarget, reloaded: bool) -> FakeTarget {
    let mut q = vec![named(100, "httpd"), ps(&[(101, 100, 500), (102, 100, 500)])];
    let polls = if reloaded { 3 } else { 132 };
    for i in 0..polls {
        q.push(named(100, "httpd"));
        q.push(if reloaded {
            ps(&[(201, 100, 0), (202, 100, 0)])
        } else {
            ps(&[(101, 100, 500 + i), (102, 100, 500 + i)])
        });
    }
    fake.with_fs_file(PIDFILE, "100\n")
        .with_observations("ps", q)
}

#[test]
fn apply_validates_the_staged_tree_publishes_reloads_and_confirms_the_effect() {
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let other = "<VirtualHost *:80>\n    ServerName other.example.org\n</VirtualHost>\n";
    let fake = running(host(), true)
        .with_fs_file("/etc/httpd/conf.d/other.conf", other)
        .with_observations("httpd", vec![exited(0, "")]);
    let r = run(&m, Mode::Apply, fake);
    let d = docs(&r);
    assert_eq!(
        d.execution,
        Execution::Succeeded,
        "{:?} {:?}",
        d.reason,
        d.notes
    );
    assert_eq!(d.change, Change::Changed);
    assert_eq!(d.verification, Verification::Verified);
    assert_eq!(d.reason, None, "an effective change has no revert mark");
    let fs = r.fake_fs.as_ref().unwrap();
    assert_eq!(fs.file_bytes(SITE).unwrap(), rendered().as_bytes());
    assert_eq!(
        fs.file_bytes("/etc/httpd/conf.d/other.conf").unwrap(),
        other.as_bytes(),
        "an unmanaged file is never changed"
    );
    // httpd -t -f <staged tree>/conf/httpd.conf: the staged main file, at the
    // same path below the root, never the live one.
    let v = validations(&r);
    assert_eq!(v.len(), 1, "{:?}", v);
    assert_eq!(v[0].args[0], "-t");
    assert_eq!(v[0].args[1], "-f");
    let staged = &v[0].args[2];
    assert!(staged.starts_with("/etc/httpd/"), "{}", staged);
    assert!(staged.ends_with("/conf/httpd.conf"), "{}", staged);
    assert_ne!(staged, MAIN);
    let h = &r.handlers_run[0];
    assert_eq!(h.state, HandlerOutcomeState::Succeeded, "{:?}", h);
    assert!(
        format!("{:?}", h).contains("probe=child_generation verdict=effective"),
        "{:?}",
        h
    );
    assert_eq!(reloads(&r), 1);
}

#[test]
fn a_validation_failure_publishes_nothing_and_reloads_nothing() {
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let fake = running(host(), true).with_observations("httpd", vec![exited(1, "")]);
    let r = run(&m, Mode::Apply, fake);
    let d = docs(&r);
    assert_eq!(d.execution, Execution::Failed, "{:?}", d.reason);
    assert!(
        d.reason.as_deref().unwrap().contains("validation_failed: "),
        "{:?}",
        d.reason
    );
    assert!(r.fake_fs.as_ref().unwrap().file_bytes(SITE).is_none());
    assert_eq!(reloads(&r), 0);
}

#[test]
fn a_second_apply_after_an_effective_reload_changes_nothing() {
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let r = run(
        &m,
        Mode::Apply,
        running(host(), true).with_observations("httpd", vec![exited(0, "")]),
    );
    assert_eq!(docs(&r).change, Change::Changed);
    let r2 = run(&m, Mode::Apply, loaded_host(28, true));
    let d = docs(&r2);
    assert_eq!(d.change, Change::None, "{:?}", d.reason);
    assert_eq!(d.verification, Verification::Verified);
    assert!(validations(&r2).is_empty());
    assert_eq!(reloads(&r2), 0);
}

// ---------------------------------------------------------------------------
// OD-P4 restore classes
// ---------------------------------------------------------------------------

#[test]
fn wa10_a_parent_that_exits_after_the_graceful_restart_needs_a_start() {
    // WA-10 (FakeTarget state reproduction of the real-httpd measurement):
    // systemctl reload exits 0, the parent exits (a new Listen could not be
    // bound) and leaves its pidfile behind. reload_failed; the new file is
    // removed again (previous state: absent); the service is not running,
    // so no second reload: restore_failed with restore_class=needs_start.
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let fake = host()
        .with_fs_file(PIDFILE, "100\n")
        .with_observations(
            "ps",
            vec![
                named(100, "httpd"),
                ps(&[(101, 100, 500), (102, 100, 500)]),
                gone(),
                gone(),
            ],
        )
        .with_observations("httpd", vec![exited(0, ""), exited(0, "")]);
    let r = run(&m, Mode::Apply, fake);
    let h = &r.handlers_run[0];
    assert_eq!(h.state, HandlerOutcomeState::Failed, "{:?}", h);
    let why = h.reason.as_deref().unwrap();
    assert!(
        why.starts_with("handler reload-httpd: reload_failed: "),
        "{}",
        why
    );
    assert!(why.contains("the service is not running"), "{}", why);
    assert!(why.contains("; restore_failed: "), "{}", why);
    assert!(why.contains("restore_class=needs_start"), "{}", why);
    assert!(why.contains("a reload cannot bring it back"), "{}", why);
    assert!(why.contains("the original failure stands"), "{}", why);
    assert!(why.contains(super::run::RESTORED_NOT_CONFIRMED), "{}", why);
    assert!(!why.contains("effective"), "{}", why);
    assert!(format!("{:?}", h).contains(" restore_class=needs_start"));
    assert_eq!(reloads(&r), 1, "no reload of a stopped service");
    assert!(r.fake_fs.as_ref().unwrap().file_bytes(SITE).is_none());
    let d = docs(&r);
    assert!(
        d.reason
            .as_deref()
            .unwrap()
            .starts_with("reverted on disk: "),
        "{:?}",
        d.reason
    );
    assert!(d
        .reason
        .as_deref()
        .unwrap()
        .contains("restore_class=needs_start"));
    assert_eq!(r.status, crate::engine::AggregateStatus::ApplyFailed);
}

#[test]
fn a_reused_process_id_after_the_reload_is_a_stopped_master() {
    // The pidfile still names 100, but 100 is now another program: the
    // master is gone (reload_failed), never a running master.
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let fake = host()
        .with_fs_file(PIDFILE, "100\n")
        .with_observations(
            "ps",
            vec![
                named(100, "httpd"),
                ps(&[(101, 100, 500)]),
                named(100, "python3"),
                named(100, "python3"),
            ],
        )
        .with_observations("httpd", vec![exited(0, ""), exited(0, "")]);
    let r = run(&m, Mode::Apply, fake);
    let why = r.handlers_run[0].reason.as_deref().unwrap().to_string();
    assert!(why.contains("reload_failed: "), "{}", why);
    assert!(why.contains("restore_class=needs_start"), "{}", why);
    assert_eq!(reloads(&r), 1);
}

#[test]
fn a_reload_not_effective_is_restored_by_a_second_reload() {
    // restore_class=reload: the old children keep serving, the file is
    // restored, the master is running, a second graceful restart is
    // confirmed by the probe; the handler and the run stay failed.
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let mut q = vec![named(100, "httpd"), ps(&[(101, 100, 500)])];
    for i in 0..131 {
        q.push(named(100, "httpd"));
        q.push(ps(&[(101, 100, 500 + i)]));
    }
    // running_master_named, then the second probe: before + 3 polls.
    q.extend([
        named(100, "httpd"),
        named(100, "httpd"),
        ps(&[(101, 100, 700)]),
    ]);
    for _ in 0..3 {
        q.push(named(100, "httpd"));
        q.push(ps(&[(401, 100, 0)]));
    }
    let fake = host()
        .with_fs_file(PIDFILE, "100\n")
        .with_observations("ps", q)
        .with_observations("httpd", vec![exited(0, ""), exited(0, "")]);
    let r = run(&m, Mode::Apply, fake);
    let h = &r.handlers_run[0];
    assert_eq!(h.state, HandlerOutcomeState::Failed, "{:?}", h);
    let why = h.reason.as_deref().unwrap();
    assert!(why.contains("reload_not_effective: "), "{}", why);
    assert!(why.contains("; restored: "), "{}", why);
    let txt = format!("{:?}", h);
    assert!(txt.contains("restore_reload_verdict=effective"), "{}", txt);
    assert!(txt.contains(" restore_class=reload"), "{}", txt);
    assert_eq!(reloads(&r), 2);
    let d = docs(&r);
    assert_eq!(d.change, Change::Changed, "the publication step happened");
    assert!(
        d.reason.as_deref().unwrap().starts_with("reverted: "),
        "{:?}",
        d.reason
    );
    assert_eq!(r.status, crate::engine::AggregateStatus::ApplyFailed);
}

#[test]
fn a_restore_the_previous_tree_refuses_is_impossible_and_says_so() {
    // restore_class=impossible: the previous configuration no longer
    // validates (second validator answer 1), nothing is restored, no second
    // reload; the published file stays and the row says "not reverted".
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let fake =
        running(host(), false).with_observations("httpd", vec![exited(0, ""), exited(1, "")]);
    let r = run(&m, Mode::Apply, fake);
    let why = r.handlers_run[0].reason.as_deref().unwrap().to_string();
    assert!(why.contains("restore_impossible: "), "{}", why);
    assert!(why.contains(super::run::NOT_RESTORED_MARK), "{}", why);
    assert!(format!("{:?}", r.handlers_run[0]).contains(" restore_class=impossible"));
    assert_eq!(reloads(&r), 1);
    assert_eq!(
        r.fake_fs.as_ref().unwrap().file_bytes(SITE).unwrap(),
        rendered().as_bytes()
    );
    assert!(docs(&r)
        .reason
        .as_deref()
        .unwrap()
        .starts_with("not reverted: "));
}

#[test]
fn a_refused_reload_is_reload_failed_never_success() {
    // systemctl refuses the reload (the unit is unknown): reload_failed,
    // the handler and the run are never a success, whatever the restore.
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let mut fake = host()
        .with_fs_file(PIDFILE, "100\n")
        .with_observations(
            "ps",
            vec![
                named(100, "httpd"),
                ps(&[(101, 100, 5)]),
                // The restore: the master is running, so the previous files
                // get a graceful restart too, which is refused again.
                named(100, "httpd"),
                named(100, "httpd"),
                ps(&[(101, 100, 6)]),
            ],
        )
        .with_observations("httpd", vec![exited(0, ""), exited(0, "")]);
    fake.services.remove("httpd.service");
    let r = run(&m, Mode::Apply, fake);
    let h = &r.handlers_run[0];
    assert_eq!(h.state, HandlerOutcomeState::Failed, "{:?}", h);
    let why = h.reason.as_deref().unwrap();
    assert!(
        why.contains("reload_failed: the reload was refused"),
        "{}",
        why
    );
    assert!(why.contains("the original failure stands"), "{}", why);
    assert!(why.contains("; restore_failed: "), "{}", why);
    assert!(format!("{:?}", h).contains(" restore_class=failed"));
    assert_eq!(r.status, crate::engine::AggregateStatus::ApplyFailed);
}

#[test]
fn r3_l2_a_file_with_validate_after_the_publication_blocks_a_restore_without_a_reload() {
    // RECHECK3-P3 R3-L2: a `file` resource with `validate` runs a program
    // after the publication, so it is not on the allow-list; a later
    // failure then restores nothing without a reload.
    let s = Setup::new();
    let m = s
        .model(&format!(
            "{}{}resources:\n  - id: docs\n    type: apache.vhost\n    with: {}\n    notify: [reload-httpd]\n  - id: page\n    type: file\n    with:\n      path: /var/www/docs/index.html\n      content: hello\n      validate:\n        program: /usr/bin/true\n        args: [\"{{ staged }}\"]\n        timeout_seconds: 10\n  - id: fails\n    type: command\n    with:\n      program: /usr/bin/false\n    depends_on: [page]\n",
            HEAD, HANDLER, DOCS
        ))
        .unwrap();
    let fake = running(host(), true)
        .with_fs_dir("/var/www/docs")
        .with_observations("httpd", vec![exited(0, ""), exited(0, "")]);
    let r = run(&m, Mode::Apply, fake);
    let page = r.resources.iter().find(|x| x.id == "page").unwrap();
    assert_ne!(page.execution, Execution::NotRun, "{:?}", page);
    let note = docs(&r)
        .notes
        .iter()
        .find(|n| n.starts_with("OD-P4: "))
        .unwrap_or_else(|| panic!("{:?}", docs(&r).notes))
        .clone();
    assert!(
        note.contains("resource page") && note.contains("nothing was restored"),
        "{}",
        note
    );
    assert_eq!(
        r.fake_fs.as_ref().unwrap().file_bytes(SITE).unwrap(),
        rendered().as_bytes()
    );
    assert!(docs(&r)
        .reason
        .as_deref()
        .unwrap()
        .starts_with("not reverted: "));
    assert_eq!(reloads(&r), 0);
    assert_eq!(r.status, crate::engine::AggregateStatus::ApplyFailed);
}

#[test]
fn a_later_failure_restores_without_a_reload_with_the_factual_wording() {
    // AUDIT-P3 M-2 for Apache, with the RECHECK3-P3 R3-L1 wording: Sinter
    // states what it did, not that nobody else reloaded.
    let s = Setup::new();
    let m = s
        .model(&format!(
            "{}{}resources:\n  - id: docs\n    type: apache.vhost\n    with: {}\n    notify: [reload-httpd]\n  - id: blog\n    type: apache.vhost\n    with: {{ name: blog, port: [80], server_name: [blog.example.org], document_root: /var/www/blog }}\n    notify: [reload-httpd]\n",
            HEAD, HANDLER, DOCS
        ))
        .unwrap();
    let fake = running(host(), true)
        .with_observations("httpd", vec![exited(0, ""), exited(1, ""), exited(0, "")]);
    let r = run(&m, Mode::Apply, fake);
    assert!(r.handlers_run.is_empty(), "{:?}", r.handlers_run);
    let note = docs(&r)
        .notes
        .iter()
        .find(|n| n.starts_with("OD-P4: "))
        .unwrap()
        .clone();
    assert!(note.contains("resources docs: restored: "), "{}", note);
    assert!(
        note.contains("Sinter did not reload or restart the service for these files in this run"),
        "{}",
        note
    );
    assert!(note.contains("outside what Sinter observes"), "{}", note);
    assert!(!note.contains("no reload is needed"), "{}", note);
    assert!(docs(&r)
        .reason
        .as_deref()
        .unwrap()
        .starts_with("reverted without a reload: "));
    assert_eq!(reloads(&r), 0);
    assert!(r.fake_fs.as_ref().unwrap().file_bytes(SITE).is_none());
}

#[test]
fn the_guide_recipe_loads_and_plans_on_the_supported_host() {
    let s = Setup::new();
    let recipe = "version: 1\nplugins:\n  - { id: apache, version: 0.2.0 }\nhandlers:\n  - { id: reload-httpd, type: plugin, plugin: apache, op: reload }\nresources:\n  - id: httpd\n    type: apache.install\n    with: {}\n  - id: docs\n    type: apache.vhost\n    with:\n      name: docs\n      port: [80]\n      server_name: [docs.example.org, www.docs.example.org]\n      document_root: /var/www/docs\n    notify: [reload-httpd]\n    depends_on: [httpd]\n";
    let m = s.model(recipe).unwrap();
    let ids: Vec<&str> = m.resources.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, ["httpd/package", "httpd/service", "docs"]);
    let r = run(&m, Mode::Plan, host().with_package("httpd"));
    for x in &r.resources {
        assert_eq!(x.execution, Execution::Succeeded, "{} {:?}", x.id, x.reason);
    }
    assert_eq!(docs(&r).change, Change::Changed);
    assert!(format!("{:?}", docs(&r).diff).contains("ServerAlias www.docs.example.org"));
}

// ---------------------------------------------------------------------------
// AUDIT-P4 remediation (M-1, L-1, L-2, L-3)
// ---------------------------------------------------------------------------

/// A recipe whose `docs` publication is followed by a `file` resource that
/// fails before the handler phase (missing parent directory).
fn docs_then_failing_file() -> String {
    format!(
        "{}{}resources:\n  - id: docs\n    type: apache.vhost\n    with: {}\n    notify: [reload-httpd]\n  - id: fails\n    type: file\n    depends_on: [docs]\n    with:\n      path: /var/lib/p4-missing-parent/x.txt\n      content: x\n",
        HEAD, HANDLER, DOCS
    )
}

#[test]
fn m1_a_restore_without_a_reload_that_is_refused_is_impossible_not_failed() {
    // AUDIT-P4 M-1: the handler never runs (a later resource failed), and
    // the restore without a reload is refused before any write because the
    // previous tree no longer validates (second validator answer 1). The
    // class is `impossible` (nothing was written), consistent with the code
    // and with the reload path; the old code said `restore_class=failed`.
    let s = Setup::new();
    let m = s.model(&docs_then_failing_file()).unwrap();
    let fake = running(host(), true).with_observations("httpd", vec![exited(0, ""), exited(1, "")]);
    let r = run(&m, Mode::Apply, fake);
    assert!(r.handlers_run.is_empty(), "{:?}", r.handlers_run);
    let why = docs(&r).reason.as_deref().unwrap().to_string();
    assert!(
        why.starts_with(
            "not reverted: the published file stays on disk (OD-P4 restore_impossible, restore_class=impossible); "
        ),
        "{}",
        why
    );
    assert!(!why.contains("restore_class=failed"), "{}", why);
    assert!(!why.contains("the restore failed"), "{}", why);
    let note = docs(&r)
        .notes
        .iter()
        .find(|n| n.starts_with("OD-P4: "))
        .unwrap()
        .clone();
    assert!(note.contains("restore_impossible"), "{}", note);
    assert_eq!(reloads(&r), 0);
    assert_eq!(
        validations(&r).len(),
        2,
        "publication + restore re-validation"
    );
    assert_eq!(
        r.fake_fs.as_ref().unwrap().file_bytes(SITE).unwrap(),
        rendered().as_bytes(),
        "nothing written: the published file stays"
    );
    assert_eq!(r.status, crate::engine::AggregateStatus::ApplyFailed);
}

#[test]
fn l1_an_impossible_restore_after_the_parent_exited_names_the_stopped_service() {
    // AUDIT-P4 L-1: WA-10 (the parent exits after the graceful restart), and
    // the restore is impossible (the previous tree no longer validates).
    // Nothing is written and nothing is reloaded, but the master is read so
    // the stopped service is visible in the handler result, its provenance
    // and the resource reason; a start needs the cause fixed first (L-2).
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let fake = host()
        .with_fs_file(PIDFILE, "100\n")
        .with_observations(
            "ps",
            vec![named(100, "httpd"), ps(&[(101, 100, 500)]), gone(), gone()],
        )
        .with_observations("httpd", vec![exited(0, ""), exited(1, "")]);
    let r = run(&m, Mode::Apply, fake);
    let h = &r.handlers_run[0];
    assert_eq!(h.state, HandlerOutcomeState::Failed, "{:?}", h);
    let why = h.reason.as_deref().unwrap();
    assert!(why.contains("reload_failed: "), "{}", why);
    assert!(why.contains("; restore_impossible: "), "{}", why);
    assert!(
        why.contains(
            "the service was not reloaded again because nothing was restored (it is not running and Sinter did not start it; "
        ),
        "{}",
        why
    );
    assert!(
        why.contains("fix the cause of the failure first"),
        "{}",
        why
    );
    let prov = h.provenance.as_deref().unwrap();
    assert!(
        prov.contains(" restore_class=impossible service_after_restore=stopped"),
        "{}",
        prov
    );
    assert_eq!(reloads(&r), 1, "no second reload");
    let d = docs(&r).reason.as_deref().unwrap().to_string();
    assert!(d.starts_with("not reverted: "), "{}", d);
    assert!(
        d.ends_with("; the service is not running (Sinter did not start it)"),
        "{}",
        d
    );
}

#[test]
fn l1_l2_needs_start_and_running_states_are_named_consistently() {
    // WA-10 with a complete restore: needs_start, stopped, and the start
    // advice says the cause must be fixed first (a start reads the whole
    // live configuration). A confirmed restore says running.
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let fake = host()
        .with_fs_file(PIDFILE, "100\n")
        .with_observations(
            "ps",
            vec![
                named(100, "httpd"),
                ps(&[(101, 100, 500), (102, 100, 500)]),
                gone(),
                gone(),
            ],
        )
        .with_observations("httpd", vec![exited(0, ""), exited(0, "")]);
    let r = run(&m, Mode::Apply, fake);
    let h = &r.handlers_run[0];
    let why = h.reason.as_deref().unwrap();
    assert!(why.contains("restore_class=needs_start"), "{}", why);
    assert!(
        why.contains("a start reads the whole live configuration, unmanaged files included"),
        "{}",
        why
    );
    assert!(why.contains("or the start fails the same way"), "{}", why);
    assert!(
        h.provenance
            .as_deref()
            .unwrap()
            .contains(" restore_class=needs_start service_after_restore=stopped"),
        "{:?}",
        h.provenance
    );
    assert!(docs(&r)
        .reason
        .as_deref()
        .unwrap()
        .ends_with("; the service is not running (Sinter did not start it)"));

    // A restore confirmed by a second graceful restart: running.
    let mut q = vec![named(100, "httpd"), ps(&[(101, 100, 500)])];
    for i in 0..131 {
        q.push(named(100, "httpd"));
        q.push(ps(&[(101, 100, 500 + i)]));
    }
    q.extend([
        named(100, "httpd"),
        named(100, "httpd"),
        ps(&[(101, 100, 700)]),
    ]);
    for _ in 0..3 {
        q.push(named(100, "httpd"));
        q.push(ps(&[(401, 100, 0)]));
    }
    let fake = host()
        .with_fs_file(PIDFILE, "100\n")
        .with_observations("ps", q)
        .with_observations("httpd", vec![exited(0, ""), exited(0, "")]);
    let r = run(&m, Mode::Apply, fake);
    let prov = r.handlers_run[0].provenance.as_deref().unwrap().to_string();
    assert!(
        prov.contains(" restore_class=reload service_after_restore=running"),
        "{}",
        prov
    );
    assert!(!docs(&r).reason.as_deref().unwrap().contains("not running"));
}

const NG_CATALOG: &str =
    include_str!("../../plugins/first-party/catalogs/nginx-0.1.0.catalog.toml");
const NG_PLUGIN: &str = include_str!("../../plugins/first-party/plugins/nginx-0.1.0.plugin.toml");
const NG_PROFILE: &str =
    include_str!("../../plugins/first-party/profiles/nginx-0.1.0.profile.toml");

/// A plugin root and test registry with both shipped web-server plugins.
fn mixed_ctx(tmp: &tempfile::TempDir) -> (PluginContext, PathBuf) {
    let boundary = tmp.path().to_path_buf();
    let root = boundary.join("plugins-root");
    for d in [&root, &root.join("catalogs"), &root.join("plugins")] {
        std::fs::create_dir(d).unwrap();
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    write_mode(
        &root.join("catalogs/apache-0.2.0.catalog.toml"),
        CATALOG,
        0o644,
    );
    write_mode(
        &root.join("plugins/apache-0.2.0.plugin.toml"),
        PLUGIN,
        0o644,
    );
    write_mode(
        &root.join("catalogs/nginx-0.1.0.catalog.toml"),
        NG_CATALOG,
        0o644,
    );
    write_mode(
        &root.join("plugins/nginx-0.1.0.plugin.toml"),
        NG_PLUGIN,
        0o644,
    );
    let t = format!(
        "format = 1\n\n[[catalog]]\nid = \"apache\"\nversion = \"0.2.0\"\nsha256 = \"{}\"\nattested_observe = []\nattested_validator = [\"check\", \"check_apache2\"]\nallowed_mutate = [\"reload\", \"reload_apache2\"]\n\n[[catalog]]\nid = \"nginx\"\nversion = \"0.1.0\"\nsha256 = \"{}\"\nattested_observe = []\nattested_validator = [\"check\"]\nallowed_mutate = [\"reload\"]\n\n[[plugin]]\nid = \"apache\"\nversion = \"0.2.0\"\nsha256 = \"{}\"\n\n[[plugin]]\nid = \"nginx\"\nversion = \"0.1.0\"\nsha256 = \"{}\"\n",
        sha256_hex(CATALOG.as_bytes()),
        sha256_hex(NG_CATALOG.as_bytes()),
        sha256_hex(PLUGIN.as_bytes()),
        sha256_hex(NG_PLUGIN.as_bytes())
    );
    write_mode(&root.join("trust.toml"), &t, 0o600);
    let ctx = PluginContext::TestV2 {
        root,
        boundary: boundary.clone(),
        registry: FIRST_PARTY_CATALOGS.to_vec(),
        v2: V2Registry {
            plugins: vec![
                (
                    "apache".into(),
                    "0.2.0".into(),
                    sha256_hex(PLUGIN.as_bytes()),
                ),
                (
                    "nginx".into(),
                    "0.1.0".into(),
                    sha256_hex(NG_PLUGIN.as_bytes()),
                ),
            ],
            data: vec![
                (
                    PROFILE_FILE.into(),
                    sha256_hex(PROFILE.as_bytes()),
                    PROFILE.as_bytes().to_vec(),
                ),
                (
                    "profiles/nginx-0.1.0.profile.toml".into(),
                    sha256_hex(NG_PROFILE.as_bytes()),
                    NG_PROFILE.as_bytes().to_vec(),
                ),
            ],
        },
    };
    (ctx, boundary)
}

fn mixed_host() -> FakeTarget {
    host()
        .with_fs_dir("/etc/nginx")
        .with_fs_dir("/etc/nginx/conf.d")
        .with_fs_file(
            "/etc/nginx/nginx.conf",
            "user nginx;\npid /run/nginx.pid;\nevents {}\nhttp {\n    include /etc/nginx/conf.d/*.conf;\n}\n",
        )
        .with_fs_dir("/usr/share")
        .with_fs_dir("/usr/share/nginx")
        .with_fs_dir("/usr/share/nginx/modules")
        .with_fs_dir("/var/log/nginx")
        .with_fs_file(
            "/var/log/nginx/error.log",
            "2026/10/02 00:00:00 [notice] 1#1: start\n",
        )
        .with_service("nginx.service", ("loaded", "active", "enabled"))
}

#[test]
fn l3_a_mixed_nginx_and_apache_run_keeps_the_no_reload_allow_list_per_plugin() {
    // AUDIT-P4 L-3 (RECHECK-P3 R-M1 / RECHECK2-P3 R2-M1 across plugins):
    // nginx.site, then apache.vhost, then a failing file; no handler runs.
    // The nginx publication is followed by a config resource of another
    // plugin, which is not on nginx's allow-list: its restore without a
    // reload is blocked (fail closed) and the file stays. The apache
    // publication is followed only by an allow-listed `file` step: it is
    // restored without a reload. No reload of either service.
    let tmp = tempfile::tempdir().unwrap();
    let (ctx, boundary) = mixed_ctx(&tmp);
    let recipe = format!(
        "version: 1\nplugins:\n  - {{ id: nginx, version: 0.1.0 }}\n  - {{ id: apache, version: 0.2.0 }}\nhandlers:\n  - {{ id: reload-nginx, type: plugin, plugin: nginx, op: reload }}\n  - {{ id: reload-httpd, type: plugin, plugin: apache, op: reload }}\nresources:\n  - id: ndocs\n    type: nginx.site\n    with: {{ name: docs, listen: [8081], root: /var/www/docs, index: [index.html] }}\n    notify: [reload-nginx]\n  - id: docs\n    type: apache.vhost\n    with: {}\n    notify: [reload-httpd]\n    depends_on: [ndocs]\n  - id: fails\n    type: file\n    depends_on: [docs]\n    with:\n      path: /var/lib/p4-missing-parent/x.txt\n      content: x\n",
        DOCS
    );
    let p = boundary.join("r.yml");
    std::fs::write(&p, recipe).unwrap();
    let m = load_model_with_plugins(&p, &ctx).unwrap();
    let fake = mixed_host()
        .with_observations("nginx", vec![exited(0, "")])
        .with_observations("httpd", vec![exited(0, ""), exited(0, "")]);
    let r = run(&m, Mode::Apply, fake);
    assert!(r.handlers_run.is_empty(), "{:?}", r.handlers_run);
    assert_eq!(reloads(&r), 0, "no reload at all");
    let fs = r.fake_fs.as_ref().unwrap();
    assert!(fs.file_bytes(SITE).is_none(), "apache publication restored");
    let d = docs(&r).reason.as_deref().unwrap().to_string();
    assert!(d.starts_with("reverted without a reload: "), "{}", d);
    assert!(d.contains("restore_class=no_reload"), "{}", d);
    assert!(
        fs.file_bytes("/etc/nginx/conf.d/sinter-docs.conf")
            .is_some(),
        "nginx publication kept (blocked)"
    );
    let n = r.resources.iter().find(|x| x.id == "ndocs").unwrap();
    let nr = n.reason.as_deref().unwrap();
    assert!(nr.starts_with("not reverted: "), "{}", nr);
    assert!(nr.contains("restore_class=no_reload_blocked"), "{}", nr);
    let note = n.notes.iter().find(|x| x.starts_with("OD-P4: ")).unwrap();
    assert!(
        note.contains("resource docs") && note.contains("nothing was restored"),
        "{}",
        note
    );
    assert_eq!(r.status, crate::engine::AggregateStatus::ApplyFailed);
}

// ---------------------------------------------------------------------------
// RECHECK-P4 remediation (N-1, RI-1)
// ---------------------------------------------------------------------------

#[test]
fn n1_a_parent_that_exits_on_the_second_reload_is_reported_stopped() {
    // RECHECK-P4 N-1: the first graceful restart is not effective, the
    // restore puts the file back, the master is running, and the second
    // graceful restart makes the parent exit. The state read before the
    // second reload no longer holds: the master is read again, and the
    // provenance, the handler text and the resource reason say stopped.
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let mut q = vec![named(100, "httpd"), ps(&[(101, 100, 500)])];
    for i in 0..131 {
        q.push(named(100, "httpd"));
        q.push(ps(&[(101, 100, 500 + i)]));
    }
    // running_master_named before the second reload, then its probe
    // (before), then the parent is gone (probe poll, re-read).
    q.extend([
        named(100, "httpd"),
        named(100, "httpd"),
        ps(&[(101, 100, 700)]),
    ]);
    q.extend([gone(), gone(), gone(), gone()]);
    let fake = host()
        .with_fs_file(PIDFILE, "100\n")
        .with_observations("ps", q)
        .with_observations("httpd", vec![exited(0, ""), exited(0, "")]);
    let r = run(&m, Mode::Apply, fake);
    let h = &r.handlers_run[0];
    assert_eq!(h.state, HandlerOutcomeState::Failed, "{:?}", h);
    let why = h.reason.as_deref().unwrap();
    assert!(
        why.contains("the service did not come back on the previous configuration"),
        "{}",
        why
    );
    assert!(
        why.contains("the service is not running after that reload and Sinter did not start it; "),
        "{}",
        why
    );
    assert!(
        why.contains("fix the cause of the failure first"),
        "{}",
        why
    );
    let prov = h.provenance.as_deref().unwrap();
    assert!(
        prov.contains("restore_reload_verdict=reload_failed restore_class=failed service_after_restore=stopped"),
        "{}",
        prov
    );
    assert!(!prov.contains("service_after_restore=running"), "{}", prov);
    let d = docs(&r).reason.as_deref().unwrap().to_string();
    assert!(d.starts_with("reverted on disk: "), "{}", d);
    assert!(
        d.ends_with("; the service is not running (Sinter did not start it)"),
        "{}",
        d
    );
    assert_eq!(reloads(&r), 2);
    assert_eq!(r.status, crate::engine::AggregateStatus::ApplyFailed);
}

#[test]
fn ri1_a_restore_without_a_reload_of_a_file_changed_by_someone_else_is_impossible() {
    // RECHECK-P4 RI-1 (AUDIT-P4 M-1, second variant): after the publication
    // another step changes the published file (here an allow-listed `file`
    // resource stands in for a third party), then a later resource fails
    // before the handler. The restore without a reload finds the file
    // changed since publication, writes nothing and is `impossible`.
    let s = Setup::new();
    let m = s
        .model(&format!(
            "{}{}resources:\n  - id: docs\n    type: apache.vhost\n    with: {}\n    notify: [reload-httpd]\n  - id: edit\n    type: file\n    depends_on: [docs]\n    with:\n      path: {}\n      content: \"# edited\\n\"\n      mode: \"0644\"\n  - id: fails\n    type: file\n    depends_on: [edit]\n    with:\n      path: /var/lib/p4-missing-parent/x.txt\n      content: x\n",
            HEAD, HANDLER, DOCS, SITE
        ))
        .unwrap();
    let fake = running(host(), true).with_observations("httpd", vec![exited(0, ""), exited(0, "")]);
    let r = run(&m, Mode::Apply, fake);
    assert!(r.handlers_run.is_empty(), "{:?}", r.handlers_run);
    let why = docs(&r).reason.as_deref().unwrap().to_string();
    assert!(
        why.starts_with(
            "not reverted: the published file stays on disk (OD-P4 restore_impossible, restore_class=impossible); "
        ),
        "{}",
        why
    );
    let note = docs(&r)
        .notes
        .iter()
        .find(|n| n.starts_with("OD-P4: "))
        .unwrap()
        .clone();
    assert!(
        note.contains("changed after Sinter published it"),
        "{}",
        note
    );
    assert_eq!(reloads(&r), 0);
    assert_eq!(
        r.fake_fs.as_ref().unwrap().file_bytes(SITE).unwrap(),
        b"# edited\n",
        "the other change is never overwritten"
    );
}

// ---------------------------------------------------------------------------
// v1.18.0 P4-R1 (OD-A1): the safe start after a restore.
// ---------------------------------------------------------------------------

impl Setup {
    /// The trust file with the start operations allowed as well.
    fn allow_start(&self) {
        let t = format!(
            "format = 1\n\n[[catalog]]\nid = \"apache\"\nversion = \"0.2.0\"\nsha256 = \"{}\"\nattested_observe = []\nattested_validator = [\"check\", \"check_apache2\"]\nallowed_mutate = [\"reload\", \"reload_apache2\", \"start\", \"start_apache2\"]\n\n[[plugin]]\nid = \"apache\"\nversion = \"0.2.0\"\nsha256 = \"{}\"\n",
            sha256_hex(CATALOG.as_bytes()),
            sha256_hex(self.plugin.as_bytes())
        );
        write_mode(&self.root.join("trust.toml"), &t, 0o600);
    }
}

/// The unit as the failed graceful restart leaves it (measured, WA-10):
/// failed, exit-code, same invocation, ExecMainPID the old master.
fn el_failed() -> Output {
    el_show("failed", "failed", 0, "inv-a", "exit-code", 100, 1, 1)
}

/// The unit started again: a new invocation, master 100 (the pidfile).
fn el_restarted() -> Output {
    el_show("active", "running", 100, "inv-b", "success", 100, 0, 0)
}

const EMERG: &str = "[Wed Oct 02 00:00:01.000000 2026] [core:emerg] [pid 100:tid 100] (98)Address already in use: AH00072: make_sock: could not bind to address [::]:81\n";

/// A WA-10 run (the graceful restart stops the service) on a host whose
/// unit answers `shows` in order and whose `ps` answers `ps_q`.
fn wa10(shows: Vec<Output>, ps_q: Vec<Output>, httpd: Vec<Output>) -> FakeTarget {
    let mut t = host()
        .with_fs_file(PIDFILE, "100\n")
        .with_observations("ps", ps_q)
        .with_observations("httpd", httpd)
        // The error log after the reload, then after a start (no new line).
        .with_observations_at("tail", ERROR_LOG, vec![exited(0, EMERG), exited(0, "")]);
    t.unit_shows.insert("httpd.service".into(), shows.into());
    t
}

fn wa10_ps() -> Vec<Output> {
    vec![
        named(100, "httpd"),
        ps(&[(101, 100, 500), (102, 100, 500)]),
        gone(),
        gone(),
    ]
}

fn cmds(r: &RunReport) -> Vec<String> {
    r.commands
        .iter()
        .map(|c| format!("{} {}", c.program, c.args.join(" ")))
        .collect()
}

fn starts(r: &RunReport) -> usize {
    r.commands
        .iter()
        .filter(|c| {
            c.program.ends_with("systemctl") && c.args.first().is_some_and(|a| a == "start")
        })
        .count()
}

/// The `ps` answers of a WA-10 run whose safe start goes as far as the
/// confirmation (restore check, condition 5, then the new master).
fn wa10_ps_started() -> Vec<Output> {
    [
        wa10_ps(),
        vec![
            gone(),
            gone(),
            named(100, "httpd"),
            named(100, "httpd"),
            ps(&[(201, 100, 0)]),
        ],
    ]
    .concat()
}

fn three_ok() -> Vec<Output> {
    vec![exited(0, ""), exited(0, ""), exited(0, "")]
}

#[test]
fn r1_od_a1_a_service_stopped_by_this_reload_is_started_once_and_the_apply_stays_failed() {
    let s = Setup::new();
    s.allow_start();
    let m = s.model(&site(DOCS)).unwrap();
    let fake = wa10(
        vec![
            el_running(),
            el_running(),
            el_failed(),
            el_failed(),
            el_restarted(),
        ],
        wa10_ps_started(),
        three_ok(),
    );
    let r = run(&m, Mode::Apply, fake);
    let h = &r.handlers_run[0];
    assert_eq!(h.state, HandlerOutcomeState::Failed, "{:?}", h);
    let why = h.reason.as_deref().unwrap();
    assert!(
        why.starts_with("handler reload-httpd: reload_failed: "),
        "{}",
        why
    );
    assert!(why.contains("(restore_class=started)"), "{}", why);
    assert!(
        why.contains(
            "Sinter started it once with start and confirmed it running on the restored files"
        ),
        "{}",
        why
    );
    assert!(why.ends_with("; the original failure stands"), "{}", why);
    // AUDIT-R0 LOW-1: the only file was created by this run and removed by
    // the restore, so no file time exists to compare the generation with:
    // the load is reported as `by_bracket` (absent before and after the
    // start, new invocation), never as a comparison that was not made.
    let prov = h.provenance.as_deref().unwrap();
    assert!(
        prov.contains(" safe_start=attempted safe_start_files=confirmed safe_start_service=confirmed safe_start_load=by_bracket safe_start=confirmed restore_class=started service_after_restore=running"),
        "{}",
        prov
    );
    assert!(!prov.contains("safe_start_load=confirmed"), "{}", prov);
    assert!(
        why.contains("the load: every restored file was removed, so there is no file time to compare; the new invocation started after their absence was verified and they were still absent after it)"),
        "{}",
        why
    );
    assert!(
        !why.contains("its configuration generation started after"),
        "{}",
        why
    );
    assert_eq!(starts(&r), 1, "exactly one start");
    assert_eq!(reloads(&r), 1, "no second reload");
    let d = docs(&r).reason.as_deref().unwrap();
    assert!(
        d.starts_with("reverted: the previous file was restored and the stopped service was started once and confirmed on it (OD-P4 restored, restore_class=started)"),
        "{}",
        d
    );
    // The live configuration was validated before the start.
    assert_eq!(validations(&r).len(), 3);
}

/// Runs a WA-10 apply that must end needs_start without any start; returns
/// the handler reason.
fn not_started(s: &Setup, fake: FakeTarget) -> String {
    let m = s.model(&site(DOCS)).unwrap();
    let r = run(&m, Mode::Apply, fake);
    let h = &r.handlers_run[0];
    assert_eq!(h.state, HandlerOutcomeState::Failed, "{:?}", h);
    assert_eq!(starts(&r), 0, "no start: {:?}", h.reason);
    let why = h.reason.as_deref().unwrap().to_string();
    assert!(why.contains("(restore_class=needs_start)"), "{}", why);
    assert!(
        h.provenance
            .as_deref()
            .unwrap()
            .contains(" restore_class=needs_start service_after_restore=stopped"),
        "{:?}",
        h.provenance
    );
    assert!(docs(&r)
        .reason
        .as_deref()
        .unwrap()
        .ends_with("; the service is not running (Sinter did not start it)"));
    why
}

#[test]
fn r1_od_a1_without_the_start_operation_allowed_the_service_stays_needs_start() {
    let s = Setup::new();
    let why = not_started(
        &s,
        wa10(
            vec![
                el_running(),
                el_running(),
                el_failed(),
                el_failed(),
                el_restarted(),
            ],
            wa10_ps_started(),
            three_ok(),
        ),
    );
    assert!(
        why.contains("the safe start was not attempted: the trust file does not allow operation start (allowed_mutate)"),
        "{}",
        why
    );
}

#[test]
fn r1_od_a1_each_unmet_condition_keeps_needs_start_and_names_it() {
    let reloading = el_show("reloading", "reload", 0, "inv-a", "success", 100, 0, 0);
    let stopped = el_show("inactive", "dead", 0, "inv-a", "success", 100, 0, 0);
    let other = el_show("active", "running", 300, "inv-c", "success", 300, 0, 0);
    let restarted_fail = show_with(
        "failed",
        "failed",
        0,
        "inv-a",
        "exit-code",
        100,
        1,
        1,
        &[("NRestarts", "1")],
    );
    let inactive = el_show("inactive", "dead", 0, "", "success", 0, 0, 0);
    /// (label, unit answers, validator answers, emerg line logged, reason)
    type Case<'a> = (&'a str, Vec<Output>, Option<Vec<Output>>, bool, &'a str);
    let cases: Vec<Case> = vec![
        // 1. Not running before the apply (an operator had stopped it).
        ("not running before", vec![inactive.clone(), el_running(), el_failed()], None, true,
         "httpd.service was not running before this apply (inactive/dead"),
        // 2a. Restarted by someone else between the view and the reload.
        ("changed before the reload", vec![el_running(), other.clone(), el_failed()], None, true,
         "httpd.service changed between the start of this apply and the reload (someone else restarted or stopped it)"),
        // 2b. Stopped by someone else (a clean stop, not the failure).
        ("stopped by someone else", vec![el_running(), el_running(), stopped], None, true,
         "is not in the state this reload's failure leaves (failed, exit-code, same invocation and main process); it may have been stopped or restarted by someone else (inactive/dead result=success"),
        // 2b. Restarted by systemd (Restart=) in between.
        ("restarted by systemd", vec![el_running(), el_running(), restarted_fail], None, true,
         "is not in the state this reload's failure leaves"),
        // 2b. Still in the transition after the bound.
        ("transition", vec![el_running(), el_running(), reloading], None, true,
         "httpd.service did not leave its transition within 120 s (reloading/reload"),
        // 3. No emerg/alert line after the reload.
        ("no emerg", vec![el_running(), el_running(), el_failed()], None, false,
         "the safe start was not attempted: no emerg or alert line after the reload in the error log"),
        // 4. The whole live configuration does not validate.
        ("live invalid", vec![el_running(), el_running(), el_failed()],
         Some(vec![exited(0, ""), exited(0, ""), exited(1, "")]), true,
         "the safe start was not attempted: "),
        // 5. Someone acted after the restore.
        ("changed after the restore", vec![el_running(), el_running(), el_failed(), other], None, true,
         "httpd.service changed after the restore (active/running"),
    ];
    for (label, shows, httpd, emerg, want) in cases {
        let s = Setup::new();
        s.allow_start();
        let mut fake = host()
            .with_fs_file(PIDFILE, "100\n")
            .with_observations("ps", wa10_ps_started())
            .with_observations("httpd", httpd.unwrap_or_else(three_ok));
        if emerg {
            fake = fake.with_observations_at("tail", ERROR_LOG, vec![exited(0, EMERG)]);
        }
        fake.unit_shows.insert("httpd.service".into(), shows.into());
        let why = not_started(&s, fake);
        assert!(why.contains(want), "{}: {}", label, why);
        if label == "live invalid" {
            assert!(
                why.contains("refused") || why.contains("exit 1"),
                "{}: {}",
                label,
                why
            );
        }
    }
}

#[test]
fn r1_od_a1_a_start_that_is_not_confirmed_is_never_retried() {
    let s = Setup::new();
    s.allow_start();
    let m = s.model(&site(DOCS)).unwrap();
    // The unit stays failed after the start: one start, then needs_start.
    let fake = wa10(
        vec![el_running(), el_running(), el_failed(), el_failed()],
        [wa10_ps(), vec![gone(), gone()]].concat(),
        three_ok(),
    );
    let r = run(&m, Mode::Apply, fake);
    let h = &r.handlers_run[0];
    assert_eq!(h.state, HandlerOutcomeState::Failed);
    assert_eq!(starts(&r), 1, "one start, no retry");
    let why = h.reason.as_deref().unwrap();
    assert!(
        why.contains("one start (start) was made, but the service was not confirmed within 30 s (failed/failed"),
        "{}",
        why
    );
    assert!(why.contains("; not retried"), "{}", why);
    assert!(why.contains("(restore_class=needs_start)"), "{}", why);
    assert!(h.provenance.as_deref().unwrap().contains(
        " safe_start=attempted safe_start_service=not_confirmed restore_class=needs_start"
    ));
    // P4-R1 real-host finding: the resource row must not say that Sinter
    // did not start the service after it attempted the one start.
    let d = docs(&r).reason.as_deref().unwrap();
    assert!(
        d.ends_with("; the service is not running (one start was attempted and did not succeed; not retried)"),
        "{}",
        d
    );
    assert!(!d.contains("Sinter did not start it"), "{}", d);
}

#[test]
fn r1_od_a1_a_start_whose_operation_fails_says_not_retried_once() {
    let s = Setup::new();
    s.allow_start();
    let m = s.model(&site(DOCS)).unwrap();
    // The start operation itself exits 1 (the real-host x2/Lima case).
    let mut fake = wa10(
        vec![el_running(), el_running(), el_failed(), el_failed()],
        [wa10_ps(), vec![gone(), gone()]].concat(),
        three_ok(),
    );
    fake.manager
        .verb_override
        .insert("start".into(), exited(1, ""));
    let r = run(&m, Mode::Apply, fake);
    let h = &r.handlers_run[0];
    assert_eq!(starts(&r), 1, "one start, no retry");
    let why = h.reason.as_deref().unwrap();
    assert!(
        why.contains("one start (start) was attempted and did not succeed"),
        "{}",
        why
    );
    assert_eq!(why.matches("(not retried)").count(), 1, "{}", why);
}

#[test]
fn r1_od_a1_plan_and_audit_never_start_or_read_more_than_the_unit() {
    let s = Setup::new();
    s.allow_start();
    let m = s.model(&site(DOCS)).unwrap();
    let fake = wa10(vec![el_running()], vec![named(100, "httpd")], vec![]);
    let r = run(&m, Mode::Plan, fake);
    assert_eq!(starts(&r), 0);
    assert_eq!(reloads(&r), 0);
    assert!(validations(&r).is_empty());
    assert!(
        r.commands.iter().all(|c| !c.program.ends_with("systemctl")
            || c.args
                .first()
                .is_some_and(|a| a == "show" || a == "is-active" || a == "is-enabled")),
        "{:#?}",
        cmds(&r)
    );
}

// ---------------------------------------------------------------------------
// v1.18.0 P4-R1 (OD-A4): what decides the configuration the service reads.
// ---------------------------------------------------------------------------

/// A plan on `fake`: Ok(report) with the docs resource succeeded, or the
/// refusal (a refusal of the view stops the run before any change).
fn plan_outcome(s: &Setup, with: &str, fake: FakeTarget) -> std::result::Result<RunReport, String> {
    let m = s.model(&site(with)).unwrap();
    match Engine::new(m, opts(Mode::Plan, fake)).unwrap().run() {
        Ok(r) => {
            let d = docs(&r);
            if d.execution == Execution::Succeeded {
                Ok(r)
            } else {
                Err(d.reason.clone().unwrap_or_default())
            }
        }
        Err(e) => Err(e.message),
    }
}

fn planned(s: &Setup, with: &str, fake: FakeTarget) -> RunReport {
    match plan_outcome(s, with, fake) {
        Ok(r) => r,
        Err(e) => panic!("expected a plan, got: {}", e),
    }
}

fn refused(s: &Setup, with: &str, fake: FakeTarget) -> String {
    match plan_outcome(s, with, fake) {
        Ok(r) => panic!("expected a refusal: {:?}", docs(&r).reason),
        Err(e) => e,
    }
}

fn host_with_show(show: Output) -> FakeTarget {
    let mut t = host().with_fs_file(PIDFILE, "100\n");
    t.unit_shows
        .insert("httpd.service".into(), vec![show].into());
    t
}

#[test]
fn r1_od_a4_el_runtime_overrides_are_refused_before_anything_is_published() {
    let s = Setup::new();
    // The measured package state passes (running, pidfile = MainPID).
    planned(&s, DOCS, host_with_show(el_running()));
    let over = |k: &'static str, v: &'static str| {
        show_with(
            "active",
            "running",
            100,
            "inv-a",
            "success",
            100,
            0,
            0,
            &[(k, v)],
        )
    };
    let cases: Vec<(&str, Output, &str)> = vec![
        ("drop-in", over("DropInPaths", "/etc/systemd/system/httpd.service.d/override.conf"),
         "httpd.service has systemd drop-ins (/etc/systemd/system/httpd.service.d/override.conf)"),
        ("ExecStart -f", over("ExecStart", "{ path=/usr/sbin/httpd ; argv[]=/usr/sbin/httpd $OPTIONS -f /srv/other.conf -DFOREGROUND ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"),
         "ExecStart of httpd.service is not what the OS profile expects"),
        ("ExecReload -d", over("ExecReload", "{ path=/usr/sbin/httpd ; argv[]=/usr/sbin/httpd -d /srv $OPTIONS -k graceful ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"),
         "ExecReload of httpd.service is not what the OS profile expects"),
        ("Environment", over("Environment", "LANG=C OPTIONS=-DFOO"),
         "Environment of httpd.service is not what the OS profile expects"),
        ("EnvironmentFile", over("EnvironmentFiles", "/etc/sysconfig/httpd (ignore_errors=yes)"),
         "EnvironmentFiles of httpd.service is not what the OS profile expects"),
        ("unit file", over("FragmentPath", "/etc/systemd/system/httpd.service"),
         "the unit file (FragmentPath) of httpd.service"),
        ("pidfile", el_show("active", "running", 300, "inv-a", "success", 300, 0, 0),
         "httpd.service is running but /run/httpd/httpd.pid does not name its main process"),
    ];
    for (label, show, want) in cases {
        let why = refused(&s, DOCS, host_with_show(show));
        assert!(
            why.starts_with("docs: path_refused: "),
            "{}: {}",
            label,
            why
        );
        assert!(why.contains(want), "{}: {}", label, why);
    }
    // /etc/sysconfig/httpd: absent (measured) or without OPTIONS passes;
    // OPTIONS or a line Sinter cannot read statically refuses.
    let with_sysconfig =
        |body: &str| host_with_show(el_running()).with_fs_file("/etc/sysconfig/httpd", body);
    planned(&s, DOCS, with_sysconfig("# defaults\nOPTIONS=\nLANG=C\n"));
    for (body, want) in [
        (
            "OPTIONS=-DFOO\n",
            "/etc/sysconfig/httpd sets OPTIONS (line 1)",
        ),
        ("OPTIONS=\"-f /srv/x.conf\"\n", "sets OPTIONS"),
        (
            "X=$(touch /tmp/x)\n",
            "line 1 is not a plain NAME=VALUE assignment",
        ),
        (". /etc/other\n", "is not a plain NAME=VALUE assignment"),
    ] {
        let why = refused(&s, DOCS, with_sysconfig(body));
        assert!(why.contains(want), "{:?}: {}", body, why);
    }
}

// ---------------------------------------------------------------------------
// v1.18.0 P4-R1 (OD-A3): redirect, proxy, listen and enabled through the
// pipeline; the Listen precheck (WA-10).
// ---------------------------------------------------------------------------

const SS_80: &str = "LISTEN 0      511          0.0.0.0:80        0.0.0.0:*\nLISTEN 0      511             [::]:80           [::]:*\n";

#[test]
fn r1_listen_needs_a_free_port_the_selinux_policy_allows() {
    let s = Setup::new();
    let with = |port: u32| {
        format!(
            "{{ name: docs, port: [{}], server_name: [docs.example.org], document_root: /var/www/docs, listen: true }}",
            port
        )
    };
    // 8443 is in http_port_t and free: planned (ss was asked, read-only).
    let fake = host_with_show(el_running()).with_observations("ss", vec![exited(0, SS_80)]);
    let r = planned(&s, &with(8443), fake);
    assert!(r
        .commands
        .iter()
        .any(|c| c.program == "/usr/sbin/ss" && c.args == ["-H", "-l", "-t", "-n"]));
    // 8081 is not in http_port_t: refused without asking ss.
    let why = refused(&s, &with(8081), host_with_show(el_running()));
    assert!(why.contains("Listen 8081: the port is not one the SELinux policy lets httpd bind by default (http_port_t: 80, 81, 443, 488, 8008, 8009, 8443, 9000)"), "{}", why);
    assert!(why.contains("Sinter does not change SELinux"), "{}", why);
    // 80 is busy (the package's own Listen 80): refused before publication.
    let fake = host_with_show(el_running()).with_observations("ss", vec![exited(0, SS_80)]);
    let why = refused(&s, &with(80), fake);
    assert!(
        why.contains("Listen 80: the port is already listened on"),
        "{}",
        why
    );
    // ss that does not answer completely: observe_failed, never guessed.
    let fake = host_with_show(el_running()).with_observations("ss", vec![exited(1, "")]);
    let why = refused(&s, &with(8443), fake);
    assert!(why.starts_with("docs: observe_failed: "), "{}", why);
    // Apply with a busy port publishes nothing and reloads nothing.
    let m = s.model(&site(&with(80))).unwrap();
    let r = run(
        &m,
        Mode::Apply,
        host_with_show(el_running()).with_observations("ss", vec![exited(0, SS_80)]),
    );
    // The view refuses before the validator, the publication or a reload.
    let d = docs(&r);
    assert_eq!(d.execution, Execution::Failed);
    assert!(d
        .reason
        .as_deref()
        .unwrap()
        .contains("Listen 80: the port is already listened on"));
    assert!(r.fake_fs.as_ref().unwrap().file_bytes(SITE).is_none());
    assert_eq!(reloads(&r), 0);
    assert!(validations(&r).is_empty());
    // P4-R1 real-host finding: audit compares state only. A port that is
    // busy (or not in http_port_t) is drift, never an audit error, and
    // audit does not even ask ss.
    for port in [80, 8081] {
        let m = s.model(&site(&with(port))).unwrap();
        let a = audit_docs(
            &m,
            host_with_show(el_running()).with_observations("ss", vec![exited(0, SS_80)]),
        );
        assert_eq!(a.status, AuditResourceStatus::Drift, "{:?}", a);
    }
}

#[test]
fn r1_redirect_proxy_and_enabled_false_go_through_validation_and_the_reload() {
    let s = Setup::new();
    let with = "{ name: docs, port: [80], server_name: [docs.example.org], document_root: /var/www/docs, redirect: [{ path: /old, to: \"https://docs.example.org/new\" }], proxy: [{ path: /api/, backend: \"http://127.0.0.1:8008/\" }] }";
    let m = s.model(&site(with)).unwrap();
    let mut q = vec![named(100, "httpd"), ps(&[(101, 100, 500)])];
    for _ in 0..3 {
        q.push(named(100, "httpd"));
        q.push(ps(&[(401, 100, 0)]));
    }
    let fake = host_with_show(el_running())
        .with_observations("ps", q)
        .with_observations("httpd", vec![exited(0, "")]);
    let r = run(&m, Mode::Apply, fake);
    assert_eq!(
        docs(&r).execution,
        Execution::Succeeded,
        "{:?}",
        docs(&r).reason
    );
    let body = String::from_utf8(
        r.fake_fs
            .as_ref()
            .unwrap()
            .file_bytes(SITE)
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("    Redirect 301 /old https://docs.example.org/new\n    ProxyPass /api/ http://127.0.0.1:8008/\n    ProxyPassReverse /api/ http://127.0.0.1:8008/\n"), "{}", body);
    assert_eq!(validations(&r).len(), 1);
    assert_eq!(reloads(&r), 1);
    // enabled: false renders the note only, validated and reloaded like any
    // change (EL loads proxy by default; no module check on EL).
    let off = "{ name: docs, port: [80], server_name: [docs.example.org], document_root: /var/www/docs, enabled: false }";
    let r = planned(&s, off, host_with_show(el_running()));
    assert_eq!(docs(&r).change, Change::Changed);
    // Arbitrary directives have no field: an unknown key is refused at load.
    let raw = "{ name: docs, port: [80], server_name: [docs.example.org], document_root: /var/www/docs, directives: [\"LoadModule x y\"] }";
    assert!(s.model(&site(raw)).is_err());
}

// ---------------------------------------------------------------------------
// v1.18.0 P4-R1 (OD-A2): the shipped Ubuntu profiles (measured layout).
// ---------------------------------------------------------------------------

const UB_MAIN: &str = "DefaultRuntimeDir ${APACHE_RUN_DIR}\nPidFile ${APACHE_PID_FILE}\nTimeout 300\nUser ${APACHE_RUN_USER}\nGroup ${APACHE_RUN_GROUP}\nErrorLog ${APACHE_LOG_DIR}/error.log\nIncludeOptional mods-enabled/*.load\nIncludeOptional mods-enabled/*.conf\nInclude ports.conf\nIncludeOptional conf-enabled/*.conf\nIncludeOptional sites-enabled/*.conf\n";

/// The envvars file of the Ubuntu 24.04 package (the measured values; the
/// comment lines shortened).
const UB_ENVVARS_2404: &str = "# envvars - default environment variables for apache2ctl\n\n# this won't be correct after changing uid\nunset HOME\n\n# for supporting multiple apache2 instances\nif [ \"${APACHE_CONFDIR##/etc/apache2-}\" != \"${APACHE_CONFDIR}\" ] ; then\n\tSUFFIX=\"-${APACHE_CONFDIR##/etc/apache2-}\"\nelse\n\tSUFFIX=\nfi\n\n# Since there is no sane way to get the parsed apache2 config in scripts, some\n# settings are defined via environment variables and then used in apache2ctl,\n# /etc/init.d/apache2, /etc/logrotate.d/apache2, etc.\nexport APACHE_RUN_USER=www-data\nexport APACHE_RUN_GROUP=www-data\n# temporary state file location. This might be changed to /run in Wheezy+1\nexport APACHE_PID_FILE=/var/run/apache2$SUFFIX/apache2.pid\nexport APACHE_RUN_DIR=/var/run/apache2$SUFFIX\nexport APACHE_LOCK_DIR=/var/lock/apache2$SUFFIX\n# Only /var/log/apache2 is handled by /etc/logrotate.d/apache2.\nexport APACHE_LOG_DIR=/var/log/apache2$SUFFIX\n\n## The locale used by some modules like mod_dav\nexport LANG=C\n## Uncomment the following line to use the system default locale instead:\n#. /etc/default/locale\n\nexport LANG\n\n## The command to get the status for 'apache2ctl status'.\n#export APACHE_LYNX='www-browser -dump'\n\n## If you would like to pass arguments to the web server, add them below\n## to the APACHE_ARGUMENTS environment.\n#export APACHE_ARGUMENTS=''\n";

const UB_SITE: &str = "/etc/apache2/sites-enabled/sinter-docs.conf";

/// The Ubuntu unit's own properties (measured).
const UB_UNIT: &[(&str, &str)] = &[
    ("FragmentPath", "/usr/lib/systemd/system/apache2.service"),
    ("ExecStart", "{ path=/usr/sbin/apachectl ; argv[]=/usr/sbin/apachectl start ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"),
    ("ExecReload", "{ path=/usr/sbin/apachectl ; argv[]=/usr/sbin/apachectl graceful ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"),
    ("Environment", "APACHE_STARTED_BY_SYSTEMD=true"),
];

fn ub_show(active: &str, sub: &str, main: u32, over: &[(&str, &str)]) -> Output {
    let mut o: Vec<(&str, &str)> = UB_UNIT.to_vec();
    o.extend_from_slice(over);
    show_with(active, sub, main, "inv-u", "success", main, 0, 0, &o)
}

/// Ubuntu 24.04 x86_64 with the apache2 package's layout as measured: the
/// default site enabled through a link, apachectl a link to apache2ctl,
/// /var/run a link to /run, the unit running with master 100.
fn ub_host() -> FakeTarget {
    let mut t = FakeTarget::ubuntu2404()
        .as_root()
        .with_fake_fs()
        .with_fs_dir("/usr/sbin")
        .with_fs_dir("/etc/apache2")
        .with_fs_dir("/etc/apache2/sites-available")
        .with_fs_dir("/etc/apache2/sites-enabled")
        .with_fs_dir("/etc/apache2/mods-available")
        .with_fs_dir("/etc/apache2/mods-enabled")
        .with_fs_dir("/etc/apache2/conf-enabled")
        .with_fs_file("/etc/apache2/apache2.conf", UB_MAIN)
        .with_fs_file("/etc/apache2/ports.conf", "Listen 80\n")
        .with_fs_file("/etc/apache2/envvars", UB_ENVVARS_2404)
        .with_fs_file(
            "/etc/apache2/sites-available/000-default.conf",
            "<VirtualHost *:80>\n\tDocumentRoot /var/www/html\n</VirtualHost>\n",
        )
        .with_fs_file("/etc/apache2/mods-available/proxy.load", "LoadModule proxy_module /usr/lib/apache2/modules/mod_proxy.so\n")
        .with_fs_file("/etc/apache2/mods-available/proxy_http.load", "LoadModule proxy_http_module /usr/lib/apache2/modules/mod_proxy_http.so\n")
        .with_fs_dir("/var")
        .with_fs_dir("/var/www")
        .with_fs_dir("/var/log")
        .with_fs_dir("/var/log/apache2")
        .with_fs_file("/var/log/apache2/error.log", "[Wed Oct 02 00:00:00.000000 2026] [mpm_event:notice] [pid 100:tid 100] AH00489: Apache/2.4.58 (Ubuntu) configured -- resuming normal operations\n")
        .with_fs_dir("/run")
        .with_fs_dir("/run/apache2")
        .with_fs_file("/run/apache2/apache2.pid", "100\n")
        .with_service("apache2.service", ("loaded", "active", "enabled"));
    let fs = t.fs.as_mut().unwrap();
    fs.put_symlink(
        "/etc/apache2/sites-enabled/000-default.conf",
        "../sites-available/000-default.conf",
        0,
        0,
    );
    fs.put_symlink("/usr/sbin/apachectl", "apache2ctl", 0, 0);
    fs.put_symlink("/var/run", "/run", 0, 0);
    t.unit_shows.insert(
        "apache2.service".into(),
        vec![ub_show("active", "running", 100, &[])].into(),
    );
    t
}

fn ub_validations(r: &RunReport) -> Vec<&crate::executor::CommandRecord> {
    r.commands
        .iter()
        .filter(|c| c.program == "/usr/sbin/apache2")
        .collect()
}

#[test]
fn r1_od_a2_ubuntu_publishes_a_regular_file_validates_with_the_envvars_defines_and_reloads_apache2()
{
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    // Plan: no validator, no reload, the runtime checks read only.
    let r = planned(&s, DOCS, ub_host());
    assert_eq!(docs(&r).change, Change::Changed);
    assert!(ub_validations(&r).is_empty());
    assert_eq!(reloads(&r), 0);
    // Apply.
    let mut q = vec![named(100, "apache2"), ps(&[(101, 100, 500)])];
    for _ in 0..3 {
        q.push(named(100, "apache2"));
        q.push(ps(&[(401, 100, 0)]));
    }
    let fake = ub_host()
        .with_observations("ps", q)
        .with_observations("apache2", vec![exited(0, "")]);
    let r = run(&m, Mode::Apply, fake);
    assert_eq!(
        docs(&r).execution,
        Execution::Succeeded,
        "{:?}",
        docs(&r).reason
    );
    let h = &r.handlers_run[0];
    assert_eq!(h.state, HandlerOutcomeState::Succeeded, "{:?}", h.reason);
    assert!(
        h.provenance
            .as_deref()
            .unwrap()
            .contains("effective_op=reload_apache2 "),
        "{:?}",
        h.provenance
    );
    // The variant of the OS: apache2 -t on the staged tree, systemctl
    // reload of apache2.service; never httpd.
    let v = ub_validations(&r);
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].args[0], "-t");
    assert!(
        v[0].args[2].starts_with("/etc/apache2/.sinter-vtree."),
        "{:?}",
        v[0].args
    );
    assert!(validations(&r).is_empty());
    assert!(
        r.commands
            .iter()
            .any(|c| c.program.ends_with("systemctl")
                && c.args == ["reload", "--", "apache2.service"])
    );
    let fs = r.fake_fs.as_ref().unwrap();
    // A regular file in sites-enabled; the package's link stays a link.
    assert_eq!(fs.file_bytes(UB_SITE).unwrap(), rendered().as_bytes());
    // The staged tree: the main file with the profile's defines first (the
    // envvars values, never sourced), the enabled default site mirrored as
    // the regular bytes of its link target, and the candidate.
    let puts = &fs.vtree_puts;
    let rels: Vec<&str> = puts.iter().map(|(r, _)| r.as_str()).collect();
    assert!(
        rels.contains(&"sites-enabled/000-default.conf"),
        "{:?}",
        rels
    );
    assert!(
        rels.contains(&"sites-enabled/sinter-docs.conf"),
        "{:?}",
        rels
    );
    // Relative includes outside the managed glob are read in place
    // (ServerRoot is kept): only the managed directory is mirrored.
    assert_eq!(rels.len(), 3, "{:?}", rels);
    let main = puts
        .iter()
        .find(|(r, _)| r == "apache2.conf")
        .map(|(_, b)| String::from_utf8(b.clone()).unwrap())
        .unwrap();
    assert!(
        main.starts_with("Define APACHE_LOCK_DIR /var/lock/apache2\nDefine APACHE_LOG_DIR /var/log/apache2\nDefine APACHE_PID_FILE /var/run/apache2/apache2.pid\nDefine APACHE_RUN_DIR /var/run/apache2\nDefine APACHE_RUN_GROUP www-data\nDefine APACHE_RUN_USER www-data\n"),
        "{}",
        main
    );
    let mirrored = puts
        .iter()
        .find(|(r, _)| r == "sites-enabled/000-default.conf")
        .unwrap();
    assert_eq!(
        mirrored.1,
        b"<VirtualHost *:80>\n\tDocumentRoot /var/www/html\n</VirtualHost>\n"
    );
}

#[test]
fn r1_od_a4_ubuntu_wrapper_envvars_and_alias_are_checked_statically() {
    let s = Setup::new();
    planned(&s, DOCS, ub_host());
    // envvars: APACHE_ARGUMENTS, sourcing, other values than the profile's.
    for (add, want) in [
        (
            "export APACHE_ARGUMENTS='-f /srv/x.conf'\n",
            "/etc/apache2/envvars line",
        ),
        (". /etc/default/locale\n", "/etc/apache2/envvars line"),
        (
            "export APACHE_RUN_DIR=$(mktemp -d)\n",
            "/etc/apache2/envvars line",
        ),
    ] {
        let fake = ub_host().with_fs_file(
            "/etc/apache2/envvars",
            &format!("{}{}", UB_ENVVARS_2404, add),
        );
        let why = refused(&s, DOCS, fake);
        assert!(why.contains(want), "{:?}: {}", add, why);
        assert!(why.contains("OD-A4"), "{:?}: {}", add, why);
    }
    let fake = ub_host().with_fs_file(
        "/etc/apache2/envvars",
        &UB_ENVVARS_2404.replace(
            "export APACHE_RUN_USER=www-data",
            "export APACHE_RUN_USER=root",
        ),
    );
    assert!(refused(&s, DOCS, fake)
        .contains("the APACHE_* variables of /etc/apache2/envvars are not the OS profile's"));
    // The unit: ExecStart through another program, an override environment.
    let fake = {
        let mut t = ub_host();
        t.unit_shows.insert(
            "apache2.service".into(),
            vec![ub_show(
                "active",
                "running",
                100,
                &[(
                    "Environment",
                    "APACHE_STARTED_BY_SYSTEMD=true APACHE_CONFDIR=/srv/apache2",
                )],
            )]
            .into(),
        );
        t
    };
    assert!(refused(&s, DOCS, fake)
        .contains("Environment of apache2.service is not what the OS profile expects"));
    // apachectl is not the package's link (a replaced wrapper could read
    // another configuration).
    let mut fake = ub_host();
    fake.fs
        .as_mut()
        .unwrap()
        .nodes
        .remove("/usr/sbin/apachectl");
    let fake = fake.with_fs_file(
        "/usr/sbin/apachectl",
        "#!/bin/sh\nexec /usr/sbin/apache2 -f /srv/x.conf \"$@\"\n",
    );
    assert!(refused(&s, DOCS, fake)
        .contains("/usr/sbin/apachectl is not the package's link to apache2ctl"));
    // /var/run is not a link to /run: the pidfile alias does not hold.
    let mut fake = ub_host();
    fake.fs.as_mut().unwrap().nodes.remove("/var/run");
    let fake = fake.with_fs_dir("/var/run");
    assert!(refused(&s, DOCS, fake).contains("/var/run is not a link to /run"));
    // The pidfile does not name MainPID.
    let fake = ub_host().with_fs_file("/run/apache2/apache2.pid", "777\n");
    assert!(refused(&s, DOCS, fake).contains(
        "apache2.service is running but /run/apache2/apache2.pid does not name its main process"
    ));
}

#[test]
fn r1_od_a3_ubuntu_proxy_needs_the_modules_enabled_by_the_package_links() {
    let s = Setup::new();
    let with = "{ name: docs, port: [80], server_name: [docs.example.org], document_root: /var/www/docs, proxy: [{ path: /api/, backend: \"http://127.0.0.1:8008/\" }] }";
    let why = refused(&s, with, ub_host());
    assert!(why.contains("field proxy needs mod_proxy and mod_proxy_http enabled (/etc/apache2/mods-enabled/proxy.load is not the package's link)"), "{}", why);
    assert!(why.contains("Sinter does not run it"), "{}", why);
    let mut fake = ub_host();
    fake.fs.as_mut().unwrap().put_symlink(
        "/etc/apache2/mods-enabled/proxy.load",
        "../mods-available/proxy.load",
        0,
        0,
    );
    let why = refused(&s, with, fake);
    assert!(
        why.contains("mods-enabled/proxy_http.load is not the package's link"),
        "{}",
        why
    );
    let mut fake = ub_host();
    for m in ["proxy.load", "proxy_http.load"] {
        fake.fs.as_mut().unwrap().put_symlink(
            &format!("/etc/apache2/mods-enabled/{}", m),
            &format!("../mods-available/{}", m),
            0,
            0,
        );
    }
    planned(&s, with, fake);
    // A regular file in place of the link is not the package's state.
    let fake = ub_host()
        .with_fs_file(
            "/etc/apache2/mods-enabled/proxy.load",
            "LoadModule proxy_module x\n",
        )
        .with_fs_file(
            "/etc/apache2/mods-enabled/proxy_http.load",
            "LoadModule proxy_http_module x\n",
        );
    assert!(refused(&s, with, fake).contains("is not the package's link"));
    // Listen on Ubuntu: no SELinux list, the port must be free (ss at the
    // profile's /usr/bin/ss).
    let lw = "{ name: docs, port: [8081], server_name: [docs.example.org], document_root: /var/www/docs, listen: true }";
    let r = planned(
        &s,
        lw,
        ub_host().with_observations("ss", vec![exited(0, SS_80)]),
    );
    assert!(r.commands.iter().any(|c| c.program == "/usr/bin/ss"));
    let why = refused(
        &s,
        lw,
        ub_host().with_observations("ss", vec![exited(0, "LISTEN 0 511 *:8081 *:*\n")]),
    );
    assert!(
        why.contains("Listen 8081: the port is already listened on"),
        "{}",
        why
    );
}

#[test]
fn r1_od_a2_ubuntu_2604_uses_run_without_the_alias() {
    let s = Setup::new();
    let mut fake = ub_host();
    fake.os_release = FakeTarget::ubuntu2604().os_release;
    let fake = fake.with_fs_file(
        "/etc/apache2/envvars",
        &UB_ENVVARS_2404
            .replace("/var/run", "/run")
            .replace("/var/lock", "/run/lock"),
    );
    planned(&s, DOCS, fake);
    // The 24.04 envvars on 26.04 are not the profile's values.
    let mut fake = ub_host();
    fake.os_release = FakeTarget::ubuntu2604().os_release;
    assert!(refused(&s, DOCS, fake).contains("are not the OS profile's"));
}

#[test]
fn r1_od_a1_ubuntu_starts_with_its_own_start_operation() {
    let s = Setup::new();
    s.allow_start();
    let m = s.model(&site(DOCS)).unwrap();
    let failed = show_with(
        "failed",
        "failed",
        0,
        "inv-u",
        "exit-code",
        100,
        1,
        1,
        UB_UNIT,
    );
    let again = ub_show("active", "running", 100, &[("InvocationID", "inv-v")]);
    let mut fake = ub_host()
        .with_observations(
            "ps",
            vec![
                named(100, "apache2"),
                ps(&[(101, 100, 500)]),
                gone(),
                gone(),
                gone(),
                gone(),
                named(100, "apache2"),
                named(100, "apache2"),
                ps(&[(201, 100, 0)]),
            ],
        )
        .with_observations("apache2", vec![exited(0, ""), exited(0, ""), exited(0, "")])
        .with_observations_at("tail", "/var/log/apache2/error.log", vec![exited(0, EMERG)]);
    let run_ok = ub_show("active", "running", 100, &[]);
    fake.unit_shows.insert(
        "apache2.service".into(),
        vec![run_ok.clone(), run_ok, failed.clone(), failed, again].into(),
    );
    let r = run(&m, Mode::Apply, fake);
    let h = &r.handlers_run[0];
    assert_eq!(h.state, HandlerOutcomeState::Failed);
    let why = h.reason.as_deref().unwrap();
    assert!(
        why.contains("Sinter started it once with start_apache2"),
        "{}",
        why
    );
    let st: Vec<_> = r
        .commands
        .iter()
        .filter(|c| {
            c.program.ends_with("systemctl") && c.args.first().is_some_and(|a| a == "start")
        })
        .collect();
    assert_eq!(st.len(), 1);
    assert_eq!(st[0].args, ["start", "--", "apache2.service"]);
}

#[test]
fn r1_od_a2_profile_op_maps_and_names_are_verified_at_load() {
    let cases: Vec<(&str, &str, &str)> = vec![
        (
            "check = \"check_apache2\"",
            "check = \"reload_apache2\"",
            "OS profile ubuntu2404: validator reload_apache2 is not a validator operation",
        ),
        (
            "start = \"start_apache2\"",
            "start = \"reload_apache2\"",
            "OS profile ubuntu2404: start",
        ),
        (
            "start = \"start_apache2\"",
            "start = \"check_apache2\"",
            "OS profile ubuntu2404: start",
        ),
        (
            "reload = \"reload_apache2\"",
            "reload = \"start_apache2\"",
            "OS profile ubuntu2404: handler",
        ),
        (
            "reload = \"reload_apache2\"",
            "reload = \"nope\"",
            "OS profile ubuntu2404",
        ),
        (
            "names = { process = \"apache2\" }",
            "names = { process = \"apache2;id\" }",
            "process",
        ),
    ];
    for (from, to, want) in cases {
        let profile = PROFILE.replacen(from, to, 1);
        assert_ne!(profile, PROFILE, "{}", from);
        let s = Setup::full(|b| b, profile, true, true);
        let e = match s.model(&site(DOCS)) {
            Ok(_) => panic!("{} -> {}: loaded", from, to),
            Err(e) => e.message,
        };
        assert!(e.contains(want), "{} -> {}: {}", from, to, e);
    }
    // C1 covers every profile's variant: a trust file that attests only the
    // EL validator refuses the type (an Ubuntu target would need the other).
    let s = Setup::new();
    let t = std::fs::read_to_string(s.root.join("trust.toml"))
        .unwrap()
        .replace(
            "attested_validator = [\"check\", \"check_apache2\"]",
            "attested_validator = [\"check\"]",
        );
    write_mode(&s.root.join("trust.toml"), &t, 0o600);
    let m = s.model(&site(DOCS)).unwrap();
    let e = run_err(&m, Mode::Apply, host_with_show(el_running()));
    assert!(e.message.contains("check_apache2"), "{}", e.message);
}

// ---------------------------------------------------------------------------
// AUDIT-P4R1 remediation: M-1 (manager environment), M-2 (OD-A4 again before
// the start), L-2 (the four surviving mutants)
// ---------------------------------------------------------------------------

fn env_out(text: &str) -> Output {
    exited(0, text)
}

#[test]
fn m1_a_manager_environment_the_service_would_read_is_refused_without_showing_values() {
    let s = Setup::new();
    // A manager environment without the watched names passes.
    let mut ok = host_with_show(el_running());
    ok.manager.manager_env = vec![env_out(
        "LANG=C.UTF-8\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin\nAPACHE_X=1\n",
    )]
    .into();
    let r = planned(&s, DOCS, ok);
    // The read is a sensitive request: its record is a placeholder only
    // (DESIGN §31.4), so the environment values never reach the log.
    assert!(r
        .commands
        .iter()
        .any(|c| c.sensitive && c.program == "[redacted]"));
    assert!(!r
        .commands
        .iter()
        .any(|c| c.args.iter().any(|a| a.contains("show-environment"))));
    // EL: OPTIONS (ExecStart expands $OPTIONS) refuses, the value is not shown.
    let mut el = host_with_show(el_running());
    el.manager.manager_env = vec![env_out("LANG=C.UTF-8\nOPTIONS=-f /srv/secret.conf\n")].into();
    let why = refused(&s, DOCS, el);
    assert!(
        why.starts_with("docs: path_refused: the systemd manager environment sets OPTIONS"),
        "{}",
        why
    );
    assert!(!why.contains("/srv/secret.conf"), "{}", why);
    // A line Sinter cannot parse refuses; a failed read is observe_failed.
    let mut bad = host_with_show(el_running());
    bad.manager.manager_env = vec![env_out("not an assignment\n")].into();
    let why = refused(&s, DOCS, bad);
    assert!(
        why.contains("printed a line Sinter does not understand"),
        "{}",
        why
    );
    let mut fail = host_with_show(el_running());
    fail.manager.manager_env = vec![exited(1, "")].into();
    let why = refused(&s, DOCS, fail);
    assert!(
        why.starts_with("docs: observe_failed: systemctl show-environment"),
        "{}",
        why
    );
    // Ubuntu: any APACHE_* (apache2ctl reads them) refuses.
    for name in [
        "APACHE_CONFDIR",
        "APACHE_ENVVARS",
        "APACHE_ARGUMENTS",
        "APACHE_HTTPD",
    ] {
        let mut ub = ub_host();
        ub.manager.manager_env = vec![env_out(&format!("LANG=C.UTF-8\n{}=/srv/x\n", name))].into();
        let why = refused(&s, DOCS, ub);
        assert!(
            why.starts_with(&format!(
                "docs: path_refused: the systemd manager environment sets {}",
                name
            )),
            "{}",
            why
        );
        assert!(!why.contains("/srv/x"), "{}", why);
    }
    // Audit runs the runtime checks too (drift is not reported over it).
    let m = s.model(&site(DOCS)).unwrap();
    let mut el = host_with_show(el_running());
    el.manager.manager_env = vec![env_out("OPTIONS=-DX\n")].into();
    let a = audit_docs(&m, el);
    assert_eq!(a.status, AuditResourceStatus::Error, "{:?}", a);
}

#[test]
fn m2_a_runtime_change_during_the_apply_keeps_the_service_stopped() {
    let s = Setup::new();
    s.allow_start();
    // (a) The manager environment gains OPTIONS after the view.
    let mut fake = wa10(
        vec![el_running(), el_running(), el_failed(), el_failed()],
        [wa10_ps(), vec![gone(), gone()]].concat(),
        three_ok(),
    );
    fake.manager.manager_env = vec![env_out(""), env_out("OPTIONS=-f /srv/x.conf\n")].into();
    let why = not_started(&s, fake);
    assert!(
        why.contains("the safe start was not attempted: the runtime check before the start does not hold: path_refused: the systemd manager environment sets OPTIONS"),
        "{}",
        why
    );
    // (b) A drop-in appears on the failed unit before the start.
    let dropin = show_with(
        "failed",
        "failed",
        0,
        "inv-a",
        "exit-code",
        100,
        1,
        1,
        &[(
            "DropInPaths",
            "/etc/systemd/system/httpd.service.d/late.conf",
        )],
    );
    let fake = wa10(
        vec![el_running(), el_running(), el_failed(), dropin],
        [wa10_ps(), vec![gone(), gone()]].concat(),
        three_ok(),
    );
    let why = not_started(&s, fake);
    assert!(
        why.contains("the runtime check before the start does not hold: path_refused: httpd.service has systemd drop-ins (/etc/systemd/system/httpd.service.d/late.conf)"),
        "{}",
        why
    );
}

#[test]
fn l2_condition_5_requires_the_same_invocation() {
    let s = Setup::new();
    s.allow_start();
    // The unit failed again under another invocation (someone restarted it
    // and it failed again): no start.
    let other = el_show("failed", "failed", 0, "inv-z", "exit-code", 100, 1, 1);
    let fake = wa10(
        vec![el_running(), el_running(), el_failed(), other],
        [wa10_ps(), vec![gone(), gone()]].concat(),
        three_ok(),
    );
    let why = not_started(&s, fake);
    assert!(
        why.contains("the safe start was not attempted: httpd.service changed after the restore"),
        "{}",
        why
    );
}

#[test]
fn l2_a_start_whose_pidfile_does_not_name_the_main_process_is_not_confirmed() {
    let s = Setup::new();
    s.allow_start();
    let m = s.model(&site(DOCS)).unwrap();
    // After the start systemd's main process is 300, the pidfile says 100.
    let restarted = el_show("active", "running", 300, "inv-b", "success", 300, 0, 0);
    let fake = wa10(
        vec![
            el_running(),
            el_running(),
            el_failed(),
            el_failed(),
            restarted,
        ],
        [wa10_ps(), vec![gone(), gone(), named(100, "httpd")]].concat(),
        three_ok(),
    );
    let r = run(&m, Mode::Apply, fake);
    let h = &r.handlers_run[0];
    assert_eq!(starts(&r), 1, "one start, no retry");
    let why = h.reason.as_deref().unwrap();
    assert!(
        why.contains("one start (start) was made, but the service was not confirmed within 30 s (the pidfile does not name the new main process yet)"),
        "{}",
        why
    );
    assert!(why.contains("(restore_class=needs_start)"), "{}", why);
    // v1.18.0 R0 (OD-6): the service confirmation is the one that failed.
    assert!(h.provenance.as_deref().unwrap().contains(
        " safe_start=attempted safe_start_service=not_confirmed restore_class=needs_start"
    ));
}

/// v1.18.0 R0 (OD-6): a unit that runs after the start under the invocation
/// it had before (no new invocation can be confirmed) is not a confirmed
/// start; one start, never retried.
#[test]
fn r0_od6_a_running_unit_without_a_new_invocation_is_not_confirmed() {
    let s = Setup::new();
    s.allow_start();
    let m = s.model(&site(DOCS)).unwrap();
    let fake = wa10(
        vec![
            el_running(),
            el_running(),
            el_failed(),
            el_failed(),
            el_running(),
        ],
        wa10_ps_started(),
        three_ok(),
    );
    let r = run(&m, Mode::Apply, fake);
    let h = &r.handlers_run[0];
    assert_eq!(h.state, HandlerOutcomeState::Failed);
    assert_eq!(starts(&r), 1, "one start, no retry");
    let why = h.reason.as_deref().unwrap();
    assert!(
        why.contains("one start (start) was made, but the service was not confirmed within 30 s (active/running"),
        "{}",
        why
    );
    assert!(why.contains("(restore_class=needs_start)"), "{}", why);
    assert!(!why.contains("restore_class=started"), "{}", why);
}

#[test]
fn l2_a_start_followed_by_an_emerg_line_is_not_confirmed() {
    let s = Setup::new();
    s.allow_start();
    let m = s.model(&site(DOCS)).unwrap();
    let mut fake = wa10(
        vec![
            el_running(),
            el_running(),
            el_failed(),
            el_failed(),
            el_restarted(),
        ],
        wa10_ps_started(),
        three_ok(),
    );
    // The error log has an emerg line after the reload and again after the
    // start.
    fake.path_observation_overrides.insert(
        ("tail".into(), ERROR_LOG.into()),
        vec![exited(0, EMERG), exited(0, EMERG)].into(),
    );
    let r = run(&m, Mode::Apply, fake);
    let h = &r.handlers_run[0];
    assert_eq!(starts(&r), 1, "one start, no retry");
    let why = h.reason.as_deref().unwrap();
    assert!(
        why.contains("one start (start) was made, but the error log has an emerg or alert line after it; not retried"),
        "{}",
        why
    );
    assert!(why.contains("(restore_class=needs_start)"), "{}", why);
}

#[test]
fn l2_a_sites_enabled_link_outside_sites_available_is_never_mirrored() {
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let mut fake = ub_host()
        .with_fs_dir("/etc/apache2/conf-available")
        .with_fs_file("/etc/apache2/conf-available/evil.conf", "Listen 81\n")
        .with_fs_file("/etc/apache2/sites-available/evil.conf", "# harmless\n")
        .with_observations("apache2", vec![exited(0, "")]);
    fake.fs.as_mut().unwrap().put_symlink(
        "/etc/apache2/sites-enabled/evil.conf",
        "../conf-available/evil.conf",
        0,
        0,
    );
    let r = run(&m, Mode::Apply, fake);
    let d = docs(&r);
    assert_eq!(d.execution, Execution::Failed, "{:?}", d.reason);
    let why = d.reason.as_deref().unwrap();
    assert!(
        why.contains("/etc/apache2/sites-enabled/evil.conf is a symbolic link that does not name one file of /etc/apache2/sites-available"),
        "{}",
        why
    );
    assert!(ub_validations(&r).is_empty(), "nothing was validated");
    assert_eq!(reloads(&r), 0);
}

/// AUDIT-P4R1 L-4: the Ubuntu profiles name the measured VERSION_ID only;
/// an interim release in the same major (24.10, 26.10) is os_unsupported,
/// and so is a VERSION_ID with an extra component.
#[test]
fn l4_ubuntu_interim_releases_are_not_supported() {
    let s = Setup::new();
    planned(&s, DOCS, ub_host());
    for (from, to) in [("24.04", "24.10"), ("24.04", "24.04.1"), ("26.04", "26.10")] {
        let mut fake = ub_host();
        if from == "26.04" {
            fake.os_release = FakeTarget::ubuntu2604().os_release;
        }
        assert!(fake
            .os_release
            .contains(&format!("VERSION_ID=\"{}\"", from)));
        fake.os_release = fake.os_release.replace(
            &format!("VERSION_ID=\"{}\"", from),
            &format!("VERSION_ID=\"{}\"", to),
        );
        let why = refused(&s, DOCS, fake);
        assert!(why.contains("os_unsupported: "), "{}: {}", to, why);
        assert!(
            why.contains("ubuntu2404 (debian ubuntu 24.04, x86_64)")
                && why.contains("ubuntu2604 (debian ubuntu 26.04, x86_64)"),
            "{}",
            why
        );
    }
}

/// AUDIT-P4R1 L-1: "running before the apply" is the unit state at the
/// first config view of the run. A resource that acted earlier in the run
/// (here a command; a package install that started the service is the
/// same) makes that state not the state before the apply: no start.
#[test]
fn l1_a_resource_that_acted_before_the_first_view_keeps_the_service_stopped() {
    let s = Setup::new();
    s.allow_start();
    let m = s
        .model(&format!(
            "{}{}resources:\n  - id: prep\n    type: command\n    with:\n      program: /usr/bin/true\n  - id: docs\n    type: apache.vhost\n    with: {}\n    notify: [reload-httpd]\n    depends_on: [prep]\n",
            HEAD, HANDLER, DOCS
        ))
        .unwrap();
    let mut fake = wa10(
        vec![
            el_running(),
            el_running(),
            el_failed(),
            el_failed(),
            el_restarted(),
        ],
        wa10_ps_started(),
        three_ok(),
    );
    fake.executables.insert("/usr/bin/true".into());
    let r = run(&m, Mode::Apply, fake);
    assert!(!r.handlers_run.is_empty(), "{:?}", r.resources);
    let h = &r.handlers_run[0];
    assert_eq!(h.state, HandlerOutcomeState::Failed, "{:?}", h);
    assert_eq!(starts(&r), 0, "no start: {:?}", h.reason);
    let why = h.reason.as_deref().unwrap();
    assert!(
        why.contains("the safe start was not attempted: whether httpd.service was running before this apply is not known: resource prep acted earlier in this run, before the first configuration view"),
        "{}",
        why
    );
    assert!(why.contains("(restore_class=needs_start)"), "{}", why);
}

/// AUDIT-P4R1 L-3: when the error log cannot be read after the start, the
/// confirmed start says so (reason and provenance); it is never silent.
#[test]
fn l3_an_unreadable_log_after_the_start_is_recorded() {
    let s = Setup::new();
    s.allow_start();
    let m = s.model(&site(DOCS)).unwrap();
    let mut fake = wa10(
        vec![
            el_running(),
            el_running(),
            el_failed(),
            el_failed(),
            el_restarted(),
        ],
        wa10_ps_started(),
        three_ok(),
    );
    fake.path_observation_overrides.insert(
        ("tail".into(), ERROR_LOG.into()),
        vec![exited(0, EMERG), exited(1, "")].into(),
    );
    let r = run(&m, Mode::Apply, fake);
    let h = &r.handlers_run[0];
    assert_eq!(starts(&r), 1);
    let why = h.reason.as_deref().unwrap();
    assert!(why.contains("(restore_class=started)"), "{}", why);
    assert!(
        why.contains(
            "(the error log could not be read after the start: no emerg/alert check was made)"
        ),
        "{}",
        why
    );
    let prov = h.provenance.as_deref().unwrap();
    assert!(
        prov.contains(" safe_start=confirmed safe_start_log_check=unreadable"),
        "{}",
        prov
    );
    // v1.18.0 R0 (OD-6): the resource row says it as well.
    let d = docs(&r).reason.as_deref().unwrap();
    assert!(
        d.starts_with("reverted: the previous file was restored and the stopped service was started once and confirmed on it (OD-P4 restored, restore_class=started) (the error log could not be read after the start: no emerg/alert check was made); this change is not in effect"),
        "{}",
        d
    );
}

/// RECHECK-P4R1 N-2: a manager environment answer that was cut off is
/// never read as complete, even when every line that arrived looks valid
/// (the cut may have dropped a watched name): `observe_failed`, on EL and
/// Ubuntu alike.
#[test]
fn n2_a_truncated_manager_environment_is_observe_failed() {
    let s = Setup::new();
    let truncated = |text: &str| {
        let mut o = env_out(text);
        o.stdout_truncated = true;
        o
    };
    for (what, text) in [
        // Every line complete and harmless, but the answer was cut after it.
        ("complete lines", "LANG=C.UTF-8\nPATH=/usr/sbin:/usr/bin\n"),
        // The last line has no newline and an unclosed $'...' value.
        ("cut inside a value", "LANG=C.UTF-8\nPATH=$'/usr/sbin:/us"),
    ] {
        for ubuntu in [false, true] {
            let mut fake = if ubuntu {
                ub_host()
            } else {
                host_with_show(el_running())
            };
            fake.manager.manager_env = vec![truncated(text)].into();
            let why = refused(&s, DOCS, fake);
            assert!(
                why.starts_with(
                    "docs: observe_failed: systemctl show-environment did not answer completely"
                ),
                "{} (ubuntu {}): {}",
                what,
                ubuntu,
                why
            );
        }
    }
}

// ---------------------------------------------------------------------------
// v1.18.0 AB1 after the P4-R1 merge: the apache resources (the vhost with
// redirect / proxy / listen / enabled, and the OD-A1 safe start inside the
// approved reload handler) are bound by the approval and checked before
// each change. The re-plan and the apply have independent scripted targets
// (as an approval path's two runs do); the apply reuses the re-plan's
// snapshot and is checked against the re-plan's own keyed plan (what a
// local request and record bind) or against another plan.
// ---------------------------------------------------------------------------

const AB1_KEY: &[u8] = b"ab1-apache-test-key-not-a-secret";

fn ab1_replan(
    m: &Model,
    fake: FakeTarget,
) -> (
    RunReport,
    crate::approval_snapshot::ApprovalSnapshot,
    crate::approved_plan::ApprovedPlan,
) {
    let mut rep = Engine::new_approval_replan(m.clone(), opts(Mode::Plan, fake))
        .unwrap()
        .with_observation_batching(false)
        .with_approval_binding(crate::approved_plan::Binding::Keyed(
            zeroize::Zeroizing::new(AB1_KEY.to_vec()),
        ))
        .run()
        .unwrap();
    let snap = rep.approval_snapshot.take().expect("a snapshot");
    let plan = crate::approved_plan::ApprovedPlan::for_tests_from_report(&rep, AB1_KEY);
    (rep, snap, plan)
}

fn ab1_apply(
    m: &Model,
    fake: FakeTarget,
    snap: crate::approval_snapshot::ApprovalSnapshot,
    plan: crate::approved_plan::ApprovedPlan,
) -> RunReport {
    Engine::new_approved_apply(
        m.clone(),
        opts(Mode::Apply, fake),
        std::sync::Arc::new(crate::progress::NoopSink),
        snap,
        plan,
    )
    .unwrap()
    .run()
    .unwrap()
}

const AB1_WITH: &str = "{ name: docs, port: [80], server_name: [docs.example.org], document_root: /var/www/docs, redirect: [{ path: /old, to: \"https://docs.example.org/new\" }], proxy: [{ path: /api/, backend: \"http://127.0.0.1:8008/\" }], listen: false, enabled: true }";

fn ab1_reloaded_host() -> FakeTarget {
    let mut q = vec![named(100, "httpd"), ps(&[(101, 100, 500)])];
    for _ in 0..3 {
        q.push(named(100, "httpd"));
        q.push(ps(&[(401, 100, 0)]));
    }
    host_with_show(el_running())
        .with_observations("ps", q)
        .with_observations("httpd", vec![exited(0, "")])
}

#[test]
fn ab1_an_approved_vhost_with_redirect_proxy_listen_and_enabled_is_bound_and_applied() {
    let s = Setup::new();
    let m = s.model(&site(AB1_WITH)).unwrap();
    let (rep, snap, plan) = ab1_replan(&m, host_with_show(el_running()));
    // Every resource the plan dispatched has a keyed applied digest.
    let digests = rep.applied_digests.as_ref().expect("applied digests");
    assert!(
        digests.get("docs").is_some_and(|d| d.is_some()),
        "{digests:?}"
    );
    assert_eq!(rep.handlers_pending, vec!["reload-httpd".to_string()]);
    let a = plan.resource("docs").unwrap();
    assert_eq!(a.change, "changed");
    let r = ab1_apply(&m, ab1_reloaded_host(), snap, plan);
    assert_eq!(
        docs(&r).execution,
        Execution::Succeeded,
        "{:?}",
        docs(&r).reason
    );
    assert_eq!(validations(&r).len(), 1);
    assert_eq!(reloads(&r), 1);
    assert!(crate::approved_plan::mismatch_summary(&r).is_none());
}

#[test]
fn ab1_a_vhost_field_changed_after_approval_is_refused_before_anything_is_published() {
    let s = Setup::new();
    let approved_model = s.model(&site(AB1_WITH)).unwrap();
    // Each field P4-R1 added, changed after the approval (same resource id,
    // same model shape).
    for (field, from, to) in [
        ("redirect", "path: /old,", "path: /older,"),
        ("proxy", "8008/", "8009/"),
        ("listen", "listen: false", "listen: true"),
        ("enabled", "enabled: true", "enabled: false"),
    ] {
        let (_, snap, plan) = ab1_replan(&approved_model, host_with_show(el_running()));
        let changed = AB1_WITH.replace(from, to);
        assert_ne!(changed, AB1_WITH, "{field}");
        let m = s.model(&site(&changed)).unwrap();
        let r = ab1_apply(&m, ab1_reloaded_host(), snap, plan);
        let d = docs(&r);
        assert_eq!(d.execution, Execution::Failed, "{field}");
        assert_eq!(d.change, Change::None, "{field}");
        let why = d.reason.as_deref().unwrap();
        assert!(
            why.starts_with("approved_plan_mismatch: docs: content_differs: "),
            "{field}: {why}"
        );
        assert!(
            !why.contains("8008") && !why.contains("/old"),
            "{field}: {why}"
        );
        assert!(
            r.fake_fs.as_ref().unwrap().file_bytes(SITE).is_none(),
            "{field}: nothing published"
        );
        assert_eq!(validations(&r).len(), 0, "{field}: nothing validated");
        assert_eq!(reloads(&r), 0, "{field}: no reload");
        assert_eq!(starts(&r), 0, "{field}: no start");
        assert!(r.handlers_run.is_empty(), "{field}");
        let m = crate::approved_plan::mismatch_summary(&r).expect("summary");
        assert_eq!(m["category"], "content_differs", "{field}");
        assert_eq!(m["not_run"], serde_json::json!(["docs"]), "{field}");
    }
}

#[test]
fn ab1_a_vhost_approved_without_a_change_gets_no_permit_and_no_start() {
    let s = Setup::new();
    s.allow_start();
    let m = s.model(&site(DOCS)).unwrap();
    // Approved on a host where the file is already as rendered: no change,
    // no handler.
    let (rep, snap, plan) = ab1_replan(&m, loaded_host(40, true));
    assert_eq!(docs(&rep).change, Change::None, "{:?}", docs(&rep).reason);
    assert!(rep.handlers_pending.is_empty());
    // The apply's host lost the file (and would stop on the reload, WA-10):
    // the resource would change something no approval allowed.
    let fake = wa10(
        vec![
            el_running(),
            el_running(),
            el_failed(),
            el_failed(),
            el_restarted(),
        ],
        wa10_ps_started(),
        three_ok(),
    );
    let r = ab1_apply(&m, fake, snap, plan);
    let d = docs(&r);
    assert_eq!(d.execution, Execution::Failed);
    assert_eq!(d.change, Change::None);
    assert!(
        d.reason
            .as_deref()
            .unwrap()
            .starts_with("approved_plan_mismatch: docs: no_change_approved: "),
        "{:?}",
        d.reason
    );
    assert!(r.fake_fs.as_ref().unwrap().file_bytes(SITE).is_none());
    assert_eq!(reloads(&r), 0);
    assert_eq!(
        starts(&r),
        0,
        "the OD-A1 start never runs outside an approved reload"
    );
    assert!(r.handlers_run.is_empty());
}

#[test]
fn ab1_the_od_a1_safe_start_stays_the_recovery_of_an_approved_reload() {
    let s = Setup::new();
    s.allow_start();
    let m = s.model(&site(DOCS)).unwrap();
    let (rep, snap, plan) = ab1_replan(&m, host_with_show(el_running()));
    assert_eq!(rep.handlers_pending, vec!["reload-httpd".to_string()]);
    let fake = wa10(
        vec![
            el_running(),
            el_running(),
            el_failed(),
            el_failed(),
            el_restarted(),
        ],
        wa10_ps_started(),
        three_ok(),
    );
    let r = ab1_apply(&m, fake, snap, plan);
    // P4-R1's semantics unchanged: one start after the failed approved
    // reload, the apply stays failed.
    let h = &r.handlers_run[0];
    assert_eq!(h.state, HandlerOutcomeState::Failed, "{:?}", h);
    assert!(h
        .reason
        .as_deref()
        .unwrap()
        .contains("(restore_class=started)"));
    assert_eq!(starts(&r), 1);
    assert_eq!(reloads(&r), 1);
    assert!(crate::approved_plan::mismatch_summary(&r).is_none());
}

// ---------------------------------------------------------------------------
// v1.18.0 R0 (OD-6, Owner instruction 2026-12-06 #2 §3.1/§3.2): the safe
// start confirms the restored files (before and after the start), the
// service and the load separately; nothing it cannot observe is skipped.
// Two sites notify the handler: `docs` is created by the apply (the restore
// removes it), `blog` replaces an existing file (the restore writes its
// previous bytes back), so the load check has a file to check.
// ---------------------------------------------------------------------------

const BLOG: &str = "/etc/httpd/conf.d/sinter-blog.conf";
const OLD_BLOG: &str = "# the blog site as it was before this apply\n";

fn two_sites() -> String {
    format!(
        "{}{}resources:\n  - id: docs\n    type: apache.vhost\n    with: {}\n    notify: [reload-httpd]\n  - id: blog\n    type: apache.vhost\n    with: {{ name: blog, port: [80], server_name: [blog.example.org], document_root: /var/www/blog }}\n    notify: [reload-httpd]\n",
        HEAD, HANDLER, DOCS
    )
}

/// The `ps` answers of a two-site WA-10 run whose safe start polls `polls`
/// times (each poll: the master, then the load check's master and
/// children), then the read after the outcome.
fn r0_ps(polls: usize) -> Vec<Output> {
    let mut q = [wa10_ps(), vec![gone(), gone()]].concat();
    for _ in 0..polls {
        q.push(named(100, "httpd"));
        q.push(named(100, "httpd"));
        q.push(ps(&[(201, 100, 0)]));
    }
    q.push(named(100, "httpd"));
    q
}

/// A two-site WA-10 host: the unit is restarted by the one start, the
/// target clock is far after every file time, and (`pidfile_rewritten`)
/// the start rewrites the pidfile as httpd does when it starts a
/// configuration generation.
fn r0_host(polls: usize, pidfile_rewritten: bool) -> FakeTarget {
    let mut t = host()
        .with_fs_file(BLOG, OLD_BLOG)
        .with_fs_file(PIDFILE, "100\n")
        .with_observations("ps", r0_ps(polls))
        .with_observations("httpd", vec![exited(0, ""); 8])
        .with_observations(
            "date",
            vec![exited(0, &format!("{}\n", fake_epoch(50_000))); 200],
        )
        .with_observations_at("tail", ERROR_LOG, vec![exited(0, EMERG), exited(0, "")]);
    t.unit_shows.insert(
        "httpd.service".into(),
        vec![
            el_running(),
            el_running(),
            el_running(),
            el_failed(),
            el_failed(),
            el_restarted(),
        ]
        .into(),
    );
    if pidfile_rewritten {
        t = t.with_fs_event(
            "systemctl",
            "start",
            0,
            vec![crate::executor::FsEventAction::PutFile {
                path: PIDFILE.into(),
                data: b"100\n".to_vec(),
                mode: 0o644,
                uid: 0,
                gid: 0,
            }],
        );
    }
    t
}

fn r0_run(fake: FakeTarget) -> RunReport {
    let s = Setup::new();
    s.allow_start();
    let m = s.model(&two_sites()).unwrap();
    run(&m, Mode::Apply, fake)
}

fn is_stat_of(c: &crate::executor::CommandRecord, path: &str) -> bool {
    c.program.ends_with("/stat") && c.args.iter().any(|a| a == path)
}

/// How many `stat` commands naming `path` a run made before the first one
/// after command `anchor` (the `nth` of an event that fires right before
/// that command).
fn stats_before_first_after(r: &RunReport, path: &str, anchor: usize) -> usize {
    r.commands[..=anchor]
        .iter()
        .filter(|c| is_stat_of(c, path))
        .count()
}

/// The index of the one start.
fn start_index(r: &RunReport) -> usize {
    r.commands
        .iter()
        .position(|c| {
            c.program.ends_with("systemctl") && c.args.first().is_some_and(|a| a == "start")
        })
        .expect("a start")
}

/// The index of the last validation before the start (the live validation
/// of condition 4); the observation of the restored files before the start
/// comes after it.
fn live_validation_index(r: &RunReport) -> usize {
    let s = start_index(r);
    r.commands[..s]
        .iter()
        .rposition(|c| c.program == "/usr/sbin/httpd")
        .expect("a live validation")
}

/// An event right before the first `stat` of `path` after command `anchor`
/// of the baseline run.
fn at_stat_after(
    fake: FakeTarget,
    base: &RunReport,
    path: &str,
    anchor: usize,
    actions: Vec<crate::executor::FsEventAction>,
) -> FakeTarget {
    let nth = stats_before_first_after(base, path, anchor);
    fake.with_fs_event("stat", path, nth, actions)
}

fn io_error() -> crate::executor::FsEventAction {
    crate::executor::FsEventAction::FailCommand {
        code: 1,
        stderr: "stat: cannot statx: Input/output error\n".into(),
    }
}

/// The handler result of an apply whose one start was made but not
/// confirmed on the restored files (OD-6): never `started`, never a second
/// start, the apply failed. Returns (handler reason, provenance, resource
/// reason of `blog`).
fn r0_unconfirmed(r: &RunReport) -> (String, String, String) {
    let h = &r.handlers_run[0];
    assert_eq!(h.state, HandlerOutcomeState::Failed, "{:?}", h);
    assert_eq!(r.status, crate::engine::AggregateStatus::ApplyFailed);
    assert_eq!(starts(r), 1, "exactly one start: {:?}", h.reason);
    let why = h.reason.as_deref().unwrap().to_string();
    assert!(
        why.starts_with("handler reload-httpd: reload_failed: "),
        "{}",
        why
    );
    assert!(why.contains("restore_failed: "), "{}", why);
    assert!(
        why.contains("the service is not confirmed on the restored files after the start (restore_class=failed)"),
        "{}",
        why
    );
    assert!(!why.contains("restore_class=started"), "{}", why);
    assert!(why.contains("; not retried"), "{}", why);
    assert!(why.ends_with("check the service by hand (a restart would load the previous files). A later plan, apply or audit reports the change again and checks the running state")
        || why.ends_with("check the files and the service by hand. A later plan, apply or audit reports the state again"), "{}", why);
    let prov = h.provenance.as_deref().unwrap().to_string();
    assert!(prov.contains(" safe_start=attempted"), "{}", prov);
    assert!(!prov.contains(" safe_start=confirmed"), "{}", prov);
    assert!(
        prov.contains(" restore_class=failed service_after_restore=running"),
        "{}",
        prov
    );
    let blog = r.resources.iter().find(|x| x.id == "blog").unwrap();
    let d = blog.reason.as_deref().unwrap().to_string();
    assert!(
        d.starts_with("reverted on disk: the previous file was restored, but the service is not confirmed on it (OD-P4 restore_failed, restore_class=failed)"),
        "{}",
        d
    );
    (why, prov, d)
}

#[test]
fn r0_od6_a_replaced_file_is_confirmed_restored_running_and_loaded_after_the_one_start() {
    let r = r0_run(r0_host(1, true));
    let h = &r.handlers_run[0];
    assert_eq!(h.state, HandlerOutcomeState::Failed, "{:?}", h);
    assert_eq!(r.status, crate::engine::AggregateStatus::ApplyFailed);
    assert_eq!(starts(&r), 1);
    assert_eq!(reloads(&r), 1, "no second reload");
    let why = h.reason.as_deref().unwrap();
    assert!(why.contains("(restore_class=started)"), "{}", why);
    assert!(
        why.contains("(the files: restored and unchanged across the start; the service: a new invocation whose pidfile names its main process; the load: its configuration generation started after the files were restored)"),
        "{}",
        why
    );
    assert!(why.ends_with("; the original failure stands"), "{}", why);
    let prov = h.provenance.as_deref().unwrap();
    assert!(
        prov.contains(" safe_start=attempted safe_start_files=confirmed safe_start_service=confirmed safe_start_load=confirmed safe_start=confirmed restore_class=started service_after_restore=running"),
        "{}",
        prov
    );
    // The previous bytes are back, the created file is gone.
    let fs = r.fake_fs.as_ref().unwrap();
    assert_eq!(fs.file_bytes(BLOG).unwrap(), OLD_BLOG.as_bytes());
    assert!(fs.file_bytes(SITE).is_none());
    // The load check ran on the replaced file: the master's children were
    // listed after the start.
    let s = start_index(&r);
    assert!(
        r.commands[s..]
            .iter()
            .any(|c| c.program.ends_with("/ps") && c.args.iter().any(|a| a == "--ppid")),
        "{:#?}",
        cmds(&r)
    );
}

#[test]
fn r0_od6_running_but_not_loaded_is_not_a_restore_success() {
    // The pidfile is not rewritten by the start: the generation is not
    // proven newer than the restored file (NotLoaded). The service runs,
    // the load is not confirmed: restore_failed, never started.
    let r = r0_run(r0_host(40, false));
    let (why, prov, _) = r0_unconfirmed(&r);
    assert!(
        why.contains("was made and the service is running under a new invocation, but that it loaded the restored files was not confirmed within 30 s (/etc/httpd/conf.d/sinter-blog.conf: not loaded: "),
        "{}",
        why
    );
    assert!(
        prov.contains(" safe_start_service=confirmed safe_start_load=not_confirmed"),
        "{}",
        prov
    );
}

#[test]
fn r0_od6_an_observation_error_after_the_start_is_never_skipped() {
    let base = r0_run(r0_host(1, true));
    let s = start_index(&base);
    // One of the two files (partial), then both (all).
    for paths in [vec![BLOG], vec![SITE, BLOG]] {
        let mut fake = r0_host(1, true);
        for p in &paths {
            fake = at_stat_after(fake, &base, p, s, vec![io_error()]);
        }
        let r = r0_run(fake);
        let (why, prov, _) = r0_unconfirmed(&r);
        assert!(
            why.contains("but the restored files are not confirmed unchanged across the start, so which configuration it read is not known: "),
            "{:?}: {}",
            paths,
            why
        );
        assert!(
            why.contains(&format!("{} cannot be observed (", paths[0])),
            "{}",
            why
        );
        assert!(
            prov.contains(" safe_start_service=confirmed safe_start_files=not_confirmed safe_start_load=not_confirmed"),
            "{}",
            prov
        );
    }
}

#[test]
fn r0_od6_an_observation_error_before_the_start_means_no_start() {
    let base = r0_run(r0_host(1, true));
    let v = live_validation_index(&base);
    for paths in [vec![BLOG], vec![SITE, BLOG]] {
        let mut fake = r0_host(1, true);
        for p in &paths {
            fake = at_stat_after(fake, &base, p, v, vec![io_error()]);
        }
        let r = r0_run(fake);
        let h = &r.handlers_run[0];
        assert_eq!(h.state, HandlerOutcomeState::Failed, "{:?}", h);
        assert_eq!(starts(&r), 0, "no start: {:?}", h.reason);
        let why = h.reason.as_deref().unwrap();
        assert!(
            why.contains(&format!("the safe start was not attempted: the restored files do not hold their restored state before the start: {} cannot be observed (", paths[0])),
            "{:?}: {}",
            paths,
            why
        );
        assert!(why.contains("(restore_class=needs_start)"), "{}", why);
        // AUDIT-R0 LOW-2: the files are not called "back".
        assert!(why.contains("(restore_class=needs_start): the previous files were restored and verified (but one no longer holds that state), but a stopped service"), "{}", why);
        assert!(!why.contains("the previous files are back"), "{}", why);
        assert!(why.ends_with("check the files and the service by hand. A later plan, apply or audit reports the state again"), "{}", why);
        assert!(h
            .provenance
            .as_deref()
            .unwrap()
            .contains(" safe_start_files=not_confirmed restore_class=needs_start"));
    }
}

#[test]
fn r0_od6_files_changed_during_the_start_are_not_confirmed() {
    use crate::executor::FsEventAction as A;
    // Each is done by someone else right before the one start.
    let cases: Vec<(&str, Vec<A>, &str)> = vec![
        (
            "a file that must exist is missing",
            vec![A::Remove { path: BLOG.into() }],
            "/etc/httpd/conf.d/sinter-blog.conf is missing or does not have the restored bytes, owner, group or mode (someone else changed it)",
        ),
        (
            "a file that must be absent is back",
            vec![A::PutFile { path: SITE.into(), data: b"Listen 81\n".to_vec(), mode: 0o644, uid: 0, gid: 0 }],
            "/etc/httpd/conf.d/sinter-docs.conf exists again, but the restore removed it (someone else created it)",
        ),
        (
            "other bytes",
            vec![A::WriteInPlace { path: BLOG.into(), data: b"Listen 81\n".to_vec() }],
            "/etc/httpd/conf.d/sinter-blog.conf is missing or does not have the restored bytes",
        ),
        (
            "the same bytes written again (another object)",
            vec![A::PutFile { path: BLOG.into(), data: OLD_BLOG.as_bytes().to_vec(), mode: 0o644, uid: 0, gid: 0 }],
            "/etc/httpd/conf.d/sinter-blog.conf changed during the start (someone else wrote, replaced or removed it)",
        ),
        (
            "a symbolic link in its place",
            vec![A::Remove { path: BLOG.into() }, A::PutSymlink { path: BLOG.into(), target: "/etc/passwd".into(), uid: 0, gid: 0 }],
            "/etc/httpd/conf.d/sinter-blog.conf cannot be observed (",
        ),
    ];
    for (label, actions, want) in cases {
        let fake = r0_host(1, true).with_fs_event("systemctl", "start", 0, actions);
        let r = r0_run(fake);
        let (why, _, _) = r0_unconfirmed(&r);
        assert!(why.contains(want), "{}: {}", label, why);
        assert!(
            why.ends_with("check the files and the service by hand. A later plan, apply or audit reports the state again"),
            "{}: {}",
            label,
            why
        );
    }
}

#[test]
fn r0_od6_an_unmanaged_change_before_the_start_means_no_start_and_is_kept() {
    use crate::executor::FsEventAction as A;
    let base = r0_run(r0_host(1, true));
    let v = live_validation_index(&base);
    let cases: Vec<(&str, Vec<A>, &str)> = vec![
        (
            "edited",
            vec![A::WriteInPlace { path: BLOG.into(), data: b"# edited by someone else\n".to_vec() }],
            "/etc/httpd/conf.d/sinter-blog.conf is missing or does not have the restored bytes, owner, group or mode (someone else changed it)",
        ),
        (
            "a symbolic link",
            vec![A::Remove { path: BLOG.into() }, A::PutSymlink { path: BLOG.into(), target: "/etc/passwd".into(), uid: 0, gid: 0 }],
            "/etc/httpd/conf.d/sinter-blog.conf cannot be observed (",
        ),
    ];
    for (label, actions, want) in cases {
        let fake = at_stat_after(r0_host(1, true), &base, BLOG, v, actions);
        let r = r0_run(fake);
        assert_eq!(starts(&r), 0, "{}", label);
        let why = r.handlers_run[0].reason.as_deref().unwrap();
        assert!(why.contains(want), "{}: {}", label, why);
        // What someone else wrote is never overwritten or followed.
        let fs = r.fake_fs.as_ref().unwrap();
        if label == "edited" {
            assert_eq!(fs.file_bytes(BLOG).unwrap(), b"# edited by someone else\n");
        } else {
            assert!(fs.file_bytes(BLOG).is_none(), "still a link");
        }
    }
}

#[test]
fn r0_od6_an_unreadable_pidfile_time_is_never_loaded() {
    // The load check reads the pidfile's modification time (one stat after
    // the clock read) in every poll after the start; that read fails every
    // time, everything else answers: the service runs, the load is not
    // confirmed.
    // The polls of a run whose pidfile time is readable but older than the
    // restored file (not loaded) give the position of every pidfile time
    // read: the first stat of the pidfile after each clock read.
    let base = r0_run(r0_host(40, false));
    let s = start_index(&base);
    let reads: Vec<usize> = (s..base.commands.len())
        .filter(|&i| base.commands[i].program.ends_with("/date"))
        .map(|i| stats_before_first_after(&base, PIDFILE, i))
        .collect();
    assert!(reads.len() > 20, "{}", reads.len());
    // The start rewrites the pidfile (its time would prove the load), but
    // every read of that time fails.
    let mut fake = r0_host(40, true);
    for n in reads {
        fake = fake.with_fs_event("stat", PIDFILE, n, vec![io_error()]);
    }
    let r = r0_run(fake);
    let (why, prov, _) = r0_unconfirmed(&r);
    assert!(
        why.contains("but that it loaded the restored files was not confirmed within 30 s (/etc/httpd/conf.d/sinter-blog.conf: unknown: the pidfile's time: "),
        "{}",
        why
    );
    assert!(
        prov.contains(" safe_start_service=confirmed safe_start_load=not_confirmed"),
        "{}",
        prov
    );
}

#[test]
fn r0_od6_a_modification_time_that_cannot_be_used_is_never_confirmed() {
    use super::publish::{FileState, PreImage, RestoreFile};
    let file = |path: &str, pre: bool| RestoreFile {
        path: path.into(),
        published: FileState::absent(),
        pre: pre.then(|| PreImage {
            path: path.into(),
            bytes: Vec::new(),
            mode: 0o644,
            uid: 0,
            gid: 0,
            xattrs: Vec::new(),
            label: None,
        }),
        tree_rel: None,
    };
    let st = |mtime: &str| {
        let mut s = FileState::absent();
        s.exists = true;
        s.mtime = mtime.into();
        s
    };
    let files = vec![file(SITE, false), file(BLOG, true)];
    let good = "2026-10-02 00:00:05.000000000 +0000";
    assert_eq!(
        super::run::unusable_mtime(&files, &[FileState::absent(), st(good)]),
        None
    );
    for bad in ["", "yesterday", "2026-10-02 00:00:05"] {
        assert_eq!(
            super::run::unusable_mtime(&files, &[FileState::absent(), st(bad)]),
            Some(BLOG),
            "{:?}",
            bad
        );
    }
    // A missing observation is never read as "nothing to check".
    assert!(super::run::unusable_mtime(&files, &[st(good)]).is_some());
}

#[test]
fn r0_od6_a_later_plan_or_audit_after_an_unconfirmed_start_reports_no_success() {
    use crate::executor::FsEventAction as A;
    let fake = r0_host(1, true).with_fs_event(
        "systemctl",
        "start",
        0,
        vec![A::WriteInPlace {
            path: BLOG.into(),
            data: b"# edited by someone else\n".to_vec(),
        }],
    );
    let r = r0_run(fake);
    r0_unconfirmed(&r);
    // The next plan and audit see the state on disk: never compliant,
    // never "no change".
    let s = Setup::new();
    let m = s.model(&two_sites()).unwrap();
    let mut next = host()
        .with_fs_file(PIDFILE, "100\n")
        .with_observations("ps", vec![named(100, "httpd"), ps(&[(201, 100, 0)])]);
    next.fs = r.fake_fs.clone();
    let p = run(&m, Mode::Plan, next.clone());
    for id in ["docs", "blog"] {
        let x = p.resources.iter().find(|x| x.id == id).unwrap();
        assert_eq!(x.change, Change::Changed, "{}: {:?}", id, x.reason);
    }
    let a = run_audit(Engine::new(m.clone(), opts(Mode::Plan, next)).unwrap()).unwrap();
    for x in &a.resources {
        assert_ne!(x.status, AuditResourceStatus::Compliant, "{:?}", x);
    }
}

/// v1.22.0 P2D-F04: a configuration-file type of a plugin needs
/// `/usr/bin/getfattr` too. After a `package` resource that installs `attr`,
/// plan defers it and apply checks and publishes it in the same run.
#[test]
fn p2d_f04_a_plugin_file_after_the_attr_package_is_deferred_then_applied() {
    let s = Setup::new();
    let m = |attr: &str| {
        s.model(&site(DOCS).replace("resources:\n", &format!("resources:\n{attr}")))
            .unwrap()
    };
    let attr = "  - id: tools\n    type: package\n    with: { name: attr, state: present }\n";
    let missing = || {
        let mut t = host();
        t.executables.remove("/usr/bin/getfattr");
        t
    };
    // Without the package resource: refused in plan, as before.
    let r = Engine::new(m(""), opts(Mode::Plan, missing()))
        .unwrap()
        .run();
    let said = match &r {
        Ok(r) => docs(r).reason.clone().unwrap_or_default(),
        Err(e) => e.message.clone(),
    };
    assert!(
        said.contains("the target has no /usr/bin/getfattr"),
        "{said}"
    );
    let r = Engine::new(m(attr), opts(Mode::Plan, missing()))
        .unwrap()
        .run()
        .unwrap();
    let d = docs(&r);
    assert!(d.unknown && !d.is_failure(), "{d:?}");
    assert!(
        d.reason.as_deref().unwrap().starts_with(
            "parent path check deferred to apply: the target has no /usr/bin/getfattr now, and package resource tools is to install"
        ),
        "{:?}",
        d.reason
    );
    let mut ready = running(host(), true).with_observations("httpd", vec![exited(0, "")]);
    ready.executables.remove("/usr/bin/getfattr");
    let r = Engine::new(m(attr), opts(Mode::Apply, ready))
        .unwrap()
        .run()
        .unwrap();
    assert_eq!(
        r.status,
        crate::engine::AggregateStatus::Success,
        "{:?}",
        r.resources
    );
    assert_eq!(docs(&r).change, Change::Changed);
}
