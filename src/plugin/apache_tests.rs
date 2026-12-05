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

const CATALOG: &str = include_str!("../../plugins/first-party/catalogs/apache-0.1.0.catalog.toml");
const PLUGIN: &str = include_str!("../../plugins/first-party/plugins/apache-0.1.0.plugin.toml");
const PROFILE: &str = include_str!("../../plugins/first-party/profiles/apache-0.1.0.profile.toml");
const PROFILE_FILE: &str = "profiles/apache-0.1.0.profile.toml";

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
            &root.join("catalogs/apache-0.1.0.catalog.toml"),
            CATALOG,
            0o644,
        );
        let plugin = edit(PLUGIN.to_string()).replace(
            &sha256_hex(PROFILE.as_bytes()),
            &sha256_hex(profile.as_bytes()),
        );
        write_mode(
            &root.join("plugins/apache-0.1.0.plugin.toml"),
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
            "format = 1\n\n[[catalog]]\nid = \"apache\"\nversion = \"0.1.0\"\nsha256 = \"{}\"\nattested_observe = []\nattested_validator = {}\nallowed_mutate = {}\n\n[[plugin]]\nid = \"apache\"\nversion = \"0.1.0\"\nsha256 = \"{}\"\n",
            sha256_hex(CATALOG.as_bytes()),
            if self.validator { "[\"check\"]" } else { "[]" },
            if self.handler { "[\"reload\"]" } else { "[]" },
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
                    "0.1.0".into(),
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

const HEAD: &str = "version: 1\nplugins:\n  - { id: apache, version: 0.1.0 }\n";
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

/// Rocky Linux 10 aarch64 with the httpd package's files, the unit active.
fn host() -> FakeTarget {
    let mut t = FakeTarget::rocky10()
        .as_root()
        .with_fake_fs()
        .with_fs_dir("/etc/httpd")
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
        .with_service("httpd.service", ("loaded", "active", "enabled"));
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
    let r = super::describe::describe(&src, "apache", "0.1.0", None).unwrap();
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
    assert_eq!(ops, ["check:validator", "reload:mutate"]);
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
// OS gating: EL10 aarch64 only; Debian/Ubuntu fail closed
// ---------------------------------------------------------------------------

#[test]
fn an_unsupported_os_or_architecture_is_refused() {
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let mut x86 = host();
    x86.arch = "x86_64".into();
    let mut ubuntu = FakeTarget::ubuntu2404().as_root().with_fake_fs();
    ubuntu.arch = "aarch64".into();
    for fake in [FakeTarget::rocky9().as_root().with_fake_fs(), ubuntu, x86] {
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
        d.notes.iter().any(|n| n.contains("plugin=apache@0.1.0")),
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
    let recipe = "version: 1\nplugins:\n  - { id: apache, version: 0.1.0 }\nhandlers:\n  - { id: reload-httpd, type: plugin, plugin: apache, op: reload }\nresources:\n  - id: httpd\n    type: apache.install\n    with: {}\n  - id: docs\n    type: apache.vhost\n    with:\n      name: docs\n      port: [80]\n      server_name: [docs.example.org, www.docs.example.org]\n      document_root: /var/www/docs\n    notify: [reload-httpd]\n    depends_on: [httpd]\n";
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
            "the service was not reloaded again because nothing was restored (it is not running; "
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
        d.ends_with("; the service is not running (Sinter does not start it)"),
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
    assert!(h
        .provenance
        .as_deref()
        .unwrap()
        .contains(" restore_class=needs_start service_after_restore=stopped"));
    assert!(docs(&r)
        .reason
        .as_deref()
        .unwrap()
        .ends_with("; the service is not running (Sinter does not start it)"));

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
        &root.join("catalogs/apache-0.1.0.catalog.toml"),
        CATALOG,
        0o644,
    );
    write_mode(
        &root.join("plugins/apache-0.1.0.plugin.toml"),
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
        "format = 1\n\n[[catalog]]\nid = \"apache\"\nversion = \"0.1.0\"\nsha256 = \"{}\"\nattested_observe = []\nattested_validator = [\"check\"]\nallowed_mutate = [\"reload\"]\n\n[[catalog]]\nid = \"nginx\"\nversion = \"0.1.0\"\nsha256 = \"{}\"\nattested_observe = []\nattested_validator = [\"check\"]\nallowed_mutate = [\"reload\"]\n\n[[plugin]]\nid = \"apache\"\nversion = \"0.1.0\"\nsha256 = \"{}\"\n\n[[plugin]]\nid = \"nginx\"\nversion = \"0.1.0\"\nsha256 = \"{}\"\n",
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
                    "0.1.0".into(),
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
        "version: 1\nplugins:\n  - {{ id: nginx, version: 0.1.0 }}\n  - {{ id: apache, version: 0.1.0 }}\nhandlers:\n  - {{ id: reload-nginx, type: plugin, plugin: nginx, op: reload }}\n  - {{ id: reload-httpd, type: plugin, plugin: apache, op: reload }}\nresources:\n  - id: ndocs\n    type: nginx.site\n    with: {{ name: docs, listen: [8081], root: /var/www/docs, index: [index.html] }}\n    notify: [reload-nginx]\n  - id: docs\n    type: apache.vhost\n    with: {}\n    notify: [reload-httpd]\n    depends_on: [ndocs]\n  - id: fails\n    type: file\n    depends_on: [docs]\n    with:\n      path: /var/lib/p4-missing-parent/x.txt\n      content: x\n",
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
        why.contains("the service is not running after that reload; "),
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
        d.ends_with("; the service is not running (Sinter does not start it)"),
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
