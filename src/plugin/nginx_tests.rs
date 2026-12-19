//! v1.18.0 P3 tests: the Nginx official plugin (format 2, `[type.config]`)
//! on the scripted target: load-time rules, C1, plan, apply through the
//! managed-publication pipeline and the reload handler with its effect
//! probe, audit, OS gating, hard links, and the cross-run "published but not
//! loaded" check (Caddy review H-1 / F-C1).
//!
//! The plugin files are the shipped first-party files; they are registered
//! here in a test format-2 registry (`PluginContext::TestV2`).

use super::protect::sha256_hex;
use super::v2::V2Registry;
use super::*;
use crate::audit::{run_audit, AuditResourceStatus};
use crate::engine::{Engine, Mode, RunOptions, RunReport, TargetSpec};
use crate::executor::{Completion, FakeTarget, Output};
use crate::model::{load_model_with_plugins, Model};
use crate::result::{Change, Execution};
use std::os::unix::fs::PermissionsExt;

const CATALOG: &str = include_str!("../../plugins/first-party/catalogs/nginx-0.1.0.catalog.toml");
const PLUGIN: &str = include_str!("../../plugins/first-party/plugins/nginx-0.1.0.plugin.toml");
const PROFILE: &str = include_str!("../../plugins/first-party/profiles/nginx-0.1.0.profile.toml");
const PROFILE_FILE: &str = "profiles/nginx-0.1.0.profile.toml";

const MAIN: &str = "/etc/nginx/nginx.conf";
const CONFD: &str = "/etc/nginx/conf.d";
const SITE: &str = "/etc/nginx/conf.d/sinter-docs.conf";
const PIDFILE: &str = "/run/nginx.pid";
const MAIN_CONF: &str = "user nginx;\npid /run/nginx.pid;\nevents {}\nhttp {\n    include /etc/nginx/conf.d/*.conf;\n}\n";

struct Setup {
    _tmp: tempfile::TempDir,
    boundary: PathBuf,
    root: PathBuf,
    plugin: String,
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

    /// The shipped plugin (optionally edited), trust attesting the validator
    /// and allowing the handler as asked.
    fn with(edit: impl Fn(String) -> String, validator: bool, handler: bool) -> Setup {
        let tmp = tempfile::tempdir().unwrap();
        let boundary = tmp.path().to_path_buf();
        let root = boundary.join("plugins-root");
        for d in [&root, &root.join("catalogs"), &root.join("plugins")] {
            std::fs::create_dir(d).unwrap();
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        write_mode(
            &root.join("catalogs/nginx-0.1.0.catalog.toml"),
            CATALOG,
            0o644,
        );
        let plugin = edit(PLUGIN.to_string());
        write_mode(
            &root.join("plugins/nginx-0.1.0.plugin.toml"),
            &plugin,
            0o644,
        );
        let s = Setup {
            _tmp: tmp,
            boundary,
            root,
            plugin,
            validator,
            handler,
        };
        s.write_trust();
        s
    }

    fn write_trust(&self) {
        let t = format!(
            "format = 1\n\n[[catalog]]\nid = \"nginx\"\nversion = \"0.1.0\"\nsha256 = \"{}\"\nattested_observe = []\nattested_validator = {}\nallowed_mutate = {}\n\n[[plugin]]\nid = \"nginx\"\nversion = \"0.1.0\"\nsha256 = \"{}\"\n",
            sha256_hex(CATALOG.as_bytes()),
            if self.validator { "[\"check\"]" } else { "[]" },
            if self.handler { "[\"reload\"]" } else { "[]" },
            sha256_hex(self.plugin.as_bytes())
        );
        write_mode(&self.root.join("trust.toml"), &t, 0o600);
    }

    fn ctx(&self) -> PluginContext {
        let mut registry = FIRST_PARTY_CATALOGS.to_vec();
        if !registry.iter().any(|c| c.id == "nginx") {
            registry.push(FirstPartyCatalog {
                id: "nginx",
                version: "0.1.0",
                sha256: Box::leak(sha256_hex(CATALOG.as_bytes()).into_boxed_str()),
            });
        }
        PluginContext::TestV2 {
            root: self.root.clone(),
            boundary: self.boundary.clone(),
            registry,
            v2: V2Registry {
                plugins: vec![(
                    "nginx".into(),
                    "0.1.0".into(),
                    sha256_hex(self.plugin.as_bytes()),
                )],
                data: vec![(
                    PROFILE_FILE.into(),
                    sha256_hex(PROFILE.as_bytes()),
                    PROFILE.as_bytes().to_vec(),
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

const HEAD: &str = "version: 1\nplugins:\n  - { id: nginx, version: 0.1.0 }\n";
const HANDLER: &str =
    "handlers:\n  - { id: reload-nginx, type: plugin, plugin: nginx, op: reload }\n";

fn site(with: &str) -> String {
    format!(
        "{}{}resources:\n  - id: docs\n    type: nginx.site\n    with: {}\n    notify: [reload-nginx]\n",
        HEAD, HANDLER, with
    )
}

const DOCS: &str = "{ name: docs, listen: [8081], root: /var/www/docs, index: [index.html] }";

fn rendered() -> String {
    format!(
        "{}server {{\n    listen 8081;\n    root /var/www/docs;\n    index index.html;\n}}\n",
        super::nginx::HEADER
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

/// Rocky Linux 10 aarch64 with the nginx package's files, the unit active.
fn host() -> FakeTarget {
    let mut t = FakeTarget::rocky10()
        .as_root()
        .with_fake_fs()
        .with_fs_dir("/etc/nginx")
        .with_fs_dir(CONFD)
        .with_fs_file(MAIN, MAIN_CONF)
        .with_fs_dir("/usr/share")
        .with_fs_dir("/usr/share/nginx")
        .with_fs_dir("/usr/share/nginx/modules")
        .with_fs_dir("/var")
        .with_fs_dir("/var/www")
        .with_fs_dir("/var/log")
        .with_fs_dir("/var/log/nginx")
        .with_fs_dir("/run")
        .with_fs_file(
            "/var/log/nginx/error.log",
            "2026/10/02 00:00:00 [notice] 1#1: start\n",
        )
        .with_service("nginx.service", ("loaded", "active", "enabled"));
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

fn docs(r: &RunReport) -> &crate::result::ResourceResult {
    r.resources.iter().find(|r| r.id == "docs").unwrap()
}

/// `ps -o pid=,ppid=,etimes=` rows.
fn ps(rows: &[(u32, u32, u64)]) -> Output {
    let text: String = rows
        .iter()
        .map(|(p, pp, e)| format!("{:>7} {:>7} {:>7}\n", p, pp, e))
        .collect();
    exited(0, &text)
}

/// The epoch second of the scripted filesystem's `stat_time(t)`
/// (2026-10-02 + t seconds, UTC).
fn fake_epoch(t: u64) -> i64 {
    super::probe::timestamp_epoch("2026-10-02 00:00:00.000000000 +0000").unwrap() + t as i64
}

// ---------------------------------------------------------------------------
// Load-time rules
// ---------------------------------------------------------------------------

#[test]
fn the_shipped_plugin_loads_and_its_examples_check() {
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let r = m.resources.iter().find(|r| r.id == "docs").unwrap();
    assert_eq!(r.type_, "nginx.site");
    let set = m.plugins.as_deref().unwrap();
    let (_, t) = set.config_type("nginx.site").unwrap();
    for e in &t.examples {
        t.check_values(&e.with, "example").unwrap();
    }
    let (_, i) = set.expansion_type("nginx.install").unwrap();
    for e in &i.examples {
        i.check_values(&e.with, "example").unwrap();
    }
}

#[test]
fn a_site_must_notify_the_reload_handler() {
    let s = Setup::new();
    let none = format!(
        "{}{}resources:\n  - id: docs\n    type: nginx.site\n    with: {}\n",
        HEAD, HANDLER, DOCS
    );
    let e = msg(s.model(&none));
    assert!(e.starts_with("schema_refused: "), "{}", e);
    assert!(
        e.contains("must notify a plugin handler of operation reload"),
        "{}",
        e
    );
    // A handler of another operation does not count.
    let wrong = format!(
        "{}handlers:\n  - {{ id: reload-nginx, type: plugin, plugin: nginx, op: check }}\nresources:\n  - id: docs\n    type: nginx.site\n    with: {}\n    notify: [reload-nginx]\n",
        HEAD, DOCS
    );
    assert!(s.model(&wrong).is_err());
}

#[test]
fn templates_and_values_outside_the_profile_are_refused_at_load() {
    let s = Setup::new();
    let e = msg(s.model(&site(
        "{ name: docs, listen: [8081], root: \"{{ docroot }}\" }",
    )));
    assert!(e.contains("docroot"), "{}", e);
    let e = msg(s.model(&site("{ name: docs, listen: [8081], root: /etc/nginx }")));
    assert!(e.contains("root"), "{}", e);
    let e = msg(s.model(&site("{ name: docs, listen: [0], root: /var/www/docs }")));
    assert!(e.contains("listen"), "{}", e);
    let e = msg(s.model(&site(
        "{ name: docs, listen: [80], root: /var/www/docs, server_name: [\"a;b\"] }",
    )));
    assert!(e.contains("server_name"), "{}", e);
    // `{{ }}` in the plugin definition itself is refused.
    let t = Setup::with(
        |b| {
            b.replace(
                "root = \"/var/www/docs\", index",
                "root = \"{{ x }}\", index",
            )
        },
        true,
        true,
    );
    let e = msg(t.model(&site(DOCS)));
    assert!(e.contains("{{ }}"), "{}", e);
    // And at the type boundary, whatever produced the value.
    let set = s.model(&site(DOCS)).unwrap().plugins.unwrap();
    let (_, ty) = set.config_type("nginx.site").unwrap();
    let mut w = ty.examples[0].with.clone();
    w.insert("root".into(), crate::value::Value::Str("{{ x }}".into()));
    let e = ty.check_values(&w, "docs").unwrap_err().message;
    assert!(
        e.starts_with("schema_refused: ") && e.contains("{{ }}"),
        "{}",
        e
    );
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

// ---------------------------------------------------------------------------
// Plan and audit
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
        d.notes.iter().any(|n| n.contains("plugin=nginx@0.1.0")),
        "{:?}",
        d.notes
    );
    let diff = d.diff.as_ref().unwrap();
    assert!(format!("{:?}", diff).contains("listen 8081"), "{:?}", diff);
    let fs = r.fake_fs.unwrap();
    assert!(fs.file_bytes(SITE).is_none());
    // Plan neither validates nor reloads.
    assert!(!r.commands.iter().any(|c| c.program.ends_with("nginx")
        || (c.program.ends_with("systemctl") && c.args.iter().any(|a| a == "reload"))));
    assert!(r.handlers_run.is_empty());
}

#[test]
fn an_unsupported_os_or_architecture_is_refused() {
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let mut x86 = host();
    x86.arch = "x86_64".into();
    for fake in [
        FakeTarget::rocky9().as_root().with_fake_fs(),
        FakeTarget::ubuntu2404().as_root().with_fake_fs(),
        x86,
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

/// v1.20.0 NR-13: 0.1.1 is 0.1.0 with one more measured architecture. The
/// operations and types are the same, 0.1.0 keeps its bytes and its refusal,
/// and nothing else is admitted.
#[test]
fn version_011_adds_only_rocky_10_x86_64() {
    use super::osprofile::{verify, HostFacts, OsProfiles};
    let admits = |p: &OsProfiles, h: HostFacts<'_>| p.profiles.values().any(|o| o.matches(h));
    let body = |s: &str| -> String {
        s.lines()
            .filter(|l| !l.starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let c = include_str!("../../plugins/first-party/catalogs/nginx-0.1.1.catalog.toml");
    let f = include_str!("../../plugins/first-party/profiles/nginx-0.1.1.profile.toml");
    let p = include_str!("../../plugins/first-party/plugins/nginx-0.1.1.plugin.toml");
    assert_eq!(body(c).replace("0.1.1", "0.1.0"), body(CATALOG));
    assert_eq!(
        body(f).replace("[\"aarch64\", \"x86_64\"]", "[\"aarch64\"]"),
        body(PROFILE)
    );
    assert_eq!(
        p.replace("0.1.1", "0.1.0")
            .replace(&sha256_hex(f.as_bytes()), &sha256_hex(PROFILE.as_bytes())),
        PLUGIN
    );
    let old = verify(
        PROFILE.as_bytes(),
        PROFILE_FILE,
        &sha256_hex(PROFILE.as_bytes()),
        "nginx",
    )
    .unwrap();
    let new = verify(
        f.as_bytes(),
        "profiles/nginx-0.1.1.profile.toml",
        &sha256_hex(f.as_bytes()),
        "nginx",
    )
    .unwrap();
    for (os_id, family, version, arch, in_old, in_new) in [
        ("rocky", "redhat", "10.3", "aarch64", true, true),
        ("rocky", "redhat", "10.3", "x86_64", false, true),
        ("rocky", "redhat", "9.9", "x86_64", false, false),
        ("almalinux", "redhat", "10.3", "x86_64", false, false),
        ("rhel", "redhat", "10.3", "x86_64", false, false),
        ("ubuntu", "debian", "24.04", "x86_64", false, false),
    ] {
        let h = HostFacts {
            os_id,
            family,
            version,
            arch,
        };
        let got = (admits(&old, h), admits(&new, h));
        assert_eq!(got, (in_old, in_new), "{os_id} {version} {arch}");
    }
}

#[test]
fn a_main_configuration_without_the_managed_include_is_refused() {
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let fake = host().with_fs_file(MAIN, "events {}\nhttp {\n}\n");
    let e = run_err(&m, Mode::Plan, fake);
    assert!(
        e.message.contains(
            "path_refused: the main configuration has no include of the managed directory"
        ),
        "{}",
        e.message
    );
}

#[test]
fn a_managed_file_with_several_hard_links_is_refused_in_plan() {
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let mut fake = host().with_fs_file(SITE, &rendered());
    fake.fs
        .as_mut()
        .unwrap()
        .put_hardlink(SITE, "/root/copy.conf");
    // The shared-directory reader refuses it already (observe_failed); the
    // config view and the pipeline refuse it again (path_refused) should a
    // reader ever report it.
    let e = run_err(&m, Mode::Plan, fake);
    assert!(e.message.contains("has 2 hard links"), "{}", e.message);
}

#[test]
fn audit_reports_compliance_and_drift_of_the_file() {
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let audit = |fake: FakeTarget| {
        let rep = run_audit(Engine::new(m.clone(), opts(Mode::Plan, fake)).unwrap()).unwrap();
        rep.resources.into_iter().find(|r| r.id == "docs").unwrap()
    };
    // Absent: drift. The file and mode are drift dimensions of their own.
    let a = audit(host());
    assert_eq!(a.status, AuditResourceStatus::Drift, "{:?}", a);
    let mut fake = host();
    fake.fs
        .as_mut()
        .unwrap()
        .put_file(SITE, rendered().as_bytes(), 0o666, 0, 0);
    let a = audit(fake);
    assert_eq!(a.status, AuditResourceStatus::Drift, "{:?}", a);
    // The file matches but no master runs (no pidfile): the running
    // configuration is not shown, so it is drift on runtime, never
    // compliant (OD-C9, WA-08).
    let a = audit(host().with_fs_file(SITE, &rendered()));
    assert_eq!(a.status, AuditResourceStatus::Drift, "{:?}", a);
    assert_eq!(a.details.len(), 1, "{:?}", a);
    assert_eq!(a.details[0].dimension, "runtime");
    assert!(
        a.details[0].observed.contains("no running master"),
        "{:?}",
        a
    );
    // The file matches and the running generation started after it.
    let (fake, _) = loaded_host(40, 0);
    let a = audit(fake);
    assert_eq!(a.status, AuditResourceStatus::Compliant, "{:?}", a);
}

// ---------------------------------------------------------------------------
// Published but not loaded (H-1 / F-C1): the read-only load check
// ---------------------------------------------------------------------------

/// A host whose site file is already desired (written at fake tick `t`) and
/// whose master 100 has workers of the given ages; the target clock reads
/// `now` (epoch seconds).
fn loaded_host(worker_age: u64, now: i64) -> (FakeTarget, i64) {
    let mut fake = host()
        .with_fs_file(PIDFILE, "100\n")
        .with_fs_file(SITE, &rendered());
    let mtime_tick = fake
        .fs
        .as_ref()
        .unwrap()
        .mtime_tick(SITE)
        .expect("site file");
    let mtime = fake_epoch(mtime_tick);
    let _ = now;
    fake = fake
        .with_observations(
            "ps",
            vec![
                ps(&[(100, 1, 9000)]),
                ps(&[(101, 100, worker_age), (102, 100, worker_age)]),
            ],
        )
        .with_observations("date", vec![exited(0, &format!("{}\n", mtime + 50))]);
    (fake, mtime)
}

#[test]
fn the_load_check_reports_a_published_file_the_running_service_has_not_loaded() {
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    // Workers 60 s old, clock 50 s after the file: they started 10 s before
    // the publication (an earlier reload failed or never ran).
    let (fake, _) = loaded_host(60, 0);
    let r = run(&m, Mode::Plan, fake);
    let d = docs(&r);
    assert_eq!(d.execution, Execution::Succeeded, "{:?}", d.reason);
    assert_eq!(d.change, Change::Changed, "{:?}", d.reason);
    let why = d.reason.as_deref().unwrap();
    assert!(why.starts_with("reload pending: "), "{}", why);
    assert!(
        why.contains("started 10 s before the file was last modified"),
        "{}",
        why
    );
    assert!(
        d.notes.iter().any(|n| n.contains("reload_pending=yes")),
        "{:?}",
        d.notes
    );
    // Workers 40 s old: started 10 s after the file: loaded, unchanged.
    let (fake, _) = loaded_host(40, 0);
    let r = run(&m, Mode::Plan, fake);
    let d = docs(&r);
    assert_eq!(d.change, Change::None, "{:?}", d.reason);
    assert!(
        d.notes.iter().any(|n| n.contains("runtime=loaded")),
        "{:?}",
        d.notes
    );
    // Audit says the same.
    let (fake, _) = loaded_host(60, 0);
    let rep = run_audit(Engine::new(m.clone(), opts(Mode::Plan, fake)).unwrap()).unwrap();
    let a = rep.resources.iter().find(|r| r.id == "docs").unwrap();
    assert_eq!(a.status, AuditResourceStatus::Drift, "{:?}", a);
    assert!(format!("{:?}", a).contains("runtime"), "{:?}", a);
}

#[test]
fn an_undecidable_load_check_is_never_reported_as_loaded() {
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    // The pidfile names a process that is not running.
    let fake = host()
        .with_fs_file(PIDFILE, "100\n")
        .with_fs_file(SITE, &rendered())
        .with_observations("ps", vec![exited(1, "")]);
    let r = run(&m, Mode::Plan, fake);
    let d = docs(&r);
    assert_eq!(d.change, Change::Changed, "{:?}", d.reason);
    assert!(
        d.reason.as_deref().unwrap().contains("unknown: "),
        "{:?}",
        d.reason
    );
    // No pidfile: no running master; the file is read at start (unchanged).
    let r = run(&m, Mode::Plan, host().with_fs_file(SITE, &rendered()));
    let d = docs(&r);
    assert_eq!(d.change, Change::None, "{:?}", d.reason);
    assert!(
        d.notes.iter().any(|n| n.contains("no running master")),
        "{:?}",
        d.notes
    );
}

// ---------------------------------------------------------------------------
// Apply: pipeline, handler, effect probe
// ---------------------------------------------------------------------------

/// A running master 100: before the handler workers 101/102, after it a new
/// generation 201 (or, `reloaded = false`, still the old workers).
fn running(fake: FakeTarget, reloaded: bool) -> FakeTarget {
    let master = || ps(&[(100, 1, 9000)]);
    let old = || ps(&[(101, 100, 500), (102, 100, 500)]);
    let new = || ps(&[(201, 100, 0)]);
    let mut q = vec![master(), old()];
    // Polls: the first at 0 s (pending), then one per recorded second, up to
    // the deadline plus drain allowance (10 + 120 s) when nothing changes.
    let polls = if reloaded { 3 } else { 132 };
    for i in 0..polls {
        q.push(master());
        q.push(if reloaded {
            let _ = i;
            new()
        } else {
            ps(&[(101, 100, 500 + i), (102, 100, 500 + i)])
        });
    }
    fake.with_fs_file(PIDFILE, "100\n")
        .with_observations("ps", q)
}

#[test]
fn apply_validates_publishes_reloads_and_confirms_the_effect() {
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let fake = running(host(), true).with_observations("nginx", vec![exited(0, "")]);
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
    assert!(
        d.notes.iter().any(|n| n.contains("validated=yes")),
        "{:?}",
        d.notes
    );
    let fs = r.fake_fs.as_ref().unwrap();
    assert_eq!(fs.file_bytes(SITE).unwrap(), rendered().as_bytes());
    // The validator ran on the staged tree, never on the live main file.
    let v: Vec<_> = r
        .commands
        .iter()
        .filter(|c| c.program == "/usr/sbin/nginx")
        .collect();
    assert_eq!(v.len(), 1, "{:?}", v);
    assert!(v[0].args.last().unwrap() != MAIN, "{:?}", v[0].args);
    assert_eq!(r.handlers_run.len(), 1, "{:?}", r.handlers_run);
    let h = &r.handlers_run[0];
    assert_eq!(
        h.state,
        crate::result::HandlerOutcomeState::Succeeded,
        "{:?}",
        h
    );
    let txt = format!("{:?}", h);
    assert!(
        txt.contains("probe=worker_generation verdict=effective"),
        "{}",
        txt
    );
    assert!(
        txt.contains("error-log criterion skipped: no new error-log bytes"),
        "{}",
        txt
    );
}

#[test]
fn a_validation_failure_publishes_nothing_and_reloads_nothing() {
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let fake = running(host(), true).with_observations("nginx", vec![exited(1, "")]);
    let r = run(&m, Mode::Apply, fake);
    let d = docs(&r);
    assert_eq!(d.execution, Execution::Failed, "{:?}", d.reason);
    assert!(
        d.reason.as_deref().unwrap().contains("validation_failed: "),
        "{:?}",
        d.reason
    );
    assert!(r.fake_fs.as_ref().unwrap().file_bytes(SITE).is_none());
    assert!(
        r.handlers_run
            .iter()
            .all(|h| h.state == crate::result::HandlerOutcomeState::NotRun),
        "{:?}",
        r.handlers_run
    );
    assert!(!r
        .commands
        .iter()
        .any(|c| c.program.ends_with("systemctl") && c.args.iter().any(|a| a == "reload")));
}

/// The ps answers of the read-only load check: master 100 and workers of
/// age `age`; the target clock `now`.
fn load_check(age: u64, now: i64) -> (Vec<Output>, Output) {
    (
        vec![
            ps(&[(100, 1, 9000)]),
            ps(&[(101, 100, age), (102, 100, age)]),
        ],
        exited(0, &format!("{}\n", now)),
    )
}

#[test]
fn a_reload_that_does_not_take_effect_fails_and_the_next_runs_report_it() {
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    // Run 1: published, but the old workers keep serving (PoC T6). The
    // restore (OD-P4) is refused because the previous configuration no
    // longer validates (the second validator answer), so nothing is
    // restored and the divergence stays (WA-08 scenario 6).
    let fake =
        running(host(), false).with_observations("nginx", vec![exited(0, ""), exited(1, "")]);
    let r1 = run(&m, Mode::Apply, fake);
    assert_eq!(docs(&r1).change, Change::Changed);
    let h = &r1.handlers_run[0];
    assert_eq!(
        h.state,
        crate::result::HandlerOutcomeState::Failed,
        "{:?}",
        h
    );
    let why = h.reason.as_deref().unwrap();
    assert!(why.contains("reload_not_effective: "), "{}", why);
    assert!(why.contains("restore_impossible: "), "{}", why);
    assert!(
        why.contains("the previous configuration was not accepted"),
        "{}",
        why
    );
    assert!(why.contains("the original failure stands"), "{}", why);
    assert!(why.contains(super::run::NOT_RESTORED_MARK), "{}", why);
    assert_eq!(
        r1.commands
            .iter()
            .filter(|c| c.program.ends_with("systemctl") && c.args.iter().any(|a| a == "reload"))
            .count(),
        1,
        "no second reload when nothing was restored"
    );
    assert_eq!(r1.status, crate::engine::AggregateStatus::ApplyFailed);
    let fs1 = r1.fake_fs.clone().unwrap();
    assert_eq!(fs1.file_bytes(SITE).unwrap(), rendered().as_bytes());
    let mtime = fake_epoch(fs1.mtime_tick(SITE).unwrap());

    // The workers still running started before the publication.
    let next = |extra_ps: Vec<Output>, nginx: Vec<Output>| {
        let mut f = host().with_fs_file(PIDFILE, "100\n");
        f.fs = Some(fs1.clone());
        let (mut q, date) = load_check(600, mtime + 30);
        q.extend(extra_ps);
        f.with_observations("ps", q)
            .with_observations("date", vec![date])
            .with_observations("nginx", nginx)
    };
    // Run 2 (plan): reload pending, not "no change".
    let r2 = run(&m, Mode::Plan, next(vec![], vec![]));
    let d2 = docs(&r2);
    assert_eq!(d2.change, Change::Changed, "{:?}", d2.reason);
    assert!(d2
        .reason
        .as_deref()
        .unwrap()
        .starts_with("reload pending: "));
    // Audit: drift on the runtime dimension.
    let rep =
        run_audit(Engine::new(m.clone(), opts(Mode::Plan, next(vec![], vec![]))).unwrap()).unwrap();
    let a = rep.resources.iter().find(|r| r.id == "docs").unwrap();
    assert_eq!(a.status, AuditResourceStatus::Drift, "{:?}", a);
    assert_eq!(a.details.len(), 1, "{:?}", a);
    assert_eq!(a.details[0].dimension, "runtime");

    // Run 3 (apply): nothing written, the live tree validated again, the
    // handler runs and its probe decides.
    let master = || ps(&[(100, 1, 9000)]);
    let mut handler_ps = vec![master(), ps(&[(101, 100, 600), (102, 100, 600)])];
    for _ in 0..2 {
        handler_ps.push(master());
        handler_ps.push(ps(&[(301, 100, 0)]));
    }
    let r3 = run(&m, Mode::Apply, next(handler_ps, vec![exited(0, "")]));
    let d3 = docs(&r3);
    assert_eq!(d3.execution, Execution::Succeeded, "{:?}", d3.reason);
    assert_eq!(d3.change, Change::Changed);
    assert!(d3
        .reason
        .as_deref()
        .unwrap()
        .starts_with("reload pending: nothing was written"));
    assert!(
        d3.notes
            .iter()
            .any(|n| n.contains("validated=yes") && n.contains("published=none")),
        "{:?}",
        d3.notes
    );
    let fs3 = r3.fake_fs.as_ref().unwrap();
    assert_eq!(
        fs3.mtime_tick(SITE),
        fs1.mtime_tick(SITE),
        "the file was not rewritten"
    );
    assert_eq!(
        r3.commands
            .iter()
            .filter(|c| c.program == "/usr/sbin/nginx")
            .count(),
        1
    );
    let h3 = &r3.handlers_run[0];
    assert_eq!(
        h3.state,
        crate::result::HandlerOutcomeState::Succeeded,
        "{:?}",
        h3
    );

    // Run 3' (apply) when the live tree no longer validates: failed, no
    // reload, never success.
    let r4 = run(&m, Mode::Apply, next(vec![], vec![exited(1, "")]));
    let d4 = docs(&r4);
    assert_eq!(d4.execution, Execution::Failed, "{:?}", d4.reason);
    assert!(
        d4.reason
            .as_deref()
            .unwrap()
            .contains("validation_failed: "),
        "{:?}",
        d4.reason
    );
    assert!(!r4
        .commands
        .iter()
        .any(|c| c.program.ends_with("systemctl") && c.args.iter().any(|a| a == "reload")));
}

/// An ineffective first reload (as `running(_, false)`), then the restore:
/// the master check, and the second reload's probe sees a new generation
/// (`effective`) or the old workers again. One ps queue for the whole run.
fn after_restore(effective: bool) -> FakeTarget {
    let master = || ps(&[(100, 1, 9000)]);
    let mut q = vec![master(), ps(&[(101, 100, 500), (102, 100, 500)])];
    // The first probe polls at 0..=130 s (deadline 10 s + drain 120 s).
    for i in 0..131 {
        q.push(master());
        q.push(ps(&[(101, 100, 500 + i), (102, 100, 500 + i)]));
    }
    q.extend([master(), master(), ps(&[(101, 100, 700), (102, 100, 700)])]);
    let polls = if effective { 3 } else { 132 };
    for i in 0..polls {
        q.push(master());
        q.push(if effective {
            ps(&[(401, 100, 0)])
        } else {
            ps(&[(101, 100, 700 + i), (102, 100, 700 + i)])
        });
    }
    host()
        .with_fs_file(PIDFILE, "100\n")
        .with_observations("ps", q)
}

#[test]
fn a_failed_reload_restores_the_previous_configuration_and_stays_failed() {
    // WA-08 scenarios 3/4 and 5 (FakeTarget): a new site published, the
    // reload not effective, the created file removed again (its previous
    // state was "absent"), the previous configuration validated first, one
    // more reload confirmed by the probe. The handler and the run stay
    // failed.
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let fake = after_restore(true).with_observations("nginx", vec![exited(0, ""), exited(0, "")]);
    let r = run(&m, Mode::Apply, fake);
    let h = &r.handlers_run[0];
    assert_eq!(
        h.state,
        crate::result::HandlerOutcomeState::Failed,
        "{:?}",
        h
    );
    let why = h.reason.as_deref().unwrap();
    assert!(why.contains("reload_not_effective: "), "{}", why);
    assert!(
        why.starts_with("handler reload-nginx: reload_not_effective: "),
        "{}",
        why
    );
    assert!(
        why.contains("; restored: resources docs: restored: "),
        "{}",
        why
    );
    assert!(
        why.contains("reloaded on the previous configuration and the effect probe confirmed it"),
        "{}",
        why
    );
    assert!(why.contains("the original failure stands"), "{}", why);
    assert!(!why.contains(super::run::NOT_RESTORED_MARK), "{}", why);
    let txt = format!("{:?}", h);
    assert!(txt.contains("restore_reload_verdict=effective"), "{}", txt);
    assert_eq!(r.status, crate::engine::AggregateStatus::ApplyFailed);
    assert!(r.fake_fs.as_ref().unwrap().file_bytes(SITE).is_none());
    assert_eq!(
        r.commands
            .iter()
            .filter(|c| c.program == "/usr/sbin/nginx")
            .count(),
        2,
        "the previous configuration was validated before the restore"
    );
    assert_eq!(
        r.commands
            .iter()
            .filter(|c| c.program.ends_with("systemctl") && c.args.iter().any(|a| a == "reload"))
            .count(),
        2
    );
}

#[test]
fn two_sites_of_one_notification_restore_together_with_one_more_reload() {
    // R3-M1 (FakeTarget): two sites notify the same handler; one replaces an
    // existing file, the other is new. The reload is not effective, so both
    // publications are restored as one set (one validation of the previous
    // tree, one more reload), never one of them alone.
    let s = Setup::new();
    let body = format!(
        "{}{}resources:\n  - id: docs\n    type: nginx.site\n    with: {}\n    notify: [reload-nginx]\n  - id: blog\n    type: nginx.site\n    with: {}\n    notify: [reload-nginx]\n",
        HEAD,
        HANDLER,
        DOCS,
        "{ name: blog, listen: [8082], root: /var/www/blog, index: [index.html] }"
    );
    let m = s.model(&body).unwrap();
    let blog = "/etc/nginx/conf.d/sinter-blog.conf";
    let old = format!(
        "{}server {{\n    listen 8090;\n    root /var/www/blog;\n    index index.html;\n}}\n",
        super::nginx::HEADER
    );
    let fake = after_restore(true)
        .with_fs_file(blog, &old)
        .with_observations("nginx", vec![exited(0, ""), exited(0, ""), exited(0, "")]);
    let r = run(&m, Mode::Apply, fake);
    assert_eq!(r.handlers_run.len(), 1, "{:?}", r.handlers_run);
    let h = &r.handlers_run[0];
    assert_eq!(
        h.state,
        crate::result::HandlerOutcomeState::Failed,
        "{:?}",
        h
    );
    let why = h.reason.as_deref().unwrap();
    assert!(
        why.contains("; restored: resources docs, blog: restored: "),
        "{}",
        why
    );
    assert!(why.contains("the original failure stands"), "{}", why);
    assert_eq!(r.status, crate::engine::AggregateStatus::ApplyFailed);
    let fs = r.fake_fs.as_ref().unwrap();
    assert!(fs.file_bytes(SITE).is_none());
    assert_eq!(fs.file_bytes(blog).unwrap(), old.as_bytes());
    assert_eq!(
        r.commands
            .iter()
            .filter(|c| c.program == "/usr/sbin/nginx")
            .count(),
        3,
        "two publications validated, the previous tree validated once"
    );
    assert_eq!(
        r.commands
            .iter()
            .filter(|c| c.program.ends_with("systemctl") && c.args.iter().any(|a| a == "reload"))
            .count(),
        2,
        "one reload for the change, one for the restored set"
    );
}

#[test]
fn a_restore_the_service_does_not_confirm_is_restore_failed() {
    // WA-08 scenario 6 (FakeTarget): files restored, but the second reload
    // is not effective either.
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let fake = after_restore(false).with_observations("nginx", vec![exited(0, ""), exited(0, "")]);
    let r = run(&m, Mode::Apply, fake);
    let h = &r.handlers_run[0];
    assert_eq!(
        h.state,
        crate::result::HandlerOutcomeState::Failed,
        "{:?}",
        h
    );
    let why = h.reason.as_deref().unwrap();
    assert!(why.contains("; restore_failed: "), "{}", why);
    assert!(
        why.contains("did not come back on the previous configuration"),
        "{}",
        why
    );
    // Every file holds its previous state again: no "published files stay
    // on disk" text, the unconfirmed running state instead.
    assert!(!why.contains(super::run::NOT_RESTORED_MARK), "{}", why);
    assert!(why.contains(super::run::RESTORED_NOT_CONFIRMED), "{}", why);
    assert!(r.fake_fs.as_ref().unwrap().file_bytes(SITE).is_none());
    assert_eq!(r.status, crate::engine::AggregateStatus::ApplyFailed);
}

#[test]
fn a_second_apply_after_an_effective_reload_changes_nothing() {
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let fake = running(host(), true).with_observations("nginx", vec![exited(0, "")]);
    let r1 = run(&m, Mode::Apply, fake);
    let fs1 = r1.fake_fs.clone().unwrap();
    let mtime = fake_epoch(fs1.mtime_tick(SITE).unwrap());
    // The new generation started 2 s after the publication.
    let mut f = host().with_fs_file(PIDFILE, "100\n");
    f.fs = Some(fs1);
    let (q, date) = load_check(28, mtime + 30);
    let r2 = run(
        &m,
        Mode::Apply,
        f.with_observations("ps", q)
            .with_observations("date", vec![date]),
    );
    let d = docs(&r2);
    assert_eq!(d.execution, Execution::Succeeded, "{:?}", d.reason);
    assert_eq!(d.change, Change::None, "{:?}", d.reason);
    assert!(r2
        .handlers_run
        .iter()
        .all(|h| h.state == crate::result::HandlerOutcomeState::NotRun));
    assert!(!r2.commands.iter().any(|c| c.program == "/usr/sbin/nginx"));
}

#[test]
fn describe_and_list_show_the_embedded_nginx_plugin() {
    let src = super::describe::Sources::release();
    let r = super::describe::describe(&src, "nginx", "0.1.0", None).unwrap();
    assert_eq!(r.plugin.format, 2);
    let names: Vec<&str> = r.plugin.types.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, ["nginx.install", "nginx.site"]);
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
fn the_guide_recipe_loads_and_plans_on_the_supported_host() {
    let s = Setup::new();
    let recipe = "version: 1\nplugins:\n  - { id: nginx, version: 0.1.0 }\nhandlers:\n  - { id: reload-nginx, type: plugin, plugin: nginx, op: reload }\nresources:\n  - id: nginx\n    type: nginx.install\n    with: {}\n  - id: docs\n    type: nginx.site\n    with:\n      name: docs\n      listen: [80]\n      server_name: [docs.example.org]\n      root: /var/www/docs\n      index: [index.html]\n    notify: [reload-nginx]\n    depends_on: [nginx]\n";
    let m = s.model(recipe).unwrap();
    let ids: Vec<&str> = m.resources.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, ["nginx/package", "nginx/service", "docs"]);
    let r = run(&m, Mode::Plan, host().with_package("nginx"));
    for x in &r.resources {
        assert_eq!(x.execution, Execution::Succeeded, "{} {:?}", x.id, x.reason);
    }
    assert_eq!(docs(&r).change, Change::Changed);
}

#[test]
fn a_refused_or_undecided_reload_is_never_success_and_unmanaged_files_stay() {
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let other = "server {\n    listen 9090;\n}\n";
    // The handler program refuses (systemctl exits 1: the unit is unknown).
    let mut fake = running(host(), true)
        .with_fs_file("/etc/nginx/conf.d/other.conf", other)
        .with_observations("nginx", vec![exited(0, ""), exited(1, "")]);
    fake.services.remove("nginx.service");
    let r = run(&m, Mode::Apply, fake);
    let h = &r.handlers_run[0];
    assert_eq!(
        h.state,
        crate::result::HandlerOutcomeState::Failed,
        "{:?}",
        h
    );
    let why = h.reason.as_deref().unwrap();
    assert!(why.contains("reload_failed: "), "{}", why);
    // AUDIT-P3 L-7: the previous configuration is answered explicitly
    // (refused), so the restore is impossible and nothing is written.
    assert!(why.contains("; restore_impossible: "), "{}", why);
    assert!(
        why.contains("the previous configuration was not accepted"),
        "{}",
        why
    );
    assert!(why.contains(super::run::NOT_RESTORED_MARK), "{}", why);
    let fs = r.fake_fs.as_ref().unwrap();
    // The unmanaged file and the main file are byte-identical.
    assert_eq!(
        fs.file_bytes("/etc/nginx/conf.d/other.conf").unwrap(),
        other.as_bytes()
    );
    assert_eq!(fs.file_bytes(MAIN).unwrap(), MAIN_CONF.as_bytes());
    assert_eq!(r.status, crate::engine::AggregateStatus::ApplyFailed);

    // The master process is gone after the handler (the listing for the
    // pidfile's process answers no such process).
    let q = vec![ps(&[(100, 1, 9000)]), ps(&[(101, 100, 500)]), exited(1, "")];
    let fake = host()
        .with_fs_file(PIDFILE, "100\n")
        .with_observations("ps", q)
        .with_observations("nginx", vec![exited(0, ""), exited(1, "")]);
    let r = run(&m, Mode::Apply, fake);
    let h = &r.handlers_run[0];
    assert_eq!(
        h.state,
        crate::result::HandlerOutcomeState::Failed,
        "{:?}",
        h
    );
    assert!(
        h.reason.as_deref().unwrap().contains("reload_failed: "),
        "{:?}",
        h
    );
    assert!(
        h.reason
            .as_deref()
            .unwrap()
            .contains("; restore_impossible: "),
        "{:?}",
        h
    );

    // Unparseable process listing after the handler: indeterminate.
    let q = vec![
        ps(&[(100, 1, 9000)]),
        ps(&[(101, 100, 500)]),
        ps(&[(100, 1, 9000)]),
        exited(0, "garbage line\n"),
    ];
    let fake = host()
        .with_fs_file(PIDFILE, "100\n")
        .with_observations("ps", q)
        .with_observations("nginx", vec![exited(0, ""), exited(1, "")]);
    let r = run(&m, Mode::Apply, fake);
    let h = &r.handlers_run[0];
    assert_eq!(
        h.state,
        crate::result::HandlerOutcomeState::Indeterminate,
        "{:?}",
        h
    );
    let why = h.reason.as_deref().unwrap();
    assert!(why.contains("reload_unknown: "), "{}", why);
    assert!(why.contains("; restore_impossible: "), "{}", why);
    assert_eq!(r.status, crate::engine::AggregateStatus::Indeterminate);
}

// ---------------------------------------------------------------------------
// AUDIT-P3 remediation (M-1, M-2, M-3, L-7)
// ---------------------------------------------------------------------------

fn reloads(r: &RunReport) -> usize {
    r.commands
        .iter()
        .filter(|c| c.program.ends_with("systemctl") && c.args.iter().any(|a| a == "reload"))
        .count()
}

fn lost() -> Output {
    Output {
        completion: Completion::Indeterminate {
            started: true,
            reason: "lost".into(),
        },
        stdout: Vec::new(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

const BLOG: &str = "/etc/nginx/conf.d/sinter-blog.conf";
const BLOG_WITH: &str = "{ name: blog, listen: [8082], root: /var/www/blog, index: [index.html] }";

fn two_sites(blog_handler: &str) -> String {
    let handlers = if blog_handler == "reload-nginx" {
        HANDLER.to_string()
    } else {
        format!(
            "handlers:\n  - {{ id: reload-nginx, type: plugin, plugin: nginx, op: reload }}\n  - {{ id: {}, type: plugin, plugin: nginx, op: reload }}\n",
            blog_handler
        )
    };
    format!(
        "{}{}resources:\n  - id: docs\n    type: nginx.site\n    with: {}\n    notify: [reload-nginx]\n  - id: blog\n    type: nginx.site\n    with: {}\n    notify: [{}]\n",
        HEAD, handlers, DOCS, BLOG_WITH, blog_handler
    )
}

fn res<'a>(r: &'a RunReport, id: &str) -> &'a crate::result::ResourceResult {
    r.resources.iter().find(|x| x.id == id).unwrap()
}

#[test]
fn m1_a_restore_that_restored_nothing_does_not_reload_and_says_so() {
    // The auditor's reproduction (AUDIT-P3 M-1): validating the previous
    // configuration does not finish, nothing is restored, so no second
    // reload; the text never claims the previous configuration runs.
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let fake = after_restore(true).with_observations("nginx", vec![exited(0, ""), lost()]);
    let r = run(&m, Mode::Apply, fake);
    let h = &r.handlers_run[0];
    assert_eq!(
        h.state,
        crate::result::HandlerOutcomeState::Indeterminate,
        "{:?}",
        h
    );
    let why = h.reason.as_deref().unwrap();
    assert!(why.contains("; restore_unknown: "), "{}", why);
    assert!(why.contains("nothing was restored"), "{}", why);
    assert!(
        !why.contains("reloaded on the previous configuration"),
        "{}",
        why
    );
    assert!(!why.contains("keeps its previous configuration"), "{}", why);
    assert!(
        why.contains("not reloaded again because not every file is back"),
        "{}",
        why
    );
    assert!(why.contains(super::run::NOT_RESTORED_MARK), "{}", why);
    assert!(
        why.contains("keeps the configuration it had before the reload"),
        "{}",
        why
    );
    assert_eq!(reloads(&r), 1, "no second reload");
    assert!(r.fake_fs.as_ref().unwrap().file_bytes(SITE).is_some());
    assert!(!format!("{:?}", h).contains("restore_reload_verdict"));
    assert_eq!(r.status, crate::engine::AggregateStatus::Indeterminate);
}

#[test]
fn m1_a_partial_restore_does_not_reload_and_lists_what_came_back() {
    // Two sites of one notification; blog replaced an existing file, docs
    // is new. Someone rewrites docs after the restore's re-check: blog is
    // put back, docs is not removed (restore_failed), no second reload.
    let s = Setup::new();
    let m = s.model(&two_sites("reload-nginx")).unwrap();
    let old = format!(
        "{}server {{\n    listen 8090;\n    root /var/www/blog;\n    index index.html;\n}}\n",
        super::nginx::HEADER
    );
    let fake = after_restore(true)
        .with_fs_file(BLOG, &old)
        .with_observations("nginx", vec![exited(0, ""), exited(0, ""), exited(0, "")])
        .with_fs_event(
            "sh",
            "publish",
            2,
            vec![crate::executor::FsEventAction::PutFile {
                path: SITE.into(),
                data: b"# someone else\n".to_vec(),
                mode: 0o644,
                uid: 0,
                gid: 0,
            }],
        );
    let r = run(&m, Mode::Apply, fake);
    let h = &r.handlers_run[0];
    assert_eq!(
        h.state,
        crate::result::HandlerOutcomeState::Failed,
        "{:?}",
        h
    );
    let why = h.reason.as_deref().unwrap();
    assert!(why.contains("; restore_failed: "), "{}", why);
    assert!(
        why.contains(&format!("restored before: {}", BLOG)),
        "{}",
        why
    );
    assert!(why.contains("it is not overwritten"), "{}", why);
    assert!(
        !why.contains("reloaded on the previous configuration"),
        "{}",
        why
    );
    assert!(why.contains(super::run::NOT_RESTORED_MARK), "{}", why);
    assert_eq!(reloads(&r), 1, "no second reload");
    let fs = r.fake_fs.as_ref().unwrap();
    assert_eq!(fs.file_bytes(BLOG).unwrap(), old.as_bytes());
    assert_eq!(fs.file_bytes(SITE).unwrap(), b"# someone else\n");
}

#[test]
fn m2_a_later_resource_failure_restores_without_a_reload() {
    // docs is published, blog's validation fails: the run stops before the
    // handlers. docs is restored (removed: it was new) without a reload.
    let s = Setup::new();
    let m = s.model(&two_sites("reload-nginx")).unwrap();
    let fake = running(host(), true)
        .with_observations("nginx", vec![exited(0, ""), exited(1, ""), exited(0, "")]);
    let r = run(&m, Mode::Apply, fake);
    assert!(r.handlers_run.is_empty(), "{:?}", r.handlers_run);
    assert_eq!(r.handlers_pending, vec!["reload-nginx".to_string()]);
    let d = res(&r, "docs");
    let note = d
        .notes
        .iter()
        .find(|n| n.starts_with("OD-P4: "))
        .expect("note");
    assert!(
        note.contains("handler reload-nginx did not run (the run stopped before the handlers)"),
        "{}",
        note
    );
    assert!(note.contains("resources docs: restored: "), "{}", note);
    // RECHECK3-P3 R3-L1 (v1.18.0 P4): a fact about this run, not a claim
    // that no one else reloaded the service.
    assert!(
        note.contains("Sinter did not reload or restart the service for these files in this run"),
        "{}",
        note
    );
    assert!(!note.contains("no reload is needed"), "{}", note);
    // RECHECK-P3 R-L1 (v1.18.0 P4): the row says it was reverted.
    let docs = r.resources.iter().find(|x| x.id == "docs").unwrap();
    assert!(
        docs.reason
            .as_deref()
            .is_some_and(|m| m.starts_with("reverted without a reload: ")),
        "{:?}",
        docs.reason
    );
    assert_eq!(reloads(&r), 0);
    assert!(r.fake_fs.as_ref().unwrap().file_bytes(SITE).is_none());
    assert_eq!(r.status, crate::engine::AggregateStatus::ApplyFailed);
}

#[test]
fn m2_an_earlier_handler_that_never_reloaded_lets_the_next_restore_without_a_reload() {
    // No pidfile: reload-nginx fails before any reload (its own restore
    // runs); reload-nginx-2 stays pending, and blog is restored without a
    // reload because no handler of the plugin reloaded the service.
    let s = Setup::new();
    let m = s.model(&two_sites("reload-nginx-2")).unwrap();
    let fake = host().with_observations(
        "nginx",
        vec![exited(0, ""), exited(0, ""), exited(0, ""), exited(0, "")],
    );
    let r = run(&m, Mode::Apply, fake);
    assert_eq!(r.handlers_run.len(), 1, "{:?}", r.handlers_run);
    assert_eq!(r.handlers_pending, vec!["reload-nginx-2".to_string()]);
    let b = res(&r, "blog");
    let note = b
        .notes
        .iter()
        .find(|n| n.starts_with("OD-P4: "))
        .expect("note");
    assert!(
        note.contains("handler reload-nginx-2 did not run (an earlier handler failed)"),
        "{}",
        note
    );
    assert!(note.contains("resources blog: restored: "), "{}", note);
    assert_eq!(reloads(&r), 0);
    let fs = r.fake_fs.as_ref().unwrap();
    assert!(fs.file_bytes(SITE).is_none());
    assert!(fs.file_bytes(BLOG).is_none());
    assert_eq!(r.status, crate::engine::AggregateStatus::Indeterminate);
}

#[test]
fn m2_after_a_reload_of_the_same_service_nothing_is_restored_without_a_reload() {
    // reload-nginx reloads (not effective) and restores docs; blog belongs
    // to reload-nginx-2, which stays pending. The service was reloaded in
    // this run, so blog is not restored without a reload: the divergence
    // is reported instead.
    let s = Setup::new();
    let m = s.model(&two_sites("reload-nginx-2")).unwrap();
    let fake = after_restore(true)
        .with_observations("nginx", vec![exited(0, ""), exited(0, ""), exited(0, "")]);
    let r = run(&m, Mode::Apply, fake);
    assert_eq!(r.handlers_run.len(), 1, "{:?}", r.handlers_run);
    let b = res(&r, "blog");
    let note = b
        .notes
        .iter()
        .find(|n| n.starts_with("OD-P4: "))
        .expect("note");
    assert!(
        note.contains("another handler of plugin nginx asked the service to reload"),
        "{}",
        note
    );
    assert!(note.contains("nothing was restored"), "{}", note);
    let fs = r.fake_fs.as_ref().unwrap();
    assert!(
        fs.file_bytes(SITE).is_none(),
        "docs restored by its handler"
    );
    assert!(fs.file_bytes(BLOG).is_some(), "blog left, reported");
    assert_eq!(reloads(&r), 2);
    assert_eq!(r.status, crate::engine::AggregateStatus::ApplyFailed);
}

struct CancelAt(&'static str, std::sync::Arc<crate::engine::StopControl>);

impl crate::progress::ProgressSink for CancelAt {
    fn emit(&self, event: &crate::progress::ProgressEvent) {
        if let crate::progress::ProgressEvent::Progress {
            current: Some(item),
            ..
        } = event
        {
            if item.id == self.0 {
                use std::sync::atomic::Ordering::SeqCst;
                self.1.skip_handlers.store(true, SeqCst);
                self.1.requested.store(true, SeqCst);
            }
        }
    }
}

#[test]
fn m2_a_cancellation_that_skips_the_handlers_restores_without_a_reload() {
    let s = Setup::new();
    let m = s.model(&two_sites("reload-nginx")).unwrap();
    let stop = std::sync::Arc::new(crate::engine::StopControl::default());
    let fake = running(host(), true).with_observations("nginx", vec![exited(0, ""), exited(0, "")]);
    let r = Engine::new_with_progress(
        m.clone(),
        opts(Mode::Apply, fake),
        std::sync::Arc::new(CancelAt("blog", stop.clone())),
    )
    .unwrap()
    .with_stop(stop)
    .run()
    .unwrap();
    assert!(r.handlers_run.is_empty(), "{:?}", r.handlers_run);
    let d = res(&r, "docs");
    let note = d
        .notes
        .iter()
        .find(|n| n.starts_with("OD-P4: "))
        .expect("note");
    assert!(
        note.contains("did not run (the run was cancelled and the handlers were skipped)"),
        "{}",
        note
    );
    assert!(note.contains("resources docs: restored: "), "{}", note);
    assert_eq!(reloads(&r), 0);
    assert!(r.fake_fs.as_ref().unwrap().file_bytes(SITE).is_none());
    assert_ne!(r.status, crate::engine::AggregateStatus::Success);
}

/// Raises a stop when the resource stage ends: as a recording failure of
/// the operate runner (O-1), or as a cancellation alone.
struct StopAtStageEnd(bool, std::sync::Arc<crate::engine::StopControl>);

impl crate::progress::ProgressSink for StopAtStageEnd {
    fn emit(&self, event: &crate::progress::ProgressEvent) {
        if let crate::progress::ProgressEvent::StageEnded {
            stage: crate::progress::Stage::Resources,
            ..
        } = event
        {
            use std::sync::atomic::Ordering::SeqCst;
            if self.0 {
                self.1.record_failure.store(true, SeqCst);
            }
            self.1.requested.store(true, SeqCst);
        }
    }
}

/// O-1: when the end of the resource stage cannot be recorded, the run stops
/// like a failure: the handlers do not run. A cancellation raised at the same
/// point still runs them (ADR 0005 §4.5, unchanged).
#[test]
fn o1_a_record_failure_at_the_end_of_the_stage_runs_no_handler() {
    for record_failure in [true, false] {
        let s = Setup::new();
        let m = s.model(&two_sites("reload-nginx")).unwrap();
        let stop = std::sync::Arc::new(crate::engine::StopControl::default());
        let fake =
            running(host(), true).with_observations("nginx", vec![exited(0, ""), exited(0, "")]);
        let r = Engine::new_with_progress(
            m.clone(),
            opts(Mode::Apply, fake),
            std::sync::Arc::new(StopAtStageEnd(record_failure, stop.clone())),
        )
        .unwrap()
        .with_stop(stop)
        .run()
        .unwrap();
        if record_failure {
            assert!(r.handlers_run.is_empty(), "{:?}", r.handlers_run);
            assert_eq!(reloads(&r), 0);
            let note = res(&r, "docs")
                .notes
                .iter()
                .find(|n| n.starts_with("OD-P4: "))
                .cloned()
                .expect("note");
            assert!(
                note.contains("did not run (the run stopped before the handlers)"),
                "{}",
                note
            );
            assert_ne!(r.status, crate::engine::AggregateStatus::Success);
        } else {
            assert!(!r.handlers_run.is_empty(), "a cancellation alone runs them");
            assert!(reloads(&r) > 0);
        }
    }
}

#[test]
fn m3_a_stopped_service_with_the_desired_file_is_not_verified() {
    // No pidfile, the file already desired: no change, but never verified,
    // and audit is drift (never compliant).
    let s = Setup::new();
    let m = s.model(&site(DOCS)).unwrap();
    let r = run(&m, Mode::Apply, host().with_fs_file(SITE, &rendered()));
    let d = docs(&r);
    assert_eq!(d.execution, Execution::Succeeded, "{:?}", d.reason);
    assert_eq!(d.change, Change::None, "{:?}", d.reason);
    assert_eq!(d.verification, crate::result::Verification::NotPerformed);
    assert!(
        d.reason
            .as_deref()
            .unwrap()
            .contains("the service is not running"),
        "{:?}",
        d.reason
    );
    assert_eq!(reloads(&r), 0);
    let rep = run_audit(
        Engine::new(
            m.clone(),
            opts(Mode::Plan, host().with_fs_file(SITE, &rendered())),
        )
        .unwrap(),
    )
    .unwrap();
    let a = rep.resources.into_iter().find(|r| r.id == "docs").unwrap();
    assert_eq!(a.status, AuditResourceStatus::Drift, "{:?}", a);
    // A running, loaded service stays verified.
    let (fake, _) = loaded_host(40, 0);
    let d = docs(&run(&m, Mode::Apply, fake)).clone();
    assert_eq!(d.verification, crate::result::Verification::Verified);
}

#[test]
fn l3_debug_output_never_shows_pre_image_bytes() {
    let p = super::publish::PreImage {
        path: SITE.into(),
        bytes: b"secret_key s3cr3t-value;\n".to_vec(),
        mode: 0o640,
        uid: 0,
        gid: 0,
        xattrs: vec![("user.x".into(), "c2VjcmV0".into())],
        label: None,
    };
    let t = format!("{:?}", p);
    assert!(!t.contains("s3cr3t") && !t.contains("c2VjcmV0"), "{}", t);
    assert!(t.contains("bytes redacted"), "{}", t);
    let mut f = super::publish::FileState::absent();
    f.bytes = b"s3cr3t".to_vec();
    f.xattrs = vec![("user.x".into(), "c2VjcmV0".into())];
    let t = format!("{:?}", f);
    assert!(!t.contains("s3cr3t") && !t.contains("c2VjcmV0"), "{}", t);
}

/// A firewalld 0.3.0 plugin registered beside nginx (its reload handler is
/// a mutate handler of another plugin).
fn with_firewalld(s: &Setup) {
    let fcat = include_str!("../../plugins/first-party/catalogs/firewalld-0.3.0.catalog.toml");
    let fplug = include_str!("../../plugins/first-party/plugins/firewalld-0.3.0.plugin.toml");
    write_mode(
        &s.root.join("catalogs/firewalld-0.3.0.catalog.toml"),
        fcat,
        0o644,
    );
    write_mode(
        &s.root.join("plugins/firewalld-0.3.0.plugin.toml"),
        fplug,
        0o644,
    );
    let t = std::fs::read_to_string(s.root.join("trust.toml")).unwrap();
    let t = format!(
        "{}\n[[catalog]]\nid = \"firewalld\"\nversion = \"0.3.0\"\nsha256 = \"{}\"\nattested_observe = [\"query_interface_permanent\",\"query_interface_runtime\",\"query_port_permanent\",\"query_port_runtime\",\"query_protocol_permanent\",\"query_protocol_runtime\",\"query_service_permanent\",\"query_service_runtime\",\"query_source_permanent\",\"query_source_runtime\",\"query_zone_permanent\",\"service_defined\",\"state\",\"zone_defined\"]\nattested_validator = []\nallowed_mutate = [\"reload\"]\n\n[[plugin]]\nid = \"firewalld\"\nversion = \"0.3.0\"\nsha256 = \"{}\"\n",
        t,
        sha256_hex(fcat.as_bytes()),
        sha256_hex(fplug.as_bytes())
    );
    write_mode(&s.root.join("trust.toml"), &t, 0o600);
}

fn fw_recipe(fw_first: bool) -> String {
    let nginx = "  - { id: reload-nginx, type: plugin, plugin: nginx, op: reload }\n";
    let fw = "  - { id: reload-fw, type: plugin, plugin: firewalld, op: reload }\n";
    format!(
        "version: 1\nplugins:\n  - {{ id: nginx, version: 0.1.0 }}\n  - {{ id: firewalld, version: 0.3.0 }}\nhandlers:\n{}{}resources:\n  - id: docs\n    type: nginx.site\n    with: {}\n    notify: [reload-nginx, reload-fw]\n",
        if fw_first { fw } else { nginx },
        if fw_first { nginx } else { fw },
        DOCS
    )
}

#[test]
fn r_m1_a_plan_under_another_plugins_handler_is_never_restored_after_an_effective_reload() {
    // RECHECK-P3 R-M1 (a), the auditor's reproduction: docs notifies the
    // nginx reload and a firewalld handler. The effective nginx reload
    // loaded the new site; nothing may restore it afterwards.
    let s = Setup::new();
    with_firewalld(&s);
    let m = s.model(&fw_recipe(false)).unwrap();
    let fake = running(host(), true)
        .with_observations("nginx", vec![exited(0, ""), exited(0, "")])
        .with_observations(
            "firewall-cmd",
            vec![exited(0, ""), exited(0, ""), exited(0, "")],
        );
    let r = run(&m, Mode::Apply, fake);
    let hn = r
        .handlers_run
        .iter()
        .find(|h| h.id == "reload-nginx")
        .expect("reload-nginx ran");
    assert_eq!(
        hn.state,
        crate::result::HandlerOutcomeState::Succeeded,
        "{:?}",
        hn
    );
    let d = docs(&r);
    assert!(
        !d.notes.iter().any(|n| n.starts_with("OD-P4: ")),
        "{:?}",
        d.notes
    );
    assert_eq!(
        r.fake_fs.as_ref().unwrap().file_bytes(SITE).unwrap(),
        rendered().as_bytes(),
        "the loaded site stays published"
    );
}

#[test]
fn r_m1_a_another_plugins_handler_that_ran_first_blocks_a_restore_without_a_reload() {
    // The firewalld handler runs first (declaration order) and stops the
    // handler phase; reload-nginx never runs. A mutate handler of another
    // plugin ran, so docs is not restored without a reload: divergence.
    let s = Setup::new();
    with_firewalld(&s);
    let m = s.model(&fw_recipe(true)).unwrap();
    let fake = host()
        .with_fs_file(PIDFILE, "100\n")
        .with_observations("nginx", vec![exited(0, ""), exited(0, "")])
        .with_observations(
            "firewall-cmd",
            vec![exited(0, ""), exited(0, ""), exited(0, "")],
        );
    let r = run(&m, Mode::Apply, fake);
    assert_eq!(r.handlers_run.len(), 1, "{:?}", r.handlers_run);
    assert_eq!(r.handlers_run[0].id, "reload-fw");
    assert_ne!(
        r.handlers_run[0].state,
        crate::result::HandlerOutcomeState::Succeeded,
        "the test needs the firewalld handler to stop the phase: {:?}",
        r.handlers_run[0]
    );
    assert_eq!(r.handlers_pending, vec!["reload-nginx".to_string()]);
    let d = docs(&r);
    let note = d
        .notes
        .iter()
        .find(|n| n.starts_with("OD-P4: "))
        .expect("note");
    assert!(
        note.contains(
            "handler reload-fw ran in this run after the publication and may have started, restarted or reloaded the service"
        ),
        "{}",
        note
    );
    assert!(note.contains("nothing was restored"), "{}", note);
    assert!(!note.contains("no reload is needed"), "{}", note);
    assert_eq!(reloads(&r), 0);
    assert_eq!(
        r.fake_fs.as_ref().unwrap().file_bytes(SITE).unwrap(),
        rendered().as_bytes()
    );
    assert_eq!(r.status, crate::engine::AggregateStatus::ApplyFailed);
}

fn service_then_failure(first: &str) -> String {
    format!(
        "{}handlers:\n{}  - id: bad\n    service: missing-unit\n    action: restart\n  - {{ id: reload-nginx, type: plugin, plugin: nginx, op: reload }}\nresources:\n  - id: docs\n    type: nginx.site\n    with: {}\n    notify: [first, bad, reload-nginx]\n",
        HEAD, first, DOCS
    )
}

#[test]
fn r_m1_b_a_service_or_command_handler_that_ran_blocks_a_restore_without_a_reload() {
    // RECHECK-P3 R-M1 (b), the auditor's reproduction: a service handler
    // restarts nginx (the new site is loaded), a later handler fails and
    // reload-nginx stays pending. Restoring docs without a reload would
    // leave nginx on a file no longer on disk: nothing is restored. The
    // same holds for a command handler.
    for (first, label) in [
        (
            "  - id: first\n    service: nginx.service\n    action: restart\n",
            "service",
        ),
        (
            "  - id: first\n    type: command\n    with:\n      program: /usr/sbin/nginx-reopen-helper\n",
            "command",
        ),
    ] {
        let s = Setup::new();
        let m = s.model(&service_then_failure(first)).unwrap();
        let fake = running(host(), true)
            .with_executable("/usr/sbin/nginx-reopen-helper")
            .with_observations("nginx", vec![exited(0, ""), exited(0, "")]);
        let r = run(&m, Mode::Apply, fake);
        let ids: Vec<_> = r.handlers_run.iter().map(|h| (h.id.as_str(), h.state)).collect();
        assert_eq!(
            ids[0],
            ("first", crate::result::HandlerOutcomeState::Succeeded),
            "{}: {:?}",
            label,
            r.handlers_run
        );
        assert_eq!(r.handlers_pending, vec!["reload-nginx".to_string()], "{}", label);
        let d = docs(&r);
        let note = d
            .notes
            .iter()
            .find(|n| n.starts_with("OD-P4: "))
            .unwrap_or_else(|| panic!("{}: note {:?}", label, d.notes));
        assert!(
            note.contains("handler first, bad ran in this run after the publication and may have started, restarted or reloaded the service"),
            "{}: {}",
            label,
            note
        );
        assert!(note.contains("nothing was restored"), "{}: {}", label, note);
        assert!(!note.contains("no reload is needed"), "{}: {}", label, note);
        assert_eq!(
            r.fake_fs.as_ref().unwrap().file_bytes(SITE).unwrap(),
            rendered().as_bytes(),
            "{}: the site nginx loaded stays on disk",
            label
        );
        assert_eq!(r.status, crate::engine::AggregateStatus::ApplyFailed, "{}", label);
    }
}

/// docs (published), then `middle`, then a resource that fails: the run
/// stops before the handlers (RECHECK2-P3 R2-M1).
fn docs_then(middle: &str, failing: &str) -> String {
    format!(
        "{}{}resources:\n  - id: docs\n    type: nginx.site\n    with: {}\n    notify: [reload-nginx]\n{}{}",
        HEAD, HANDLER, DOCS, middle, failing
    )
}

fn assert_blocked(r: &RunReport, step: &str, label: &str) {
    assert!(r.handlers_run.is_empty(), "{}: {:?}", label, r.handlers_run);
    assert_eq!(
        r.handlers_pending,
        vec!["reload-nginx".to_string()],
        "{}",
        label
    );
    let note = docs(r)
        .notes
        .iter()
        .find(|n| n.starts_with("OD-P4: "))
        .unwrap_or_else(|| panic!("{}: {:?}", label, docs(r).notes))
        .clone();
    assert!(
        note.contains(&format!(
            "{} ran in this run after the publication and may have started, restarted or reloaded the service",
            step
        )),
        "{}: {}",
        label,
        note
    );
    assert!(note.contains("nothing was restored"), "{}: {}", label, note);
    assert!(!note.contains("no reload is needed"), "{}: {}", label, note);
    assert_eq!(
        r.fake_fs.as_ref().unwrap().file_bytes(SITE).unwrap(),
        rendered().as_bytes(),
        "{}: the published site stays on disk",
        label
    );
    assert_eq!(
        r.status,
        crate::engine::AggregateStatus::ApplyFailed,
        "{}",
        label
    );
}

#[test]
fn r2_m1_a_command_resource_after_the_publication_blocks_a_restore_without_a_reload() {
    // RECHECK2-P3 R2-M1, the auditor's reproduction: a command resource
    // reloads nginx by hand after docs was published, then a later
    // resource fails. nginx may serve the new site: nothing is restored.
    let s = Setup::new();
    let m = s
        .model(&docs_then(
            "  - id: reload-by-hand\n    type: command\n    with:\n      program: /usr/bin/systemctl\n      args: [reload, nginx.service]\n    depends_on: [docs]\n",
            "  - id: fails\n    type: command\n    with:\n      program: /usr/bin/false\n    depends_on: [reload-by-hand]\n",
        ))
        .unwrap();
    let fake = running(host(), true).with_observations("nginx", vec![exited(0, ""), exited(0, "")]);
    let r = run(&m, Mode::Apply, fake);
    assert!(
        r.commands
            .iter()
            .any(|c| c.program.ends_with("systemctl") && c.args.iter().any(|a| a == "reload")),
        "the reload by hand was sent"
    );
    assert_blocked(&r, "resource reload-by-hand", "command");
}

#[test]
fn r2_m1_a_service_resource_that_starts_nginx_blocks_a_restore_without_a_reload() {
    // A service resource starts a stopped nginx after docs was published
    // (nginx reads the new site when it starts), then a later resource
    // fails: nothing is restored.
    let s = Setup::new();
    let m = s
        .model(&docs_then(
            "  - id: start-nginx\n    type: service\n    with:\n      name: nginx.service\n      state: running\n    depends_on: [docs]\n",
            "  - id: fails\n    type: command\n    with:\n      program: /usr/bin/false\n    depends_on: [start-nginx]\n",
        ))
        .unwrap();
    let fake = host()
        .with_service("nginx.service", ("loaded", "inactive", "disabled"))
        .with_observations("nginx", vec![exited(0, ""), exited(0, "")]);
    let r = run(&m, Mode::Apply, fake);
    let st = r.resources.iter().find(|x| x.id == "start-nginx").unwrap();
    assert_ne!(st.execution, Execution::NotRun, "{:?}", st);
    assert!(
        r.commands
            .iter()
            .any(|c| c.program.ends_with("systemctl") && c.args.iter().any(|a| a == "start")),
        "the start was sent: {:?}",
        r.commands
            .iter()
            .map(|c| (&c.program, &c.args))
            .collect::<Vec<_>>()
    );
    assert_blocked(&r, "resource start-nginx, fails", "service");
}

#[test]
fn r2_m1_only_allow_listed_steps_after_the_publication_still_restore_without_a_reload() {
    // The allow-list positive case (M-2 kept): after docs, only a
    // `directory`, a `file` without `validate` and another nginx config
    // resource run; the last one fails validation. None of them can start,
    // restart or reload a service, so docs is restored without a reload.
    let s = Setup::new();
    let m = s
        .model(&format!(
            "{}{}resources:\n  - id: docs\n    type: nginx.site\n    with: {}\n    notify: [reload-nginx]\n  - id: webroot\n    type: directory\n    with:\n      path: /var/www/docs\n  - id: page\n    type: file\n    with:\n      path: /var/www/docs/index.html\n      content: hello\n  - id: blog\n    type: nginx.site\n    with: {}\n    notify: [reload-nginx]\n",
            HEAD, HANDLER, DOCS, BLOG_WITH
        ))
        .unwrap();
    let fake = running(host(), true)
        .with_observations("nginx", vec![exited(0, ""), exited(1, ""), exited(0, "")]);
    let r = run(&m, Mode::Apply, fake);
    for id in ["webroot", "page"] {
        let x = r.resources.iter().find(|x| x.id == id).unwrap();
        assert_eq!(x.execution, Execution::Succeeded, "{}: {:?}", id, x);
    }
    assert_eq!(res(&r, "blog").execution, Execution::Failed);
    assert!(r.handlers_run.is_empty(), "{:?}", r.handlers_run);
    let note = docs(&r)
        .notes
        .iter()
        .find(|n| n.starts_with("OD-P4: "))
        .expect("note")
        .clone();
    assert!(note.contains("resources docs: restored: "), "{}", note);
    // RECHECK3-P3 R3-L1 (v1.18.0 P4): a fact about this run, not a claim
    // that no one else reloaded the service.
    assert!(
        note.contains("Sinter did not reload or restart the service for these files in this run"),
        "{}",
        note
    );
    assert!(!note.contains("no reload is needed"), "{}", note);
    // RECHECK-P3 R-L1 (v1.18.0 P4): the row says it was reverted.
    let docs = r.resources.iter().find(|x| x.id == "docs").unwrap();
    assert!(
        docs.reason
            .as_deref()
            .is_some_and(|m| m.starts_with("reverted without a reload: ")),
        "{:?}",
        docs.reason
    );
    assert_eq!(reloads(&r), 0);
    assert!(r.fake_fs.as_ref().unwrap().file_bytes(SITE).is_none());
    assert_eq!(r.status, crate::engine::AggregateStatus::ApplyFailed);
}
