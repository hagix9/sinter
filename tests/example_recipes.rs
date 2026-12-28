//! The example recipes under `examples/` load (the same checks as
//! `sinter validate`). Recipes that reference secrets get synthetic,
//! freshly encrypted placeholders in a temporary copy, so the examples stay
//! valid without shipping any secret.

mod common;

use common::*;
use sinter::engine::{AggregateStatus, Mode};
use sinter::executor::{FakeTarget, FsEventAction};
use sinter::model::load_model;
use sinter::result::{Change, Execution};
use sinter::value::Value;
use std::path::Path;

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let p = e.path();
        let dst = to.join(e.file_name());
        if p.is_dir() {
            copy_dir(&p, &dst);
        } else {
            std::fs::copy(&p, &dst).unwrap();
        }
    }
}

#[test]
fn every_example_recipe_loads() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    let dir = trusted_root("example-recipes");
    copy_dir(&root, &dir);
    // Synthetic secrets for the recipes that reference them.
    let id = sinter::secrets::generate_identity();
    let enc = |plain: &[u8]| {
        sinter::secrets::encrypt_to_recipients(plain, std::slice::from_ref(&id.recipient)).unwrap()
    };
    let secrets = dir.join("recipes").join("secrets");
    std::fs::create_dir_all(&secrets).unwrap();
    std::fs::write(
        secrets.join("app-verifier.age"),
        enc(b"SCRAM-SHA-256$4096:c3ludGhldGljLXNhbHQ=$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n"),
    )
    .unwrap();
    std::fs::write(
        secrets.join("htpasswd.age"),
        enc(b"example:$2y$05$synthetic.placeholder.not.a.real.hash.0000000000000\n"),
    )
    .unwrap();
    let mut loaded = 0;
    for sub in [
        "quick",
        "start",
        "multihost",
        "recipes",
        "from-ansible",
        "bundles/postgresql-pgdg17",
        "bundles/site",
        "bundles/site/os",
    ] {
        for e in std::fs::read_dir(dir.join(sub)).unwrap() {
            let p = e.unwrap().path();
            if p.extension().and_then(|x| x.to_str()) != Some("yaml") {
                continue;
            }
            // multihost/hosts.yaml is an inventory and web-stack.yaml a
            // bundle, not recipes (`sinter validate` checks the bundle).
            if matches!(
                p.file_name().and_then(|x| x.to_str()),
                Some("hosts.yaml" | "web-stack.yaml" | "bundle.yaml")
            ) {
                continue;
            }
            load_model(&p).unwrap_or_else(|e| panic!("{}: {}", p.display(), e.message));
            loaded += 1;
        }
    }
    assert!(loaded >= 12, "loaded {loaded} recipes");
    // The nested example bundle expands as its comment says.
    let sinter::bundle::Source::Bundle(b) =
        sinter::bundle::load_source(&dir.join("bundles/site/bundle.yaml")).unwrap()
    else {
        panic!("bundles/site is a bundle")
    };
    let labels: Vec<&str> = b.recipes.iter().map(|u| u.label.as_str()).collect();
    assert_eq!(labels.len(), 10, "{labels:?}");
    assert_eq!(
        &labels[..3],
        [
            "os/10_sysctl",
            "os/20_motd",
            "postgresql-pgdg17/01_repository"
        ]
    );
    assert_eq!(labels[9], "90_backup");
}

/// A pair `x.yaml` / `x.toml` is one recipe in two notations: every field of
/// the loaded model is the same.
#[test]
fn a_toml_example_is_the_same_recipe_as_its_yaml() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    let dir = trusted_root("example-pairs");
    copy_dir(&root, &dir);
    let mut pairs = Vec::new();
    for e in std::fs::read_dir(dir.join("recipes")).unwrap() {
        let toml = e.unwrap().path();
        if toml.extension().and_then(|x| x.to_str()) != Some("toml") {
            continue;
        }
        let yaml = toml.with_extension("yaml");
        let shape = |p: &Path| {
            let m = load_model(p).unwrap_or_else(|e| panic!("{}: {}", p.display(), e.message));
            assert!(m.warnings.is_empty(), "{:?}", m.warnings);
            // The file name is the only thing that may differ.
            let name = p.file_name().unwrap().to_str().unwrap();
            format!("{:#?}\n{:#?}\n{:#?}", m.resources, m.handlers, m.vars).replace(name, "RECIPE")
        };
        assert_eq!(shape(&yaml), shape(&toml), "{}", toml.display());
        pairs.push(toml.file_stem().unwrap().to_str().unwrap().to_string());
    }
    assert_eq!(pairs, ["many-directories-and-services"]);
    let m = load_model(&dir.join("recipes/many-directories-and-services.yaml")).unwrap();
    assert_eq!(m.resources.len(), 1 + 8 + 4 + 4);
    // v1.20.0 Phase 3 (found on a real host): a directory others can write to
    // is refused as a parent, so no entry may lie below such an entry.
    let dirs: Vec<(&str, &str)> = m
        .resources
        .iter()
        .filter(|r| r.type_ == "directory")
        .map(|r| {
            let text = |k: &str| r.with.get(k).and_then(|v| v.as_str()).unwrap_or("");
            (text("path"), text("mode"))
        })
        .collect();
    assert_eq!(dirs.len(), 8);
    for (parent, mode) in &dirs {
        let open = u32::from_str_radix(mode, 8).map_or(true, |m| m & 0o022 != 0);
        let below = dirs
            .iter()
            .any(|(p, _)| p.starts_with(&format!("{parent}/")));
        assert!(
            !(open && below),
            "{parent} has mode {mode:?} and entries below it"
        );
    }
    let unit = m.resources.iter().find(|r| r.id == "app_units[0]").unwrap();
    assert_eq!(unit.depends_on.len(), 8);
}

/// v1.20.0 S5: the service recipes touch only their own files (and, for
/// chrony on the Red Hat family, one marked block).
#[test]
fn the_v1200_service_recipes_manage_only_their_own_part() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/recipes");
    let dir = trusted_root("example-services");
    copy_dir(&root, &dir);
    for (name, paths) in [
        (
            "chrony-source",
            vec![
                "/etc/chrony/sources.d/60-sinter.sources",
                "/etc/chrony.conf",
            ],
        ),
        (
            "rsyslog-dropin",
            vec!["/etc/rsyslog.d/30-sinter-exampleapp.conf"],
        ),
        ("logrotate-app", vec!["/etc/logrotate.d/sinter-exampleapp"]),
    ] {
        let m = load_model(&dir.join(format!("{name}.yaml")))
            .unwrap_or_else(|e| panic!("{}", e.message));
        let mut seen = Vec::new();
        for r in &m.resources {
            match r.type_.as_str() {
                "file" | "file_merge" => {
                    let p = r.with["path"].as_str().unwrap().to_string();
                    if p == "/etc/chrony.conf" {
                        assert_eq!(r.type_, "file_merge");
                        assert_eq!(r.with["merge"].as_str(), Some("block"));
                    }
                    // Every file is checked before it is published.
                    assert!(matches!(r.with["validate"], Value::Map(_)), "{name}: {p}");
                    seen.push(p);
                }
                "package" | "service" => {}
                other => panic!("{name}: {other}"),
            }
        }
        assert_eq!(seen, paths, "{name}");
    }
}

const JOURNALD_DIR: &str = "/etc/systemd/journald.conf.d";
const JOURNALD_APPLIED: &str = "/etc/systemd/journald.conf.d/60-sinter-storage.applied";
const JOURNALD_FLUSHED: &str = "/run/systemd/journal/flushed";
const JOURNALD_STEPS: [&str; 6] = [
    "journal_dir",
    "journal_dir_attributes",
    "journald_restart",
    "journald_run",
    "journal_flush",
    "journal_on_disk",
];

fn journald_recipe(label: &str) -> std::path::PathBuf {
    let dir = trusted_root(label);
    copy_dir(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/recipes"),
        &dir,
    );
    dir.join("journald-storage.yaml")
}

/// The content the recipe gives a managed file (`flushed` is there).
fn journald_content(recipe: &Path, id: &str) -> String {
    let m = load_model(recipe).unwrap_or_else(|e| panic!("{}", e.message));
    if id == "journald_storage" {
        return match &m.vars["journald_conf"].value {
            Value::Str(s) => s.clone(),
            other => panic!("{other:?}"),
        };
    }
    let r = m.resources.iter().find(|r| r.id == id).unwrap();
    r.with["content"]
        .as_str()
        .unwrap()
        .replace("{{ probes.flushed.kind }}", "file")
}

/// A scripted host. `journalctl --flush` makes the flag journald makes; the
/// program `missing` is not there, so the step that needs it fails.
fn journald_host(missing: &str) -> FakeTarget {
    let mut t = FakeTarget::rocky10()
        .as_root()
        .with_fake_fs()
        .with_fs_event(
            "journalctl",
            "--flush",
            0,
            vec![FsEventAction::PutFile {
                path: JOURNALD_FLUSHED.into(),
                data: Vec::new(),
                mode: 0o644,
                uid: 0,
                gid: 0,
            }],
        );
    for d in [
        "/etc",
        "/etc/systemd",
        "/var",
        "/var/log",
        "/run",
        "/run/systemd",
        "/run/systemd/journal",
    ] {
        t.fs.as_mut().unwrap().mkdir_node(d, 0o755, 0, 0);
    }
    for p in ["/usr/bin/systemd-tmpfiles", "/usr/bin/journalctl"] {
        if p != missing {
            t = t.with_executable(p);
        }
    }
    if missing != "systemd-journald" {
        t = t.with_service("systemd-journald.service", ("loaded", "active", "static"));
    }
    t
}

/// The host after the files `(path, content)` were put on it.
fn journald_host_with(files: &[(&str, &str)]) -> FakeTarget {
    let mut t = journald_host("");
    let fs = t.fs.as_mut().unwrap();
    fs.mkdir_node(JOURNALD_DIR, 0o755, 0, 0);
    for (p, c) in files {
        fs.put_file(p, c.as_bytes(), 0o644, 0, 0);
    }
    t
}

fn journald_audit(recipe: &Path, fake: FakeTarget) -> sinter::audit::AuditReport {
    let opts = sinter::engine::RunOptions {
        mode: Mode::Plan,
        sudo: true,
        target: sinter::engine::TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(fake),
    };
    let engine = sinter::engine::Engine::new(load_model(recipe).unwrap(), opts).unwrap();
    sinter::audit::run_audit(engine).unwrap()
}

/// A restart of systemd-journald alone leaves the journal in /run on a host
/// that had no /var/log/journal at boot (measured for v1.20.0), so the recipe
/// makes the directory, restarts, flushes and checks, in this order.
#[test]
fn the_journald_recipe_runs_its_steps_in_this_order() {
    let m = load_model(&journald_recipe("example-journald"))
        .unwrap_or_else(|e| panic!("{}", e.message));
    assert!(
        m.handlers.is_empty(),
        "a handler that failed is not run again by the next apply"
    );
    let steps: Vec<String> = m
        .resources
        .iter()
        .filter(|r| r.type_ == "command")
        .map(|r| {
            let args: Vec<&str> = r.with["args"]
                .as_list()
                .unwrap()
                .iter()
                .map(|a| a.as_str().unwrap())
                .collect();
            format!("{} {}", r.with["program"].as_str().unwrap(), args.join(" "))
        })
        .collect();
    assert_eq!(
        steps[..6],
        [
            "/usr/bin/rm -f -- /etc/systemd/journald.conf.d/60-sinter-storage.applied",
            "/usr/bin/mkdir -p /var/log/journal",
            "/usr/bin/systemd-tmpfiles --create --prefix=/var/log/journal",
            "/usr/bin/systemctl restart -- systemd-journald.service",
            "/usr/bin/systemctl show --property=InvocationID --value -- systemd-journald.service",
            "/usr/bin/journalctl --flush",
        ]
    );
    assert_eq!(
        steps[6],
        "/usr/bin/journalctl --directory=/var/log/journal --boot --quiet --lines=1 --grep=. \
         MESSAGE_ID=f77379a8490b408bbe5f6940505a777b \
         _SYSTEMD_INVOCATION_ID={{ trim(registers.journald_run.stdout) }}"
    );
    assert_eq!(steps.len(), 7);
    // Nothing but the applied mark is ever removed, and no log is.
    assert!(!steps
        .iter()
        .any(|s| s.contains("vacuum") || s.contains("rotate")));
    assert_eq!(m.resources.last().unwrap().id, "journald_applied");
    // Below /var/log nothing is a managed path: Ubuntu's /var/log is writable
    // by the group syslog, and Sinter refuses such a parent.
    for r in m.resources.iter().filter(|r| r.type_ != "command") {
        let p = r.with["path"].as_str().unwrap();
        assert!(p.starts_with(JOURNALD_DIR), "{p}");
        // journald reads *.conf: the mark must not be one.
        assert_eq!(p.ends_with(".conf"), r.id == "journald_storage");
    }
    let conf = journald_content(&journald_recipe("example-journald-c"), "journald_storage");
    assert!(conf.contains("\nStorage=persistent\n"), "{conf}");
}

/// P1-R01: whichever step fails, the run fails, the mark is not written, and
/// every later step, the mark included, is left for the next apply.
#[test]
fn a_failed_journald_step_is_never_marked_as_applied() {
    let recipe = journald_recipe("example-journald-fail");
    for (missing, failed) in [
        ("/usr/bin/systemd-tmpfiles", "journal_dir_attributes"),
        ("systemd-journald", "journald_restart"),
        ("/usr/bin/journalctl", "journal_flush"),
    ] {
        let r = run_recipe_fake(&recipe, Mode::Apply, true, journald_host(missing));
        assert_eq!(find(&r, failed).execution, Execution::Failed, "{missing}");
        assert_ne!(r.status, AggregateStatus::Success, "{missing}");
        let at = JOURNALD_STEPS.iter().position(|s| *s == failed).unwrap();
        for later in JOURNALD_STEPS[at + 1..].iter().chain(&["journald_applied"]) {
            assert_eq!(
                find(&r, later).execution,
                Execution::NotRun,
                "{missing}: {later}"
            );
        }
        assert!(
            !r.commands
                .iter()
                .any(|c| c.args.iter().any(|a| a == JOURNALD_APPLIED)
                    && is_mutation_command(&c.program, &c.args)),
            "{missing}"
        );
    }
}

/// R1-F02: only a message of the journald that this run restarted proves that
/// the journal is on disk. An older start message must not: it is there on a
/// host with a persistent journal, also when the new journald writes to /run
/// (that case fails on real hosts as it must: audit evidence of v1.21.0).
#[test]
fn only_the_restarted_journald_proves_that_the_journal_is_on_disk() {
    let recipe = journald_recipe("example-journald-run");
    let conf = journald_content(&recipe, "journald_storage");
    let mark = journald_content(&recipe, "journald_applied");
    let dropin = "/etc/systemd/journald.conf.d/60-sinter-storage.conf";
    let old = conf.replace("1G", "900M");
    assert_ne!(old, conf);
    let host = journald_host_with(&[
        (dropin, &old),
        (JOURNALD_APPLIED, &mark),
        (JOURNALD_FLUSHED, ""),
    ]);
    let found = run_recipe_fake(&recipe, Mode::Apply, true, host);
    assert_success(&found);
    let checks: Vec<_> = found
        .commands
        .iter()
        .filter(|c| c.args.iter().any(|a| a == "--directory=/var/log/journal"))
        .collect();
    assert_eq!(checks.len(), 1);
    // The scripted systemctl answers every `show` with its unit properties;
    // whatever it answers is what the check looks for.
    let want = checks[0].args.last().unwrap().clone();
    assert!(
        want.starts_with("_SYSTEMD_INVOCATION_ID=LoadState=loaded"),
        "{want}"
    );
}

/// P1-R01: the same recipe applied again runs every step from each state a
/// stopped run can leave, and from the state of the recipe of v1.20.0.
#[test]
fn the_journald_recipe_runs_the_open_steps_again() {
    let recipe = journald_recipe("example-journald-again");
    let conf = journald_content(&recipe, "journald_storage");
    let mark = journald_content(&recipe, "journald_applied");
    let dropin = "/etc/systemd/journald.conf.d/60-sinter-storage.conf";
    let old = format!("# the v1.20.0 recipe\n{conf}");
    for (what, host) in [
        ("a new host", journald_host("")),
        (
            "stopped after the drop-in",
            journald_host_with(&[(dropin, &conf)]),
        ),
        (
            "stopped after the flush",
            journald_host_with(&[(dropin, &conf), (JOURNALD_FLUSHED, "")]),
        ),
        (
            "the old recipe, flushed at boot",
            journald_host_with(&[(dropin, &old), (JOURNALD_FLUSHED, "")]),
        ),
        (
            "marked, but not flushed since the boot",
            journald_host_with(&[(dropin, &conf), (JOURNALD_APPLIED, &mark)]),
        ),
        (
            "marked, but the drop-in was changed",
            journald_host_with(&[
                (dropin, &old),
                (JOURNALD_APPLIED, &mark),
                (JOURNALD_FLUSHED, ""),
            ]),
        ),
    ] {
        let a = journald_audit(&recipe, host.clone());
        assert!(a.summary.drifted > 0, "{what}: {:?}", a.summary);
        let p = run_recipe_fake(&recipe, Mode::Plan, true, host.clone());
        assert_eq!(mutation_command_count(&p), 0, "{what}");
        assert!(
            p.resources.iter().any(|r| r.change == Change::Changed),
            "{what}: the plan must not say that nothing is to do"
        );
        let r = run_recipe_fake(&recipe, Mode::Apply, true, host);
        assert_success(&r);
        for s in JOURNALD_STEPS {
            assert_eq!(find(&r, s).execution, Execution::Succeeded, "{what}: {s}");
        }
    }
}

/// On a finished host nothing runs: no step, no restart, no change.
#[test]
fn the_journald_recipe_leaves_a_finished_host_alone() {
    let recipe = journald_recipe("example-journald-done");
    let conf = journald_content(&recipe, "journald_storage");
    let mark = journald_content(&recipe, "journald_applied");
    let host = journald_host_with(&[
        ("/etc/systemd/journald.conf.d/60-sinter-storage.conf", &conf),
        (JOURNALD_APPLIED, &mark),
        (JOURNALD_FLUSHED, ""),
    ]);
    let a = journald_audit(&recipe, host.clone());
    assert_eq!(a.summary.compliant, 3, "{:?}", a.summary);
    assert_eq!(a.summary.not_applicable, 7, "{:?}", a.summary);
    for mode in [Mode::Plan, Mode::Apply] {
        let r = run_recipe_fake(&recipe, mode, true, host.clone());
        assert_success(&r);
        assert_eq!(mutation_command_count(&r), 0);
        assert!(r.resources.iter().all(|x| x.change == Change::None));
        assert!(!r.commands.iter().any(|c| {
            c.program == "/usr/bin/journalctl" || c.args.iter().any(|a| a == "restart")
        }));
    }
}

/// The new v1.5.1 recipes use the features they document.
#[test]
fn the_v151_recipes_use_the_features_they_document() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/recipes");
    let read = |f: &str| std::fs::read_to_string(root.join(f)).unwrap();
    let os = read("postgresql-os.yaml");
    assert!(os.contains("--config-file={{ staged }}"));
    assert!(os.contains("type: postgresql_role"));
    assert!(os.contains("postgresql:16"));
    assert!(os.contains("facts.os.version_major"));
    let pgdg = read("postgresql-pgdg17.yaml");
    assert!(pgdg.contains("source: pgdg/PGDG-RPM-GPG-KEY-RHEL"));
    // v1.18.0 PG1a: initdb is decided by the data directory's state, not by
    // PG_VERSION alone (design §15.1).
    assert!(pgdg.contains("type: postgresql_data_dir"));
    assert!(pgdg.contains("when: probes.pg.state == \"absent\" || probes.pg.state == \"empty\""));
    // Audit F3PG1A M-2: the package before pg_initdb makes the snapshot
    // stale, so the single recipe reads the directory again right before it.
    assert!(pgdg.contains("    refresh: on_use\n"));
    assert!(
        !pgdg.contains("reporpms"),
        "no unverified repo RPM from a URL"
    );
    let repo = read("pgdg/pgdg-17.repo");
    assert_eq!(repo.matches("gpgcheck=1").count(), 2);
    assert_eq!(repo.matches("repo_gpgcheck = 1").count(), 2);
    let py = read("python-el8.yaml");
    assert!(py.contains("name: python36"));
    assert!(!py.contains("name: python3,") && !py.contains("name: python311"));
    let apache = read("apache-htpasswd.yaml");
    assert!(apache.find("id: apache_user").unwrap() < apache.find("id: httpd\n").unwrap());
}
