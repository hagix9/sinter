//! The example recipes under `examples/` load (the same checks as
//! `sinter validate`). Recipes that reference secrets get synthetic,
//! freshly encrypted placeholders in a temporary copy, so the examples stay
//! valid without shipping any secret.

mod common;

use common::*;
use sinter::model::load_model;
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

/// A restart of systemd-journald alone leaves the journal in /run on a host
/// that had no /var/log/journal at boot (v1.20.0 acceptance, four systems).
/// The recipe must create the directory, then restart, then flush.
#[test]
fn the_journald_recipe_creates_the_directory_restarts_and_flushes_in_this_order() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/recipes");
    let dir = trusted_root("example-journald");
    copy_dir(&root, &dir);
    let m =
        load_model(&dir.join("journald-storage.yaml")).unwrap_or_else(|e| panic!("{}", e.message));
    // Handlers run in declaration order, whatever the order of `notify`.
    let steps: Vec<String> = m
        .handlers
        .iter()
        .map(|h| match &h.command {
            Some(c) => format!("{} {}", c.program, c.args.join(" ")),
            None => format!("{} {}", h.action_label(), h.service),
        })
        .collect();
    assert_eq!(
        steps,
        [
            "/usr/bin/mkdir -p /var/log/journal",
            "/usr/bin/systemd-tmpfiles --create --prefix=/var/log/journal",
            "restart systemd-journald",
            "/usr/bin/journalctl --flush",
        ]
    );
    let ids: Vec<&String> = m.handlers.iter().map(|h| &h.id).collect();
    let dropin = m
        .resources
        .iter()
        .find(|r| r.id == "journald_storage")
        .unwrap();
    assert_eq!(dropin.notify.iter().collect::<Vec<_>>(), ids);
    // Below /var/log nothing is a managed path: Ubuntu's /var/log is writable
    // by the group syslog, and Sinter refuses such a parent.
    for r in &m.resources {
        let p = r.with["path"].as_str().unwrap();
        assert!(p.starts_with("/etc/systemd/journald.conf.d"), "{p}");
    }
    assert!(dropin.with["content"]
        .as_str()
        .unwrap()
        .contains("\nStorage=persistent\n"));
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
