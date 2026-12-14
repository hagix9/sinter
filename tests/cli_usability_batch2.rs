//! Small usability items through the command line (V19-UX-16, batch 2):
//! `sinter inventory list` (offline) and the "what to do next" text for a
//! recipe argument that names no file. Synthetic files only; nothing is
//! contacted (`PATH` holds only a logging `ssh` that must never run).
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Fx {
    dir: tempfile::TempDir,
}

impl Fx {
    fn new() -> Self {
        let f = Fx {
            dir: tempfile::tempdir().unwrap(),
        };
        std::fs::set_permissions(f.dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        for d in ["bin", "work", "work/inventories"] {
            std::fs::create_dir(f.path(d)).unwrap();
            std::fs::set_permissions(f.path(d), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let ssh = f.path("bin/ssh");
        std::fs::write(
            &ssh,
            format!(
                "#!/bin/sh\necho called >> '{}'\nexit 255\n",
                f.path("ssh.log").display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
        f.write(
            "work/hosts.yaml",
            "hosts:\n  web01: { address: 192.0.2.11 }\n  web02: { address: 192.0.2.12, port: 2222, user: deploy }\n  db01: {}\ngroups:\n  web: { hosts: [web01, web02] }\n  db: { hosts: [db01] }\n",
        );
        f.write(
            "work/site.yaml",
            "version: 1\nresources:\n  - id: motd\n    type: file\n    with: { path: /tmp/sinter-motd, content: x }\n",
        );
        f
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn write(&self, rel: &str, text: &str) {
        let p = self.path(rel);
        std::fs::write(&p, text).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    fn run(&self, cwd: &str, args: &[&str]) -> (i32, String, String) {
        let o = Command::new(env!("CARGO_BIN_EXE_sinter"))
            .current_dir(self.path(cwd))
            .env("PATH", self.path("bin"))
            .env("HOME", self.path("work"))
            .env("NO_COLOR", "1")
            .args(args)
            .output()
            .unwrap();
        (
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    }

    fn contacted(&self) -> bool {
        Path::new(&self.path("ssh.log")).exists()
    }
}

#[test]
fn inventory_list_shows_hosts_and_groups_without_contact() {
    let f = Fx::new();
    let (code, out, err) = f.run("work", &["inventory", "list"]);
    assert_eq!(code, 0, "{err}");
    for want in [
        "hosts.yaml (auto-detected)\n",
        "hosts (3):\n",
        "  db01  address db01  groups db\n",
        "  web01  address 192.0.2.11  groups web\n",
        "  web02  address 192.0.2.12  port 2222  user deploy  groups web\n",
        "groups (2):\n  db: db01\n  web: web01, web02\n",
        "nothing was contacted",
    ] {
        assert!(out.contains(want), "missing {want:?} in\n{out}");
    }

    let (code, out, err) = f.run("work", &["inventory", "list", "@web"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("selector: @web\nhosts (2):\n"), "{out}");
    assert!(!out.contains("  db01  "), "{out}");

    let (code, out, err) = f.run("work", &["inventory", "list", "@all", "--format", "json"]);
    assert_eq!(code, 0, "{err}");
    let j: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(j["schema"], "sinter-inventory-list/1");
    assert_eq!(j["inventory_source"], "auto-detected");
    assert_eq!(j["contacted"], false);
    assert_eq!(j["hosts"].as_array().unwrap().len(), 3);
    assert_eq!(j["hosts"][2]["port"], 2222);
    assert_eq!(j["groups"]["web"], serde_json::json!(["web01", "web02"]));

    // A selector is checked as plan checks it, with the same hints.
    let (code, _, err) = f.run("work", &["inventory", "list", "web1"]);
    assert_eq!(code, 2);
    assert!(err.contains("did you mean web01?"), "{err}");
    let (code, _, err) = f.run("work", &["inventory", "list", "all"]);
    assert_eq!(code, 2);
    assert!(err.contains("write @all"), "{err}");
    let (code, _, _) = f.run("work", &["inventory", "list", "--format", "yaml"]);
    assert_eq!(code, 2);
    // No inventory where it looks: exit 2, never a guess.
    let (code, _, err) = f.run("work/inventories", &["inventory", "list"]);
    assert_eq!(code, 2);
    assert!(err.contains("--inventory"), "{err}");
    let (code, out, err) = f.run(
        "work/inventories",
        &["inventory", "list", "--inventory", "../hosts.yaml"],
    );
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("(--inventory)"), "{out}");
    assert!(!f.contacted());
}

#[test]
fn inventory_list_follows_the_project_file() {
    let f = Fx::new();
    f.write(
        "work/inventories/dev.yaml",
        "hosts:\n  dev01: { address: 192.0.2.21 }\n",
    );
    f.write(
        "work/inventories/prod.yaml",
        "hosts:\n  prod01: { address: 192.0.2.31 }\n",
    );
    f.write(
        "work/sinter.yaml",
        "version: 1\ninventory: inventories/dev.yaml\n",
    );
    let (code, out, err) = f.run("work", &["inventory", "list"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("dev.yaml (project file)"), "{out}");
    assert!(out.contains("  dev01  "), "{out}");
    // --inventory wins over the project file; --no-config ignores it.
    let (code, out, _) = f.run(
        "work",
        &["inventory", "list", "--inventory", "inventories/prod.yaml"],
    );
    assert_eq!(code, 0);
    assert!(out.contains("  prod01  "), "{out}");
    let (code, out, _) = f.run("work", &["inventory", "list", "--no-config"]);
    assert_eq!(code, 0);
    assert!(out.contains("hosts.yaml (auto-detected)"), "{out}");
    let (code, _, err) = f.run("work", &["inventory", "list", "--env", "dev"]);
    assert_eq!(code, 2);
    assert!(err.contains("environment_not_configured"), "{err}");

    f.write(
        "work/sinter.yaml",
        "version: 1\nenvironments:\n  names: [dev, prod]\n  bind:\n    dev: { inventory: ./inventories/dev.yaml }\n    prod: { inventory: ./inventories/prod.yaml }\n",
    );
    let (code, _, err) = f.run("work", &["inventory", "list"]);
    assert_eq!(code, 2);
    assert!(err.contains("environment_required"), "{err}");
    let (code, out, err) = f.run("work", &["inventory", "list", "--env", "prod"]);
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("prod.yaml (project file)") && out.contains("  prod01  "),
        "{out}"
    );
    let (code, _, err) = f.run("work", &["inventory", "list", "--env", "test"]);
    assert_eq!(code, 2);
    assert!(err.contains("environment_unknown"), "{err}");
    let (code, _, err) = f.run(
        "work",
        &[
            "inventory",
            "list",
            "--env",
            "prod",
            "--inventory",
            "inventories/dev.yaml",
        ],
    );
    assert_eq!(code, 2);
    assert!(err.contains("environment_inventory_mismatch"), "{err}");
    assert!(!f.contacted());
}

#[test]
fn a_missing_recipe_gets_the_next_step() {
    let f = Fx::new();
    let cases: [(&[&str], &str); 5] = [
        (
            &["plan", "web01", "site.yaml"],
            "the first argument is the recipe and every further argument a selector",
        ),
        (
            &["audit", "@web", "site.yaml"],
            "the first argument is the recipe and every further argument a selector",
        ),
        (
            &["plan", "site"],
            "no extension is added to a recipe name: did you mean site.yaml?",
        ),
        (&["validate", "stie.yaml"], "did you mean site.yaml?"),
        (&["apply", "sit.yaml", "web01"], "did you mean site.yaml?"),
    ];
    for (args, want) in cases {
        let (code, _, err) = f.run("work", args);
        assert_eq!(code, 2, "{args:?}: {err}");
        assert!(err.contains("cannot read recipe"), "{args:?}: {err}");
        assert!(err.contains(want), "{args:?}: {err}");
    }
    // Nothing near: the message is the one it always was.
    let (code, _, err) = f.run("work", &["plan", "zzz-unrelated.yaml"]);
    assert_eq!(code, 2);
    assert!(
        err.contains("cannot read recipe zzz-unrelated.yaml"),
        "{err}"
    );
    assert!(!err.contains("did you mean"), "{err}");
    // A recipe that exists is unaffected.
    let (code, _, err) = f.run("work", &["validate", "site.yaml"]);
    assert_eq!(code, 0, "{err}");
    assert!(!f.contacted());
}
