//! CLI surface of the backup secret boundary (v1.18.0 MIG-BACKUP-SAFETY,
//! DESIGN §4.12): plan and apply refuse, before any host is contacted, a
//! declared backup that covers a secret a resource of the run writes, also
//! with a variables file (per host), `--skip-recipe` and `--skip-resource`;
//! the refusal is the same in text and JSON, with or without `--verbose`, and
//! never shows the secret's value.
//!
//! No test needs a reachable host: inventory hosts point at a listener this
//! test owns (it must see no connection) and `ssh -G` is a scripted `ssh` on
//! PATH.

mod common;
#[path = "common/exec_stub.rs"]
mod exec_stub;

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};

/// A fictitious secret value that must never be printed.
const CANARY: &str = "SINTER_BACKUP_SECRET_CANARY_DO_NOT_PRINT_20261207";

struct Fx {
    dir: tempfile::TempDir,
}

impl Fx {
    fn new() -> Self {
        let f = Fx {
            dir: tempfile::tempdir().unwrap(),
        };
        let bin = f.path("fakebin");
        std::fs::create_dir_all(&bin).unwrap();
        let p = bin.join("ssh");
        exec_stub::write_executable(
            &p,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nprintf 'hostname 127.0.0.1\\n'\n",
                f.path("ssh.log").display()
            ),
        );
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        f
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write(&self, name: &str, body: &str) -> String {
        let p = self.path(name);
        std::fs::write(&p, body).unwrap();
        p.display().to_string()
    }

    fn inventory(&self, ports: [u16; 2]) -> String {
        let kh = self.write("known_hosts", "");
        self.write(
            "hosts.yaml",
            &format!(
                "hosts:\n  web01:\n    address: 127.0.0.1\n    port: {}\n    user: u\n    known_hosts: {kh}\n  web02:\n    address: 127.0.0.1\n    port: {}\n    user: u\n    known_hosts: {kh}\ngroups:\n  web:\n    hosts: [web01, web02]\n",
                ports[0], ports[1]
            ),
        )
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_sinter"))
            .args(args)
            .current_dir(self.dir.path())
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    self.path("fakebin").display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .env("NO_COLOR", "1")
            .env("SINTER_PROGRESS", "never")
            .output()
            .unwrap()
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).to_string()
}

struct Listener(TcpListener);

impl Listener {
    fn new() -> Self {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        Listener(l)
    }
    fn port(&self) -> u16 {
        self.0.local_addr().unwrap().port()
    }
    fn accepted(&self) -> usize {
        let mut n = 0;
        while self.0.accept().is_ok() {
            n += 1;
        }
        n
    }
}

fn assert_refused(o: &Output, needle: &str) {
    let all = format!("{}{}", text(&o.stdout), text(&o.stderr));
    assert_eq!(o.status.code(), Some(2), "{all}");
    assert!(all.contains("backup_covers_secret"), "{all}");
    assert!(all.contains(needle), "{all}");
    assert!(all.contains("nothing was backed up or changed"), "{all}");
    assert!(!all.contains(CANARY), "{all}");
}

/// Audit A-03: with a variables file, the secret path of a recipe left out
/// with `--skip-recipe` is taken per host. The backup covers the secret only
/// on the second host, whose variable puts the secret there.
#[test]
fn a_skipped_recipes_secret_is_checked_per_host_with_a_variables_file() {
    let f = Fx::new();
    let (l1, l2) = (Listener::new(), Listener::new());
    let inv = f.inventory([l1.port(), l2.port()]);
    f.write(
        "01_backup.yaml",
        "version: 1\ntargets:\n  groups: [web]\nbackup:\n  paths: [/srv/two]\nresources:\n  - id: c\n    type: file\n    with: { path: /srv/c.conf, content: x }\n",
    );
    f.write(
        "02_secret.yaml",
        &format!("version: 1\ntargets:\n  groups: [web]\nvars:\n  root: {{ value: /srv/none }}\nresources:\n  - id: k\n    type: file\n    sensitive: true\n    with: {{ path: \"{{{{ vars.root }}}}/k\", content: {CANARY} }}\n"),
    );
    let b = f.write(
        "b.yaml",
        "version: 1\nrecipes: [01_backup.yaml, 02_secret.yaml]\n",
    );
    let v = f.write(
        "v.yaml",
        "version: 1\nhosts:\n  web01: { root: /srv/one }\n  web02: { root: /srv/two }\n",
    );
    for phase in ["plan", "apply"] {
        for skip in [&[][..], &["--skip-recipe", "02_secret"][..]] {
            for format in ["text", "json"] {
                let mut args = vec![
                    phase,
                    &b,
                    "--inventory",
                    &inv,
                    "--vars-file",
                    &v,
                    "--format",
                    format,
                ];
                args.extend_from_slice(skip);
                let o = f.run(&args);
                assert_refused(&o, "01_backup @ web02");
            }
        }
    }
    assert_eq!(l1.accepted() + l2.accepted(), 0, "a host was contacted");
}

/// Audit A-07: `--skip-resource` does not lift the refusal; text and JSON,
/// with and without `--verbose`, say the same and show no value.
#[test]
fn skip_resource_and_every_output_form_keep_the_refusal() {
    let f = Fx::new();
    let r = f.write(
        "r.yaml",
        &format!("version: 1\nbackup:\n  paths: [/srv/app]\nresources:\n  - id: k\n    type: file\n    sensitive: true\n    with: {{ path: /srv/app/k, content: {CANARY} }}\n  - id: c\n    type: file\n    with: {{ path: /srv/app/c.conf, content: x }}\n"),
    );
    for phase in ["plan", "apply"] {
        for extra in [
            &[][..],
            &["--skip-resource", "k"][..],
            &["--verbose"][..],
            &["--format", "json"][..],
            &["--format", "json", "--verbose"][..],
        ] {
            let mut args = vec![phase, r.as_str()];
            args.extend_from_slice(extra);
            let o = f.run(&args);
            assert_refused(&o, "backup path /srv/app ");
        }
    }
    // validate names it and exits 0; audit is not refused by it.
    let o = f.run(&["validate", &r]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    let all = format!("{}{}", text(&o.stdout), text(&o.stderr));
    assert!(
        all.contains("plan and apply refuse this recipe") && !all.contains(CANARY),
        "{all}"
    );
}
