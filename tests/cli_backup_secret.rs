//! CLI surface of the backup secret boundary (v1.18.0 MIG-BACKUP-SAFETY,
//! DESIGN §4.12): plan and apply refuse, before any host is contacted, a
//! declared backup that covers a secret a resource of the run writes, also
//! with a variables file (per host), `--skip-recipe` and `--skip-resource`;
//! the refusal is the same in text and JSON, with or without `--verbose`, and
//! never shows the secret's value. `audit` takes no backup and is never
//! refused by it (re-audit N-01).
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
    // BS-C01: the message states only what the check guarantees.
    assert!(
        all.contains("refuses backups that overlap with known secret paths")
            && !all.contains("never copies"),
        "{all}"
    );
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

/// Re-audit N-01: an audit takes no backup, so the backup secret boundary
/// never refuses it, in text or JSON, while plan of the same recipe still
/// is refused. The audit only reads the local test directory (the desired
/// file is absent: drift, exit 7 on Linux) and never shows the secret's value.
#[test]
fn audit_is_not_refused_by_the_backup_secret_boundary() {
    let dir = common::trusted_root("cli-backup-secret-audit");
    let app = dir.join("app");
    std::fs::create_dir_all(&app).unwrap();
    let r = dir.join("r.yaml");
    std::fs::write(
        &r,
        format!(
            "version: 1\nbackup:\n  paths: [{app}, /etc]\nresources:\n  - id: k\n    type: file\n    sensitive: true\n    with: {{ path: {app}/k, content: {CANARY} }}\n",
            app = app.display()
        ),
    )
    .unwrap();
    let r = r.display().to_string();
    let f = Fx::new();
    for extra in [&[][..], &["--format", "json"][..], &["--verbose"][..]] {
        let mut args = vec!["audit", r.as_str()];
        args.extend_from_slice(extra);
        let o = f.run(&args);
        let all = format!("{}{}", text(&o.stdout), text(&o.stderr));
        // Linux: the audit runs and reports drift. Elsewhere the local
        // target cannot be observed (no account database tools), so the
        // audit stops with a runtime error, but never with the refusal.
        if cfg!(target_os = "linux") {
            assert_eq!(o.status.code(), Some(7), "{all}");
        } else {
            assert_ne!(o.status.code(), Some(2), "{all}");
        }
        assert!(!all.contains("backup_covers_secret"), "{all}");
        assert!(!all.contains(CANARY), "{all}");
    }
    assert!(!app.join("k").exists(), "audit wrote the desired file");
    let o = f.run(&["plan", &r]);
    assert_refused(&o, "backup path ");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Re-audit N-04: one explicit target (`--host`) with a variables file takes
/// the secret path of a recipe left out with `--skip-recipe` from that host's
/// own frozen model (`run_one_target`), before the host is contacted.
#[test]
fn a_skipped_recipes_secret_is_checked_for_one_explicit_host() {
    let f = Fx::new();
    let l = Listener::new();
    let port = l.port().to_string();
    let kh = f.write("known_hosts", "");
    f.write(
        "01_backup.yaml",
        "version: 1\nbackup:\n  paths: [/srv/two]\nresources:\n  - id: c\n    type: file\n    with: { path: /srv/c.conf, content: x }\n",
    );
    f.write(
        "02_secret.yaml",
        &format!("version: 1\nvars:\n  root: {{ value: /srv/none }}\nresources:\n  - id: k\n    type: file\n    sensitive: true\n    with: {{ path: \"{{{{ vars.root }}}}/k\", content: {CANARY} }}\n"),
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
                    "--host",
                    "web02",
                    "--port",
                    &port,
                    "--known-hosts",
                    &kh,
                    "--vars-file",
                    &v,
                    "--format",
                    format,
                ];
                args.extend_from_slice(skip);
                let o = f.run(&args);
                assert_refused(&o, "backup path /srv/two ");
            }
        }
    }
    assert_eq!(l.accepted(), 0, "the host was contacted");
    // The other host's variable puts the secret elsewhere: not refused (the
    // run then fails to connect to a closed port, which is not the refusal).
    let o = f.run(&[
        "plan",
        &b,
        "--host",
        "web01",
        "--port",
        "1",
        "--known-hosts",
        &kh,
        "--vars-file",
        &v,
        "--skip-recipe",
        "02_secret",
    ]);
    let all = format!("{}{}", text(&o.stdout), text(&o.stderr));
    assert_ne!(o.status.code(), Some(2), "{all}");
    assert!(
        !all.contains("backup_covers_secret") && !all.contains(CANARY),
        "{all}"
    );
}
