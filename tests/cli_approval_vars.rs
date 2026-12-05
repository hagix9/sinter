//! v1.18.0 LOW-3 stage 1 through the real binary (DESIGN §43.4): a local
//! approval always binds the variables, `apply --approval` with other
//! variables is refused before any host is contacted and without spending
//! the approval, and the older approval formats are refused with their own
//! message. `sinter approve` needs a terminal, so the request and the
//! approval are made with the library against the same store
//! (`XDG_STATE_HOME`); the binary only runs `apply` and `approvals list`.
//! The target is a closed port and `ssh` is a script that records every
//! call, so "no host was contacted" is "ssh was never run".
#![cfg(unix)]

mod common;
#[path = "common/exec_stub.rs"]
mod exec_stub;

use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const CANARY: &str = "LOW3_CLI_CANARY_DO_NOT_PRINT_51ad";
const RECIPE: &str = "version: 1\nvars:\n  p: { value: a }\n  unused: { value: u }\nresources:\n  - id: f\n    type: file\n    with: { path: \"/etc/app/{{ vars.p }}.conf\", content: \"x\\n\" }\n";

struct Fx {
    dir: tempfile::TempDir,
    _ports: common::ClosedPorts,
    port: u16,
}

fn set_mode(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

impl Fx {
    fn new() -> Self {
        let ports = common::ClosedPorts::reserve(1);
        let port = ports.port(0);
        let f = Fx {
            dir: tempfile::tempdir().unwrap(),
            _ports: ports,
            port,
        };
        set_mode(f.dir.path(), 0o700);
        std::fs::create_dir_all(f.path("fakebin")).unwrap();
        exec_stub::write_executable(
            f.path("fakebin/ssh"),
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nprintf 'hostname 127.0.0.1\\n'\nexit 0\n",
                f.path("fakebin/ssh.log").display()
            ),
        );
        std::fs::create_dir_all(f.path("state")).unwrap();
        set_mode(&f.path("state"), 0o700);
        f.write("r.yaml", RECIPE);
        f.write(
            "v.yaml",
            &format!("version: 1\nvars:\n  unused: {CANARY}\n"),
        );
        f
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn write(&self, rel: &str, body: &str) {
        std::fs::write(self.path(rel), body).unwrap();
    }

    fn store(&self) -> sinter::risk::approval::Store {
        sinter::risk::approval::Store::at(&self.path("state/sinter"))
    }

    fn run(&self, args: &[&str]) -> Output {
        let path = format!(
            "{}:{}",
            self.path("fakebin").display(),
            std::env::var("PATH").unwrap()
        );
        Command::new(env!("CARGO_BIN_EXE_sinter"))
            .args(args)
            .current_dir(self.dir.path())
            .env("PATH", path)
            .env("XDG_STATE_HOME", self.path("state"))
            .env("NO_COLOR", "1")
            .env("SINTER_PROGRESS", "never")
            .output()
            .unwrap()
    }

    fn ssh_calls(&self) -> usize {
        std::fs::read_to_string(self.path("fakebin/ssh.log"))
            .map(|s| s.lines().count())
            .unwrap_or(0)
    }

    /// A request for `host` with `vars` as its binding, approved.
    fn approve(&self, host: &str, vars: serde_json::Value) -> String {
        let st = self.store();
        let content = json!({"host": host, "sinter_version": "test", "inputs_schema": "sinter-resource-inputs/1", "resources": [], "vars": vars, "plan_schema": "sinter-approved-plan/1", "plan": [], "handlers_pending": []});
        let dir = self.path(&format!("req-{}", self.ssh_calls() + rand_suffix()));
        let p = st.write_request(&dir, host, content, json!({})).unwrap();
        let rec = st.approve(&p, 600, "test", |_| Ok(true)).unwrap();
        rec["approval_id"].as_str().unwrap().to_string()
    }

    fn state_of(&self, id: &str) -> String {
        let o = self.run(&["approvals", "list"]);
        assert_eq!(o.status.code(), Some(0), "{}", all(&o));
        text(&o.stdout)
            .lines()
            .find(|l| l.starts_with(id))
            .map(|l| l[id.len()..].trim().to_string())
            .unwrap_or_default()
    }
}

fn rand_suffix() -> usize {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    N.fetch_add(1, Ordering::SeqCst)
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).to_string()
}

fn all(o: &Output) -> String {
    format!("{}{}", text(&o.stdout), text(&o.stderr))
}

/// An approval made for "no variables" is refused for a run that has
/// variables, with names only (no value, no canary), before any ssh call,
/// and stays unused.
#[test]
fn apply_with_other_variables_is_refused_before_contact() {
    let f = Fx::new();
    let key = f.store().key().unwrap();
    let none = sinter::varsresolve::approval_binding(
        &key,
        None,
        "127.0.0.1",
        &Default::default(),
        &Default::default(),
        &Default::default(),
        &[],
    )
    .unwrap();
    let id = f.approve("127.0.0.1", none);
    assert_eq!(f.state_of(&id), "host=127.0.0.1 unused");
    let port = f.port.to_string();
    let o = f.run(&[
        "apply",
        "r.yaml",
        "--no-config",
        "--host",
        "127.0.0.1",
        "--port",
        &port,
        "--no-ssh-config",
        "--vars-file",
        "v.yaml",
        "--approval",
        &id,
    ]);
    let out = all(&o);
    assert_eq!(o.status.code(), Some(2), "{out}");
    assert!(out.contains("approval_vars_mismatch"), "{out}");
    assert!(
        out.contains("p (only in this run)") && out.contains("unused (only in this run)"),
        "{out}"
    );
    assert!(
        out.contains("no host was contacted and no approval was used"),
        "{out}"
    );
    assert!(!out.contains(CANARY), "{out}");
    assert_eq!(f.ssh_calls(), 0, "ssh was run: {out}");
    assert_eq!(f.state_of(&id), "host=127.0.0.1 unused");
    // Nothing of the store holds the canary.
    let mut seen = String::new();
    for e in walk(&f.path("state")) {
        seen.push_str(&String::from_utf8_lossy(&std::fs::read(e).unwrap()));
    }
    assert!(!seen.contains(CANARY));
}

/// OD-L3-8: an approval record of the older schema is refused with its own
/// message before contact and is listed as unsupported, never used.
#[test]
fn an_older_approval_record_is_refused_and_listed_as_unsupported() {
    let f = Fx::new();
    let st = f.store();
    let key = st.key().unwrap();
    let id = "a".repeat(32);
    let mut rec = json!({
        "schema": "sinter-approval/1",
        "approval_id": id,
        "request_digest": "b".repeat(64),
        "content_digest": "c".repeat(64),
        "nonce": "00".repeat(16),
        "host": "127.0.0.1",
        "resources": [],
        "changes": [],
        "approved_at": 1,
        "expires_at": u64::MAX / 2,
        "approver": "test",
    });
    rec["mac"] = json!(sinter::risk::approval::keyed(&key, &rec));
    let p = f.path(&format!("state/sinter/approvals/{id}.json"));
    std::fs::write(&p, serde_json::to_string(&rec).unwrap()).unwrap();
    set_mode(&p, 0o600);
    let port = f.port.to_string();
    let o = f.run(&[
        "apply",
        "r.yaml",
        "--no-config",
        "--host",
        "127.0.0.1",
        "--port",
        &port,
        "--no-ssh-config",
        "--approval",
        &id,
    ]);
    let out = all(&o);
    assert_eq!(o.status.code(), Some(2), "{out}");
    assert!(
        out.contains("older Sinter (sinter-approval/1, without the binding of the variables)"),
        "{out}"
    );
    assert_eq!(f.ssh_calls(), 0, "ssh was run: {out}");
    assert_eq!(f.state_of(&id), "host=? unsupported (older format)");
    assert_eq!(
        std::fs::read_dir(f.path("state/sinter/used"))
            .unwrap()
            .count(),
        0
    );
}

fn walk(p: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if p.is_dir() {
        for e in std::fs::read_dir(p).unwrap() {
            out.extend(walk(&e.unwrap().path()));
        }
    } else {
        out.push(p.to_path_buf());
    }
    out
}
