//! `sinter approve` with each approval mode (v1.23.0 P1-A), through the real
//! binary on a pseudo-terminal, against a private store and settings file.
#![cfg(unix)]

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

struct Fx {
    dir: tempfile::TempDir,
    n: std::cell::Cell<u32>,
}

fn mode(p: &Path, m: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}

impl Fx {
    fn new() -> Fx {
        let f = Fx {
            dir: tempfile::tempdir().unwrap(),
            n: 0.into(),
        };
        for d in ["", "state", "config", "config/sinter"] {
            let p = f.path(d);
            std::fs::create_dir_all(&p).unwrap();
            mode(&p, 0o700);
        }
        f
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn settings(&self, text: &str) {
        let p = self.path("config/sinter/config.toml");
        std::fs::write(&p, text).unwrap();
        mode(&p, 0o600);
    }

    fn request(&self, class: &str, summary: Value) -> PathBuf {
        self.n.set(self.n.get() + 1);
        let store = sinter::risk::approval::Store::at(&self.path("state/sinter"));
        let content = json!({
            "host": "web01", "sinter_version": "test",
            "inputs_schema": "sinter-resource-inputs/1",
            "resources": [{"id": "f", "type": "file", "change": "changed", "class": class, "fact_refs": []}],
            "vars": sinter::varsresolve::approval_binding(&store.key().unwrap(), None, "web01", &Default::default(), &Default::default(), &Default::default(), &[]).unwrap(),
            "plan_schema": "sinter-approved-plan/1", "plan": [], "handlers_pending": []
        });
        store
            .write_request(
                &self.path(&format!("req{}", self.n.get())),
                "web01",
                content,
                summary,
            )
            .unwrap()
    }

    /// Runs `sinter approve`, answers with what `answer` makes of the screen
    /// at the prompt; returns the screen and whether it was approved.
    fn approve(
        &self,
        request: &Path,
        args: &[&str],
        answer: impl Fn(&str) -> String,
    ) -> (String, bool) {
        let (mut m, mut s) = (0, 0);
        // SAFETY: openpty writes two new descriptors; nothing else is passed.
        let r = unsafe {
            libc::openpty(
                &mut m,
                &mut s,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(r, 0);
        for fd in [m, s] {
            // SAFETY: the descriptor was just opened.
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
        // SAFETY: both descriptors were just opened and are owned here.
        let (mut master, slave) =
            unsafe { (std::fs::File::from_raw_fd(m), std::fs::File::from_raw_fd(s)) };
        let mut child = Command::new(env!("CARGO_BIN_EXE_sinter"))
            .arg("approve")
            .arg(request)
            .args(args)
            .env("XDG_STATE_HOME", self.path("state"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("NO_COLOR", "1")
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave))
            .spawn()
            .unwrap();
        let mut screen = String::new();
        let mut buf = [0u8; 4096];
        let mut answered = false;
        loop {
            match master.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => screen.push_str(&String::from_utf8_lossy(&buf[..n])),
            }
            if !answered && (screen.ends_with("to approve: ") || screen.ends_with("[y/N]: ")) {
                answered = true;
                master
                    .write_all(format!("{}\n", answer(&screen)).as_bytes())
                    .unwrap();
            }
        }
        let ok = child.wait().unwrap().success();
        assert_eq!(ok, screen.contains("approved: "), "{screen}");
        (screen, ok)
    }

    fn records(&self) -> String {
        let mut out = String::new();
        let mut todo = vec![self.path("state")];
        while let Some(d) = todo.pop() {
            for e in std::fs::read_dir(d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    todo.push(p);
                } else if let Ok(t) = std::fs::read_to_string(&p) {
                    out.push_str(&t);
                }
            }
        }
        out
    }
}

fn code(screen: &str) -> String {
    let at = screen.find("approval code:  ").expect("a code") + 16;
    screen[at..at + 4].to_string()
}

fn digest(screen: &str) -> String {
    let at = screen.find("content digest: ").unwrap() + 16;
    screen[at..]
        .trim_start_matches("sha256:")
        .chars()
        .take(16)
        .collect()
}

#[test]
fn without_a_setting_the_sixteen_digits_are_needed() {
    let f = Fx::new();
    let q = f.request("-", json!({}));
    for wrong in ["", "y", "yes", "0123"] {
        assert!(!f.approve(&q, &[], |_| wrong.into()).1, "{wrong}");
    }
    let (screen, ok) = f.approve(&q, &[], digest);
    assert!(ok, "{screen}");
    assert!(screen.contains("approval mode: strict"));
}

#[test]
fn short_takes_the_shown_code_only() {
    let f = Fx::new();
    let q = f.request("-", json!({}));
    let short = ["--mode", "short"];
    for wrong in ["", "y", "!!!!"] {
        assert!(!f.approve(&q, &short, |_| wrong.into()).1, "{wrong}");
    }
    assert!(!f.approve(&q, &short, |s| code(s)[..3].into()).1);
    let (screen, ok) = f.approve(&q, &short, |s| code(s).to_lowercase());
    assert!(ok, "{screen}");
    assert!(f.records().contains("short"));
}

#[test]
fn confirm_needs_a_yes_and_auto_asks_nothing() {
    let f = Fx::new();
    f.settings("[approval]\nmode = \"confirm\"\n");
    let q = f.request("N", json!({}));
    for no in ["", "n", "no", "x"] {
        assert!(!f.approve(&q, &[], |_| no.into()).1, "{no}");
    }
    assert!(f.approve(&q, &[], |_| "y".into()).1);
    // The option goes before the file.
    let q = f.request("N", json!({}));
    let (screen, ok) = f.approve(&q, &["--mode", "auto"], |_| panic!("asked"));
    assert!(ok && screen.contains("approved without a question"));
}

#[test]
fn a_dangerous_request_always_asks_for_a_code() {
    let f = Fx::new();
    let risky = f.request("S", json!({}));
    let accepted = f.request(
        "-",
        json!({"allowances": [{"id": "f", "rule": "package-trust"}]}),
    );
    for q in [&risky, &accepted] {
        for m in ["confirm", "auto"] {
            let (screen, ok) = f.approve(q, &["--mode", m], |s| {
                code(s);
                "y".into()
            });
            assert!(!ok, "{screen}");
            assert!(screen.contains("approval mode: short"), "{screen}");
        }
    }
    assert!(f.approve(&accepted, &["--mode", "auto"], code).1);
    let (screen, _) = f.approve(&risky, &["--mode", "strict"], |_| "".into());
    assert!(screen.contains("approval mode: strict"));
}

#[test]
fn a_settings_file_that_is_not_the_users_own_stops_the_approval() {
    let f = Fx::new();
    let q = f.request("-", json!({}));
    let p = f.path("config/sinter/config.toml");
    let stops = |why: &str| {
        let (screen, ok) = f.approve(&q, &[], |_| panic!("asked: {why}"));
        assert!(!ok, "{why}: {screen}");
    };
    f.settings("[approval]\nmode = \"none\"\n");
    stops("unknown mode");
    f.settings("[approval]\nmode = \"auto\"\nextra = 1\n");
    stops("unknown key");
    f.settings("[approval]\nmode = \"auto\"\n");
    mode(&p, 0o666);
    stops("writable by others");
    mode(&p, 0o600);
    mode(&f.path("config/sinter"), 0o777);
    stops("directory writable by others");
    mode(&f.path("config/sinter"), 0o700);
    let real = f.path("real.toml");
    std::fs::rename(&p, &real).unwrap();
    std::os::unix::fs::symlink(&real, &p).unwrap();
    stops("a link");
}

#[test]
fn a_changed_request_and_a_pipe_are_refused_in_every_mode() {
    let f = Fx::new();
    f.settings("[approval]\nmode = \"auto\"\n");
    let q = f.request("-", json!({}));
    let o = Command::new(env!("CARGO_BIN_EXE_sinter"))
        .args(["approve"])
        .arg(&q)
        .env("XDG_STATE_HOME", f.path("state"))
        .env("XDG_CONFIG_HOME", f.path("config"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("terminal"));
    let text = std::fs::read_to_string(&q).unwrap();
    assert!(text.contains("web01"));
    std::fs::write(&q, text.replace("web01", "web02")).unwrap();
    let (screen, ok) = f.approve(&q, &[], |_| panic!("asked"));
    assert!(!ok, "{screen}");
}
