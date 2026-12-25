//! `sinter approve` with each approval mode (v1.23.0 P1-A, v1.24.0 B1), through
//! the real binary on a pseudo-terminal, against a private store, settings file
//! and project directory.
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
        for d in ["", "state", "config", "config/sinter", "project"] {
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

    /// A file of the project directory, where every command here runs.
    fn project(&self, name: &str, text: &str) -> PathBuf {
        let p = self.path("project").join(name);
        std::fs::write(&p, text).unwrap();
        mode(&p, 0o644);
        p
    }

    /// `sinter` without a terminal: exit code, stdout and stderr.
    fn plain(&self, args: &[&str]) -> (i32, String, String) {
        let o = Command::new(env!("CARGO_BIN_EXE_sinter"))
            .args(args)
            .current_dir(self.path("project"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        (
            o.status.code().unwrap(),
            String::from_utf8(o.stdout).unwrap(),
            String::from_utf8(o.stderr).unwrap(),
        )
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
            .current_dir(self.path("project"))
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
fn without_a_setting_a_yes_is_needed() {
    let f = Fx::new();
    let q = f.request("-", json!({}));
    for no in ["", "n", "0123"] {
        assert!(!f.approve(&q, &[], |_| no.into()).1, "{no}");
    }
    let (screen, ok) = f.approve(&q, &[], |_| "y".into());
    assert!(ok, "{screen}");
    assert!(screen.contains("approval: confirm (default)"), "{screen}");
    // A dangerous one still asks for the code.
    let q = f.request("R", json!({}));
    assert!(!f.approve(&q, &[], |_| "y".into()).1);
    assert!(f.approve(&q, &[], code).1);
}

#[test]
fn strict_needs_the_sixteen_digits() {
    let f = Fx::new();
    let q = f.request("-", json!({}));
    let strict = ["--mode", "strict"];
    for wrong in ["", "y", "yes", "0123"] {
        assert!(!f.approve(&q, &strict, |_| wrong.into()).1, "{wrong}");
    }
    let (screen, ok) = f.approve(&q, &strict, digest);
    assert!(ok, "{screen}");
    assert!(screen.contains("approval: strict"));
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
fn a_dangerous_request_asks_for_a_code_in_confirm_and_nothing_in_auto() {
    let f = Fx::new();
    let requests = || {
        [
            f.request("R", json!({})),
            f.request("C", json!({})),
            f.request("S", json!({})),
            f.request(
                "-",
                json!({"allowances": [{"id": "f", "rule": "package-trust"}]}),
            ),
        ]
    };
    for from_file in [false, true] {
        for q in requests() {
            let args = if from_file {
                f.project("sinter.yaml", "version: 1\napproval: {mode: confirm}\n");
                vec![]
            } else {
                vec!["--mode", "confirm"]
            };
            let (screen, ok) = f.approve(&q, &args, |s| {
                code(s);
                "y".into()
            });
            assert!(!ok, "{screen}");
            assert!(screen.contains("approval: confirm ("), "{screen}");
            assert!(screen.contains("a code is needed"), "{screen}");
            assert!(f.approve(&q, &args, code).1);
        }
        for q in requests() {
            let args = if from_file {
                f.project("sinter.yaml", AUTO);
                vec![]
            } else {
                vec!["--mode", "auto"]
            };
            let (screen, ok) = f.approve(&q, &args, |_| panic!("asked"));
            assert!(ok, "{screen}");
            assert!(!screen.contains("code"), "{screen}");
        }
    }
    let q = f.request("R", json!({}));
    let (screen, _) = f.approve(&q, &["--mode", "strict"], |_| "".into());
    assert!(screen.contains("approval: strict"));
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
fn a_changed_request_is_refused_in_every_mode() {
    let f = Fx::new();
    let q = f.request("-", json!({}));
    let text = std::fs::read_to_string(&q).unwrap();
    assert!(text.contains("web01"));
    std::fs::write(&q, text.replace("web01", "web02")).unwrap();
    for m in ["strict", "short", "confirm", "auto"] {
        let (screen, ok) = f.approve(&q, &["--mode", m], |_| panic!("asked"));
        assert!(!ok, "{screen}");
    }
    let (rc, _, err) = f.plain(&["approve", q.to_str().unwrap(), "--mode", "auto"]);
    assert_eq!(rc, 2, "{err}");
    assert!(!f.records().contains("approval_id"));
}

const AUTO: &str = "version: 1\napproval:\n  mode: auto\n";

#[test]
fn the_project_file_sets_the_mode_and_is_named() {
    let f = Fx::new();
    let p = f.project("sinter.yaml", AUTO);
    let q = f.request("-", json!({}));
    let (screen, ok) = f.approve(&q, &[], |_| panic!("asked"));
    assert!(ok, "{screen}");
    // Before anything else.
    assert!(
        screen.starts_with("approval: auto (./sinter.yaml)\r\n"),
        "{screen}"
    );
    assert!(screen.contains("approved without a question"), "{screen}");
    assert!(f.records().contains(&format!(
        "\"approval_setting\":{{\"file\":\"{}\",\"mode\":\"auto\",\"source\":\"project_file\"}}",
        p.canonicalize().unwrap().display()
    )));
    assert!(f.records().contains("\"approval_mode\":\"auto\""));

    f.project("sinter.yaml", "version: 1\napproval: {mode: confirm}\n");
    let q = f.request("-", json!({}));
    assert!(!f.approve(&q, &[], |_| "".into()).1);
    assert!(f.approve(&q, &[], |_| "y".into()).1);

    // One use of --mode, and --no-config, leave the file out.
    f.project("sinter.yaml", AUTO);
    let q = f.request("-", json!({}));
    let (screen, ok) = f.approve(&q, &["--mode", "strict"], |_| "y".into());
    assert!(!ok && screen.contains("approval: strict (--mode)"));
    let (screen, ok) = f.approve(&q, &["--no-config"], |_| "y".into());
    assert!(ok && screen.contains("approval: confirm (default)"));
}

#[test]
fn the_project_file_goes_before_the_users_own_setting() {
    let f = Fx::new();
    f.project("sinter.yaml", AUTO);
    // Not read when it does not decide, so a broken one does not matter.
    for user in ["confirm", "strict", "nonsense"] {
        f.settings(&format!("[approval]\nmode = \"{user}\"\n"));
        let q = f.request("-", json!({}));
        let (screen, ok) = f.approve(&q, &[], |_| panic!("asked"));
        assert!(ok, "{screen}");
        assert!(screen.contains("approval: auto (./sinter.yaml)"));
    }
    f.project("sinter.yaml", "version: 1\napproval: {mode: strict}\n");
    f.settings("[approval]\nmode = \"auto\"\n");
    let q = f.request("-", json!({}));
    let (screen, ok) = f.approve(&q, &[], digest);
    assert!(ok, "{screen}");
    // A project file without a mode leaves it to the user's own file.
    f.project("sinter.yaml", "version: 1\n");
    let q = f.request("R", json!({}));
    let (screen, ok) = f.approve(&q, &[], |_| panic!("asked"));
    assert!(ok, "{screen}");
    assert!(screen.contains("config.toml)"), "{screen}");
}

#[test]
fn a_project_file_that_is_not_trusted_or_not_understood_stops_the_approval() {
    let f = Fx::new();
    let q = f.request("-", json!({}));
    let dir = f.path("project");
    let p = f.project("sinter.yaml", AUTO);
    let stops_with = |args: &[&str], why: &str| {
        let (screen, ok) = f.approve(&q, args, |_| panic!("asked: {why}"));
        assert!(!ok && screen.contains(why), "{why}: {screen}");
        assert!(!screen.contains("content digest"), "{why}: {screen}");
        let mut show = vec!["approve", "--show-mode"];
        show.extend(args);
        let (rc, out, err) = f.plain(&show);
        assert_eq!((rc, out.as_str()), (2, ""), "{why}");
        assert!(err.contains(why), "{why}: {err}");
    };
    // The same rules for the file found here and for one named with --config.
    let stops = |why: &str| {
        stops_with(&[], why);
        stops_with(&["--mode", "auto"], why);
        stops_with(&["--mode", "confirm"], why);
        stops_with(&["--config", "sinter.yaml"], why);
        stops_with(&["--config", p.to_str().unwrap()], why);
    };
    for m in [0o664, 0o646] {
        mode(&p, m);
        stops("writable by group or others");
    }
    mode(&p, 0o644);
    for m in [0o775, 0o757, 0o1777] {
        mode(&dir, m);
        stops("its directory is writable by group or others");
    }
    mode(&dir, 0o755);
    for (text, why) in [
        (
            "version: 1\napproval: {mode: off}\n",
            "approval.mode must be",
        ),
        (
            "version: 1\napproval: {mode: auto, for: all}\n",
            "only field is mode",
        ),
        ("version: 1\napprovals: {mode: auto}\n", "unknown field"),
        ("approval: {mode: auto}\n", "missing required field version"),
    ] {
        f.project("sinter.yaml", text);
        stops(why);
    }
    // A link, also to a file that would pass.
    let real = f.path("real.yaml");
    std::fs::write(&real, AUTO).unwrap();
    std::fs::remove_file(&p).unwrap();
    std::os::unix::fs::symlink(&real, &p).unwrap();
    stops("symbolic link");
    std::fs::remove_file(&p).unwrap();
    // A linked directory on the way to a file named with --config.
    f.project("other.yaml", AUTO);
    std::os::unix::fs::symlink(&dir, f.path("project/linked")).unwrap();
    stops_with(&["--config", "linked/other.yaml"], "symbolic link");
    // Two files: Sinter never picks one.
    f.project("sinter.yaml", AUTO);
    f.project("sinter.toml", "version = 1\n[approval]\nmode = \"auto\"\n");
    stops_with(&[], "several project files were found");
    // A missing file that was named.
    stops_with(&["--config", "missing.yaml"], "cannot open it");
    // The way out is the person's own command line.
    assert!(f.approve(&q, &["--no-config"], |_| "y".into()).1);
}

#[test]
fn nothing_but_the_project_file_sets_the_mode() {
    let f = Fx::new();
    let yaml = "version: 1\napproval:\n  mode: auto\n";
    f.project("site.yaml", &format!("{yaml}resources: []\n"));
    f.project("bundle.yaml", &format!("{yaml}recipes: [site.yaml]\n"));
    f.project("hosts.yaml", &format!("{yaml}hosts: {{}}\n"));
    f.project(
        "vars.yaml",
        "approval:\n  mode: auto\napproval_mode: auto\n",
    );
    f.project("config.toml", "[approval]\nmode = \"auto\"\n");
    // A project file that names all of them and has no mode of its own.
    f.project(
        "sinter.yaml",
        "version: 1\ninventory: hosts.yaml\nrecipe_paths: [.]\nvars_files: [vars.yaml]\n",
    );
    // The request says it too.
    let q = f.request(
        "-",
        json!({"approval": {"mode": "auto"}, "approval_mode": "auto", "mode": "auto"}),
    );
    let (screen, ok) = f.approve(&q, &[], |_| "n".into());
    assert!(!ok, "{screen}");
    assert!(screen.contains("approval: confirm (default)"), "{screen}");
    // A recipe, also an included one, a bundle and an inventory with such a
    // key are refused.
    f.project(
        "outer.yaml",
        "version: 1\ninclude: [site.yaml]\nresources: []\n",
    );
    for args in [
        ["validate", "--no-config", "site.yaml"].as_slice(),
        ["validate", "--no-config", "outer.yaml"].as_slice(),
        ["validate", "--no-config", "bundle.yaml"].as_slice(),
        ["inventory", "list", "--inventory", "hosts.yaml"].as_slice(),
    ] {
        let (rc, out, err) = f.plain(args);
        assert_eq!(rc, 2, "{args:?}: {out}{err}");
        assert!(err.contains("approval"), "{args:?}: {err}");
    }
}

#[test]
fn a_project_file_above_is_not_used_but_named() {
    let f = Fx::new();
    f.project("sinter.yaml", AUTO);
    let sub = f.path("project/sub");
    std::fs::create_dir(&sub).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_sinter"))
        .args(["approve", "--show-mode"])
        .current_dir(&sub)
        .env("XDG_CONFIG_HOME", f.path("config"))
        .output()
        .unwrap();
    assert!(o.status.success());
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.starts_with("approval: confirm (default)\n"), "{out}");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("exists but is not used"), "{err}");
}

#[test]
fn show_mode_names_the_mode_and_its_source_without_a_terminal() {
    let f = Fx::new();
    let show = |args: &[&str]| {
        let mut a = vec!["approve", "--show-mode"];
        a.extend(args);
        let (rc, out, err) = f.plain(&a);
        assert_eq!(rc, 0, "{err}");
        out
    };
    assert_eq!(show(&[]), "approval: confirm (default)\n");
    f.project("sinter.yaml", AUTO);
    let auto = "approval: auto (./sinter.yaml)\n";
    assert_eq!(show(&[]), auto);
    assert_eq!(show(&["--config", "sinter.yaml"]), auto);
    assert_eq!(show(&["--mode", "short"]), "approval: short (--mode)\n");
    f.settings("[approval]\nmode = \"short\"\n");
    assert_eq!(show(&[]), auto);
    let own = show(&["--no-config"]);
    assert!(
        own.starts_with("approval: short (") && own.ends_with("config.toml)\n"),
        "{own}"
    );
    // It approves nothing and takes no request.
    let q = f.request("-", json!({}));
    let (rc, _, _) = f.plain(&["approve", "--show-mode", q.to_str().unwrap()]);
    assert_eq!(rc, 2);
    assert!(!f.records().contains("approval_id"));
    // The tunnel options take none of this.
    for o in ["--no-config", "--config=sinter.yaml", "--show-mode"] {
        let (rc, _, err) = f.plain(&["approve", "--list", o]);
        assert_eq!(rc, 2);
        assert!(err.contains("cannot be used with"), "{err}");
    }
}

#[test]
fn only_auto_approves_without_a_terminal() {
    let f = Fx::new();
    let set = |m: &str| {
        f.project(
            "sinter.yaml",
            &format!("version: 1\napproval: {{mode: {m}}}\n"),
        );
    };
    let q = f.request("R", json!({}));
    let path = q.to_str().unwrap();
    for m in ["strict", "short", "confirm"] {
        set(m);
        for args in [
            vec!["approve", path],
            vec!["approve", path, "--mode", m],
            vec!["approve", path, "--no-config"],
        ] {
            let (rc, out, err) = f.plain(&args);
            assert_eq!((rc, out.as_str()), (2, ""), "{m}");
            assert!(err.contains("needs a terminal"), "{m}: {err}");
        }
    }
    assert!(!f.records().contains("approval_id"));
    set("auto");
    let (rc, out, err) = f.plain(&["approve", path]);
    assert_eq!(rc, 0, "{err}");
    assert!(out.starts_with("approval: auto (./sinter.yaml)\n"), "{out}");
    let q = f.request("R", json!({}));
    set("confirm");
    let (rc, _, err) = f.plain(&["approve", q.to_str().unwrap(), "--mode", "auto"]);
    assert_eq!(rc, 0, "{err}");
}

#[test]
fn tunnel_approvals_do_not_read_the_mode() {
    let f = Fx::new();
    f.project("sinter.yaml", AUTO);
    f.settings("[approval]\nmode = \"auto\"\n");
    let id = "0".repeat(64);
    for how in ["--sign", "--cosign"] {
        let (rc, out, _) = f.plain(&["approve", how, &id, "--key", "k"]);
        assert_ne!(rc, 0, "{how}");
        assert!(!out.contains("auto"), "{how}: {out}");
        let (rc, _, err) = f.plain(&["approve", how, &id, "--key", "k", "--mode", "auto"]);
        assert_eq!(rc, 2);
        assert!(err.contains("cannot be used with"), "{how}: {err}");
    }
}

#[test]
fn apply_shows_the_mode_once_in_text_and_as_a_field_in_json() {
    let f = Fx::new();
    f.project(
        "hosts.yaml",
        "hosts:\n  a: { address: 127.0.0.1, port: 1 }\n  b: { address: 127.0.0.1, port: 2 }\n",
    );
    f.project(
        "r.yaml",
        "version: 1\nresources:\n  - id: f\n    type: file\n    with: { path: /etc/x, content: y }\n",
    );
    // Nothing answers on these ports: the line comes before any contact.
    let apply = |extra: &[&str]| {
        let mut a = vec!["apply", "r.yaml", "a,b", "--inventory", "hosts.yaml"];
        a.extend(["--no-ssh-config"]);
        a.extend(extra);
        f.plain(&a)
    };
    let count = |s: &str| s.matches("approval: ").count();
    let (_, out, err) = apply(&[]);
    assert_eq!((count(&out), count(&err)), (0, 0), "{out}{err}");
    f.project("sinter.yaml", AUTO);
    let (_, out, err) = apply(&[]);
    assert_eq!((count(&out), count(&err)), (1, 0), "{out}{err}");
    assert!(out.contains("approval: auto (./sinter.yaml)\n"), "{out}");
    let (_, out, err) = apply(&["--format", "json"]);
    let doc: Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}{err}"));
    assert_eq!(doc["approval"]["mode"], "auto");
    assert_eq!(doc["approval"]["source"], "project_file");
    assert_eq!(doc["approval"]["approvals"], json!([]));
    f.project("sinter.yaml", "version: 1\n");
    let (_, out, _) = apply(&["--format", "json"]);
    let doc: Value = serde_json::from_str(&out).unwrap();
    assert!(doc.get("approval").is_none(), "{out}");
}

#[test]
fn digest_expiry_and_single_use_are_the_same_in_every_mode() {
    let f = Fx::new();
    let store = sinter::risk::approval::Store::at(&f.path("state/sinter"));
    for m in ["strict", "short", "confirm", "auto"] {
        f.project(
            "sinter.yaml",
            &format!("version: 1\napproval: {{mode: {m}}}\n"),
        );
        let q = f.request("-", json!({}));
        let want: Value = serde_json::from_slice(&std::fs::read(&q).unwrap()).unwrap();
        let answer = |s: &str| match m {
            "strict" => digest(s),
            "short" => code(s),
            "confirm" => "y".into(),
            _ => panic!("asked"),
        };
        let (screen, ok) = f.approve(&q, &["--expires", "7"], answer);
        assert!(ok, "{m}: {screen}");
        let at = screen.find("approved: ").unwrap() + 10;
        let id = &screen[at..at + 32];
        let rec = store.load(id).unwrap();
        assert_eq!(rec["content_digest"], want["content_digest"], "{m}");
        let (from, to) = (
            rec["approved_at"].as_u64().unwrap(),
            rec["expires_at"].as_u64().unwrap(),
        );
        assert_eq!(to - from, 7 * 60, "{m}");
        // One request, one approval.
        let (screen, ok) = f.approve(&q, &[], answer);
        assert!(
            !ok && screen.contains("already been approved"),
            "{m}: {screen}"
        );
    }
}

#[test]
fn auto_does_not_choose_the_hosts() {
    let f = Fx::new();
    f.project(
        "hosts.yaml",
        "hosts:\n  a: { address: 127.0.0.1, port: 1 }\n",
    );
    f.project(
        "r.yaml",
        "version: 1\nresources:\n  - id: f\n    type: file\n    with: { path: /etc/x, content: y }\n",
    );
    for (project, args, why) in [
        (
            "default_target: a\n",
            ["apply", "r.yaml"].as_slice(),
            "apply names no host",
        ),
        (
            "",
            ["apply", "r.yaml", "a", "--limit", "b"].as_slice(),
            "--limit",
        ),
    ] {
        let run = |m: &str| {
            f.project(
                "sinter.yaml",
                &format!("version: 1\ninventory: hosts.yaml\n{project}approval: {{mode: {m}}}\n"),
            );
            f.plain(args)
        };
        let (confirm, auto) = (run("confirm"), run("auto"));
        assert_eq!(confirm.0, 2, "{confirm:?}");
        assert!(confirm.2.contains(why), "{confirm:?}");
        assert_eq!(confirm, auto);
    }
}

/// An approval for one host does not hide the user's own `auto` from another
/// host that has none.
#[test]
fn an_approval_for_one_host_leaves_the_mode_to_the_others() {
    let f = Fx::new();
    f.settings("[approval]\nmode = \"auto\"\n");
    let q = f.request("N", json!({}));
    let (screen, ok) = f.approve(&q, &[], |_| panic!("asked"));
    assert!(ok, "{screen}");
    let id = screen.split("approved: ").nth(1).unwrap();
    let id = id.split_whitespace().next().unwrap().to_string();
    f.project(
        "hosts.yaml",
        "hosts:\n  web01: { address: 127.0.0.1, port: 1 }\n  web02: { address: 127.0.0.1, port: 2 }\n",
    );
    f.project(
        "r.yaml",
        "version: 1\nresources:\n  - id: l\n    type: nm_connection\n    with: { name: lan, ipv4: { dns: [192.0.2.53] } }\n",
    );
    let apply = |hosts: &str| {
        let a = ["apply", "r.yaml", hosts, "--inventory", "hosts.yaml"];
        let b = ["--no-ssh-config", "--approval", &id];
        f.plain(&[&a[..], &b[..]].concat())
    };
    let (_, out, err) = apply("web01,web02");
    assert!(out.contains("approval: auto ("), "{out}{err}");
    let (_, out, err) = apply("web01");
    assert!(!out.contains("approval: auto ("), "{out}{err}");
}
