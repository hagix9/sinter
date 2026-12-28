//! v1.24.0 B2: what `plan` and `apply` print at each detail level, taken from
//! the real command wiring in a child process (one run of `worker` per case),
//! against scripted targets.

use super::tests::FAKE_TARGETS;
use super::*;
use sinter::executor::{Completion, FakeTarget, Output};
use std::path::Path;

/// What the release before the levels printed for each case without an option: written by [`save`]
/// on commit `d2054de6`, with the same cases.
const OLD: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/output_levels");
const HOSTS: &str = "hosts:\n  web01: { address: 192.0.2.1, user: admin }\n  web02: { address: 192.0.2.2, user: admin }\n  db01: { address: 192.0.2.3, user: admin }\ngroups:\n  web: { hosts: [web01, web02] }\n  db: { hosts: [db01] }\n";

fn base() -> FakeTarget {
    let mut t = FakeTarget::ubuntu2404()
        .with_fake_fs()
        .with_service("nginx.service", ("loaded", "active", "enabled"))
        .as_root();
    let fs = t.fs.as_mut().unwrap();
    for (p, m) in [
        ("/etc", 0o755),
        ("/etc/app", 0o755),
        ("/etc/ssh", 0o755),
        ("/opt", 0o755),
        ("/opt/app", 0o777),
        ("/var", 0o755),
        ("/var/backups", 0o755),
        ("/tmp", 0o1777),
        ("/root", 0o700),
    ] {
        fs.mkdir_node(p, m, 0, 0);
    }
    fs.put_file("/etc/app/same", b"x", 0o644, 0, 0);
    fs.put_file("/etc/app/conf", b"old line\nkeep\n", 0o644, 0, 0);
    fs.put_file("/etc/ssh/sshd_config", b"Port 2222\n", 0o600, 0, 0);
    fs.put_file("/etc/app/token", b"OLD_CANARY", 0o600, 0, 0);
    t
}

fn chrony() -> FakeTarget {
    let mut t = base().with_package("systemd-timesyncd");
    t.pkgdb.install_removes.push("systemd-timesyncd".into());
    let meta = &mut t.pkgdb.meta;
    meta.entry("systemd-timesyncd".into()).or_default().version = Some("255.4-1ubuntu8".into());
    meta.entry("chrony".into()).or_default().version = Some("4.5-1ubuntu4.1".into());
    let sim = "The following packages will be REMOVED:\n  systemd-timesyncd\nThe following NEW packages will be installed:\n  chrony\n0 upgraded, 1 newly installed, 1 to remove and 0 not upgraded.\nRemv systemd-timesyncd [255.4-1ubuntu8]\nInst chrony (4.5-1ubuntu4.1 Ubuntu:24.04/noble-updates [amd64])\nConf chrony (4.5-1ubuntu4.1 Ubuntu:24.04/noble-updates [amd64])\n";
    for _ in 0..2 {
        t.pkgdb.force(
            "apt-install-sim",
            Output {
                completion: Completion::Exited(0),
                stdout: sim.into(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
            },
        );
    }
    t
}

const MIXED: &str = r#"version: 1
backup:
  directory: /var/backups/s
  timestamp: true
  paths: [/etc/app/conf, /etc/app/same, /etc/app/none]
resources:
  - { id: same, type: file, with: { path: /etc/app/same, content: x } }
  - id: conf
    type: file
    notify: [reload]
    with: { path: /etc/app/conf, content: "new line\nkeep\n", mode: "0600" }
  - { id: off, type: file, when: "false", with: { path: /etc/app/off, content: y } }
  - { id: run, type: command, with: { program: /usr/bin/true } }
handlers:
  - { id: reload, service: nginx.service, action: reload }
"#;

const FAILS: &str = r#"version: 1
resources:
  - { id: a, type: file, with: { path: /etc/app/a, content: y } }
  - { id: gone, type: file, depends_on: [a], with: { path: /etc/app/none/b, content: y } }
  - { id: after, type: file, depends_on: [gone], with: { path: /etc/app/c, content: y } }
"#;

const SECRET: &str = r#"version: 1
vars:
  p: { value: NEW_CANARY, sensitive: true }
resources:
  - { id: token, type: file, sensitive: true, with: { path: /etc/app/token, content: "{{ vars.p }}", mode: "0600" } }
  - { id: path, type: file, sensitive: true, with: { path: /etc/app/PATH_CANARY, content: y } }
"#;

const SECRET_FAILS: &str = r#"version: 1
resources:
  - { id: gone, type: file, sensitive: true, with: { path: /etc/app/none/PATH_CANARY, content: y } }
"#;

const RISK: &str = r#"version: 1
resources:
  - id: shared
    type: file
    accept_risk: [writable-parent]
    with: { path: /opt/app/f, content: y }
"#;

const CONNECTION: &str = r#"version: 1
resources:
  - { id: sshd, type: file, with: { path: /etc/ssh/sshd_config, content: "Port 22\n", mode: "0600" } }
"#;

const PACKAGE: &str = r#"version: 1
resources:
  - { id: time, type: package, with: { name: chrony, state: present } }
"#;

const TREE: &str = r#"version: 1
targets: { groups: [web] }
backup: { directory: /var/backups/s, timestamp: true, paths: [/etc/app/conf] }
resources:
  - { id: conf, type: file, with: { path: /etc/app/conf, content: "new line\nkeep\n" } }
"#;

struct Case {
    name: &'static str,
    phase: Phase,
    args: Vec<String>,
    targets: Vec<FakeTarget>,
}

fn write(dir: &Path, name: &str, body: &str) -> String {
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    p.display().to_string()
}

fn cases(dir: &Path) -> Vec<Case> {
    let mut out = Vec::new();
    let mut add = |name, phase, args: &[&str], targets: Vec<FakeTarget>| {
        out.push(Case {
            name,
            phase,
            args: args.iter().map(|s| s.to_string()).collect(),
            targets,
        })
    };
    let mixed = write(dir, "mixed.yaml", MIXED);
    let fails = write(dir, "fails.yaml", FAILS);
    let secret = write(dir, "secret.yaml", SECRET);
    let secret_fails = write(dir, "secret-fails.yaml", SECRET_FAILS);
    let risk = write(dir, "risk.yaml", RISK);
    let package = write(dir, "package.yaml", PACKAGE);
    let connection = write(dir, "connection.yaml", CONNECTION);
    let tree = write(dir, "tree.yaml", TREE);
    let hosts = write(dir, "hosts.yaml", HOSTS);
    write(
        dir,
        "second.yaml",
        "version: 1\ntargets: { groups: [web] }\nresources:\n  - { id: same, type: file, with: { path: /etc/app/same, content: x } }\n",
    );
    write(
        dir,
        "bad.yaml",
        &FAILS.replace("resources:", "targets: { groups: [web] }\nresources:"),
    );
    write(
        dir,
        "nohost.yaml",
        "version: 1\ntargets: { groups: [db] }\nresources: []\n",
    );
    let two = write(
        dir,
        "two.yaml",
        "version: 1\nrecipes: [tree.yaml, second.yaml, nohost.yaml]\n",
    );
    let stops = write(
        dir,
        "stops.yaml",
        "version: 1\nrecipes: [tree.yaml, bad.yaml, second.yaml]\n",
    );
    let inv = ["--inventory", hosts.as_str(), "--no-ssh-config"];
    for (phase, tag) in [(Phase::Plan, "plan"), (Phase::Apply, "apply")] {
        let name = |n: &str| -> &'static str { Box::leak(format!("{tag}-{n}").into_boxed_str()) };
        add(name("mixed"), phase, &[&mixed], vec![base()]);
        add(
            name("partial"),
            phase,
            &[&mixed, "--skip-resource", "run"],
            vec![base()],
        );
        add(name("fails"), phase, &[&fails], vec![base()]);
        add(name("secret"), phase, &[&secret], vec![base()]);
        add(name("secret-fails"), phase, &[&secret_fails], vec![base()]);
        add(
            name("risk"),
            phase,
            &[&risk, "--accept-risk", "writable-parent"],
            vec![base()],
        );
        add(name("risk-refused"), phase, &[&risk], vec![base()]);
        add(name("package"), phase, &[&package], vec![chrony()]);
        add(name("connection"), phase, &[&connection], vec![base()]);
        // Not root, and without --sudo.
        let mut user = base();
        (user.uid, user.gid) = (1000, 1000);
        user.home = "/home/deploy".into();
        add(name("needs-root"), phase, &[&package], vec![user]);
        let mut a = vec![two.as_str()];
        a.extend(inv);
        a.extend(["--limit", "web"]);
        add(name("bundle"), phase, &a, vec![base(); 4]);
        let mut a = vec![stops.as_str()];
        a.extend(inv);
        add(name("bundle-stops"), phase, &a, vec![base(); 6]);
        let mut full = base();
        // A file where the store's directory should be.
        full.fs
            .as_mut()
            .unwrap()
            .put_file("/var/backups/s", b"x", 0o600, 0, 0);
        add(name("backup-fails"), phase, &[&tree], vec![full]);
    }
    // A project file: what it chooses, and its `verbose`.
    for (name, more) in [
        ("plan-project", ""),
        ("plan-project-verbose", "defaults: { verbose: true }\n"),
    ] {
        let p = write(
            dir,
            &format!("{name}.sinter.yaml"),
            &format!("version: 1\ninventory: hosts.yaml\ndefault_target: web01\n{more}"),
        );
        add(
            name,
            Phase::Plan,
            &[&tree, "--config", &p, "--no-ssh-config"],
            vec![base()],
        );
    }
    let requests = dir.join("requests").display().to_string();
    add(
        "plan-approval",
        Phase::Plan,
        &[
            &risk,
            "--accept-risk",
            "writable-parent",
            "--approval-request",
            &requests,
        ],
        vec![base()],
    );
    for (name, r) in [("audit-mixed", &mixed), ("audit-secret", &secret)] {
        add(name, Phase::Audit, &[r], vec![base()]);
    }
    let mut a = vec![two.as_str()];
    a.extend(inv);
    a.extend(["--limit", "web"]);
    add("audit-bundle", Phase::Audit, &a, vec![base(); 4]);
    out
}

/// The commands a run sent to its target, printed by [`worker`] on stderr.
pub(super) fn note_commands(commands: &[sinter::executor::CommandRecord]) {
    if std::env::var_os("SINTER_TEST_LEVEL_OPS").is_some() {
        for c in commands {
            eprintln!("@@OP {} {:?} {}", c.program, c.args, c.sudo);
        }
    }
}

/// One case in a process of its own, so that its stdout, stderr and exit code
/// are the command's.
#[test]
fn worker() {
    let Ok(name) = std::env::var("SINTER_TEST_LEVEL_CASE") else {
        return;
    };
    let dir = std::env::var("SINTER_TEST_LEVEL_DIR").unwrap();
    let extra = std::env::var("SINTER_TEST_LEVEL_ARGS").unwrap();
    let case = cases(Path::new(&dir))
        .into_iter()
        .find(|c| c.name == name)
        .unwrap();
    let mut line = vec!["sinter".to_string(), case.phase.name().to_string()];
    line.extend(case.args);
    line.extend(extra.split_whitespace().map(String::from));
    let a = match Cli::try_parse_from(line).unwrap().command {
        Command::Plan(a) | Command::Apply(a) => a,
        Command::Audit(mut a) => {
            a.settle();
            a.target
        }
        _ => unreachable!(),
    };
    FAKE_TARGETS.with(|f| *f.borrow_mut() = case.targets.into());
    println!("\n@@BEGIN");
    let code = match run_phase(case.phase, &a) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("sinter: {}", sanitize_line(&e.message));
            e.kind.exit_code() as u8
        }
    };
    println!("@@END {code}");
}

struct Ran {
    code: String,
    out: String,
    err: String,
}

/// What a run id, a time and the scratch directory leave in a text.
fn stable(text: &str, dir: &str) -> String {
    let t = text.replace(dir, "<DIR>");
    // A run id starts with a date of eight digits.
    let mut out = String::new();
    let word = |c: char| c.is_ascii_alphanumeric() || c == '-';
    let mut rest = t.as_str();
    while let Some(i) = rest.find(word) {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let n = rest.find(|c| !word(c)).unwrap_or(rest.len());
        let w = &rest[..n];
        let dated =
            w.starts_with("202") && w.bytes().take(8).filter(u8::is_ascii_digit).count() == 8;
        out.push_str(if dated { "<RUN>" } else { w });
        rest = &rest[n..];
    }
    out.push_str(rest);
    out
}

fn ran(name: &str, extra: &str) -> Ran {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().canonicalize().unwrap().display().to_string();
    let o = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "output_levels_tests::worker",
            "--nocapture",
            "--test-threads=1",
        ])
        .current_dir(&real)
        .env("SINTER_TEST_LEVEL_CASE", name)
        .env("SINTER_TEST_LEVEL_DIR", &real)
        .env("SINTER_TEST_LEVEL_ARGS", extra)
        .env("XDG_STATE_HOME", format!("{real}/state"))
        .env("SINTER_TEST_LEVEL_OPS", "1")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let all = String::from_utf8(o.stdout).unwrap();
    let err = String::from_utf8(o.stderr).unwrap();
    let body = all
        .split_once("@@BEGIN\n")
        .unwrap_or_else(|| panic!("{name}: {all}\n{err}"))
        .1;
    let (out, rest) = body
        .split_once("@@END ")
        .unwrap_or_else(|| panic!("{name}: {all}\n{err}"));
    Ran {
        code: rest.lines().next().unwrap().to_string(),
        out: stable(out, &real),
        err: stable(&err, &real),
    }
}

fn names() -> Vec<&'static str> {
    let d = tempfile::tempdir().unwrap();
    cases(d.path()).into_iter().map(|c| c.name).collect()
}

/// Write what every case prints with `SINTER_TEST_LEVEL_ARGS` below the
/// directory `SINTER_TEST_LEVEL_SAVE` (the evidence, and the fixtures).
#[test]
#[ignore = "writes files; run by hand"]
fn save() {
    let to = std::path::PathBuf::from(std::env::var("SINTER_TEST_LEVEL_SAVE").unwrap());
    let extra = std::env::var("SINTER_TEST_LEVEL_WITH").unwrap_or_default();
    std::fs::create_dir_all(&to).unwrap();
    for n in names() {
        let r = ran(n, &extra);
        std::fs::write(to.join(format!("{n}.txt")), &r.out).unwrap();
        std::fs::write(to.join(format!("{n}.err")), &r.err).unwrap();
        std::fs::write(to.join(format!("{n}.rc")), format!("{}\n", r.code)).unwrap();
    }
}

const LEVELS: [&str; 5] = ["", "-d", "-dd", "--full-detail", "--verbose"];

fn old(name: &str) -> String {
    std::fs::read_to_string(format!("{OLD}/{name}.txt")).unwrap()
}

/// `== Sinter PLAN == host` as it was written before the levels, without the host.
fn old_head(line: &str) -> &str {
    ["== Sinter PLAN ==", "== Sinter APPLY =="]
        .into_iter()
        .find(|h| line.starts_with(h))
        .unwrap_or(line)
}

/// What v1.23.0 said of a handler that did not run is not true any more: since
/// v1.25.0 the host has a record of it, and the next apply makes up for it.
fn now_said(line: &str) -> String {
    line.replace(
        "(not run, and the next apply does not run them unless the resource changes again: do what they do by hand)",
        "(not run; the next apply makes up for them)",
    )
    .replace(
        "HANDLERS NOT RUN (the next apply does not repeat them by itself)",
        "HANDLERS NOT RUN (the next apply makes up for them)",
    )
}

#[test]
fn a_level_changes_no_document_no_exit_code_and_no_operation() {
    std::thread::scope(|s| {
        for name in names() {
            s.spawn(move || {
                let normal = ran(name, "");
                if name.starts_with("plan-m")
                    || name.starts_with("apply-m")
                    || name == "apply-bundle"
                {
                    assert!(normal.err.contains("@@OP "), "{name}: {}", normal.err);
                }
                let audit = name.starts_with("audit");
                let json = ran(name, "--format json");
                for level in LEVELS {
                    let r = ran(name, level);
                    assert_eq!(r.code, normal.code, "{name} {level}");
                    assert_eq!(r.err, normal.err, "{name} {level}");
                    let j = ran(name, &format!("--format json {level}"));
                    assert_eq!(j.code, normal.code, "{name} {level}");
                    assert_eq!(j.code, json.code, "{name} {level}");
                    // --verbose hides the project's own `verbose`, as before.
                    if name != "plan-project-verbose" || level != "--verbose" {
                        assert_eq!(j.out, json.out, "{name} {level}");
                        assert_eq!(j.err, json.err, "{name} {level}");
                    }
                    if audit {
                        let x = ran(name, &format!("--format junit {level}"));
                        let base = ran(name, "--format junit");
                        assert!(x.out.starts_with("<?xml"), "{}", x.out);
                        assert_eq!((x.out, x.code), (base.out, base.code), "{name} {level}");
                    }
                }
            });
        }
    });
}

#[test]
fn all_of_the_old_normal_output_is_in_full_detail_and_audit_is_unchanged() {
    for name in names() {
        let want = old(name);
        if name.starts_with("audit") {
            assert_eq!(ran(name, "").out, want, "{name}");
            continue;
        }
        let full = ran(name, "-dd").out;
        assert_eq!(full, ran(name, "--verbose").out, "{name}");
        // In the same order, with nothing altered but the host in the header.
        let mut lines = full.lines();
        for w in want.lines() {
            // The project's own `verbose` is not used, so not named.
            if w.starts_with("defaults: verbose=true") {
                continue;
            }
            let w = now_said(w);
            assert!(
                lines.any(|l| l == w || old_head(l) == w),
                "{name}: not in -dd: {w:?}\n{full}"
            );
        }
    }
}

#[test]
fn the_normal_output_keeps_failures_risks_and_what_is_left_open() {
    for name in names() {
        if name.starts_with("audit") {
            continue;
        }
        let new = ran(name, "").out;
        let detail = ran(name, "-d").out;
        for w in old(name).lines() {
            let word = w.split_whitespace().next().unwrap_or("");
            let keep = match word {
                "FAILED" | "INDET" if w.contains("] ") => {
                    let (what, rest) = w.split_once("] ").unwrap();
                    let reason = rest.split_once(' ').unwrap().1;
                    format!("{what}] {reason}")
                }
                "WARNING:" | "allowance" | "error:" | "RESULT:" | "Hosts:" | "PARTIAL_PLAN:"
                | "PARTIAL_APPLY:" | "Excluded:" => w.to_string(),
                _ if w.starts_with("note: ") || w.starts_with("    note: ") => w.to_string(),
                _ if w.contains(" exit=") && !w.contains(" exit=0 ") => w.to_string(),
                _ if w.starts_with("      remove ") => w.trim_start()[..20].to_string(),
                _ => continue,
            };
            assert!(new.contains(&keep), "{name}: no {keep:?} in\n{new}");
            assert!(detail.contains(&keep), "{name}: no {keep:?} in\n{detail}");
        }
        // Every resource has its line, with its state.
        for w in old(name)
            .lines()
            .filter(|l| l.contains("] known/") || l.contains("] unknown/"))
        {
            let head = &w[..w.find("] ").unwrap() + 1];
            assert!(
                new.lines().any(|l| l.starts_with(head)),
                "{name}: {head}\n{new}"
            );
        }
        assert!(
            new.len() <= old(name).len() + 80,
            "{name}: longer than before"
        );
    }
}

fn has(text: &str, want: &[&str]) {
    for w in want {
        assert!(text.contains(w), "no {w:?} in:\n{text}");
    }
}

fn hasnt(text: &str, not: &[&str]) {
    for w in not {
        assert!(!text.contains(w), "{w:?} in:\n{text}");
    }
}

#[test]
fn each_level_shows_what_it_should() {
    let hint = "\ndetails: -d, -dd\n";
    let t = ran("plan-mixed", "").out;
    has(
        &t,
        &[
            "== Sinter PLAN == localhost\n",
            "\nok    same [file]\n",
            "\nWILL CHANGE  conf [file] also changes: mode 0644 -> 0600\n",
            "\nskip  off [file]\n",
            "\nPOSSIBLE  run [command] command not executed during plan\n",
            "\nBackup result: Planned: 3 / ",
            hint,
        ],
    );
    let details = [
        "target facts:",
        "new line",
        "BACKUP  ",
        "/var/backups",
        "pending handlers",
    ];
    hasnt(&t, &details);
    hasnt(&t, &["known/", "== BACKUP SUMMARY", "\nstatus: "]);
    let t = ran("plan-mixed", "-d").out;
    has(&t, &details);
    has(
        &t,
        &[
            "ok    same [file] file already matches desired state\n",
            "    + new line\n",
        ],
    );
    hasnt(&t, &["known/", "== BACKUP SUMMARY", "\nstatus: ", hint]);
    let t = ran("plan-mixed", "-dd").out;
    has(
        &t,
        &["known/normal", "== BACKUP SUMMARY", "\nstatus: success\n"],
    );
    hasnt(&t, &[hint]);

    // One apply: the handlers that ran, a backup of nothing only at -dd.
    let t = ran("apply-partial", "").out;
    has(
        &t,
        &[
            "== partial apply ==",
            "  Succeeded  reload -> reload nginx.service",
            "New: 2",
        ],
    );
    hasnt(&ran("apply-partial", "-d").out, &["[absent]"]);
    has(&ran("apply-partial", "-dd").out, &["[absent]"]);
    // A handler the stopped run left out, and what becomes of it.
    has(
        &ran("apply-mixed", "").out,
        &["pending handlers (not run; the next apply makes up for them): reload"],
    );
    // A resource behind the failure does not repeat its reason.
    let t = ran("apply-fails", "").out;
    assert_eq!(t.matches("cannot inspect").count(), 1, "{t}");
    has(&t, &["\nblocked  after [file]\n"]);
    // What to review before a change stands in the normal plan.
    has(
        &ran("plan-connection", "").out,
        &["    note: WARNING: privileged path: "],
    );
    has(
        &ran("plan-needs-root", "").out,
        &["    note: needs root: ", "--sudo was not given"],
    );
    // A backup that failed is told in full.
    has(
        &ran("apply-backup-fails", "").out,
        &["== BACKUP SUMMARY", "ERRORS (1)"],
    );

    // Several hosts: a line for each, no table when all went well.
    let t = ran("plan-bundle", "").out;
    has(
        &t,
        &[
            "recipe nohost is not run: --limit leaves no host for it\n",
            "== tree @ web01 (admin@192.0.2.1:22) ==\n",
            "== second @ web02 (admin@192.0.2.2:22) ==\n",
        ],
    );
    hasnt(
        &t,
        &["target resolution", "== executions", "== Sinter PLAN ==\n"],
    );
    assert_eq!(t.matches(hint).count(), 1, "{t}");
    has(
        &ran("plan-bundle", "-d").out,
        &["== target resolution ==", "exit=0"],
    );
    hasnt(&ran("apply-bundle-stops", "").out, &["exit=0"]);
}

#[test]
fn a_secret_stays_hidden_at_every_level() {
    for name in [
        "plan-secret",
        "apply-secret",
        "plan-secret-fails",
        "apply-secret-fails",
    ] {
        for level in LEVELS {
            let r = ran(name, level);
            // The refusal of a plan names the path on stderr as it always did.
            hasnt(&r.out, &["CANARY"]);
            hasnt(&r.err, &["OLD_CANARY", "NEW_CANARY"]);
        }
    }
    hasnt(&ran("plan-secret", "").out, &["details: "]);
}

#[test]
fn a_level_on_the_command_line_wins_over_the_project_file() {
    // Without an option the project's `verbose` is -dd.
    let full = ran("plan-project-verbose", "").out;
    has(
        &full,
        &["defaults: verbose=true", "known/normal", "config: "],
    );
    let one = ran("plan-project-verbose", "-d").out;
    has(&one, &["target facts:", "config: "]);
    hasnt(&one, &["defaults:", "known/normal"]);
    // The normal output names the hosts the project file chose, not the rest.
    let t = ran("plan-project", "").out;
    has(
        &t,
        &["target: web01 (default_target of the project file)\n"],
    );
    hasnt(&t, &["config: ", "recipe: ", "inventory: "]);
}
