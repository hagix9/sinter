//! `src/applylock.sh` itself, run by real shells with a real `flock(2)` on a
//! real file system (docs/design/v1.24.0/apply-lock.md). `/proc`, the control
//! groups and `/run` are directories of the test. macOS has no `flock` and no
//! GNU `stat`: there two small programs of the test stand in for them. Root is
//! played by an `id` and a `stat` that answer 0 for the user of the test.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::Duration;

const PERL_STAT: &str = include_str!("fixtures/applylock/stat.pl");
const PERL_FLOCK: &str = include_str!("fixtures/applylock/flock.pl");

fn program(at: &Path, text: &str) {
    std::fs::write(at, text).unwrap();
    std::fs::set_permissions(at, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// One host of the test.
struct Host {
    _dir: tempfile::TempDir,
    at: PathBuf,
}

struct Held {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
}

impl Held {
    fn line(&self) -> String {
        self.lines
            .recv_timeout(Duration::from_secs(30))
            .unwrap_or_else(|_| "(no answer)".to_string())
    }
    fn tell(&mut self, marks: &[&str]) {
        for m in marks {
            writeln!(self.stdin.as_mut().unwrap(), "{m}").unwrap();
        }
    }
    /// The controller says the run is over.
    fn quit(mut self) -> String {
        self.tell(&["Q"]);
        let l = self.line();
        assert_eq!(self.child.wait().unwrap().code(), Some(0));
        l
    }
    /// The controller or the connection is gone.
    fn cut(mut self) -> String {
        self.stdin = None;
        let l = self.line();
        assert_eq!(self.child.wait().unwrap().code(), Some(0));
        l
    }
}

const ACCOUNT: bool = false;
const ROOT: bool = true;

impl Host {
    fn new() -> Host {
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().canonicalize().unwrap();
        for d in [
            "bin",
            "rootbin",
            "run",
            "home",
            "proc/1",
            "proc/self",
            "proc/sys/kernel/random",
            "cg/user.slice/session-7.scope",
        ] {
            std::fs::create_dir_all(at.join(d)).unwrap();
        }
        for d in ["run", "home"] {
            std::fs::set_permissions(at.join(d), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let h = Host { _dir: dir, at };
        h.boot("11111111-aaaa");
        h.put("machine-id", "0123456789abcdef\n");
        h.put("cg/cgroup.controllers", "cpu\n");
        h.scope("/user.slice/session-7.scope");
        h.init_start(77);
        let me = unsafe { libc::getuid() };
        let stat = if cfg!(target_os = "linux") {
            "/usr/bin/stat".to_string()
        } else {
            program(&h.at.join("bin/stat"), PERL_STAT);
            program(&h.at.join("bin/flock"), PERL_FLOCK);
            format!("'{}'", h.at.join("bin/stat").display())
        };
        program(&h.at.join("rootbin/id"), "#!/bin/sh\necho 0\n");
        program(
            &h.at.join("rootbin/stat"),
            &format!("#!/bin/sh\no=$({stat} \"$@\") || exit 1\nprintf '%s\\n' \"$o\" | sed 's/^{me}$/0/;s/^{me} /0 /'\n"),
        );
        h
    }
    fn put(&self, name: &str, text: &str) {
        std::fs::write(self.at.join(name), text).unwrap();
    }
    fn boot(&self, id: &str) {
        self.put("proc/sys/kernel/random/boot_id", &format!("{id}\n"));
    }
    fn scope(&self, path: &str) {
        self.put("proc/self/cgroup", &format!("0::{path}\n"));
    }
    fn init_start(&self, at: u32) {
        // Field 2 may hold blanks and brackets; field 22 is the start time.
        self.put(
            "proc/1/stat",
            &format!("1 (a) b) S 0 1 1 0 -1 4 5 6 7 8 9 10 11 12 20 0 1 0 {at} 99 100\n"),
        );
    }
    fn root_dir(&self) -> PathBuf {
        self.at.join("run/sinter-apply")
    }
    fn home_dir(&self) -> PathBuf {
        self.at.join("home/.sinter-apply")
    }
    /// The one file of the directory with this ending.
    fn file(&self, dir: &Path, end: &str) -> Option<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
            .ok()?
            .map(|e| e.unwrap().path())
            .filter(|p| p.to_str().unwrap().ends_with(end))
            .collect();
        assert!(v.len() < 2, "{v:?}");
        v.pop()
    }
    fn record(&self) -> Option<String> {
        let p = self.file(&self.home_dir(), ".run")?;
        Some(std::fs::read_to_string(p).unwrap())
    }

    fn start_with(&self, shell: &str, path: &str, run: &str, wait: &str) -> Held {
        let s = |p: PathBuf| p.to_str().unwrap().to_string();
        let mut child = Command::new(shell)
            .args(["-c", sinter::applylock::SCRIPT, "sh", path])
            .args([s(self.at.join("proc")), s(self.at.join("cg"))])
            .args([s(self.at.join("machine-id")), s(self.root_dir())])
            .args([s(self.home_dir()), run.to_string(), wait.to_string()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .process_group(0)
            .spawn()
            .unwrap();
        let (tx, lines) = channel();
        let out = child.stdout.take().unwrap();
        std::thread::spawn(move || {
            for l in BufReader::new(out).lines().map_while(Result::ok) {
                let l = l.strip_prefix("SINTER-LOCK ").unwrap_or(&l).to_string();
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        Held {
            stdin: child.stdin.take(),
            child,
            lines,
        }
    }
    fn path(&self, root: bool) -> String {
        let bin = self.at.join("bin").display().to_string();
        let system = "/usr/bin:/bin:/usr/sbin:/sbin";
        if root {
            format!("{}:{bin}:{system}", self.at.join("rootbin").display())
        } else {
            format!("{bin}:{system}")
        }
    }
    fn start(&self, root: bool, run: &str) -> Held {
        self.start_with("/bin/sh", &self.path(root), run, "0")
    }
    /// Take the lock and expect it.
    fn hold(&self, root: bool, run: &str) -> Held {
        let h = self.start(root, run);
        assert_eq!(h.line(), "HELD");
        h
    }
    /// Try to take the lock and give the answer of a script that ended.
    fn refused(&self, root: bool, run: &str) -> String {
        let mut h = self.start(root, run);
        let l = h.line();
        assert_eq!(h.child.wait().unwrap().code(), Some(3), "{l}");
        l
    }
}

/// A process group that is not one of the test's own.
fn group() -> Child {
    Command::new("/bin/sleep")
        .arg("300")
        .process_group(0)
        .spawn()
        .unwrap()
}

#[test]
fn a_run_holds_the_lock_and_leaves_nothing_behind() {
    for shell in ["/bin/sh", "/bin/dash", "/bin/bash"] {
        if !Path::new(shell).exists() {
            continue;
        }
        let h = Host::new();
        let mut a = h.start_with(shell, &h.path(ACCOUNT), "run-a", "0");
        assert_eq!(a.line(), "HELD", "{shell}");
        let r = h.record().unwrap();
        for want in [
            "run run-a\n",
            "boot 11111111-aaaa\n",
            "init 77\n",
            "scope /user.slice/session-7.scope\n",
            "state active\n",
        ] {
            assert!(r.contains(want), "{shell} {r}");
        }
        let mode = |p: &Path| std::fs::metadata(p).unwrap().mode() & 0o777;
        assert_eq!(mode(&h.home_dir()), 0o700);
        let lock = h.file(&h.home_dir(), ".lock").unwrap();
        assert_eq!(mode(&lock), 0o600);
        a.tell(&["B", "P 4", "E", "B", "E"]);
        assert_eq!(a.quit(), "RELEASED", "{shell}");
        assert_eq!(h.record(), None);
        assert_eq!(h.hold(ACCOUNT, "run-b").quit(), "RELEASED");
        assert!(!h.root_dir().exists());
    }
}

#[test]
fn a_second_run_is_refused_and_told_who_is_there() {
    let h = Host::new();
    let a = h.hold(ACCOUNT, "run-a");
    let before = h.record();
    let l = h.refused(ACCOUNT, "run-b");
    assert!(
        l.starts_with(&format!("BUSY run-a {} ", a.child.id())),
        "{l}"
    );
    assert_eq!(h.record(), before, "the other run's record is not touched");
    // Another host is not held up.
    assert_eq!(Host::new().hold(ACCOUNT, "run-c").quit(), "RELEASED");
    assert_eq!(a.quit(), "RELEASED");
    assert_eq!(h.hold(ACCOUNT, "run-b").quit(), "RELEASED");
}

#[test]
fn different_hosts_hold_their_locks_side_by_side() {
    let hosts: Vec<Host> = (0..4).map(|_| Host::new()).collect();
    let held: Vec<Held> = hosts.iter().map(|h| h.hold(ACCOUNT, "run-a")).collect();
    for h in &hosts {
        assert!(h.refused(ACCOUNT, "run-b").starts_with("BUSY run-a "));
    }
    for h in held {
        assert_eq!(h.quit(), "RELEASED");
    }
}

#[test]
fn of_runs_that_start_together_exactly_one_gets_the_lock() {
    let h = Host::new();
    let mut all: Vec<Held> = (0..8)
        .map(|i| h.start(ACCOUNT, &format!("run-{i}")))
        .collect();
    let answers: Vec<String> = all.iter().map(Held::line).collect();
    let held = answers.iter().filter(|a| *a == "HELD").count();
    let busy = answers.iter().filter(|a| a.starts_with("BUSY ")).count();
    assert_eq!((held, busy), (1, 7), "{answers:?}");
    let one = answers.iter().position(|a| a == "HELD").unwrap();
    assert_eq!(all.remove(one).quit(), "RELEASED");
    for mut other in all {
        assert_eq!(other.child.wait().unwrap().code(), Some(3));
    }
}

/// Files without a process hold nobody up: only a held `flock` is an active
/// run, and only a complete record is an unfinished one.
#[test]
fn a_left_over_lock_file_is_not_a_lock() {
    let h = Host::new();
    let mut a = h.hold(ACCOUNT, "run-a");
    let record = h.file(&h.home_dir(), ".run").unwrap();
    let text = std::fs::read(&record).unwrap();
    a.tell(&["B", "E"]);
    assert_eq!(a.quit(), "RELEASED");
    assert!(h.file(&h.home_dir(), ".lock").is_some(), "it stays");
    // A record that was being written when everything stopped.
    let mut half = record.clone().into_os_string();
    half.push(".new");
    std::fs::write(&half, &text[..text.len() / 2]).unwrap();
    std::fs::set_permissions(&half, std::fs::Permissions::from_mode(0o600)).unwrap();
    // The controller comes back after a cut connection: no command was left.
    assert_eq!(h.hold(ACCOUNT, "run-b").cut(), "RELEASED");
    assert_eq!(h.hold(ACCOUNT, "run-c").quit(), "RELEASED");
    assert_eq!(h.record(), None);
}

#[test]
fn waiting_ends_when_the_other_run_does() {
    let h = Host::new();
    let a = h.hold(ACCOUNT, "run-a");
    let b = h.start_with("/bin/sh", &h.path(ACCOUNT), "run-b", "20");
    std::thread::sleep(Duration::from_millis(300));
    assert!(b.lines.try_recv().is_err());
    assert_eq!(a.quit(), "RELEASED");
    assert_eq!(b.line(), "HELD");
    assert_eq!(b.quit(), "RELEASED");
    let a = h.hold(ACCOUNT, "run-a");
    let b = h.start_with("/bin/sh", &h.path(ACCOUNT), "run-b", "1");
    assert!(b.line().starts_with("BUSY run-a "));
    drop(a);
}

#[test]
fn a_controller_that_dies_between_two_commands_leaves_nothing() {
    let h = Host::new();
    let mut a = h.hold(ACCOUNT, "run-a");
    a.tell(&["B", "P 4", "E"]);
    assert_eq!(a.cut(), "RELEASED");
    assert_eq!(h.record(), None);
    h.hold(ACCOUNT, "run-b").quit();
}

#[test]
fn a_command_that_outlives_its_controller_keeps_the_next_run_out() {
    let h = Host::new();
    let mut command = group();
    let mut a = h.hold(ACCOUNT, "run-a");
    a.tell(&["B", "E", "B", &format!("P {}", command.id())]);
    assert_eq!(a.cut(), "KEPT");
    let r = h.record().unwrap();
    assert!(r.contains("state cut\n"), "{r}");
    assert!(r.contains(&format!("left {}\n", command.id())), "{r}");
    for _ in 0..2 {
        let l = h.refused(ACCOUNT, "run-b");
        assert!(l.starts_with("UNFINISHED cut run-a "), "{l}");
        assert_eq!(h.record().unwrap(), r);
    }
    command.kill().unwrap();
    command.wait().unwrap();
    let b = h.start(ACCOUNT, "run-b");
    assert_eq!(b.line(), "HELD run-a commands-ended");
    assert!(h.record().unwrap().contains("run run-b\n"));
    assert_eq!(b.quit(), "RELEASED");
}

#[test]
fn an_account_that_waited_looks_for_root_again() {
    if unsafe { libc::getuid() } == 0 {
        return;
    }
    let h = Host::new();
    let a = h.hold(ACCOUNT, "run-a");
    let b = h.start_with("/bin/sh", &h.path(ACCOUNT), "run-b", "20");
    std::thread::sleep(Duration::from_millis(500));
    // Root starts meanwhile. Its record is not one the account can trust in
    // this test, which is enough to see that it looks.
    let r = h.hold(ROOT, "run-r");
    h.put("run/sinter-apply/apply.run", "run x\n");
    assert_eq!(a.quit(), "RELEASED");
    assert_eq!(b.line(), "REFUSED unsafe-root-record");
    drop(r);
}

/// Without cgroup v2 in sight, or a home directly below it, nothing is
/// claimed that a later run could take for a proof.
#[test]
fn a_session_that_cannot_be_seen_here_is_not_recorded() {
    let h = Host::new();
    std::fs::remove_dir(h.at.join("cg/user.slice/session-7.scope")).unwrap();
    let mut a = h.hold(ACCOUNT, "run-a");
    a.tell(&["B"]);
    assert_eq!(a.cut(), "KEPT");
    assert!(h.record().unwrap().contains("scope -\n"));
    h.scope("/user.slice/session-8.scope");
    assert!(h.refused(ACCOUNT, "run-b").starts_with("UNFINISHED"));
}

/// `/run` is 1777 on some hosts: nobody else can replace what root made there.
#[test]
fn a_sticky_directory_of_root_above_is_accepted() {
    let set = |p: PathBuf, m| std::fs::set_permissions(p, PermissionsExt::from_mode(m)).unwrap();
    let h = Host::new();
    set(h.at.join("run"), 0o1777);
    h.hold(ROOT, "run-r").quit();
    set(h.at.join("run"), 0o777);
    assert_eq!(h.refused(ROOT, "run-r"), "REFUSED unsafe-parent");
    // What is in it still has to be root's alone.
    set(h.at.join("run"), 0o1777);
    set(h.root_dir(), 0o1777);
    assert_eq!(h.refused(ROOT, "run-r"), "REFUSED unsafe-directory");
}

#[test]
fn a_command_whose_group_is_not_known_is_never_taken_for_ended() {
    let h = Host::new();
    let mut a = h.hold(ACCOUNT, "run-a");
    // Over SSH, or cut before the local process could be named.
    a.tell(&["B", "P 99999998", "E", "B"]);
    assert_eq!(a.cut(), "KEPT");
    assert!(h.record().unwrap().ends_with("left -\n"));
    assert!(h.refused(ACCOUNT, "run-b").starts_with("UNFINISHED cut"));
    // The session of that run ended: the kernel removed its control group.
    h.scope("/user.slice/session-8.scope");
    assert!(h.refused(ACCOUNT, "run-b").starts_with("UNFINISHED cut"));
    std::fs::remove_dir(h.at.join("cg/user.slice/session-7.scope")).unwrap();
    let b = h.start(ACCOUNT, "run-b");
    assert_eq!(b.line(), "HELD run-a session-ended");
    b.quit();
}

#[test]
fn a_missing_control_group_proves_nothing_without_cgroup_v2_or_a_session() {
    for (scope, v2) in [
        ("/system.slice/sshd.service", true),
        ("/user.slice/../session-7.scope", true),
        ("/user.slice/session-7.scope", false),
    ] {
        let h = Host::new();
        h.scope(scope);
        let mut a = h.hold(ACCOUNT, "run-a");
        a.tell(&["B"]);
        assert_eq!(a.cut(), "KEPT");
        std::fs::remove_dir(h.at.join("cg/user.slice/session-7.scope")).unwrap();
        h.scope("/user.slice/session-8.scope");
        if !v2 {
            std::fs::remove_file(h.at.join("cg/cgroup.controllers")).unwrap();
        }
        assert!(
            h.refused(ACCOUNT, "run-b").starts_with("UNFINISHED"),
            "{scope}"
        );
    }
}

#[test]
fn a_restart_clears_every_record() {
    for container in [false, true] {
        let h = Host::new();
        let mut a = h.hold(ACCOUNT, "run-a");
        a.tell(&["B"]);
        a.cut();
        if container {
            h.init_start(4242);
        } else {
            h.boot("22222222-bbbb");
        }
        let b = h.start(ACCOUNT, "run-b");
        assert_eq!(b.line(), "HELD run-a restart");
        b.quit();
    }
}

#[test]
fn an_unknown_end_stays_marked_after_an_orderly_end() {
    let h = Host::new();
    let mut command = group();
    let mut a = h.hold(ACCOUNT, "run-a");
    a.tell(&["B", &format!("P {}", command.id()), "L", "B", "E"]);
    assert_eq!(a.quit(), "KEPT");
    assert!(h.record().unwrap().contains("state left\n"));
    assert!(h.refused(ACCOUNT, "run-b").starts_with("UNFINISHED left"));
    command.kill().unwrap();
    command.wait().unwrap();
    let b = h.start(ACCOUNT, "run-b");
    assert_eq!(b.line(), "HELD run-a commands-ended");
    b.quit();
}

#[test]
fn a_killed_lock_process_frees_the_lock_but_not_the_host() {
    let h = Host::new();
    let mut a = h.hold(ACCOUNT, "run-a");
    a.tell(&["B", "P 99999998", "E"]);
    a.child.kill().unwrap();
    a.child.wait().unwrap();
    let l = h.refused(ACCOUNT, "run-b");
    assert!(l.starts_with("UNFINISHED active run-a "), "{l}");
    // The documented way out.
    std::fs::remove_file(h.file(&h.home_dir(), ".run").unwrap()).unwrap();
    h.hold(ACCOUNT, "run-b").quit();
}

#[test]
fn an_unsafe_place_is_refused_and_never_repaired() {
    let mode =
        |p: &Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    let made = || {
        let h = Host::new();
        h.hold(ACCOUNT, "run-0").quit();
        h
    };
    // The parent, the directory: writable by others, a link, a file.
    for m in [0o775, 0o757, 0o1777] {
        let h = Host::new();
        mode(&h.at.join("home"), m);
        assert_eq!(h.refused(ACCOUNT, "r"), "REFUSED unsafe-parent");
        assert!(!h.home_dir().exists());
        let h = made();
        mode(&h.home_dir(), m);
        assert_eq!(h.refused(ACCOUNT, "r"), "REFUSED unsafe-directory");
    }
    let h = Host::new();
    std::fs::create_dir(h.at.join("elsewhere")).unwrap();
    symlink(h.at.join("elsewhere"), h.home_dir()).unwrap();
    assert_eq!(h.refused(ACCOUNT, "r"), "REFUSED unsafe-directory");
    assert_eq!(
        std::fs::read_dir(h.at.join("elsewhere")).unwrap().count(),
        0
    );
    let h = Host::new();
    std::fs::write(h.home_dir(), "x").unwrap();
    assert_eq!(h.refused(ACCOUNT, "r"), "REFUSED unsafe-directory");
    // The lock file and the record: a link, a second name, writable.
    for (end, why) in [(".lock", "unsafe-lock"), (".run", "unsafe-record")] {
        for kind in ["link", "second name", "writable", "directory"] {
            let h = made();
            let lock = h.file(&h.home_dir(), ".lock").unwrap();
            let p = lock.with_extension(&end[1..]);
            let other = h.at.join("other");
            std::fs::write(&other, "run x\n").unwrap();
            let _ = std::fs::remove_file(&p);
            match kind {
                "link" => symlink(&other, &p).unwrap(),
                "second name" => std::fs::hard_link(&other, &p).unwrap(),
                "directory" => std::fs::create_dir(&p).unwrap(),
                _ => {
                    std::fs::write(&p, "").unwrap();
                    mode(&p, 0o666);
                }
            }
            assert_eq!(
                h.refused(ACCOUNT, "r"),
                format!("REFUSED {why}"),
                "{end} {kind}"
            );
            assert_eq!(std::fs::read_to_string(&other).unwrap(), "run x\n");
        }
    }
}

#[test]
fn a_record_that_is_not_the_scripts_own_is_refused() {
    let h = Host::new();
    let mut a = h.hold(ACCOUNT, "run-a");
    a.tell(&["B"]);
    a.cut();
    let p = h.file(&h.home_dir(), ".run").unwrap();
    let good = std::fs::read_to_string(&p).unwrap();
    h.boot("22222222-bbbb");
    for bad in [
        String::new(),
        good.replace("run run-a\n", ""),
        good.replace("state cut", "state done"),
        good.replace("left -", "left $(id)"),
        good.replace("scope /user.slice", "scope /../user.slice"),
        format!("{good}more x\n"),
    ] {
        std::fs::write(&p, &bad).unwrap();
        assert_eq!(h.refused(ACCOUNT, "r"), "REFUSED unsafe-record", "{bad}");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), bad);
    }
    std::fs::write(&p, good).unwrap();
    let b = h.start(ACCOUNT, "run-b");
    assert_eq!(b.line(), "HELD run-a restart");
    b.quit();
}

#[test]
fn a_target_without_flock_gives_no_lock() {
    let h = Host::new();
    let bin = h.at.join("few");
    std::fs::create_dir(&bin).unwrap();
    for t in [
        "mkdir",
        "rm",
        "mv",
        "cat",
        "id",
        "date",
        "cut",
        "sha256sum",
        "stat",
    ] {
        let p = h
            .path(ACCOUNT)
            .split(':')
            .map(|d| Path::new(d).join(t))
            .find(|p| p.exists())
            .unwrap_or_else(|| panic!("no {t} here"));
        symlink(p, bin.join(t)).unwrap();
    }
    let mut a = h.start_with("/bin/sh", bin.to_str().unwrap(), "run-a", "0");
    assert_eq!(a.line(), "REFUSED missing-flock");
    assert_eq!(a.child.wait().unwrap().code(), Some(3));
    assert!(!h.home_dir().exists(), "nothing is made");
}

#[test]
fn root_and_an_account() {
    if unsafe { libc::getuid() } == 0 {
        return; // The parts are played by one ordinary user.
    }
    let h = Host::new();
    let mut r = h.hold(ROOT, "run-r");
    let rec = h.root_dir().join("apply.run");
    let mode = |p: &Path| std::fs::metadata(p).unwrap().mode() & 0o777;
    assert_eq!(mode(&h.root_dir()), 0o755);
    assert_eq!(mode(&rec), 0o644, "an account has to be able to read it");
    assert_eq!(mode(&h.root_dir().join("apply.lock")), 0o600);
    assert!(h.refused(ROOT, "run-s").starts_with("BUSY run-r "));
    // To the script of the account the files of `root` must be uid 0.
    let as_seen_by_account = |run: &str| {
        let sb = h.at.join("acctbin");
        std::fs::create_dir_all(&sb).unwrap();
        program(
            &sb.join("stat"),
            &format!(
                "#!/bin/sh\nfor a; do l=$a; done\ncase $l in *run/sinter-apply*) exec '{}' \"$@\";; esac\n{} \"$@\"\n",
                h.at.join("rootbin/stat").display(),
                if cfg!(target_os = "linux") {
                    "/usr/bin/stat".to_string()
                } else {
                    format!("'{}'", h.at.join("bin/stat").display())
                }
            ),
        );
        h.start_with(
            "/bin/sh",
            &format!("{}:{}", sb.display(), h.path(ACCOUNT)),
            run,
            "0",
        )
    };
    let l = as_seen_by_account("run-u").line();
    assert!(l.starts_with("ROOT active run-r "), "{l}");
    assert!(!h.home_dir().exists());
    r.tell(&["B", "P 99999998"]);
    assert_eq!(r.cut(), "KEPT");
    // The group is gone, but an account cannot ask for root's processes.
    let l = as_seen_by_account("run-u").line();
    assert!(l.starts_with("ROOT cut run-r "), "{l}");
    let r = h.start(ROOT, "run-r2");
    assert_eq!(r.line(), "HELD run-r commands-ended");
    assert_eq!(r.quit(), "RELEASED");
    // An account's run does not hold up root.
    let u = as_seen_by_account("run-u");
    assert_eq!(u.line(), "HELD");
    assert_eq!(h.hold(ROOT, "run-r3").quit(), "RELEASED");
    assert_eq!(u.quit(), "RELEASED");
    // A record of root that is not root's is not believed.
    std::fs::write(&rec, "run x\n").unwrap();
    assert_eq!(
        as_seen_by_account("run-u").line(),
        "REFUSED unsafe-root-record"
    );
}

#[test]
fn a_home_shared_by_two_hosts_does_not_serialize_them() {
    let h = Host::new();
    let a = h.hold(ACCOUNT, "run-a");
    h.put("machine-id", "fedcba9876543210\n");
    let b = h.start(ACCOUNT, "run-b");
    assert_eq!(b.line(), "HELD");
    b.quit();
    a.quit();
}

#[test]
fn values_are_never_shell_text() {
    let h = Host::new();
    for run in ["", "a b", "$(id)", "a;b", "a\nb", "../x"] {
        assert_eq!(h.refused(ACCOUNT, run), "REFUSED arguments", "{run:?}");
    }
    let mut a = h.start_with("/bin/sh", &h.path(ACCOUNT), "r", "1x");
    assert_eq!(a.line(), "REFUSED arguments");
    a.child.wait().unwrap();
    assert!(!h.home_dir().exists());
}
