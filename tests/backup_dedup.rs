//! `src/fsdedup.sh` itself, on a real file system: one copy per state, dated
//! older copies, and that nothing is lost when something goes wrong
//! (DESIGN §40.12). Runs as an ordinary user or as root.
#![cfg(target_os = "linux")]

mod common;
use common::trusted_root;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Store {
    root: PathBuf,
    dir: PathBuf,
    src: PathBuf,
}

fn sh(op: &str, dir: &Path, rest: &[&str], path: Option<&Path>) -> Output {
    let mut script = sinter::fsdedup::SCRIPT.to_string();
    if let Some(p) = path {
        // Only for a test that takes a program away.
        let line = "PATH=/usr/sbin:/usr/bin:/sbin:/bin\n";
        assert!(script.contains(line));
        script = script.replace(line, &format!("PATH={}\n", p.display()));
    }
    Command::new("/bin/sh")
        .args(["-c", &script, "sh", op, dir.to_str().unwrap()])
        .args(rest)
        .output()
        .unwrap()
}

fn line(o: &Output) -> String {
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

fn refused(o: &Output) -> String {
    assert_eq!(o.status.code(), Some(3), "{o:?}");
    String::from_utf8_lossy(&o.stderr).to_string()
}

impl Store {
    fn new(label: &str) -> Store {
        let root = trusted_root(label);
        let s = Store {
            dir: root.join("store/web01"),
            src: root.join("src"),
            root,
        };
        std::fs::create_dir_all(&s.dir).unwrap();
        std::fs::create_dir_all(&s.src).unwrap();
        assert_eq!(line(&sh("open", &s.dir, &["web01"], None)), "OK");
        s
    }

    /// Copy `src/<name>` into a new stage, as `backup_copy` does.
    fn stage(&self, id: &str, name: &str) -> String {
        let stage = format!(".sinter-stage-{id}");
        let at = self.dir.join(&stage).join("etc");
        std::fs::create_dir_all(&at).unwrap();
        let o = Command::new("/bin/cp")
            .args(["-a", "--preserve=mode,ownership,timestamps", "-T", "--"])
            .args([self.src.join(name), at.join(name)])
            .output()
            .unwrap();
        assert!(o.status.success(), "{o:?}");
        stage
    }

    fn settle(&self, stage: &str, name: &str) -> Output {
        sh("settle", &self.dir, &[stage, &format!("etc/{name}")], None)
    }

    fn backup(&self, id: &str, name: &str) -> String {
        let stage = self.stage(id, name);
        let out = line(&self.settle(&stage, name));
        assert_eq!(line(&sh("drop", &self.dir, &[&stage], None)), "OK");
        assert!(!self.dir.join(&stage).exists());
        out
    }

    fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(self.dir.join("etc"))
            .map(|d| {
                d.map(|e| e.unwrap().file_name().into_string().unwrap())
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.src.join(name), text).unwrap();
    }

    fn kept(&self, name: &str) -> String {
        std::fs::read_to_string(self.dir.join("etc").join(name)).unwrap()
    }
}

fn has(program: &str) -> bool {
    ["/usr/bin", "/bin"]
        .iter()
        .any(|d| Path::new(d).join(program).exists())
}

/// Without getfattr nothing can be called the same; those tests need it.
fn needs_attr() -> bool {
    let ok = has("getfattr") && has("setfattr");
    if !ok {
        eprintln!("SKIP: getfattr/setfattr (package attr) not installed");
    }
    ok
}

fn suffix(answer: &str) -> String {
    let w: Vec<&str> = answer.split_whitespace().collect();
    assert_eq!(w[..2], ["OK", "UPDATED"], "{answer}");
    w[2].to_string()
}

#[test]
fn ten_runs_of_one_state_keep_one_copy() {
    if !needs_attr() {
        return;
    }
    let s = Store::new("dd-same");
    s.write("f", "one");
    assert_eq!(s.backup("r0", "f"), "OK NEW -");
    let ino = s.dir.join("etc/f").metadata().unwrap().ino();
    for i in 1..=10 {
        // Reading it changes at most the access time.
        std::fs::read(s.src.join("f")).unwrap();
        assert_eq!(s.backup(&format!("r{i}"), "f"), "OK UNCHANGED -");
    }
    let o = Command::new("touch")
        .args(["-a", "-d", "2001-01-01"])
        .arg(s.src.join("f"))
        .status();
    assert!(o.unwrap().success());
    assert_eq!(s.backup("ra", "f"), "OK UNCHANGED -");
    assert_eq!(s.names(), ["f"]);
    assert_eq!(s.dir.join("etc/f").metadata().unwrap().ino(), ino);
}

#[test]
fn every_kept_attribute_counts() {
    if !needs_attr() {
        return;
    }
    let s = Store::new("dd-attr");
    let f = s.src.join("f");
    s.write("f", "one");
    s.backup("r0", "f");
    let run = |p: &str, a: &[&str]| {
        let o = Command::new(p).args(a).arg(&f).output().unwrap();
        assert!(o.status.success(), "{p}: {o:?}");
    };
    // Same size and the same time, other content.
    let time = std::fs::metadata(&f).unwrap().modified().unwrap();
    s.write("f", "two");
    std::fs::File::options()
        .write(true)
        .open(&f)
        .unwrap()
        .set_modified(time)
        .unwrap();
    let first = suffix(&s.backup("r1", "f"));
    assert_eq!(s.kept("f"), "two");
    assert_eq!(s.kept(&format!("f.{first}")), "one");
    run("chmod", &["0600"]);
    suffix(&s.backup("r2", "f"));
    run("touch", &["-m", "-d", "2002-02-02"]);
    suffix(&s.backup("r3", "f"));
    run("setfattr", &["-n", "user.sinter", "-v", "1"]);
    suffix(&s.backup("r4", "f"));
    let mut n = 5;
    if has("setfacl") {
        run("setfacl", &["-m", "u:65534:r"]);
        suffix(&s.backup("r5", "f"));
        n += 1;
    }
    assert_eq!(s.names().len(), n);
    assert_eq!(s.backup("r6", "f"), "OK UNCHANGED -");
    // Within one second the dated names did not collide.
    let mut names = s.names();
    names.dedup();
    assert_eq!(names.len(), n);
}

#[test]
fn directories_and_links_are_compared_as_what_they_are() {
    if !needs_attr() {
        return;
    }
    let s = Store::new("dd-tree");
    let d = s.src.join("d");
    std::fs::create_dir_all(d.join("sub")).unwrap();
    std::fs::write(d.join("x"), "x").unwrap();
    std::fs::write(d.join("a\nb"), "odd name").unwrap();
    symlink("x", d.join("l")).unwrap();
    assert_eq!(s.backup("r0", "d"), "OK NEW -");
    assert_eq!(s.backup("r1", "d"), "OK UNCHANGED -");
    // An entry that came and went changes only the directory's own time.
    std::fs::write(d.join("tmp"), "").unwrap();
    std::fs::remove_file(d.join("tmp")).unwrap();
    assert_eq!(s.backup("r2", "d"), "OK UNCHANGED -");
    std::fs::remove_file(d.join("l")).unwrap();
    symlink("sub", d.join("l")).unwrap();
    let a = suffix(&s.backup("r3", "d"));
    std::fs::create_dir(d.join("sub/new")).unwrap();
    let b = suffix(&s.backup("r4", "d"));
    let old = s.dir.join("etc").join(format!("d.{a}"));
    assert_eq!(std::fs::read_link(old.join("l")).unwrap(), Path::new("x"));
    assert!(!s.dir.join(format!("etc/d.{b}/sub/new")).exists());
    assert!(s.dir.join("etc/d/sub/new").is_dir());

    // A link to a path that does not exist, and never through it.
    symlink("/nonexistent/one", s.src.join("k")).unwrap();
    assert_eq!(s.backup("k0", "k"), "OK NEW -");
    assert_eq!(s.backup("k1", "k"), "OK UNCHANGED -");
    std::fs::remove_file(s.src.join("k")).unwrap();
    symlink("/nonexistent/two", s.src.join("k")).unwrap();
    let c = suffix(&s.backup("k2", "k"));
    let read = |n: &str| std::fs::read_link(s.dir.join("etc").join(n)).unwrap();
    assert_eq!(read("k"), Path::new("/nonexistent/two"));
    assert_eq!(read(&format!("k.{c}")), Path::new("/nonexistent/one"));
    // A file that became a directory.
    std::fs::remove_file(s.src.join("k")).unwrap();
    std::fs::create_dir(s.src.join("k")).unwrap();
    suffix(&s.backup("k3", "k"));
    assert!(s.dir.join("etc/k").is_dir());
}

#[test]
fn a_copy_made_earlier_never_replaces_a_later_one() {
    let s = Store::new("dd-late");
    s.write("f", "zero");
    s.backup("r0", "f");
    s.write("f", "older");
    let a = s.stage("a", "f");
    std::thread::sleep(std::time::Duration::from_millis(30));
    s.write("f", "newer");
    let b = s.stage("b", "f");
    suffix(&line(&s.settle(&b, "f")));
    let late = line(&s.settle(&a, "f"));
    let w: Vec<&str> = late.split_whitespace().collect();
    assert_eq!(w[1], "OLDER", "{late}");
    assert_eq!(s.kept("f"), "newer");
    assert_eq!(s.kept(&format!("f.{}", w[2])), "older");
    assert_eq!(s.names().len(), 3);
}

#[test]
fn runs_at_the_same_time_lose_nothing() {
    let s = Store::new("dd-race");
    s.write("f", "start");
    s.backup("r", "f");
    let stages: Vec<String> = (0..8)
        .map(|i| {
            s.write("f", &format!("state {i}"));
            s.stage(&format!("p{i}"), "f")
        })
        .collect();
    std::thread::scope(|t| {
        for g in &stages {
            t.spawn(|| line(&s.settle(g, "f")));
        }
    });
    let mut all: Vec<String> = s.names().iter().map(|n| s.kept(n)).collect();
    all.sort();
    let mut want: Vec<String> = (0..8).map(|i| format!("state {i}")).collect();
    want.insert(0, "start".into());
    assert_eq!(all, want);
    assert_eq!(s.kept("f"), "state 7");
}

#[test]
fn an_unfinished_or_broken_run_leaves_the_last_backup() {
    let s = Store::new("dd-crash");
    s.write("f", "good");
    s.backup("r0", "f");
    // A run that died while it copied: its stage is never looked at.
    let dead = s.stage("dead", "f");
    std::fs::write(s.dir.join(&dead).join("etc/f"), "hal").unwrap();
    s.write("f", "next");
    suffix(&s.backup("r1", "f"));
    assert_eq!(s.kept("f"), "next");
    assert_eq!(s.names().len(), 2);
    // No staged copy at all.
    refused(&s.settle(".sinter-stage-none", "f"));
    // A program that is missing.
    let empty = s.root.join("no-programs");
    std::fs::create_dir(&empty).unwrap();
    s.write("f", "third");
    let g = s.stage("r2", "f");
    let o = sh("settle", &s.dir, &[&g, "etc/f"], Some(&empty));
    refused(&o);
    assert_eq!(s.kept("f"), "next");
    assert_eq!(s.names().len(), 2);
    // Renames fail: the directory cannot be written (root can write anyway).
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        let etc = s.dir.join("etc");
        let mode = |m| std::fs::set_permissions(&etc, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o500);
        let o = s.settle(&g, "f");
        mode(0o700);
        refused(&o);
        assert_eq!(s.kept("f"), "next");
        assert_eq!(s.names().len(), 2);
    }
    // And it works again.
    suffix(&line(&s.settle(&g, "f")));
    assert_eq!(s.kept("f"), "third");
}

#[test]
fn without_getfattr_a_copy_is_kept_and_said_to_be_unverified() {
    let s = Store::new("dd-noattr");
    s.write("f", "one");
    s.backup("r0", "f");
    let bin = s.root.join("bin");
    std::fs::create_dir(&bin).unwrap();
    for p in [
        "sha256sum",
        "cut",
        "mv",
        "flock",
        "head",
        "tr",
        "find",
        "sort",
        "xargs",
        "sed",
        "stat",
        "date",
        "sync",
        "ln",
        "mkdir",
        "rm",
        "ls",
        "grep",
        "cat",
    ] {
        let at = ["/usr/bin", "/bin"]
            .iter()
            .map(|d| Path::new(d).join(p))
            .find(|x| x.exists())
            .unwrap();
        symlink(at, bin.join(p)).unwrap();
    }
    let g = s.stage("r1", "f");
    let o = line(&sh("settle", &s.dir, &[&g, "etc/f"], Some(&bin)));
    assert!(
        o.starts_with("OK UPDATED ") && o.ends_with(" unverified"),
        "{o}"
    );
    assert_eq!(s.names().len(), 2);
}

#[test]
fn names_and_directories_that_are_not_ours_are_refused() {
    let s = Store::new("dd-refuse");
    s.write("f", "one");
    s.backup("r0", "f");
    s.write("f", "two");
    s.backup("r1", "f");
    let dated = s.names().into_iter().find(|n| n != "f").unwrap();
    let check = |rel: &str| sh("check", &s.dir, &["web01", rel], None);
    assert_eq!(line(&check("etc/f")), "OK");
    assert_eq!(line(&check("etc/other")), "OK");
    refused(&check(&format!("etc/{dated}")));
    refused(&check("etc/f/below"));
    refused(&check("etc"));
    for bad in [
        "",
        "/etc/f",
        "../x",
        "etc/../f",
        "etc//f",
        "etc/",
        ".sinter-host",
        "./f",
    ] {
        refused(&check(bad));
    }
    for bad in [
        "x",
        ".sinter-stage-",
        ".sinter-stage-a/../..",
        ".sinter-host",
    ] {
        refused(&sh("drop", &s.dir, &[bad], None));
        refused(&sh("settle", &s.dir, &[bad, "etc/f"], None));
    }
    assert!(refused(&sh("open", &s.dir, &["web02"], None)).contains("another machine"));

    let marker = s.dir.join(".sinter-host");
    let text = std::fs::read_to_string(&marker).unwrap();
    std::fs::write(&marker, text.replace("machine ", "machine 0")).unwrap();
    assert!(refused(&check("etc/f")).contains("another machine"));

    let alien = s.root.join("store/alien");
    std::fs::create_dir(&alien).unwrap();
    // `check` makes nothing.
    assert_eq!(line(&sh("check", &alien, &["alien"], None)), "OK");
    assert_eq!(std::fs::read_dir(&alien).unwrap().count(), 0);
    std::fs::write(alien.join("mine"), "x").unwrap();
    refused(&sh("open", &alien, &["alien"], None));
    refused(&sh("check", &alien, &["alien"], None));
    let link = s.root.join("store/link");
    symlink(&s.dir, &link).unwrap();
    refused(&sh("open", &link, &["web01"], None));

    // A link where a directory of the mirror should be is not followed.
    let away = s.root.join("away");
    std::fs::create_dir(&away).unwrap();
    symlink(&away, s.dir.join("opt")).unwrap();
    refused(&check("opt/x"));
    assert_eq!(std::fs::read_dir(&away).unwrap().count(), 0);
}

#[test]
fn the_engine_keeps_one_copy_per_state_on_a_real_target() {
    if !needs_attr() {
        return;
    }
    use sinter::backup::BackupStatus as B;
    use sinter::engine::{Engine, Mode, RunOptions, TargetSpec};
    let root = trusted_root("dd-engine");
    let (conf, store) = (root.join("conf"), root.join("store"));
    std::fs::write(&conf, "one").unwrap();
    let recipe = root.join("r.yaml");
    std::fs::write(
        &recipe,
        format!(
            "version: 1\nbackup:\n  directory: {}\n  timestamp: false\n  paths: [{}]\n",
            store.display(),
            conf.display()
        ),
    )
    .unwrap();
    let run = |mode: Mode, id: &str| {
        let opts = RunOptions {
            mode,
            sudo: false,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: None,
        };
        let r = Engine::new(sinter::model::load_model(&recipe).unwrap(), opts)
            .unwrap()
            .with_backup_run_id(id.to_string())
            .with_backup_host("web01".into())
            .run()
            .unwrap();
        r.backup.unwrap().entries[0].clone()
    };
    assert_eq!(run(Mode::Plan, "p").status, B::Planned);
    assert!(!store.exists());
    let first = run(Mode::Apply, "r1");
    assert_eq!(first.status, B::BackedUp);
    assert_eq!(
        first.destination.unwrap(),
        format!("{}/web01{}", store.display(), conf.display())
    );
    assert_eq!(run(Mode::Apply, "r2").status, B::Unchanged);
    std::fs::write(&conf, "two").unwrap();
    assert_eq!(run(Mode::Plan, "p").status, B::Planned);
    let third = run(Mode::Apply, "r3");
    assert_eq!(third.status, B::Updated, "{:?}", third.note);
    assert_eq!(third.note, None);
    assert_eq!(
        std::fs::read_to_string(third.previous.unwrap()).unwrap(),
        "one"
    );
    assert_eq!(run(Mode::Apply, "r4").status, B::Unchanged);
}
