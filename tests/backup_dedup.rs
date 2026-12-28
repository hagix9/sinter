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

/// The answer of `open` and `check`: the target's time.
fn clock(o: &Output) -> u64 {
    line(o).strip_prefix("OK ").unwrap().parse().unwrap()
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
        clock(&sh("open", &s.dir, &["web01"], None));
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
        "cp",
        "id",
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
    // With the source and the time before it was copied, an unchanged file is
    // known to be the same although nothing could be compared. A change is
    // not, whatever it leaves of the size and the times.
    let f = s.src.join("f");
    let src = f.to_str().unwrap();
    let settle = |id: &str| {
        let t = clock(&sh("check", &s.dir, &["web01"], None)).to_string();
        let g = s.stage(id, "f");
        line(&sh("settle", &s.dir, &[&g, "etc/f", src, &t], Some(&bin)))
    };
    std::thread::sleep(std::time::Duration::from_secs(4));
    assert!(settle("r2").ends_with(" unverified"));
    assert_eq!(settle("r3"), "OK UNCHANGED -");
    assert_eq!(settle("r4"), "OK UNCHANGED -");
    let time = std::fs::metadata(&f).unwrap().modified().unwrap();
    s.write("f", "two");
    let o = std::fs::File::options().write(true).open(&f).unwrap();
    o.set_modified(time).unwrap();
    // Changed a moment ago: kept, and not yet a proof for the next run.
    assert!(settle("r5").ends_with(" unverified"));
    assert!(settle("r6").ends_with(" unverified"));
}

const TO: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn put(s: &Store, run: &str, rel: &str, src: &str, id: &str, data: &[u8]) -> Output {
    use std::io::Write;
    let bytes = data.len().to_string();
    let mut c = Command::new("/bin/sh")
        .args(["-c", sinter::fsdedup::SCRIPT, "sh", "put"])
        .arg(&s.dir)
        .args([run, rel, src, id, &bytes])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // A refusal can come before the input is read.
    let _ = c.stdin.take().unwrap().write_all(data);
    c.wait_with_output().unwrap()
}

#[test]
fn an_encrypted_copy_has_the_attributes_and_stands_for_one_state() {
    let s = Store::new("dd-enc");
    s.write("k", "SYNTHETIC-SECRET");
    let f = s.src.join("k");
    let src = f.to_str().unwrap().to_string();
    let run = |p: &str, a: &[&str], at: &Path| {
        let o = Command::new(p).args(a).arg(at).output().unwrap();
        assert!(o.status.success(), "{p}: {o:?}");
        String::from_utf8_lossy(&o.stdout).to_string()
    };
    run("chmod", &["0640"], &f);
    run("touch", &["-m", "-d", "2003-03-03 03:03:03"], &f);
    let attr = has("setfattr") && has("setfacl");
    if attr {
        run("setfattr", &["-n", "user.sinter", "-v", "1"], &f);
        run("setfacl", &["-m", "u:65534:r"], &f);
    }
    // One run: `None` when nothing is read, else the answer of `settle`.
    let once = |id: &str, to: &str, data: &[u8]| -> Option<String> {
        let t = clock(&sh("open", &s.dir, &["web01", "//", "etc/k.age"], None)).to_string();
        let seen = line(&sh("seen", &s.dir, &["etc/k.age", &src, to, &t], None));
        if seen == "OK UNCHANGED -" {
            return None;
        }
        let state = seen.strip_prefix("OK READ ").unwrap().to_string();
        let g = format!(".sinter-stage-{id}");
        std::fs::create_dir(s.dir.join(&g)).unwrap();
        line(&put(&s, &g, "etc/k.age", &src, &state, data));
        let out = line(&sh(
            "settle",
            &s.dir,
            &[&g, "etc/k.age", &src, &t, to],
            None,
        ));
        line(&sh("drop", &s.dir, &[&g], None));
        Some(out)
    };
    std::thread::sleep(std::time::Duration::from_secs(4));
    assert_eq!(once("r0", TO, b"cipher-0").unwrap(), "OK NEW -");
    let copy = s.dir.join("etc/k.age");
    assert_eq!(std::fs::read(&copy).unwrap(), b"cipher-0");
    let state = |p: &Path| run("stat", &["-c", "%f %u %g %Y"], p);
    assert_eq!(state(&copy), state(&f));
    if attr {
        let all = |p: &Path| {
            let t = run(
                "getfattr",
                &["-d", "-m", "-", "-e", "hex", "--absolute-names"],
                p,
            );
            t.lines().skip(1).map(String::from).collect::<Vec<_>>()
        };
        assert_eq!(all(&copy), all(&f));
    }
    for i in 1..4 {
        assert_eq!(once(&format!("r{i}"), TO, b"never"), None);
    }
    // Other recipients, and a copy that somebody damaged, make another copy.
    let other = TO.replace('a', "b");
    suffix(&once("c1", &other, b"cipher-1").unwrap());
    assert_eq!(once("c2", &other, b"never"), None);
    std::fs::write(&copy, b"damaged!").unwrap();
    suffix(&once("c3", &other, b"cipher-3").unwrap());
    // Only the mode: another copy. The same content written again as well.
    run("chmod", &["0600"], &f);
    suffix(&once("c4", &other, b"cipher-4").unwrap());
    assert_eq!(s.names().len(), 4);
    // Nothing derived from the content is in the records.
    use sha2::{Digest, Sha256};
    let digest: String = Sha256::digest(b"SYNTHETIC-SECRET")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    for r in std::fs::read_dir(s.dir.join(".sinter-paths")).unwrap() {
        let text = std::fs::read_to_string(r.unwrap().path()).unwrap();
        assert!(!text.contains(&digest) && !text.contains("SYNTHETIC"));
    }
    // The two kinds never share a name.
    let e = refused(&sh("check", &s.dir, &["web01", "etc/k.age"], None));
    assert!(e.contains("other kind"), "{e}");
}

#[test]
fn a_file_that_changes_while_it_is_read_is_not_kept() {
    let s = Store::new("dd-enc-race");
    s.write("k", "one");
    let f = s.src.join("k");
    let src = f.to_str().unwrap();
    let seen = line(&sh("seen", &s.dir, &["-", src, TO, "0"], None));
    let id = seen.strip_prefix("OK READ ").unwrap();
    let g = ".sinter-stage-r";
    std::fs::create_dir(s.dir.join(g)).unwrap();
    // Cut short, then replaced by a file of the same size.
    let mut short = id.to_string();
    short.push('x');
    refused(&put(&s, g, "etc/k.age", src, &short, b"cipher"));
    std::fs::rename(&f, s.src.join("old")).unwrap();
    s.write("k", "two");
    let e = refused(&put(&s, g, "etc/k.age", src, id, b"cipher"));
    assert!(e.contains("changed while it was being read"), "{e}");
    assert!(!s.dir.join(g).join("etc/k.age").exists());
    // A link is no source.
    symlink(&f, s.src.join("l")).unwrap();
    let link = s.src.join("l");
    refused(&sh(
        "seen",
        &s.dir,
        &["-", link.to_str().unwrap(), TO, "0"],
        None,
    ));
    for bad in ["", "..", "a/b", "-x/y"] {
        refused(&put(&s, bad, "etc/k.age", src, id, b"cipher"));
    }
    for bad in ["", "/etc/x", "../x", "a/../x"] {
        refused(&put(&s, g, bad, src, id, b"cipher"));
    }
}

#[test]
fn list_names_every_layout_and_plain_counts_the_readable_copies() {
    let s = Store::new("dd-list");
    let write = |at: &Path, text: &str| {
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, text).unwrap();
    };
    // `latest`, with an older copy; v1.23.0; a run directory of the host; the
    // layout of v1.22 and earlier; and a run that died.
    s.write("f", "one");
    for (id, rel) in [("a", "latest/etc/f"), ("b", "etc/f"), ("c", "latest/etc/f")] {
        let g = format!(".sinter-stage-{id}");
        write(&s.dir.join(&g).join(rel), &format!("copy {id}"));
        line(&sh("settle", &s.dir, &[&g, rel], None));
        line(&sh("drop", &s.dir, &[&g], None));
    }
    let host_run = s.dir.join("20260101T000000Z-aaaaaaaa/etc/f");
    let run = s.root.join("store/20250101T000000Z-bbbbbbbb-01-web/etc/f");
    let approved = s.root.join("store/0123456789abcdef0123456789abcdef/etc/f");
    let dead = s.dir.join(".sinter-stage-dead/latest/etc/f");
    for p in [&host_run, &run, &approved, &dead] {
        write(p, "copy");
    }
    write(&s.root.join("store/not-a-run/etc/f"), "other");
    let list = |want: &str| -> Vec<Vec<String>> {
        let o = sh("list", &s.dir, &[want], None);
        assert_eq!(o.status.code(), Some(0), "{o:?}");
        let mut v: Vec<Vec<String>> = String::from_utf8(o.stdout)
            .unwrap()
            .split_terminator('\0')
            .map(|r| r.split('\t').map(String::from).collect())
            .collect();
        v.sort();
        v
    };
    let all = list("-");
    assert_eq!(all.len(), 6, "{all:?}");
    let count = |layout: &str, state: &str| {
        all.iter()
            .filter(|r| r[0] == layout && r[1] == state && r[3] == "file")
            .count()
    };
    assert_eq!(count("latest", "last"), 1);
    assert_eq!(count("latest", "old"), 1);
    assert_eq!(count("host", "last"), 1);
    assert_eq!(count("host-run", "run"), 1);
    assert_eq!(count("run", "run"), 2);
    for r in &all {
        assert!(Path::new(&r[5]).is_file() && r[5].ends_with(&r[6]), "{r:?}");
    }
    assert_eq!(list("/etc/f").len(), 6);
    assert_eq!(list("/etc/g").len(), 0);
    let o = line(&sh("plain", &s.dir, &["etc/f"], None));
    assert!(o.starts_with("OK 7 "), "{o}");
    // A host without a directory still has the older layout.
    let none = s.root.join("store/web02");
    let o = sh("list", &none, &["-"], None);
    assert_eq!(o.stdout.split(|b| *b == 0).count(), 3, "{o:?}");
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
    clock(&check("etc/f"));
    clock(&check("etc/other"));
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
    clock(&sh("check", &alien, &["alien"], None));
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
            "version: 1\nbackup:\n  directory: {}\n  paths: [{}]\n",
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
        format!("{}/web01/latest{}", store.display(), conf.display())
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

/// What is put on disk for each copy: the file and the directories whose names
/// changed. The whole file system only for a directory, and once.
#[test]
fn only_a_directory_copy_waits_for_the_whole_file_system() {
    let s = Store::new("dd-sync");
    let (bin, log) = (s.root.join("bin"), s.root.join("log"));
    std::fs::create_dir(&bin).unwrap();
    let real = std::env::var("PATH").unwrap();
    // The one the script asks: the GNU program (`src/ondisk.sh`).
    let name = if has("gnusync") { "gnusync" } else { "sync" };
    std::fs::write(
        bin.join(name),
        format!(
            "#!/bin/sh\nPATH='{real}'\n[ \"$1\" = --version ] && exec {name} --version\nprintf '%s\\n' \"$*\" >> '{}'\n[ ! -e '{}/fail' ] || exit 1\ncase \"$*\" in */.sinter-paths) [ ! -e '{}/fail-names' ] || exit 1;; esac\nexec {name} \"$@\"\n",
            log.display(),
            s.root.display(),
            s.root.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(bin.join(name), std::fs::Permissions::from_mode(0o755)).unwrap();
    for d in real.split(':') {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            let _ = std::os::unix::fs::symlink(e.path(), bin.join(e.file_name()));
        }
    }
    let calls = |id: &str, rel: &str| -> Vec<String> {
        let _ = std::fs::remove_file(&log);
        let g = s.stage(id, rel);
        line(&sh(
            "settle",
            &s.dir,
            &[&g, &format!("etc/{rel}")],
            Some(&bin),
        ));
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        text.lines().map(str::to_string).collect()
    };
    let at = |p: &str| s.dir.join(p).display().to_string();
    let new_dirs = s.dir.join("etc").exists();
    s.write("f", "one");
    let c = calls("r0", "f");
    // The copy, its record as not confirmed, the names, the record.
    assert_eq!(c.len(), 4, "{c:?}");
    assert_eq!(c[0], format!("-- {}", at(".sinter-stage-r0/etc/f")));
    for r in [&c[1], &c[3]] {
        assert!(
            r.contains("/.sinter-paths/") && r.ends_with(".new"),
            "{c:?}"
        );
    }
    assert!(
        new_dirs
            || c[2].starts_with(&format!(
                "-- {} {} ",
                at("").trim_end_matches('/'),
                at("etc")
            )),
        "{c:?}"
    );
    // Unchanged: only the content of the record with the new time.
    let c = calls("r1", "f");
    assert_eq!(c.len(), 1, "{c:?}");
    assert!(c[0].ends_with(".new"), "{c:?}");
    s.write("f", "two");
    let c = calls("r2", "f");
    assert_eq!(c.len(), 5, "{c:?}");
    assert!(c[3].starts_with(&format!("-- {} ", at("etc"))), "{c:?}");
    assert!(c.iter().all(|l| !l.contains("-f")), "{c:?}");
    std::fs::create_dir(s.src.join("d")).unwrap();
    s.write("d/x", "one");
    let c = calls("r3", "d");
    let whole: Vec<_> = c.iter().filter(|l| l.starts_with("-f ")).collect();
    assert_eq!((c.len(), whole.len()), (7, 1), "{c:?}");
    // The directory before and after it: that call can miss a failed journal.
    for i in [0, 2] {
        assert_eq!(
            c[i],
            format!("-- {}", at(".sinter-stage-r3/etc/d")),
            "{c:?}"
        );
    }
    // Then the one file of it, for a kernel whose file system call does not
    // report a failed write of its data.
    assert_eq!(
        c[3],
        format!("-d -- {}", at(".sinter-stage-r3/etc/d/x")),
        "{c:?}"
    );
    // A copy that is not on disk is not published.
    std::fs::write(s.root.join("fail"), "").unwrap();
    s.write("f", "three");
    let g = s.stage("r4", "f");
    refused(&sh("settle", &s.dir, &[&g, "etc/f"], Some(&bin)));
    assert_eq!(s.kept("f"), "two");
    std::fs::remove_file(s.root.join("fail")).unwrap();
    // Nor is one whose name did not get there taken for kept: said, and the
    // backup before it is still there. The same for the first copy of a path.
    std::fs::write(s.root.join("fail-names"), "").unwrap();
    let g = s.stage("r5", "f");
    let said = refused(&sh("settle", &s.dir, &[&g, "etc/f"], Some(&bin)));
    assert!(said.contains("did not confirm"), "{said}");
    assert_eq!(s.kept("f"), "three");
    assert!(s
        .names()
        .iter()
        .any(|n| n.starts_with("f.") && s.kept(n) == "two"));
    s.write("g", "one");
    let g = s.stage("r6", "g");
    let said = refused(&sh("settle", &s.dir, &[&g, "etc/g"], Some(&bin)));
    assert!(said.contains("did not confirm"), "{said}");
    // The next run finds the same content there and does not believe it: still
    // refused while the disk fails, then a new copy and all the names again.
    for (run, rel) in [("r7", "f"), ("r8", "g")] {
        let g = s.stage(run, rel);
        let rel = format!("etc/{rel}");
        refused(&sh("settle", &s.dir, &[&g, &rel], Some(&bin)));
    }
    std::fs::remove_file(s.root.join("fail-names")).unwrap();
    for (run, rel) in [("r9", "f"), ("r10", "g")] {
        let c = calls(run, rel);
        // One more: the disk is asked before another copy is stored.
        assert_eq!(c.len(), 6, "{c:?}");
        assert!(
            c[4].starts_with(&format!(
                "-- {} {} ",
                at("").trim_end_matches('/'),
                at("etc")
            )),
            "{c:?}"
        );
        // Now it counts.
        assert_eq!(calls(&format!("{run}b"), rel).len(), 1);
    }
    // A run that staged first and settles last keeps its copy under a dated name:
    // after the other one failed, all the names are its business too.
    s.write("o", "older");
    let first = s.stage("o0", "o");
    std::thread::sleep(std::time::Duration::from_millis(20));
    s.write("o", "newer");
    let second = s.stage("o1", "o");
    std::fs::write(s.root.join("fail-names"), "").unwrap();
    refused(&sh("settle", &s.dir, &[&second, "etc/o"], Some(&bin)));
    refused(&sh("settle", &s.dir, &[&first, "etc/o"], Some(&bin)));
    let copies = |name: &str| {
        let n = s.names();
        n.iter().filter(|n| n.starts_with(name)).count()
    };
    assert_eq!(copies("o"), 1, "no further copy while the disk fails");
    std::fs::remove_file(s.root.join("fail-names")).unwrap();
    let _ = std::fs::remove_file(&log);
    assert!(line(&sh("settle", &s.dir, &[&first, "etc/o"], Some(&bin))).starts_with("OK OLDER "));
    let c = std::fs::read_to_string(&log).unwrap();
    let top = format!("-- {} {} ", at("").trim_end_matches('/'), at("etc"));
    assert_eq!(c.lines().filter(|l| l.starts_with(&top)).count(), 2, "{c}");
    // An encrypted copy, which is compared by what its record says of the source.
    let (to, src) = ("a".repeat(64), s.src.join("h").display().to_string());
    s.write("h", "one");
    std::fs::write(s.root.join("fail-names"), "").unwrap();
    let settle = |run: &str| {
        let g = s.stage(run, "h");
        sh(
            "settle",
            &s.dir,
            &[&g, "etc/h", &src, "99999999999", &to],
            Some(&bin),
        )
    };
    refused(&settle("e0"));
    refused(&settle("e1"));
    std::fs::remove_file(s.root.join("fail-names")).unwrap();
    assert!(line(&settle("e2")).starts_with("OK UPDATED "));
    assert_eq!(line(&settle("e3")), "OK UNCHANGED -");
}

/// The old password hashes are never read: an empty file is made empty, one that
/// holds something is refused, and a copy made or cut off while they are written
/// has none in it.
#[test]
fn old_password_hashes_never_reach_the_store() {
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    use std::time::Duration;
    const HASH: &str = "root:0:1:NOT-A-HASH";
    let s = Store::new("bare");
    let sec = s.src.join("security");
    let write = |f: &str, text: &str| std::fs::write(sec.join(f), text).unwrap();
    std::fs::create_dir_all(sec.join("limits.d")).unwrap();
    write("limits.conf", "# limits");
    write("limits.d/a.conf", "a");
    write(".hidden", "h");
    symlink("limits.conf", sec.join("link")).unwrap();
    std::fs::hard_link(sec.join("limits.conf"), sec.join("same")).unwrap();
    write("opasswd", "");
    std::fs::set_permissions(sec.join("opasswd"), PermissionsExt::from_mode(0o600)).unwrap();
    let command = |run: &str, name: &str| {
        std::fs::create_dir_all(s.dir.join(run)).unwrap();
        let mut c = Command::new("/bin/sh");
        c.args(["-c", sinter::fsdedup::SCRIPT, "sh", "bare"])
            .args([s.dir.as_path(), Path::new(run)])
            .arg(format!("latest/etc/{name}"))
            .arg(s.src.join(name));
        c
    };
    let bare = |run: &str, name: &str| command(run, name).output().unwrap();
    let copy = |run: &str| s.dir.join(run).join("latest/etc/security");
    assert_eq!(line(&bare("run1", "security")), "OK");
    let c = copy("run1");
    let read = |f: &str| std::fs::read_to_string(c.join(f)).unwrap();
    assert_eq!(read("limits.conf"), "# limits");
    assert_eq!(read("limits.d/a.conf"), "a");
    assert_eq!(read(".hidden"), "h");
    assert_eq!(
        std::fs::read_link(c.join("link")).unwrap(),
        PathBuf::from("limits.conf")
    );
    let meta = |p: &Path| std::fs::metadata(p).unwrap();
    assert_eq!(meta(&c.join("same")).nlink(), 2);
    let m = meta(&c.join("opasswd"));
    assert_eq!((m.len(), m.mode() & 0o7777), (0, 0o600));
    let (a, b) = (meta(&sec), meta(&c));
    assert_eq!(
        (a.mode(), a.uid(), a.mtime()),
        (b.mode(), b.uid(), b.mtime())
    );
    assert_eq!(line(&bare("run2", "security/opasswd")), "OK");

    // Each of the files the modules write.
    for f in ["opasswd", "opasswd.old", "nopasswd", "opasswd.tmpAbC123"] {
        write(f, HASH);
        let run = format!("refused-{f}");
        assert!(refused(&bare(&run, "security")).contains("old password hashes"));
        assert!(!copy(&run).exists());
        write(f, "");
    }
    std::fs::remove_file(sec.join("opasswd")).unwrap();
    symlink("limits.conf", sec.join("opasswd")).unwrap();
    refused(&bare("run3", "security"));
    std::fs::remove_file(sec.join("opasswd")).unwrap();

    // Written again and again while copies are made and cut off.
    let stop = AtomicBool::new(false);
    let mut ended = [0, 0];
    std::thread::scope(|t| {
        t.spawn(|| {
            while !stop.load(Relaxed) {
                write("nopasswd", HASH);
                std::fs::rename(sec.join("nopasswd"), sec.join("opasswd")).unwrap();
                std::thread::sleep(Duration::from_millis(3));
                write("opasswd", "");
                std::thread::sleep(Duration::from_millis(9));
            }
        });
        for n in 0..90u64 {
            let mut c = command(&format!("race{n}"), "security")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            if n % 3 == 0 {
                std::thread::sleep(Duration::from_millis(n / 6));
                let _ = c.kill();
            }
            ended[usize::from(c.wait().unwrap().success())] += 1;
        }
        stop.store(true, Relaxed);
    });
    println!("race: {} not made or cut off, {} made", ended[0], ended[1]);
    std::thread::sleep(Duration::from_millis(300));
    let found = || {
        let o = Command::new("grep")
            .args(["-rlF", "NOT-A-HASH"])
            .arg(&s.dir)
            .output()
            .unwrap();
        !o.stdout.is_empty()
    };
    assert!(!found());
    // The search finds one where there is one.
    std::fs::write(s.dir.join("control"), HASH).unwrap();
    assert!(found());
}
