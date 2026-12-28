//! The fixed unpacking script (`src/fsunpack.sh`, v1.25.0) run for real on a
//! Linux host with archives made here byte by byte, hostile ones too: nothing
//! may reach the destination or leave the private directory. Run it as root as
//! well: only then the archive is unpacked by an account without rights.
#![cfg(target_os = "linux")]

use sinter::unpack::SCRIPT;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// One archive member: type flag, name, mode, link target, content.
struct M<'a>(char, &'a str, u32, &'a str, &'a [u8]);

fn header(kind: char, name: &str, mode: u32, link: &str, size: usize) -> Vec<u8> {
    let mut h = vec![0u8; 512];
    let mut put = |at: usize, b: &[u8]| h[at..at + b.len()].copy_from_slice(b);
    put(0, name.as_bytes());
    put(100, format!("{mode:07o}\0").as_bytes());
    put(108, b"0001750\0");
    put(116, b"0001750\0");
    put(124, format!("{size:011o}\0").as_bytes());
    put(136, b"14000000000\0");
    put(148, b"        ");
    put(156, &[kind as u8]);
    put(157, link.as_bytes());
    put(257, b"ustar\x0000");
    put(329, b"0000001\0");
    put(337, b"0000003\0");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}

fn tar(members: &[M]) -> Vec<u8> {
    let mut out = Vec::new();
    for M(kind, name, mode, link, data) in members {
        out.extend(header(*kind, name, *mode, link, data.len()));
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

fn filter(program: &str, data: &[u8]) -> Vec<u8> {
    let mut c = Command::new(program)
        .arg("-c")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = c.stdin.take().unwrap();
    let data = data.to_vec();
    let w = std::thread::spawn(move || stdin.write_all(&data));
    let out = c.wait_with_output().unwrap();
    w.join().unwrap().unwrap();
    out.stdout
}

fn sha(p: &Path) -> String {
    let o = Command::new("sha256sum").arg(p).output().unwrap();
    String::from_utf8(o.stdout).unwrap()[..64].to_string()
}

struct Work {
    _t: tempfile::TempDir,
    top: PathBuf,
    dir: PathBuf,
    bin: PathBuf,
}

struct Opt<'a> {
    kind: &'a str,
    strip: &'a str,
    bytes: &'a str,
    entries: &'a str,
}

const O: Opt = Opt {
    kind: "tar",
    strip: "0",
    bytes: "1000000",
    entries: "50",
};

impl Work {
    fn new() -> Work {
        let t = tempfile::tempdir().unwrap();
        let top = t.path().canonicalize().unwrap();
        let dir = top.join("d");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(top.join("secret"), "CANARY").unwrap();
        let bin = top.join("bin");
        Work {
            _t: t,
            top,
            dir,
            bin,
        }
    }
    fn sh(&self, args: &[&str]) -> (i32, String) {
        let sh = std::env::var("SINTER_TEST_SH").unwrap_or_else(|_| "sh".to_string());
        // Programs of a test, if it has any, are found before those of the host.
        let path = "PATH=/usr/sbin:";
        assert!(SCRIPT.contains(path));
        let script = match self.bin.is_dir() {
            true => SCRIPT.replace(path, &format!("PATH={}:/usr/sbin:", self.bin.display())),
            false => SCRIPT.to_string(),
        };
        let o = Command::new(sh)
            .args(["-c", &script, "sh"])
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let out = String::from_utf8_lossy(&o.stdout).into_owned();
        let err = String::from_utf8_lossy(&o.stderr);
        (o.status.code().unwrap_or(-1), format!("{out}{err}"))
    }
    fn ids(&self) -> (String, String) {
        let me = fs::metadata(&self.dir).unwrap();
        (me.uid().to_string(), me.gid().to_string())
    }
    fn unpack(&self, bytes: &[u8], o: &Opt) -> (i32, String) {
        let a = self.top.join("a");
        fs::write(&a, bytes).unwrap();
        let (uid, gid) = self.ids();
        let d = self.dir.to_str().unwrap();
        self.sh(&[
            "unpack",
            d,
            "-",
            "x",
            a.to_str().unwrap(),
            &sha(&a),
            o.kind,
            o.strip,
            o.bytes,
            o.entries,
            "60",
            "0755",
            &uid,
            &gid,
        ])
    }
    fn check(&self, strip: &str) -> String {
        let (uid, gid) = self.ids();
        let (rc, out) = self.sh(&[
            "check",
            self.dir.join("x").to_str().unwrap(),
            &sha(&self.top.join("a")),
            strip,
            "0755",
            &uid,
            &gid,
        ]);
        assert!(rc == 0 || rc == 6, "{rc} {out}");
        out.trim().to_string()
    }
    /// Refused with this word; nothing is left and nothing outside changed.
    fn refused(&self, what: &str, bytes: &[u8], o: &Opt, word: &str) {
        let (rc, out) = self.unpack(bytes, o);
        assert_eq!(
            (rc, out.trim()),
            (6, format!("UNPACK:{word}").as_str()),
            "{what}"
        );
        assert_eq!(fs::read_dir(&self.dir).unwrap().count(), 0, "{what}");
        assert_eq!(
            fs::read(self.top.join("secret")).unwrap(),
            b"CANARY",
            "{what}"
        );
        assert_eq!(fs::read_dir(&self.top).unwrap().count(), 3, "{what}");
    }
}

fn good() -> Vec<u8> {
    tar(&[
        M('5', "./", 0o777, "", b""),
        M('5', "app-1/", 0o775, "", b""),
        M('0', "app-1/run", 0o775, "", b"#!/bin/sh\n"),
        M('0', "app-1/-rf", 0o600, "", b"x"),
        M('0', "app-1/日本 語", 0o666, "", b"y"),
        M('5', "app-1/bin/", 0o500, "", b""),
        M('2', "app-1/bin/run", 0o777, "../run", b""),
        M('2', "app-1/later", 0o777, "bin/none", b""),
    ])
}

#[test]
fn a_good_archive_in_every_form() {
    for (kind, bytes) in [
        ("tar", good()),
        ("gz", filter("gzip", &good())),
        ("xz", filter("xz", &good())),
    ] {
        let w = Work::new();
        let (rc, out) = w.unpack(&bytes, &Opt { kind, ..O });
        assert_eq!((rc, out.trim()), (0, "UNPACK:done"), "{kind}");
        let x = w.dir.join("x");
        assert_eq!(fs::read(x.join("app-1/日本 語")).unwrap(), b"y");
        let mode = |p: &str| fs::symlink_metadata(x.join(p)).unwrap().mode() & 0o7777;
        assert_eq!(mode(""), 0o755);
        assert_eq!(mode("app-1/run"), 0o755);
        assert_eq!(mode("app-1/-rf"), 0o600);
        assert_eq!(mode("app-1/日本 語"), 0o644);
        assert_eq!(mode("app-1/bin"), 0o700);
        assert_eq!(mode(".sinter-unpacked"), 0o444);
        let me = fs::metadata(&w.dir).unwrap().uid();
        assert_eq!(
            fs::symlink_metadata(x.join("app-1/later")).unwrap().uid(),
            me
        );
        assert_eq!(
            fs::read_dir(&w.dir).unwrap().count(),
            1,
            "no private directory left"
        );
        assert_eq!(w.check("0"), "UNPACK:same");
        // Never a second time, and never over it.
        let (rc, out) = w.unpack(&bytes, &Opt { kind, ..O });
        assert_eq!((rc, out.trim()), (6, "UNPACK:exists"));
        assert_eq!(w.check("0"), "UNPACK:same");
    }
}

#[test]
fn the_top_directory_can_be_left_out() {
    let w = Work::new();
    let strip = Opt { strip: "1", ..O };
    let (rc, out) = w.unpack(&good(), &strip);
    assert_eq!((rc, out.trim()), (0, "UNPACK:done"));
    assert_eq!(
        fs::read_link(w.dir.join("x/bin/run")).unwrap(),
        Path::new("../run")
    );
    assert_eq!(w.check("1"), "UNPACK:same");
    assert_eq!(w.check("0"), "UNPACK:settings");
    let w = Work::new();
    let two = tar(&[M('5', "a/", 0o755, "", b""), M('0', "b", 0o644, "", b"")]);
    w.refused("two at the top", &two, &strip, "top");
    w.refused(
        "a file at the top",
        &tar(&[M('0', "b", 0o644, "", b"")]),
        &strip,
        "top",
    );
    // Inside with the top directory, outside without it.
    let out_of_top = tar(&[
        M('5', "a/", 0o755, "", b""),
        M('2', "a/l", 0o777, "../a/f", b""),
        M('0', "a/f", 0o644, "", b""),
    ]);
    w.refused(
        "a link through the top directory",
        &out_of_top,
        &strip,
        "link",
    );
}

#[test]
fn hostile_archives_never_reach_the_destination() {
    let w = Work::new();
    let secret = w.top.join("secret");
    let secret = secret.to_str().unwrap();
    let f = |name: &'static str| M('0', name, 0o644, "", b"evil");
    for (what, members, word) in [
        (
            "absolute name",
            vec![M('0', secret, 0o644, "", b"evil")],
            "path",
        ),
        ("..", vec![f("../secret")], "path"),
        (".. inside", vec![f("a/../../secret")], "path"),
        (
            ".. at the end",
            vec![M('5', "a/..", 0o755, "", b"")],
            "path",
        ),
        (
            "absolute link",
            vec![M('2', "l", 0o777, "/etc/passwd", b"")],
            "link",
        ),
        (
            "link out",
            vec![M('2', "l", 0o777, "../../secret", b"")],
            "link",
        ),
        (
            "link to the parent",
            vec![M('2', "l", 0o777, "..", b"")],
            "link",
        ),
        (
            "link out through a link",
            vec![
                M('5', "a/b/", 0o755, "", b""),
                M('2', "s", 0o777, "a/b", b""),
                M('2', "t", 0o777, "s/../../../secret", b""),
            ],
            "link",
        ),
        (
            "a file through a link out",
            vec![M('2', "l", 0o777, "../..", b""), f("l/secret")],
            "unpack",
        ),
        (
            "hard link out",
            vec![M('1', "h", 0o644, secret, b"")],
            "kind",
        ),
        (
            "hard link inside",
            vec![f("a"), M('1', "h", 0o644, "a", b"")],
            "kind",
        ),
        (
            "character device",
            vec![M('3', "n", 0o666, "", b"")],
            "kind",
        ),
        ("block device", vec![M('4', "n", 0o666, "", b"")], "kind"),
        ("fifo", vec![M('6', "p", 0o666, "", b"")], "kind"),
        ("setuid", vec![M('0', "s", 0o4755, "", b"")], "setid"),
        ("setgid", vec![M('0', "s", 0o2755, "", b"")], "setid"),
        ("sticky", vec![M('5', "s/", 0o1777, "", b"")], "setid"),
        ("twice", vec![f("a"), f("a")], "twice"),
        (
            "twice, written differently",
            vec![f("a/b"), f("a//./b")],
            "twice",
        ),
        (
            "file and directory",
            vec![f("a"), M('5', "a/", 0o755, "", b"")],
            "twice",
        ),
        ("line break in a name", vec![f("a\nb")], "name"),
        ("backslash in a name", vec![f("a\\b")], "name"),
        (
            "the name of the record",
            vec![f(".sinter-unpacked")],
            "name",
        ),
        ("the record deeper", vec![f("a/.sinter-unpacked")], "name"),
        ("nothing in it", vec![], "broken"),
    ] {
        w.refused(what, &tar(&members), &O, word);
    }
    // A link inside, and a file through it: the tree is not what the list said.
    let through = tar(&[
        M('5', "a/", 0o755, "", b""),
        M('2', "l", 0o777, "a", b""),
        f("l/x"),
    ]);
    let (rc, out) = w.unpack(&through, &O);
    assert_eq!(rc, 6, "{out}");
    assert_eq!(fs::read_dir(&w.dir).unwrap().count(), 0);
}

#[test]
fn a_link_is_judged_for_its_final_place() {
    let w = Work::new();
    let at = |name: &'static str, to: &'static str| {
        tar(&[
            M('5', "a/b/", 0o755, "", b""),
            M('0', "a/f", 0o644, "", b"x"),
            M('2', "a/b/up", 0o777, "../..", b""),
            M('2', name, 0o777, to, b""),
        ])
    };
    for (name, to) in [
        // Out and in again: true only for the place it is judged in.
        ("l", "../new/a/f"),
        ("l", "../x/a/f"),
        ("l", "../t/a/f"),
        ("a/l", "../../new/a/f"),
        ("l", "a/../../new/a/f"),
        ("l", "./a//.././../new/a/f"),
        ("l", "a/b/up/../new/a/f"),
        ("l", "none/../../x/a/f"),
        ("l", "..n/../../x/a/f"),
        ("l", ".n/../../x/a/f"),
        ("l", "...n/../../x/a/f"),
        ("l", "a\n/../../new/a/f"),
        ("l", ".."),
        ("a/l", "../.."),
    ] {
        w.refused(&format!("{name} -> {to:?}"), &at(name, to), &O, "link");
    }
    for (name, to) in [
        ("l", "a/f"),
        ("l", "./a/b/../f"),
        ("l", "a/b/.."),
        ("l", "a/b/../../a/f"),
        ("a/l", "../a/./f"),
        ("a/b/l", "../../a/f"),
        ("a/b/l", "../.."),
        ("l", "..n/f"),
        ("l", "...n/../a/f"),
        ("l", "a/b/up/a/f"),
        ("l", "."),
    ] {
        let w = Work::new();
        let (rc, out) = w.unpack(&at(name, to), &O);
        assert_eq!((rc, out.trim()), (0, "UNPACK:done"), "{name} -> {to}");
        assert_eq!(w.check("0"), "UNPACK:same");
    }
}

#[test]
fn bombs_and_damaged_archives() {
    let w = Work::new();
    let big = vec![0u8; 3_000_000];
    let one = |b: &[u8]| tar(&[M('0', "z", 0o644, "", b)]);
    let gz = Opt { kind: "gz", ..O };
    w.refused("a bomb", &filter("gzip", &one(&big)), &gz, "size");
    w.refused("too large", &one(&big), &O, "size");
    let many: Vec<String> = (0..51).map(|i| format!("f{i}")).collect();
    let many: Vec<M> = many.iter().map(|n| M('0', n, 0o644, "", b"")).collect();
    w.refused("too many entries", &tar(&many), &O, "entries");
    let (rc, _) = w.unpack(&tar(&many[..50]), &O);
    assert_eq!(rc, 0);
    let w = Work::new();
    let packed = filter("gzip", &good());
    w.refused("cut off", &packed[..packed.len() / 2], &gz, "broken");
    w.refused("not gzip", &good(), &gz, "broken");
    w.refused("not tar", &filter("gzip", &[7u8; 4096]), &gz, "broken");
    w.refused("not xz", &good(), &Opt { kind: "xz", ..O }, "broken");
    // A sparse file: small in the archive, large when read.
    let s = Work::new();
    let sparse = s.top.join("sparse");
    fs::File::create(&sparse).unwrap().set_len(1 << 40).unwrap();
    let o = Command::new("tar")
        .args(["-C", s.top.to_str().unwrap(), "-S", "-cf", "-", "sparse"])
        .output()
        .unwrap();
    assert!(o.status.success() && o.stdout.len() < 100_000);
    let (rc, out) = s.unpack(&o.stdout, &O);
    assert_eq!((rc, out.trim()), (6, "UNPACK:size"));
    assert_eq!(fs::read_dir(&s.dir).unwrap().count(), 0);
}

#[test]
fn places_and_archives_that_are_not_what_they_should_be() {
    let w = Work::new();
    let (uid, gid) = w.ids();
    let d = w.dir.to_str().unwrap().to_string();
    let a = w.top.join("a");
    let call = |archive: &str, sha: &str, base: &str| {
        w.sh(&[
            "unpack", &d, "-", base, archive, sha, "tar", "0", "1000000", "50", "60", "0755", &uid,
            &gid,
        ])
    };
    let zero = "0".repeat(64);
    let a = a.to_str().unwrap();
    assert_eq!(call(a, &zero, "x"), (6, "UNPACK:no-archive\n".to_string()));
    assert_eq!(call(&d, &zero, "x"), (6, "UNPACK:no-archive\n".to_string()));
    fs::write(a, good()).unwrap();
    let (rc, out) = call(a, &zero, "x");
    assert!(rc == 6 && out.starts_with("UNPACK:digest:"), "{out}");
    let right = sha(Path::new(a));
    for base in ["", "..", "a/b"] {
        assert_eq!(call(a, &right, base).0, 3, "{base}");
    }
    symlink("/nowhere", w.dir.join("x")).unwrap();
    assert_eq!(call(a, &right, "x"), (6, "UNPACK:exists\n".to_string()));
    fs::remove_file(w.dir.join("x")).unwrap();
    for mode in [0o777, 0o1777, 0o775, 0o2755] {
        fs::set_permissions(&w.dir, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(call(a, &right, "x").0, 3, "{mode:o}");
    }
    assert_eq!(fs::read_dir(&w.dir).unwrap().count(), 0);
}

#[test]
fn every_later_change_is_seen() {
    type Step = (&'static str, fn(&Path));
    let steps: [Step; 9] = [
        ("changed", |x| {
            fs::write(x.join("app-1/run"), "other").unwrap()
        }),
        ("changed", |x| fs::write(x.join("app-1/new"), "").unwrap()),
        ("changed", |x| fs::remove_file(x.join("app-1/-rf")).unwrap()),
        ("changed", |x| fs::create_dir(x.join("empty")).unwrap()),
        ("changed", |x| {
            fs::set_permissions(x.join("app-1/run"), fs::Permissions::from_mode(0o777)).unwrap()
        }),
        ("changed", |x| {
            fs::remove_file(x.join("app-1/later")).unwrap();
            symlink("run", x.join("app-1/later")).unwrap()
        }),
        ("no-record", |x| {
            fs::remove_file(x.join(".sinter-unpacked")).unwrap()
        }),
        ("no-record", |x| {
            fs::set_permissions(
                x.join(".sinter-unpacked"),
                fs::Permissions::from_mode(0o644),
            )
            .unwrap()
        }),
        ("no-record", |x| {
            fs::hard_link(x.join(".sinter-unpacked"), x.join("second")).unwrap()
        }),
    ];
    for (i, (word, change)) in steps.iter().enumerate() {
        let w = Work::new();
        assert_eq!(w.unpack(&good(), &O).0, 0);
        assert_eq!(w.check("0"), "UNPACK:same");
        change(&w.dir.join("x"));
        assert_eq!(w.check("0"), format!("UNPACK:{word}"), "step {i}");
    }
    let w = Work::new();
    assert_eq!(w.unpack(&good(), &O).0, 0);
    fs::write(w.top.join("a"), "another archive").unwrap();
    assert_eq!(w.check("0"), "UNPACK:other-archive");
}

/// Up to v1.25.0 R2 a failed write was ignored on every OS. Now nothing gets
/// the name, whichever `sync` the host has and whichever step fails.
#[test]
fn a_tree_that_did_not_get_to_the_disk_is_not_published() {
    for (version, fails) in [
        ("GNU coreutils", "-f"),
        ("GNU coreutils", "--"),
        ("GNU coreutils", "-d"),
        ("uutils coreutils", "-f"),
        ("uutils coreutils", "-d"),
    ] {
        let w = Work::new();
        fs::create_dir(&w.bin).unwrap();
        for name in ["gnusync", "sync"] {
            let p = w.bin.join(name);
            fs::write(&p, format!("#!/bin/sh\n[ \"$1\" = --version ] && {{ echo 'sync ({version}) 1'; exit 0; }}\n[ \"$1\" = {fails} ] && exit 1\nexit 0\n")).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let (rc, out) = w.unpack(&good(), &O);
        assert_eq!((rc, out.trim()), (6, "UNPACK:disk"), "{version} {fails}");
        assert_eq!(fs::read_dir(&w.dir).unwrap().count(), 0, "nothing is left");
        fs::remove_dir_all(&w.bin).unwrap();
        let (rc, out) = w.unpack(&good(), &O);
        assert_eq!((rc, out.trim()), (0, "UNPACK:done"));
        assert_eq!(w.check("0"), "UNPACK:same");
    }
}
