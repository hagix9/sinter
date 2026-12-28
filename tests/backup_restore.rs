//! `sinter backup list` and `sinter backup restore` (DESIGN §40.13) with the
//! real binary on this machine: the fixed script, `cp`, the stage and the
//! rename are the real ones. Linux only. Every key and secret is made here.
#![cfg(target_os = "linux")]

mod common;

use common::trusted_root;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Mutex, MutexGuard};

const SECRET: &str = "SYNTHETIC-SECRET-DO-NOT-PRINT";

/// One test at a time: each applies to this machine, which gives its lock to
/// one run and refuses the others.
static TURN: Mutex<()> = Mutex::new(());

struct Place {
    root: PathBuf,
    public: String,
    _turn: MutexGuard<'static, ()>,
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).to_string()
}

/// Every missing directory of `rel` below `root`, 0755 whatever the umask is:
/// with 0002 it would be 0775, which the product refuses.
fn make_dirs(root: &Path, rel: impl AsRef<Path>) {
    let mut at = root.to_path_buf();
    for part in rel.as_ref() {
        at.push(part);
        if !at.exists() {
            std::fs::create_dir(&at).unwrap();
            std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
}

impl Place {
    fn new(label: &str) -> Place {
        let turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
        let root = trusted_root(label);
        make_dirs(&root, "etc");
        let id = sinter::secrets::generate_identity();
        std::fs::write(root.join("id"), id.identity_file.expose()).unwrap();
        std::fs::set_permissions(root.join("id"), std::fs::Permissions::from_mode(0o600)).unwrap();
        Place {
            public: id.recipient.to_text(),
            root,
            _turn: turn,
        }
    }

    fn at(&self, rel: &str) -> String {
        self.root.join(rel).display().to_string()
    }

    fn write(&self, rel: &str, content: &str, mode: u32) {
        let p = self.root.join(rel);
        make_dirs(&self.root, Path::new(rel).parent().unwrap());
        std::fs::write(&p, content).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.root.join(rel)).unwrap()
    }

    fn sinter(&self, args: &[&str]) -> Output {
        let o = Command::new(env!("CARGO_BIN_EXE_sinter"))
            .args(args)
            .current_dir(&self.root)
            .env("XDG_CONFIG_HOME", self.root.join("none"))
            .env_remove("SINTER_IDENTITY")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        for s in [&o.stdout, &o.stderr] {
            assert!(!text(s).contains(SECRET), "{}", text(s));
        }
        o
    }

    /// One backup run of `paths` that changes nothing else.
    fn backup(&self, paths: &str, extra: &str) {
        let recipe = format!(
            "version: 1\nbackup:\n  directory: {}\n{extra}  paths: [{paths}]\nresources:\n  - id: d\n    type: directory\n    with: {{ path: {}, mode: \"0755\" }}\n",
            self.at("store"),
            self.at("made")
        );
        self.write("r.yaml", &recipe, 0o644);
        let o = self.sinter(&["apply", "r.yaml"]);
        assert!(o.status.success(), "{}{}", text(&o.stdout), text(&o.stderr));
    }

    fn restore(&self, rel: &str, extra: &[&str]) -> Output {
        let (path, store) = (self.at(rel), self.at("store"));
        let mut args = vec![
            "backup", "restore", &path, "--local", "--store", &store, "--mode", "auto",
        ];
        args.extend(extra);
        self.sinter(&args)
    }

    fn ok(&self, rel: &str, extra: &[&str]) -> String {
        let o = self.restore(rel, extra);
        assert!(o.status.success(), "{}{}", text(&o.stdout), text(&o.stderr));
        self.no_leftovers();
        text(&o.stdout)
    }

    fn refused(&self, rel: &str, extra: &[&str], says: &str) {
        let o = self.restore(rel, extra);
        assert!(!o.status.success(), "{}", text(&o.stdout));
        assert!(text(&o.stderr).contains(says), "{}", text(&o.stderr));
        self.no_leftovers();
    }

    fn no_leftovers(&self) {
        for e in std::fs::read_dir(self.root.join("etc")).unwrap() {
            let n = e.unwrap().file_name().into_string().unwrap();
            assert!(!n.starts_with(".sinter"), "left behind: {n}");
        }
    }

    /// The newest copy of `rel` in `latest`.
    fn latest(&self, rel: &str) -> PathBuf {
        self.root
            .join(format!("store/localhost/latest{}", self.at(rel)))
    }
}

#[test]
fn a_plain_file_comes_back_with_its_attributes_and_the_present_one_is_kept() {
    let p = Place::new("br-plain");
    p.write("etc/f", "one", 0o640);
    let f = p.root.join("etc/f");
    let past = std::time::UNIX_EPOCH + std::time::Duration::new(1_000_000_000, 5);
    let o = std::fs::File::options().write(true).open(&f).unwrap();
    o.set_modified(past).unwrap();
    let with_attr = Command::new("setfattr")
        .args(["-n", "user.sinter", "-v", "kept"])
        .arg(&f)
        .status()
        .is_ok_and(|s| s.success());
    p.backup(&p.at("etc/f"), "");
    std::fs::remove_file(&f).unwrap();
    p.write("etc/f", "two", 0o600);
    let said = p.ok("etc/f", &[]);
    assert!(said.contains("approval: auto (--mode)"), "{said}");
    assert!(said.contains("no service is reloaded"), "{said}");
    assert!(said.contains("kept first at"), "{said}");
    let md = std::fs::metadata(&f).unwrap();
    assert_eq!(p.read("etc/f"), "one");
    assert_eq!(md.permissions().mode() & 0o7777, 0o640);
    assert_eq!(md.modified().unwrap(), past);
    if with_attr {
        let o = Command::new("getfattr")
            .args(["--only-values", "-n", "user.sinter"])
            .arg(&f)
            .output()
            .unwrap();
        assert_eq!(text(&o.stdout), "kept");
    }
    // The file before the restore is the newest copy now, "one" the older one.
    assert_eq!(std::fs::read_to_string(p.latest("etc/f")).unwrap(), "two");
    // So the same command again goes back to it.
    p.ok("etc/f", &[]);
    assert_eq!(p.read("etc/f"), "two");
    // An older copy by name, and into a place where nothing is.
    let dir = p.latest("etc");
    let old = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|e| e.to_string_lossy().ends_with('Z') && std::fs::read(e).unwrap() == b"one")
        .unwrap();
    std::fs::remove_file(&f).unwrap();
    let said = p.ok("etc/f", &["--from", old.to_str().unwrap()]);
    assert!(said.contains("there is no file now"), "{said}");
    assert_eq!(p.read("etc/f"), "one");
}

#[test]
fn an_encrypted_copy_comes_back_and_nothing_readable_is_left() {
    let p = Place::new("br-age");
    p.write("etc/s.key", SECRET, 0o600);
    let to = format!("  recipients: [{}]\n", p.public);
    p.backup(&p.at("etc/s.key"), &to);
    let sealed = p.latest("etc/s.key.age");
    assert!(sealed.is_file() && !p.latest("etc/s.key").exists());
    p.write("etc/s.key", "SYNTHETIC-OTHER", 0o600);
    let now = || p.read("etc/s.key");
    // Without a key, with a wrong one, without recipients for the present
    // file, and with a damaged copy: the file is untouched.
    p.refused("etc/s.key", &[], "no identity found");
    let wrong = sinter::secrets::generate_identity();
    p.write("wrong", &text(wrong.identity_file.expose()), 0o600);
    p.refused("etc/s.key", &["--age-identity", "wrong"], "cannot decrypt");
    p.refused("etc/s.key", &["--age-identity", "id"], "--recipient");
    let mut bytes = std::fs::read(&sealed).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    let bad = p.at("store/localhost/latest/damaged.age");
    std::fs::write(&bad, &bytes).unwrap();
    let id = ["--age-identity", "id", "--recipient", &p.public];
    let mut args = id.to_vec();
    args.extend(["--from", &bad]);
    p.refused("etc/s.key", &args, "cannot decrypt");
    std::fs::write(&bad, "not an age file").unwrap();
    p.refused("etc/s.key", &args, "the copy");
    assert_eq!(now(), "SYNTHETIC-OTHER");
    std::fs::remove_file(&bad).unwrap();

    let said = p.ok("etc/s.key", &id);
    assert!(said.contains("(encrypted)"), "{said}");
    assert_eq!(now(), SECRET);
    let md = std::fs::metadata(p.root.join("etc/s.key")).unwrap();
    assert_eq!(md.permissions().mode() & 0o7777, 0o600);
    // The present file was kept encrypted, and no copy is readable.
    let o = Command::new("grep")
        .args(["-r", "-l", "SYNTHETIC-"])
        .arg(p.root.join("store"))
        .output()
        .unwrap();
    assert_eq!(text(&o.stdout), "");
    // An old plaintext copy goes back; the present file is still a secret.
    p.write("old/s", "SYNTHETIC-OLD", 0o600);
    std::fs::set_permissions(p.root.join("old"), std::fs::Permissions::from_mode(0o700)).unwrap();
    let old = p.at("old/s");
    p.write("etc/token", "SYNTHETIC-TOKEN", 0o600);
    let entry = format!("{{ path: {}, encrypt: true }}", p.at("etc/token"));
    p.backup(&entry, &to);
    p.write("etc/token", "SYNTHETIC-TOKEN-2", 0o600);
    p.refused("etc/token", &["--from", &old], "--recipient");
    p.ok("etc/token", &["--from", &old, "--recipient", &p.public]);
    assert_eq!(p.read("etc/token"), "SYNTHETIC-OLD");
    assert!(!p.latest("etc/token").exists());
    // Without a copy of the present file no recipient is needed.
    p.write("etc/s.key", "SYNTHETIC-THIRD", 0o600);
    let said = p.ok("etc/s.key", &["--age-identity", "id", "--no-backup"]);
    assert!(said.contains("NOT kept"), "{said}");
    assert_eq!(now(), "SYNTHETIC-OTHER");
}

#[test]
fn every_layout_is_listed_and_restored_by_name() {
    let p = Place::new("br-layouts");
    p.write("etc/f", "now", 0o644);
    let f = p.at("etc/f");
    p.backup(&f, "");
    p.backup(&f, "  timestamp: true\n");
    // As v1.22 and v1.23.0 wrote them.
    let run = format!("store/20250101T000000Z-aaaaaaaa{f}");
    let v123 = format!("store/localhost{f}");
    p.write(&run, "v1.22", 0o600);
    p.write(&v123, "v1.23", 0o600);
    for d in ["store/20250101T000000Z-aaaaaaaa", "store/localhost"] {
        let mut at = p.root.join(d);
        for c in Path::new(&f).components().skip(1) {
            std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o700)).unwrap();
            at = at.join(c);
        }
    }
    let store = p.at("store");
    let list = |extra: &[&str]| {
        let mut args = vec!["backup", "list", "--local", "--store", &store];
        args.extend(extra);
        let o = p.sinter(&args);
        assert!(o.status.success(), "{}", text(&o.stderr));
        text(&o.stdout)
    };
    let said = list(&["--path", &f]);
    for want in ["(newest, file", "run directory, file", "v1.22 layout"] {
        assert!(said.contains(want), "{want}: {said}");
    }
    let json: serde_json::Value = serde_json::from_str(&list(&["--format", "json"])).unwrap();
    assert_eq!(json["schema"], "sinter-backup-list/1");
    assert!(json["copies"].as_array().unwrap().len() >= 3, "{json}");
    for (from, want) in [(&run, "v1.22"), (&v123, "v1.23")] {
        p.ok("etc/f", &["--from", &p.at(from)]);
        assert_eq!(p.read("etc/f"), want);
    }
    // Restoring moved or removed nothing of the older layouts.
    assert_eq!(p.read(&run), "v1.22");
    assert_eq!(p.read(&v123), "v1.23");
}

#[test]
fn what_is_not_one_trusted_file_is_refused() {
    let p = Place::new("br-refuse");
    p.write("etc/f", "now", 0o644);
    p.write("etc/d/x", "x", 0o644);
    symlink("f", p.root.join("etc/l")).unwrap();
    p.backup(
        &format!("{}, {}, {}", p.at("etc/f"), p.at("etc/d"), p.at("etc/l")),
        "",
    );
    p.refused("etc/d", &[], "cp -a --no-target-directory --");
    p.refused("etc/d/x", &[], "its directory");
    p.refused("etc/none", &[], "has no copy of");
    // A link is put back as a link, never followed.
    std::fs::remove_file(p.root.join("etc/l")).unwrap();
    symlink("elsewhere", p.root.join("etc/l")).unwrap();
    p.ok("etc/l", &[]);
    assert_eq!(
        std::fs::read_link(p.root.join("etc/l")).unwrap(),
        Path::new("f")
    );
    // A copy behind a linked directory, one that others can write, and a
    // destination there; a copy inside the store as the destination.
    let copy = p.latest("etc/f");
    symlink(copy.parent().unwrap(), p.root.join("ln")).unwrap();
    p.refused("etc/f", &["--from", &p.at("ln/f")], "ln");
    p.write("open/f", "planted", 0o666);
    let open = std::fs::Permissions::from_mode(0o777);
    std::fs::set_permissions(p.root.join("open"), open).unwrap();
    p.refused("etc/f", &["--from", &p.at("open/f")], "open");
    p.refused("open/f", &["--from", copy.to_str().unwrap()], "open");
    p.refused(
        &format!("store/localhost/latest{}", p.at("etc/f")),
        &[],
        "store",
    );
    p.refused("missing/f", &["--from", copy.to_str().unwrap()], "missing");
    assert_eq!(p.read("etc/f"), "now");
    assert_eq!(p.read("open/f"), "planted");
}

#[test]
fn a_store_that_cannot_be_written_leaves_the_file_alone() {
    let p = Place::new("br-ro");
    p.write("etc/f", "one", 0o644);
    p.backup(&p.at("etc/f"), "");
    p.write("etc/f", "two", 0o644);
    let ino = std::fs::metadata(p.root.join("etc/f")).unwrap().ino();
    // A record that is no file: also root cannot use the store then.
    let records = p.root.join("store/localhost/.sinter-paths");
    std::fs::rename(&records, p.root.join("aside")).unwrap();
    std::fs::write(&records, "x").unwrap();
    let o = p.restore("etc/f", &["--from", p.latest("etc/f").to_str().unwrap()]);
    assert!(!o.status.success(), "{}", text(&o.stdout));
    p.no_leftovers();
    assert_eq!(p.read("etc/f"), "two");
    assert_eq!(std::fs::metadata(p.root.join("etc/f")).unwrap().ino(), ino);
}

#[test]
fn only_auto_goes_on_without_a_terminal() {
    let p = Place::new("br-mode");
    p.write("etc/f", "one", 0o644);
    p.backup(&p.at("etc/f"), "");
    p.write("etc/f", "two", 0o644);
    let (path, store) = (p.at("etc/f"), p.at("store"));
    let base = ["backup", "restore", &path, "--local", "--store", &store];
    for (mode, says) in [
        (None, "approval: confirm (default)"),
        (Some("confirm"), "approval: confirm (--mode)"),
        (Some("short"), "approval: short"),
        (Some("strict"), "approval: strict"),
        (Some("yes"), "--mode must be one of"),
    ] {
        let mut args = base.to_vec();
        args.extend(mode.map(|m| ["--mode", m]).iter().flatten());
        let o = p.sinter(&args);
        assert_eq!(o.status.code(), Some(2));
        assert!(text(&o.stderr).contains(says), "{}", text(&o.stderr));
        assert_eq!(p.read("etc/f"), "two");
    }
    // `auto` asks nothing for a file of the connection either.
    p.write("etc/.ssh/authorized_keys", "k1", 0o600);
    std::fs::set_permissions(
        p.root.join("etc/.ssh"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let keys = "etc/.ssh/authorized_keys";
    p.backup(&p.at(keys), "");
    p.write(keys, "k2", 0o600);
    let said = p.ok(keys, &["--format", "json"]);
    let v: serde_json::Value = serde_json::from_str(&said).unwrap();
    assert_eq!(v["restored"], true);
    assert_eq!(v["approval"]["mode"], "auto");
    assert_eq!(v["approval"]["source"], "command_line");
    assert_eq!(p.read(keys), "k1");
}

#[test]
fn a_link_whose_target_is_not_in_the_store_comes_back() {
    let p = Place::new("br-link");
    p.write("run/real", "x", 0o644);
    let link = p.root.join("etc/ln");
    symlink("../run/real", &link).unwrap();
    p.backup(&p.at("etc/ln"), "");
    std::fs::remove_file(&link).unwrap();
    symlink("elsewhere", &link).unwrap();
    p.ok("etc/ln", &[]);
    assert_eq!(std::fs::read_link(&link).unwrap(), Path::new("../run/real"));
}

#[test]
fn a_file_out_of_a_directory_copy_comes_back_and_the_present_one_is_kept() {
    let p = Place::new("br-dir");
    p.write("etc/app/a.conf", "one", 0o640);
    p.backup(&p.at("etc/app"), "");
    p.write("etc/app/a.conf", "two", 0o640);
    let from = p.latest("etc/app").join("a.conf").display().to_string();
    let out = p.ok("etc/app/a.conf", &["--from", &from]);
    assert_eq!(p.read("etc/app/a.conf"), "one");
    // The present file is in a directory of this run, and the preview says so.
    let kept = out
        .lines()
        .find_map(|l| l.strip_prefix("the file before is at "))
        .and_then(|l| l.split(' ').next())
        .unwrap_or_else(|| panic!("{out}"));
    assert_eq!(std::fs::read_to_string(kept).unwrap(), "two");
    assert!(out.contains(&format!("kept first at: {kept}")), "{out}");
    // The copy of the directory is as it was.
    assert_eq!(std::fs::read_to_string(&from).unwrap(), "one");
    p.backup(&p.at("etc/app"), "");
}

#[test]
fn a_copy_of_another_store_never_puts_the_present_file_in_plaintext_here() {
    let p = Place::new("br-other");
    p.write("etc/s", SECRET, 0o600);
    let to = format!("  recipients: [{}]\n", p.public);
    p.backup(
        &format!("{{ path: {}, encrypt: true }}", p.at("etc/s")),
        &to,
    );
    // An old plain copy beside the encrypted one, in that other store.
    p.write("store/old", "old", 0o600);
    let (path, other, from) = (p.at("etc/s"), p.at("second"), p.at("store/old"));
    let go = |extra: &[&str]| {
        let mut a = vec!["backup", "restore", &path, "--local", "--mode", "auto"];
        a.extend(["--no-config", "--store", &other, "--from", &from]);
        a.extend(extra);
        p.sinter(&a)
    };
    let o = go(&[]);
    assert!(!o.status.success());
    let said = text(&o.stderr);
    assert!(
        said.contains("--store") && !said.contains("--no-backup"),
        "{said}"
    );
    assert_eq!(p.read("etc/s"), SECRET);
    assert!(!p.root.join("second").exists());
    let o = go(&["--recipient", &p.public]);
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert_eq!(p.read("etc/s"), "old");
    let found = Command::new("grep")
        .args(["-rlF", SECRET, &p.at("second"), &p.at("store")])
        .output()
        .unwrap();
    assert_eq!(text(&found.stdout), "");
}
