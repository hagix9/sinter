//! v1.18.0 P2: the fixed validation-tree script (`src/fsvtree.sh`) run for real.
//!
//! `fsvtree_script.rs` runs the script against stand-ins of the GNU tools (so it also runs on
//! macOS). These tests run the very text the binary carries (`sinter::fsvtree::SCRIPT`) as
//! `sh -c <script> sh <op> <args…>` with the real tools of a Linux host, in private temporary
//! directories, with dummy content, under every shell the host has (`sh`, `dash`, `bash`), and
//! check what really happens on disk: the tree is private, files land only below it, symlinks
//! are never followed, a replaced tree is never touched, and discard removes exactly the tree
//! it made (by its held descriptor and its recorded identity). As an unprivileged user the
//! group identity is `-`; root-only behaviour (the random group G) runs when the suite runs as
//! root.
#![cfg(target_os = "linux")]

use sinter::executor::{Completion, Output};
use sinter::fsvtree::{parse_cleanup, parse_made, Cleanup, SCRIPT};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

fn shells() -> Vec<String> {
    let mut v = vec!["sh".to_string()];
    for s in ["dash", "bash"] {
        let found = Command::new("sh")
            .arg("-c")
            .arg(format!("command -v {} >/dev/null", s))
            .status()
            .map(|st| st.success())
            .unwrap_or(false);
        if found {
            v.push(s.to_string());
        }
    }
    v
}

fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

fn run(shell: &str, args: &[&str], stdin: &[u8]) -> Out {
    let mut cmd = Command::new(shell);
    cmd.arg("-c").arg(SCRIPT).arg("sh").args(args);
    cmd.current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn the shell");
    {
        let mut si = child.stdin.take().unwrap();
        let _ = si.write_all(stdin);
    }
    let o = child.wait_with_output().unwrap();
    use std::os::unix::process::ExitStatusExt;
    Out {
        code: o
            .status
            .code()
            .unwrap_or_else(|| 128 + o.status.signal().unwrap_or(0)),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

fn out_of(o: &Out) -> Output {
    Output {
        completion: Completion::Exited(o.code),
        stdout: o.stdout.as_bytes().to_vec(),
        stderr: o.stderr.as_bytes().to_vec(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

/// A private configuration root: 0755, owned by the test user.
fn root_dir(name: &str) -> (tempfile::TempDir, PathBuf) {
    let t = tempfile::tempdir().unwrap();
    let d = t.path().canonicalize().unwrap().join(name);
    fs::create_dir(&d).unwrap();
    fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
    (t, d)
}

fn devino(p: &Path) -> String {
    let m = fs::symlink_metadata(p).unwrap();
    format!("{}:{}", m.dev(), m.ino())
}

struct T {
    root: String,
    rid: String,
    name: String,
    g: String,
    tid: String,
}

impl T {
    fn ident(&self) -> Vec<&str> {
        vec![&self.root, &self.rid, &self.name, &self.g, &self.tid]
    }
    fn path(&self) -> PathBuf {
        Path::new(&self.root).join(&self.name)
    }
}

fn make(shell: &str, root: &Path) -> T {
    let rid = devino(root);
    let o = run(shell, &["make", root.to_str().unwrap(), &rid], b"");
    assert_eq!(o.code, 0, "{}: make: {:?} {:?}", shell, o.stdout, o.stderr);
    let f: Vec<&str> = o.stdout.trim_end().split(' ').collect();
    assert_eq!(f.len(), 3, "{:?}", o.stdout);
    // The product parser accepts exactly what the script prints for a root in
    // Core's normal form; a root with characters Core never uses is checked by
    // hand below.
    let parsed = parse_made(&out_of(&o), root.to_str().unwrap(), &rid);
    assert_eq!(
        parsed.is_some(),
        sinter::plugin::fields::path_syntax_ok(root.to_str().unwrap()),
        "{:?}",
        o.stdout
    );
    if let Some(p) = parsed {
        assert_eq!(p.name(), f[0]);
        assert_eq!(p.dir_id(), f[2]);
    }
    T {
        root: root.to_str().unwrap().to_string(),
        rid,
        name: f[0].into(),
        g: f[1].into(),
        tid: f[2].into(),
    }
}

fn put(shell: &str, t: &T, rel: &str, mode: &str, data: &[u8]) -> Out {
    let mut a = vec!["put"];
    a.extend(t.ident());
    a.push(rel);
    a.push(mode);
    run(shell, &a, data)
}

fn discard(shell: &str, t: &T) -> Out {
    let mut a = vec!["discard"];
    a.extend(t.ident());
    run(shell, &a, b"")
}

fn rejected(o: &Out, why: &str) {
    assert_eq!(o.code, 3, "{:?} {:?}", o.stdout, o.stderr);
    assert!(
        o.stderr.contains(why),
        "{:?} does not say {:?}",
        o.stderr,
        why
    );
}

fn mode_of(p: &Path) -> u32 {
    fs::symlink_metadata(p).unwrap().mode() & 0o7777
}

#[test]
fn real_make_put_discard_round_trip() {
    for sh in shells() {
        let (_g, root) = root_dir("r");
        let t = make(&sh, &root);
        assert!(t.name.starts_with(".sinter-vtree."));
        assert_eq!(t.tid, devino(&t.path()));
        assert_eq!(mode_of(&t.path()), 0o700);
        if is_root() {
            let g: u64 = t.g.parse().unwrap();
            assert!((3_000_000_000..4_000_000_000).contains(&g));
            assert_eq!(fs::metadata(t.path()).unwrap().gid() as u64, g);
        } else {
            assert_eq!(t.g, "-");
        }
        for (rel, mode, data) in [
            ("nginx.conf", "600", &b"events {}\n"[..]),
            ("conf.d/sinter-a.conf", "640", b"server {}\n"),
            ("a/b/c/d", "600", b""),
            ("x.y_z-1", "644", b"\x00\xff binary"),
        ] {
            let o = put(&sh, &t, rel, mode, data);
            assert_eq!(o.code, 0, "{}: put {}: {:?}", sh, rel, o.stderr);
            let p = t.path().join(rel);
            assert_eq!(fs::read(&p).unwrap(), data);
            assert_eq!(mode_of(&p), u32::from_str_radix(mode, 8).unwrap());
        }
        // Intermediate directories are private.
        assert_eq!(mode_of(&t.path().join("conf.d")), 0o700);
        assert_eq!(mode_of(&t.path().join("a/b/c")), 0o700);
        // Nothing outside the tree changed.
        let names: Vec<String> = fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, [t.name.as_str()]);
        let o = discard(&sh, &t);
        assert_eq!(o.code, 0, "{}: {:?}", sh, o.stderr);
        assert_eq!(parse_cleanup(&out_of(&o)), Cleanup::Clean);
        assert!(!t.path().exists());
        assert!(root.exists());
    }
}

#[test]
fn real_make_refuses_roots_it_cannot_prove() {
    for sh in shells() {
        let (_g, root) = root_dir("r");
        for m in [0o775, 0o757, 0o777] {
            fs::set_permissions(&root, fs::Permissions::from_mode(m)).unwrap();
            let o = run(&sh, &["make", root.to_str().unwrap(), &devino(&root)], b"");
            rejected(&o, "could be changed by others");
        }
        // Sticky + world-writable is a trusted directory.
        fs::set_permissions(&root, fs::Permissions::from_mode(0o1777)).unwrap();
        let t = make(&sh, &root);
        assert_eq!(discard(&sh, &t).code, 0);
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        // setgid root.
        fs::set_permissions(&root, fs::Permissions::from_mode(0o2755)).unwrap();
        let o = run(&sh, &["make", root.to_str().unwrap(), &devino(&root)], b"");
        rejected(&o, "setgid");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        // Wrong identity, relative path, symlinked root.
        let o = run(&sh, &["make", root.to_str().unwrap(), "1:2"], b"");
        rejected(&o, "not the one that was checked");
        let o = run(&sh, &["make", "r", &devino(&root)], b"");
        rejected(&o, "absolute path");
        let link = root.parent().unwrap().join("link");
        symlink(&root, &link).unwrap();
        let o = run(&sh, &["make", link.to_str().unwrap(), &devino(&root)], b"");
        rejected(&o, "symbolic link");
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
    }
}

#[test]
fn real_values_with_shell_syntax_stay_data() {
    for sh in shells() {
        for name in ["a b", "q'\"", "$(touch pwned)", "x;y", "-lead", "ü"] {
            let (_g, root) = root_dir(name);
            let t = make(&sh, &root);
            assert_eq!(put(&sh, &t, "f", "600", b"x").code, 0);
            assert_eq!(discard(&sh, &t).code, 0);
            assert!(!root.parent().unwrap().join("pwned").exists());
            assert!(!Path::new("/pwned").exists());
        }
    }
}

#[test]
fn real_put_refuses_paths_outside_the_rules() {
    for sh in shells() {
        let (_g, root) = root_dir("r");
        let t = make(&sh, &root);
        for rel in [
            "",
            "/abs",
            "a/",
            "a//b",
            ".",
            "..",
            "a/../b",
            "-x",
            "a/-x",
            "a b",
            "a/b/c/d/e",
            "ü",
            "a\nb",
        ] {
            let o = put(&sh, &t, rel, "600", b"x");
            rejected(&o, "bad relative path");
        }
        for mode in ["", "6000", "60", "800", "rwx", "0644"] {
            let o = put(&sh, &t, "f", mode, b"x");
            rejected(&o, "bad mode");
        }
        assert_eq!(fs::read_dir(t.path()).unwrap().count(), 0);
        assert_eq!(discard(&sh, &t).code, 0);
    }
}

#[test]
fn real_put_never_follows_a_symlink_and_never_replaces() {
    for sh in shells() {
        let (_g, root) = root_dir("r");
        let outside = root.parent().unwrap().join("outside");
        fs::create_dir(&outside).unwrap();
        let t = make(&sh, &root);
        // An existing name.
        assert_eq!(put(&sh, &t, "f", "600", b"one").code, 0);
        rejected(&put(&sh, &t, "f", "600", b"two"), "exists");
        assert_eq!(fs::read(t.path().join("f")).unwrap(), b"one");
        // A symlinked leaf and a symlinked intermediate directory.
        symlink(outside.join("victim"), t.path().join("leaf")).unwrap();
        rejected(&put(&sh, &t, "leaf", "600", b"x"), "exists");
        assert!(!outside.join("victim").exists());
        symlink(&outside, t.path().join("d")).unwrap();
        rejected(&put(&sh, &t, "d/f", "600", b"x"), "symbolic link");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
        // A regular file where a directory is needed.
        rejected(&put(&sh, &t, "f/g", "600", b"x"), "not a directory");
        // Discard removes the links themselves, never their targets.
        let o = discard(&sh, &t);
        assert_eq!(parse_cleanup(&out_of(&o)), Cleanup::Clean, "{:?}", o.stderr);
        assert!(outside.exists());
    }
}

#[test]
fn real_identity_proofs_protect_a_replaced_tree() {
    for sh in shells() {
        let (_g, root) = root_dir("r");
        let t = make(&sh, &root);
        assert_eq!(put(&sh, &t, "f", "600", b"x").code, 0);
        // Another tree id, root id or tree name: refused.
        let mut bad = T {
            tid: "1:2".into(),
            ..t.clone_t()
        };
        rejected(
            &put(&sh, &bad, "g", "600", b"x"),
            "not the one made by make",
        );
        bad = T {
            rid: "1:2".into(),
            ..t.clone_t()
        };
        rejected(
            &put(&sh, &bad, "g", "600", b"x"),
            "not the one that was checked",
        );
        bad = T {
            name: "other".into(),
            ..t.clone_t()
        };
        rejected(&put(&sh, &bad, "g", "600", b"x"), "bad tree identity");
        // The tree is replaced by another directory of the same name: put and
        // discard refuse and leave the replacement and its contents alone.
        let moved = root.join("moved");
        fs::rename(t.path(), &moved).unwrap();
        fs::create_dir(t.path()).unwrap();
        fs::set_permissions(t.path(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(t.path().join("keep"), b"k").unwrap();
        rejected(&put(&sh, &t, "g", "600", b"x"), "not the one made by make");
        rejected(&discard(&sh, &t), "not the one made by make");
        assert_eq!(fs::read(t.path().join("keep")).unwrap(), b"k");
        // A symlink at the tree name.
        fs::remove_file(t.path().join("keep")).unwrap();
        fs::remove_dir(t.path()).unwrap();
        symlink(&moved, t.path()).unwrap();
        rejected(&put(&sh, &t, "g", "600", b"x"), "symbolic link");
        rejected(&discard(&sh, &t), "symbolic link");
        assert!(moved.join("f").exists());
        // A tree that is not private.
        fs::remove_file(t.path()).unwrap();
        fs::rename(&moved, t.path()).unwrap();
        fs::set_permissions(t.path(), fs::Permissions::from_mode(0o750)).unwrap();
        rejected(&put(&sh, &t, "g", "600", b"x"), "not private");
        fs::set_permissions(t.path(), fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(discard(&sh, &t).code, 0);
        assert!(!t.path().exists());
    }
}

#[test]
fn real_discard_refuses_when_the_root_became_untrusted() {
    for sh in shells() {
        let (_g, root) = root_dir("r");
        let t = make(&sh, &root);
        assert_eq!(put(&sh, &t, "a/f", "600", b"x").code, 0);
        // The root became writable by others after make: nothing is removed
        // by name there, so discard refuses before touching the tree.
        fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).unwrap();
        let o = run(
            &sh,
            &{
                let mut a = vec!["discard"];
                a.extend(t.ident());
                a
            },
            b"",
        );
        rejected(&o, "could be changed by others");
        assert!(t.path().join("a/f").exists());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(parse_cleanup(&out_of(&discard(&sh, &t))), Cleanup::Clean);
    }
}

impl T {
    fn clone_t(&self) -> T {
        T {
            root: self.root.clone(),
            rid: self.rid.clone(),
            name: self.name.clone(),
            g: self.g.clone(),
            tid: self.tid.clone(),
        }
    }
}
