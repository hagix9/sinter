//! The fixed validation-tree script (`src/fsvtree.sh`, plugin-platform §6.7, OD-P11) run for real
//! under `/bin/sh` (and `dash`/`bash` where present), with stand-in tools instead of GNU coreutils,
//! findutils and util-linux, so that every branch also runs on macOS.
//!
//! Only two things in the text are changed: `PATH` (so the stand-ins are found) and a shell
//! function `cd` in front of the script that maps `cd -P -- /proc/self/fd/4` to the path of
//! descriptor 4 (macOS has no `/proc`). The stand-ins model GNU `stat`, `readlink`, `mktemp`,
//! `find` and `setpriv --regid`: owner and group are what a state file says (so a run that is not
//! root can play root and the random group G); on macOS the link count of a removed directory
//! held open is reported as 0, as Linux does. `mkdir`, `chmod`, `cat`, `ls`, `od` and the shell's
//! own tests are the system's. The real tools are `tests/fsvtree_script_real.rs` (Linux).
#![cfg(unix)]

#[path = "common/exec_stub.rs"]
mod exec_stub;
use sinter::executor::{Completion, Output};
use sinter::fsvtree::{parse_cleanup, parse_made, Cleanup, SCRIPT};
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PRELUDE: &str = r#"#!/usr/bin/env python3
import os, sys, json, fcntl, random, string, fnmatch, stat as st_mod, subprocess, shutil
STATE = os.environ["STUB_STATE"]
def state():
    try:
        return json.load(open(STATE))
    except Exception:
        return {}
def put(ino, **kw):
    s = state(); e = s.get(str(ino), {}); e.update(kw); s[str(ino)] = e
    json.dump(s, open(STATE, "w"))
def log(line):
    open(os.environ["STUB_LOG"], "a").write(line + "\n")
def fdpath(n):
    if sys.platform.startswith("linux"):
        return os.readlink("/proc/self/fd/%d" % n)
    return fcntl.fcntl(n, 50, b"\0" * 1024).rstrip(b"\0").decode("utf-8", "surrogateescape")
PRE = "/proc/self/fd/"
def fdnum(p):
    if p.startswith(PRE) and p[len(PRE):].isdigit():
        return int(p[len(PRE):])
    return None
def owner(st):
    e = state().get(str(st.st_ino), {})
    return e.get("uid", int(os.environ["STUB_ME"])), e.get("gid", st.st_gid)
"#;

const TOOLS: &[(&str, &str)] = &[
    (
        "id",
        r#"
assert sys.argv[1:] == ["-u"]
print(os.environ["STUB_ME"])
"#,
    ),
    ("fdpath", r#"print(fdpath(int(sys.argv[1])))"#),
    (
        "stat",
        r#"
a = sys.argv[1:]
follow = a[0] == "-L"
if follow:
    a = a[1:]
assert a[0] == "-c" and len(a) == 3, a
fmt, path = a[1], a[2]
n = fdnum(path)
try:
    if n is not None:
        st = os.fstat(n)
        nlink = st.st_nlink
        if os.environ.get("STUB_NLINK_FAIL") and n == 5:
            sys.exit(1)
        try:
            cur = os.lstat(fdpath(n))
            if (cur.st_dev, cur.st_ino) != (st.st_dev, st.st_ino):
                nlink = 0
        except OSError:
            nlink = 0
    else:
        st = os.stat(path) if follow else os.lstat(path)
        nlink = st.st_nlink
except OSError:
    sys.exit(1)
uid, gid = owner(st)
mode = state().get(str(st.st_ino), {}).get("mode", st.st_mode & 0o7777)
out = fmt.replace("%u", str(uid)).replace("%g", str(gid)).replace("%a", "%o" % mode)
out = out.replace("%d", str(st.st_dev)).replace("%i", str(st.st_ino)).replace("%h", str(nlink))
print(out)
"#,
    ),
    (
        "readlink",
        r#"
p = sys.argv[-1]
n = fdnum(p)
try:
    sys.stdout.write((fdpath(n) if n is not None else os.readlink(p)) + "\n")
except OSError:
    sys.exit(1)
"#,
    ),
    (
        "mktemp",
        r#"
a = sys.argv[1:]
assert a[:3] == ["-d", "-p", "."], a
tmpl = a[3]
k = len(tmpl) - len(tmpl.rstrip("X"))
fixed = os.environ.get("STUB_MKTEMP_NAME")
while True:
    name = fixed or tmpl[:-k] + "".join(random.choice(string.ascii_letters + string.digits) for _ in range(k))
    try:
        os.mkdir(name, 0o700)
        break
    except FileExistsError:
        if fixed:
            sys.exit(1)
        continue
print("./" + name)
"#,
    ),
    (
        "setpriv",
        r#"
a = sys.argv[1:]
assert a[0] == "--regid" and a[2] == "--clear-groups", a
log("setpriv " + " ".join(a[:3]))
r = subprocess.run(a[3:], stdout=subprocess.PIPE)
if r.returncode:
    sys.exit(r.returncode)
name = r.stdout.decode().strip()
put(os.lstat(name).st_ino, gid=int(a[1]))
sys.stdout.write(r.stdout.decode())
"#,
    ),
    (
        "find",
        r#"
a = sys.argv[1:]
log("find " + " ".join(a))
assert a[:2] == ["-P", "."], a
if a[2:] == ["-mindepth", "1", "-delete"]:
    # Everything below the current directory, depth first, never following a symlink.
    if os.environ.get("STUB_FIND_CONTENT_FAIL"):
        sys.exit(1)
    for root, dirs, files in os.walk(".", topdown=False, followlinks=False):
        for f in files:
            os.unlink(os.path.join(root, f))
        for d in dirs:
            p = os.path.join(root, d)
            if os.path.islink(p):
                os.unlink(p)
            else:
                os.rmdir(p)
    sys.exit(0)
i, maxd, mind, preds = 2, None, 0, []
while i < len(a):
    t = a[i]
    if t == "-maxdepth":
        maxd = int(a[i + 1]); i += 2
    elif t == "-mindepth":
        mind = int(a[i + 1]); i += 2
    elif t in ("-name", "-type", "-user", "-gid", "-inum"):
        preds.append((t, a[i + 1])); i += 2
    elif t in ("-empty", "-delete"):
        preds.append((t, None)); i += 1
    else:
        sys.stderr.write("find stand-in: unexpected %s\n" % t); sys.exit(2)
assert maxd == 1 and mind == 1 and preds[-1][0] == "-delete", a
rc = 0
for p in ["./" + e for e in sorted(os.listdir("."))]:
    for t, v in preds:
        st = os.lstat(p)
        uid, gid = owner(st)
        if t == "-name":
            ok = fnmatch.fnmatchcase(os.path.basename(p), v)
        elif t == "-type":
            ok = v == "d" and st_mod.S_ISDIR(st.st_mode)
        elif t == "-user":
            ok = uid == int(v)
        elif t == "-gid":
            ok = gid == int(v)
        elif t == "-inum":
            ok = st.st_ino == int(v)
        elif t == "-empty":
            ok = st_mod.S_ISDIR(st.st_mode) and not os.listdir(p)
        else:
            try:
                os.rmdir(p)
            except OSError as e:
                sys.stderr.write("find: cannot delete %s: %s\n" % (p, e.strerror)); rc = 1
            ok = True
        if not ok:
            break
sys.exit(rc)
"#,
    ),
];

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

struct Fx {
    tmp: tempfile::TempDir,
    shell: String,
    no_setpriv: bool,
}

#[derive(Clone)]
struct Tree {
    root: String,
    root_id: String,
    t: String,
    g: String,
    tid: String,
}

impl Tree {
    fn ident(&self) -> Vec<String> {
        vec![
            self.root.clone(),
            self.root_id.clone(),
            self.t.clone(),
            self.g.clone(),
            self.tid.clone(),
        ]
    }
    fn path(&self) -> PathBuf {
        Path::new(&self.root).join(&self.t)
    }
}

fn shells() -> Vec<String> {
    let mut v = vec!["/bin/sh".to_string()];
    for s in ["/bin/dash", "/usr/bin/dash", "/bin/bash"] {
        if Path::new(s).exists()
            && !v
                .iter()
                .any(|x| x.ends_with(Path::new(s).file_name().unwrap().to_str().unwrap()))
        {
            v.push(s.to_string());
        }
    }
    v
}

impl Fx {
    /// A configuration root `r` of the given mode.
    fn new(mode: u32) -> Self {
        Self::with(mode, "/bin/sh", false)
    }

    fn with(mode: u32, shell: &str, no_setpriv: bool) -> Self {
        let f = Fx {
            tmp: tempfile::tempdir().unwrap(),
            shell: shell.to_string(),
            no_setpriv,
        };
        let bin = f.path("bin");
        std::fs::create_dir(&bin).unwrap();
        for (name, body) in TOOLS {
            if no_setpriv && *name == "setpriv" {
                continue;
            }
            exec_stub::write_executable(bin.join(name), format!("{PRELUDE}\n{body}\n"));
        }
        if no_setpriv {
            for tool in ["od", "ls", "mkdir", "cat", "chmod", "python3"] {
                let real = ["/usr/bin", "/bin"]
                    .iter()
                    .map(|d| Path::new(d).join(tool))
                    .find(|p| p.exists())
                    .unwrap_or_else(|| panic!("{tool} not found"));
                symlink(real, bin.join(tool)).unwrap();
            }
        }
        std::fs::write(f.path("state"), "{}").unwrap();
        std::fs::write(f.path("log"), "").unwrap();
        std::fs::create_dir(f.path("r")).unwrap();
        f.chmod(&f.root(), mode);
        f
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.tmp.path().canonicalize().unwrap().join(rel)
    }

    fn root(&self) -> PathBuf {
        self.path("r")
    }

    fn chmod(&self, p: &Path, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn devino(p: &Path) -> String {
        let m = std::fs::symlink_metadata(p).unwrap();
        format!("{}:{}", m.dev(), m.ino())
    }

    fn set_owner(&self, p: &Path, uid: u32) {
        let ino = std::fs::symlink_metadata(p).unwrap().ino();
        let mut s: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(self.path("state")).unwrap()).unwrap();
        s[ino.to_string()]["uid"] = serde_json::json!(uid);
        std::fs::write(self.path("state"), s.to_string()).unwrap();
    }

    /// The mode `stat` reports for `p` (macOS drops a setgid bit a
    /// non-member sets, so the stand-in carries it).
    fn set_mode(&self, p: &Path, mode: u32) {
        let ino = std::fs::symlink_metadata(p).unwrap().ino();
        let mut s: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(self.path("state")).unwrap()).unwrap();
        s[ino.to_string()]["mode"] = serde_json::json!(mode);
        std::fs::write(self.path("state"), s.to_string()).unwrap();
    }

    fn script(&self) -> String {
        let line = "PATH=/usr/sbin:/usr/bin:/sbin:/bin\n";
        assert_eq!(SCRIPT.matches(line).count(), 1);
        assert_eq!(
            SCRIPT.matches("cd -P -- /proc/self/fd/4").count(),
            1,
            "the script enters <root> through fd 4 once: update the cd stand-in"
        );
        let cd = "cd() { if [ \"$#\" = 3 ] && [ \"$3\" = /proc/self/fd/4 ]; then \
                  command cd -P -- \"$(fdpath 4)\"; else command cd \"$@\"; fi; }\n";
        format!(
            "{cd}{}",
            SCRIPT.replace(
                line,
                &if self.no_setpriv {
                    // Only the stand-ins and the few real tools linked next to
                    // them: a host's real /usr/bin/setpriv must stay out of reach.
                    format!("PATH='{}'\n", self.path("bin").display())
                } else {
                    format!("PATH='{}':/usr/bin:/bin\n", self.path("bin").display())
                },
            )
        )
    }

    fn run(&self, me: &str, args: &[String], stdin: &[u8], env: &[(&str, &str)]) -> Out {
        use std::io::Write;
        let mut c = Command::new(&self.shell);
        c.arg("-c").arg(self.script()).arg("sh").args(args);
        c.current_dir("/")
            .env("STUB_LOG", self.path("log"))
            .env("STUB_STATE", self.path("state"))
            .env("STUB_ME", me)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in env {
            c.env(k, v);
        }
        let mut child = c.spawn().unwrap();
        let _ = child.stdin.take().unwrap().write_all(stdin);
        let o = child.wait_with_output().unwrap();
        Out {
            code: o.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        }
    }

    fn make_in(&self, me: &str, root: &Path) -> (Out, Option<Tree>) {
        let rid = Self::devino(root);
        let o = self.run(me, &s(&["make", root.to_str().unwrap(), &rid]), b"", &[]);
        let t = (o.code == 0).then(|| {
            let parsed = parse_made(&out_of(&o), root.to_str().unwrap(), &rid);
            // The product parser accepts exactly what the script prints (a root with
            // characters Core never uses is outside its normal form: parse by hand).
            let f: Vec<&str> = o.stdout.trim_end().split(' ').collect();
            assert_eq!(f.len(), 3, "{:?}", o.stdout);
            if let Some(p) = &parsed {
                assert_eq!(p.name(), f[0]);
            }
            Tree {
                root: root.to_str().unwrap().to_string(),
                root_id: rid.clone(),
                t: f[0].into(),
                g: f[1].into(),
                tid: f[2].into(),
            }
        });
        (o, t)
    }

    fn make(&self, me: &str) -> Tree {
        let (o, t) = self.make_in(me, &self.root());
        assert_eq!(o.code, 0, "make: {:?} {:?}", o.stdout, o.stderr);
        t.unwrap()
    }

    fn put(&self, me: &str, t: &Tree, rel: &str, mode: &str, data: &[u8]) -> Out {
        let mut a = vec!["put".to_string()];
        a.extend(t.ident());
        a.push(rel.into());
        a.push(mode.into());
        self.run(me, &a, data, &[])
    }

    fn discard(&self, me: &str, t: &Tree, env: &[(&str, &str)]) -> Out {
        let mut a = vec!["discard".to_string()];
        a.extend(t.ident());
        self.run(me, &a, b"", env)
    }

    fn entries(&self, p: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(p)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.path("log")).unwrap()
    }
}

fn s(a: &[&str]) -> Vec<String> {
    a.iter().map(|x| x.to_string()).collect()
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

fn mode_of(p: &Path) -> u32 {
    std::fs::symlink_metadata(p).unwrap().mode() & 0o7777
}

fn rejected(o: &Out, why: &str) {
    assert_eq!(o.code, 3, "{why}: {:?} {:?}", o.stdout, o.stderr);
    assert!(o.stderr.contains("REJECT: "), "{why}: {:?}", o.stderr);
}

const PRIVATE: u32 = 0o755;

#[test]
fn make_put_discard_round_trip_under_every_shell() {
    for sh in shells() {
        for me in ["0", "501"] {
            let f = Fx::with(PRIVATE, &sh, false);
            let t = f.make(me);
            assert!(
                t.t.starts_with(".sinter-vtree.") && t.t.len() == ".sinter-vtree.".len() + 8,
                "{sh}"
            );
            let tp = t.path();
            assert_eq!(mode_of(&tp), 0o700, "{sh}: the tree is private");
            if me == "0" {
                let g: u64 = t.g.parse().unwrap();
                assert!((3_000_000_000..4_000_000_000).contains(&g), "{sh}: G {g}");
                assert!(f.log().contains("setpriv --regid "), "{sh}");
            } else {
                assert_eq!(t.g, "-", "{sh}: no group identity without root");
            }
            assert_eq!(t.tid, Fx::devino(&tp));
            let data = b"http {\n  include conf.d/*.conf;\n}\n";
            let p = f.put(me, &t, "nginx.conf", "644", data);
            assert_eq!(p.code, 0, "{sh}: {:?} {:?}", p.stdout, p.stderr);
            assert_eq!(p.stdout, "", "put answers by exit code only");
            let p = f.put(me, &t, "conf.d/sinter-docs.conf", "600", b"server {}\n");
            assert_eq!(p.code, 0, "{sh}: {:?}", p.stderr);
            let p = f.put(me, &t, "a/b/c/d", "640", b"");
            assert_eq!(p.code, 0, "{sh}: four levels: {:?}", p.stderr);
            assert_eq!(std::fs::read(tp.join("nginx.conf")).unwrap(), data);
            assert_eq!(mode_of(&tp.join("nginx.conf")), 0o644);
            assert_eq!(mode_of(&tp.join("conf.d/sinter-docs.conf")), 0o600);
            assert_eq!(
                mode_of(&tp.join("conf.d")),
                0o700,
                "{sh}: directories it makes are private"
            );
            assert_eq!(mode_of(&tp.join("a/b/c/d")), 0o640);
            let d = f.discard(me, &t, &[]);
            assert_eq!(
                (d.code, d.stdout.as_str()),
                (0, "CLEANUP:clean\n"),
                "{sh}: {:?}",
                d.stderr
            );
            assert_eq!(parse_cleanup(&out_of(&d)), Cleanup::Clean);
            assert!(f.entries(&f.root()).is_empty(), "{sh}: nothing left");
            let log = f.log();
            let finds: Vec<String> = log
                .lines()
                .filter(|l| l.starts_with("find "))
                .map(String::from)
                .collect();
            let ino = t.tid.split(':').nth(1).unwrap();
            let pred = if me == "0" {
                format!("-gid {} -inum {ino}", t.g)
            } else {
                format!("-inum {ino}")
            };
            assert_eq!(
                finds,
                vec![
                    "find -P . -mindepth 1 -delete".to_string(),
                    format!("find -P . -maxdepth 1 -mindepth 1 -name {} -type d -user {me} {pred} -empty -delete", t.t),
                ],
                "{sh}: contents, then the one entry by name, owner, G and inode"
            );
        }
    }
}

#[test]
fn make_refuses_a_root_it_cannot_prove() {
    // Others can write and no sticky bit.
    for me in ["0", "501"] {
        let f = Fx::new(0o777);
        let (o, _) = f.make_in(me, &f.root());
        rejected(&o, "writable root");
        assert!(f.entries(&f.root()).is_empty(), "nothing made");
        // Group-writable.
        f.chmod(&f.root(), 0o775);
        rejected(&f.make_in(me, &f.root()).0, "group-writable root");
    }
    // Sticky and world-writable: accepted (another account cannot rename our entries).
    let f = Fx::new(0o1777);
    assert_eq!(f.make_in("501", &f.root()).0.code, 0);
    // Owned by another account.
    let f = Fx::new(PRIVATE);
    f.set_owner(&f.root(), 1002);
    rejected(&f.make_in("501", &f.root()).0, "foreign owner");
    // setgid: G could not identify the tree.
    let f = Fx::new(0o2755);
    f.set_mode(&f.root(), 0o2755);
    rejected(&f.make_in("0", &f.root()).0, "setgid root");
    assert!(f.entries(&f.root()).is_empty());
    // Root without setpriv.
    let f = Fx::with(PRIVATE, "/bin/sh", true);
    assert!(f.no_setpriv);
    let o = f.make_in("0", &f.root()).0;
    rejected(&o, "no setpriv");
    assert!(o.stderr.contains("setpriv"));
    // Identity mismatch, missing identity, relative path, symlinked root, bad counts.
    let f = Fx::new(PRIVATE);
    let r = f.root();
    let rs = r.to_str().unwrap();
    rejected(
        &f.run("0", &s(&["make", rs, "1:2"]), b"", &[]),
        "other device:inode",
    );
    rejected(&f.run("0", &s(&["make", rs, "-"]), b"", &[]), "no identity");
    rejected(&f.run("0", &s(&["make", "r", "1:2"]), b"", &[]), "relative");
    let link = f.path("link");
    symlink(&r, &link).unwrap();
    rejected(
        &f.run(
            "0",
            &s(&["make", link.to_str().unwrap(), &Fx::devino(&r)]),
            b"",
            &[],
        ),
        "symlinked root",
    );
    rejected(&f.run("0", &s(&["make", rs]), b"", &[]), "argument count");
    rejected(
        &f.run("0", &s(&["make", rs, "1:2", "x"]), b"", &[]),
        "argument count",
    );
    rejected(
        &f.run("0", &s(&["publish", rs]), b"", &[]),
        "unknown operation",
    );
    rejected(&f.run("0", &s(&[]), b"", &[]), "no operation");
    assert!(f.entries(&r).is_empty(), "no refusal made anything");
}

#[test]
fn values_with_shell_syntax_stay_data() {
    // The §20 list as the root directory's name: the script makes the tree inside it and runs
    // nothing the name spells.
    for name in [
        "with space",
        "single'quote",
        "double\"quote",
        "new\nline",
        "$(touch PWNED)",
        "semi;colon",
        "-leading-hyphen",
        "unicode-\u{65e5}\u{672c}",
    ] {
        let f = Fx::new(PRIVATE);
        let root = f.path(name);
        std::fs::create_dir(&root).unwrap();
        f.chmod(&root, PRIVATE);
        let (o, t) = f.make_in("0", &root);
        assert_eq!(o.code, 0, "{name:?}: {:?}", o.stderr);
        let t = t.unwrap();
        let p = f.put("0", &t, "x.conf", "644", b"$(touch PWNED2); `id`\n");
        assert_eq!(p.code, 0, "{name:?}: {:?}", p.stderr);
        assert_eq!(
            std::fs::read(t.path().join("x.conf")).unwrap(),
            b"$(touch PWNED2); `id`\n"
        );
        let d = f.discard("0", &t, &[]);
        assert_eq!(d.stdout, "CLEANUP:clean\n", "{name:?}: {:?}", d.stderr);
        assert!(!Path::new("/PWNED").exists() && !f.path("PWNED").exists());
        assert!(!f.path("PWNED2").exists() && !root.join("PWNED2").exists());
    }
}

#[test]
fn put_refuses_paths_outside_the_component_rules() {
    let f = Fx::new(PRIVATE);
    let t = f.make("0");
    for rel in [
        "",
        "/abs",
        "../escape",
        "a/../../escape",
        "a/./b",
        "a//b",
        "a/",
        ".",
        "..",
        "a/b/c/d/e",
        "-x",
        "a/-x",
        "sp ace",
        "semi;colon",
        "$(x)",
        "new\nline",
        "quote'",
        "uni\u{e9}",
        "star*",
    ] {
        let o = f.put("0", &t, rel, "644", b"x");
        rejected(&o, &format!("relpath {rel:?}"));
    }
    for mode in ["0644", "4755", "888", "64", "", "u+x", "-1"] {
        rejected(&f.put("0", &t, "x", mode, b"x"), &format!("mode {mode:?}"));
    }
    assert!(f.entries(&t.path()).is_empty(), "no refusal wrote anything");
    assert!(!f.path("escape").exists());
}

#[test]
fn put_refuses_an_existing_name_and_never_follows_a_symlink() {
    let f = Fx::new(PRIVATE);
    let t = f.make("0");
    assert_eq!(f.put("0", &t, "a.conf", "644", b"one").code, 0);
    rejected(&f.put("0", &t, "a.conf", "644", b"two"), "existing file");
    assert_eq!(std::fs::read(t.path().join("a.conf")).unwrap(), b"one");
    // A directory where a file would go, and a file where a directory would go.
    assert_eq!(f.put("0", &t, "d/x", "644", b"x").code, 0);
    rejected(&f.put("0", &t, "d", "644", b"x"), "existing directory");
    rejected(
        &f.put("0", &t, "a.conf/x", "644", b"x"),
        "file as a directory",
    );
    // A symlink planted in the tree (it would take root to do it; the script refuses anyway).
    let outside = f.path("outside");
    std::fs::create_dir(&outside).unwrap();
    symlink(&outside, t.path().join("conf.d")).unwrap();
    rejected(
        &f.put("0", &t, "conf.d/x.conf", "644", b"x"),
        "symlinked directory",
    );
    symlink(outside.join("leaf"), t.path().join("leaf")).unwrap();
    rejected(
        &f.put("0", &t, "leaf", "644", b"x"),
        "symlinked leaf (dangling)",
    );
    assert!(
        f.entries(&outside).is_empty(),
        "nothing written through a symlink"
    );
    // A directory in the tree owned by someone else.
    std::fs::create_dir(t.path().join("theirs")).unwrap();
    f.set_owner(&t.path().join("theirs"), 1002);
    rejected(
        &f.put("0", &t, "theirs/x", "644", b"x"),
        "foreign directory",
    );
}

#[test]
fn put_and_discard_prove_the_tree_identity() {
    let f = Fx::new(PRIVATE);
    let t = f.make("0");
    let mut wrong = t.clone();
    wrong.tid = "1:1".into();
    rejected(&f.put("0", &wrong, "x", "644", b"x"), "tree inode");
    rejected(&f.discard("0", &wrong, &[]), "tree inode");
    let mut wrong = t.clone();
    wrong.g = "3000000001".into();
    rejected(&f.put("0", &wrong, "x", "644", b"x"), "group G");
    let mut wrong = t.clone();
    wrong.root_id = "1:1".into();
    rejected(&f.put("0", &wrong, "x", "644", b"x"), "root identity");
    for bad in [
        ".sinter-stage.AbCd1234",
        ".sinter-vtree.",
        ".sinter-vtree.a/b",
        "x",
    ] {
        let mut wrong = t.clone();
        wrong.t = bad.into();
        rejected(&f.put("0", &wrong, "x", "644", b"x"), bad);
    }
    // The tree replaced by another directory of the same name: refused, both kept.
    std::fs::rename(t.path(), f.path("moved")).unwrap();
    std::fs::create_dir(t.path()).unwrap();
    f.chmod(&t.path(), 0o700);
    rejected(&f.put("0", &t, "x", "644", b"x"), "replaced tree");
    rejected(&f.discard("0", &t, &[]), "replaced tree");
    assert!(t.path().exists() && f.path("moved").exists());
    // A tree name that is a symlink to the real tree.
    std::fs::remove_dir(t.path()).unwrap();
    symlink(f.path("moved"), t.path()).unwrap();
    rejected(&f.put("0", &t, "x", "644", b"x"), "symlinked tree name");
    assert!(f.entries(&f.path("moved")).is_empty());
    // A tree that is no longer private.
    let f = Fx::new(PRIVATE);
    let t = f.make("0");
    f.chmod(&t.path(), 0o755);
    rejected(&f.put("0", &t, "x", "644", b"x"), "not private");
}

#[test]
fn discard_reports_what_it_could_not_remove() {
    // The contents cannot be removed: the tree is left and reported by the path fd 5 reaches.
    let f = Fx::new(PRIVATE);
    let t = f.make("0");
    assert_eq!(f.put("0", &t, "x", "644", b"x").code, 0);
    let d = f.discard("0", &t, &[("STUB_FIND_CONTENT_FAIL", "1")]);
    assert_eq!(d.code, 0, "{:?}", d.stderr);
    assert_eq!(
        parse_cleanup(&out_of(&d)),
        Cleanup::Left(t.path().to_str().unwrap().to_string())
    );
    assert_eq!(
        d.stdout
            .lines()
            .filter(|l| l.starts_with("CLEANUP:"))
            .count(),
        1
    );
    assert!(t.path().exists());
    // The link count cannot be read: unknown, exit 5.
    let f = Fx::new(PRIVATE);
    let t = f.make("0");
    let d = f.discard("0", &t, &[("STUB_NLINK_FAIL", "1")]);
    assert_eq!((d.code, d.stdout.as_str()), (5, "CLEANUP:unknown\n"));
    // The root became writable by others after make: discard refuses (the tree is left for a
    // person; a later apply on this root is refused while it is there).
    let f = Fx::new(PRIVATE);
    let t = f.make("0");
    f.chmod(&f.root(), 0o777);
    rejected(&f.discard("0", &t, &[]), "root no longer trusted");
    assert!(t.path().exists());
}
