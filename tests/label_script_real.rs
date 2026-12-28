//! The label functions of the fixed scripts (`src/fslabel.sh`), run for real
//! on a Linux host with stand-ins for `matchpathcon`, `chcon` and `findmnt`
//! that write down how they were called. What the policy and the kernel do is
//! measured on Rocky Linux with SELinux enforcing, not here.
#![cfg(target_os = "linux")]

use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MATCH: &str = r#"for a; do case $a in */none*) echo '<<none>>';; */bad*) exit 1;; /*) echo "system_u:object_r:$(echo "${a##*/}" | tr -c 'A-Za-z0-9\n' _)_t:s0";; esac; done"#;

struct Host {
    _t: tempfile::TempDir,
    bin: PathBuf,
    d: PathBuf,
    log: PathBuf,
}

impl Host {
    /// A host with labels where these programs answer like this.
    fn new(matchpathcon: &str, chcon: &str, options: &str) -> Self {
        let t = tempfile::tempdir().unwrap();
        let top = t.path().canonicalize().unwrap();
        let (bin, d, log) = (top.join("bin"), top.join("d"), top.join("log"));
        for p in [&bin, &d] {
            fs::create_dir(p).unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::write(top.join("enforce"), "1").unwrap();
        fs::write(&log, "").unwrap();
        let tool = |name: &str, body: &str| {
            let p = bin.join(name);
            let l = log.display();
            fs::write(
                &p,
                format!("#!/bin/sh\necho \"{name} $*\" >> '{l}'\n{body}\n"),
            )
            .unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        };
        if !matchpathcon.is_empty() {
            tool("matchpathcon", matchpathcon);
        }
        tool("chcon", chcon);
        tool("findmnt", &format!("echo {options}"));
        tool("sync", "exec /usr/bin/sync \"$@\"");
        Host { _t: t, bin, d, log }
    }

    fn run(&self, script: &str, args: &[&str], stdin: &[u8]) -> (i32, String, String) {
        assert!(script.contains("/sys/fs/selinux/enforce"));
        let enforce = self.bin.with_file_name("enforce");
        // Only the stand-ins may answer: a real matchpathcon is not found.
        let tools = self.bin.with_file_name("tools");
        if !tools.exists() {
            fs::create_dir(&tools).unwrap();
            for dir in ["/usr/bin", "/usr/sbin"] {
                for e in fs::read_dir(dir).unwrap().flatten() {
                    let n = e.file_name();
                    if n != "matchpathcon" {
                        let _ = std::os::unix::fs::symlink(e.path(), tools.join(&n));
                    }
                }
            }
        }
        let script = script
            .replace("/sys/fs/selinux/enforce", enforce.to_str().unwrap())
            .replace(
                "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                &format!("PATH={}:{}", self.bin.display(), tools.display()),
            );
        let sh = std::env::var("SINTER_TEST_SH").unwrap_or_else(|_| "sh".to_string());
        let mut c = Command::new(sh)
            .args(["-c", &script, "sh"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(stdin).unwrap();
        let o = c.wait_with_output().unwrap();
        (
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    }

    fn stage(&self, label: &str) -> String {
        let me = fs::metadata(&self.d).unwrap();
        let (uid, gid) = (me.uid().to_string(), me.gid().to_string());
        let d = self.d.to_str().unwrap();
        let (rc, out, err) = self.run(
            sinter::fsstage::SCRIPT,
            &["stage", d, "-", "0640", &uid, &gid, label],
            b"new\n",
        );
        assert_eq!(rc, 0, "{out}{err}");
        out.trim_end().rsplit(' ').next().unwrap().to_string()
    }

    fn log(&self) -> String {
        fs::read_to_string(&self.log).unwrap()
    }
}

#[test]
fn a_new_file_gets_the_type_of_its_final_path_and_its_data_is_on_the_disk_first() {
    let h = Host::new(MATCH, "", "rw,seclabel");
    assert_eq!(h.stage("new:a b"), "set");
    let d = h.d.display();
    assert_eq!(
        h.log(),
        format!(
            "sync -d -- payload\nmatchpathcon -n -m file -- {d}/a b\nchcon -h -t a_b_t -- payload\n"
        )
    );
}

#[test]
fn nothing_is_asked_for_an_existing_file_or_on_a_host_without_labels() {
    let h = Host::new(MATCH, "", "rw,seclabel");
    assert_eq!(h.stage("-"), "-");
    fs::remove_file(h.bin.with_file_name("enforce")).unwrap();
    assert_eq!(h.stage("new:x"), "-");
    assert_eq!(h.log(), "sync -d -- payload\nsync -d -- payload\n");
}

#[test]
fn what_is_not_known_or_refused_is_said_and_never_guessed() {
    for (tool, chcon, options, name, want) in [
        ("", "", "seclabel", "x", "?tool"),
        (MATCH, "", "seclabel", "bad", "?unknown"),
        ("echo what", "", "seclabel", "x", "?unknown"),
        (MATCH, "", "seclabel", "none", "none"),
        (MATCH, "exit 1", "rw,seclabel", "x", "?refused"),
        (MATCH, "exit 1", "rw,context=x", "x", "-"),
    ] {
        let h = Host::new(tool, chcon, options);
        assert_eq!(h.stage(&format!("new:{name}")), want, "{name} {chcon}");
        let set = h.log().contains("chcon");
        assert_eq!(set, name == "x" && tool == MATCH, "{}", h.log());
    }
}

#[test]
fn a_label_argument_that_leads_elsewhere_is_refused() {
    let h = Host::new(MATCH, "", "seclabel");
    let d = h.d.to_str().unwrap();
    for bad in ["", "new:", "new:a/b", "keep:..", "old:x", "x"] {
        let (rc, out, _) = h.run(
            sinter::fsstage::SCRIPT,
            &["stage", d, "-", "0640", "0", "0", bad],
            b"",
        );
        assert_eq!((rc, out.as_str()), (3, ""), "{bad:?}");
    }
    assert_eq!(fs::read_dir(&h.d).unwrap().count(), 0);
}

#[test]
fn a_file_whose_data_cannot_be_written_to_the_disk_is_not_staged() {
    let h = Host::new(MATCH, "", "seclabel");
    fs::write(h.bin.join("sync"), "#!/bin/sh\nexit 1\n").unwrap();
    let me = fs::metadata(&h.d).unwrap();
    let (uid, gid) = (me.uid().to_string(), me.gid().to_string());
    let d = h.d.to_str().unwrap();
    let (rc, out, _) = h.run(
        sinter::fsstage::SCRIPT,
        &["stage", d, "-", "0640", &uid, &gid, "-"],
        b"x",
    );
    assert_ne!(rc, 0);
    assert_eq!(out, "CLEANUP:clean\n");
    assert_eq!(fs::read_dir(&h.d).unwrap().count(), 0);
}

#[test]
fn a_staged_file_another_program_wrote_to_is_labelled_and_synced_again() {
    let h = Host::new(MATCH, "", "seclabel");
    let me = fs::metadata(&h.d).unwrap();
    let (uid, gid) = (me.uid().to_string(), me.gid().to_string());
    let d = h.d.to_str().unwrap();
    let args = ["stage", d, "-", "0600", &uid, &gid, "-"];
    let (rc, out, err) = h.run(sinter::fsstage::SCRIPT, &args, b"");
    assert_eq!(rc, 0, "{err}");
    let f: Vec<&str> = out.trim_end().split(' ').collect();
    fs::write(h.d.join(f[0]).join("payload"), "restored\n").unwrap();
    let before = h.log().len();
    let settle = |id: &str| {
        let args = ["settle", d, "-", f[0], f[1], f[2], id, "new:f"];
        h.run(sinter::fsstage::SCRIPT, &args, b"")
    };
    assert_eq!(settle(f[2]).0, 3, "not the staged file");
    let (rc, out, err) = settle(f[3]);
    assert_eq!((rc, out.as_str()), (0, "LABEL:set\n"), "{err}");
    assert_eq!(
        h.log()[before..],
        format!(
            "matchpathcon -n -m file -- {d}/f\nchcon -h -t f_t -- payload\nsync -d -- payload\n"
        )
    );
}

#[test]
fn every_part_of_an_unpacked_tree_is_asked_for_under_its_final_path() {
    let h = Host::new(MATCH, "", "seclabel");
    let src = h.d.join("src");
    fs::create_dir_all(src.join("50% a:.")).unwrap();
    fs::write(src.join("50% a:.").join("b c"), "x").unwrap();
    fs::write(src.join("none"), "x").unwrap();
    std::os::unix::fs::symlink("none", src.join("l")).unwrap();
    let tar = h.d.join("a.tar");
    let st = Command::new("tar")
        .args([
            "-C",
            src.to_str().unwrap(),
            "-cf",
            tar.to_str().unwrap(),
            ".",
        ])
        .status()
        .unwrap();
    assert!(st.success());
    let sha = sha(&tar);
    let me = fs::metadata(&h.d).unwrap();
    let (uid, gid) = (me.uid().to_string(), me.gid().to_string());
    let (d, tar) = (h.d.to_str().unwrap(), tar.to_str().unwrap());
    let (rc, out, err) = h.run(
        sinter::unpack::SCRIPT,
        &[
            "unpack", d, "-", "app", tar, &sha, "tar", "0", "100000", "100", "60", "0755", &uid,
            &gid,
        ],
        b"",
    );
    assert_eq!((rc, out.as_str()), (0, "UNPACK:done\n"), "{err}");
    let log = h.log();
    for want in [
        format!("matchpathcon -n -m dir -- {d}/app/ {d}/app/50% a:."),
        "chcon -h -t 50__a___t -- ./50% a:.".to_string(),
        "chcon -h -t b_c_t -- ./50% a:./b c".to_string(),
        "chcon -h -t l_t -- ./l".to_string(),
        format!("matchpathcon -n -m lnk_file -- {d}/app/l"),
    ] {
        assert!(log.contains(&want), "{want}\n{log}");
    }
    assert!(!log.contains("-- ./none"), "{log}");
}

fn sha(p: &Path) -> String {
    let o = Command::new("sha256sum").arg(p).output().unwrap();
    String::from_utf8(o.stdout).unwrap()[..64].to_string()
}
