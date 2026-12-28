//! `src/owed.sh` itself, run by real shells on a real file system
//! (docs/design/v1.24.0/handler-reconvergence.md). `/proc` and the
//! directories are those of the test; on macOS a small program of the test
//! stands in for GNU `stat`. Root is played by an `id` and a `stat` that answer
//! 0 for the user of the test.
#![cfg(unix)]

use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

const PERL_STAT: &str = include_str!("fixtures/applylock/stat.pl");
const DEF: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const INV: &str = "22222222222222222222222222222222";

fn program(at: &Path, text: &str) {
    std::fs::write(at, text).unwrap();
    std::fs::set_permissions(at, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn mode(at: &Path, m: u32) {
    std::fs::set_permissions(at, std::fs::Permissions::from_mode(m)).unwrap();
}

fn key(n: u8) -> String {
    format!("{}-{}", format!("{n:02x}").repeat(16), "0".repeat(32))
}

struct Host {
    _dir: tempfile::TempDir,
    at: PathBuf,
    shell: &'static str,
    root: bool,
}

impl Host {
    fn new(shell: &'static str, root: bool) -> Host {
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().canonicalize().unwrap();
        for d in [
            "bin",
            "rootbin",
            "var/lib",
            "home",
            "proc/sys/kernel/random",
        ] {
            std::fs::create_dir_all(at.join(d)).unwrap();
        }
        for d in ["var/lib", "home"] {
            mode(&at.join(d), 0o755);
        }
        std::fs::write(at.join("machine-id"), "0123456789abcdef\n").unwrap();
        let me = unsafe { libc::getuid() };
        let stat = if cfg!(target_os = "linux") {
            "/usr/bin/stat".to_string()
        } else {
            program(&at.join("bin/stat"), PERL_STAT);
            format!("'{}'", at.join("bin/stat").display())
        };
        program(&at.join("rootbin/id"), "#!/bin/sh\necho 0\n");
        program(
            &at.join("rootbin/stat"),
            &format!("#!/bin/sh\no=$({stat} \"$@\") || exit 1\nprintf '%s\\n' \"$o\" | sed 's/^{me}$/0/;s/^{me} /0 /'\n"),
        );
        let h = Host {
            _dir: dir,
            at,
            shell,
            root,
        };
        h.boot("boot-a");
        h
    }
    fn boot(&self, id: &str) {
        std::fs::write(
            self.at.join("proc/sys/kernel/random/boot_id"),
            format!("{id}\n"),
        )
        .unwrap();
    }
    /// The directory of the entries, once it is there.
    fn dir(&self) -> PathBuf {
        if self.root {
            return self.at.join("var/lib/sinter/owed");
        }
        let base = self.at.join("home/.sinter-owed");
        let mut v: Vec<_> = std::fs::read_dir(&base)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(v.len(), 1, "{v:?}");
        v.pop().unwrap()
    }
    fn run(&self, op: &[&str]) -> Result<String, String> {
        let s = |p: &str| self.at.join(p).to_str().unwrap().to_string();
        let bin = if self.root {
            format!("{}:{}", s("rootbin"), s("bin"))
        } else {
            s("bin")
        };
        let o = Command::new(self.shell)
            .args(["-c", sinter::owed::SCRIPT, "sh"])
            .arg(format!("{bin}:/usr/bin:/bin:/usr/sbin:/sbin"))
            .args([s("proc"), s("machine-id"), s("var/lib/sinter/owed")])
            .arg(s("home/.sinter-owed/host"))
            .args(op)
            .output()
            .unwrap();
        let err = String::from_utf8(o.stderr).unwrap();
        match o.status.code() {
            Some(0) => {
                assert_eq!(err, "");
                Ok(String::from_utf8(o.stdout).unwrap())
            }
            Some(3) => Err(err
                .trim_end()
                .strip_prefix("REJECT: ")
                .unwrap_or_else(|| panic!("{err}"))
                .to_string()),
            c => panic!("{c:?} {err}"),
        }
    }
    fn put(&self, n: u8, state: &str, inv: &str) -> Result<String, String> {
        self.run(&[
            "put",
            &key(n),
            "run-a",
            state,
            "service",
            "restart",
            DEF,
            inv,
        ])
    }
    fn list(
        &self,
    ) -> (
        String,
        std::collections::BTreeMap<String, sinter::owed::Entry>,
    ) {
        let text = self.run(&["list"]).unwrap();
        sinter::owed::parse_list(&text).unwrap_or_else(|| panic!("{text}"))
    }
}

fn everywhere(f: impl Fn(Host)) {
    for shell in ["/bin/sh", "/bin/dash", "/bin/bash"] {
        for root in [false, true] {
            if Path::new(shell).exists() {
                f(Host::new(shell, root));
            }
        }
    }
}

#[test]
fn an_entry_is_written_replaced_listed_and_removed() {
    everywhere(|h| {
        assert_eq!(h.list().1.len(), 0);
        assert!(
            !h.at.join("var/lib/sinter").exists(),
            "list creates nothing"
        );
        assert!(
            !h.at.join("home/.sinter-owed").exists(),
            "list creates nothing"
        );
        h.put(1, "intent", "-").unwrap();
        h.put(2, "intent", "-").unwrap();
        h.boot("boot-b");
        h.put(1, "owed", INV).unwrap();
        let (boot, all) = h.list();
        assert_eq!((boot.as_str(), all.len()), ("boot-b", 2));
        let e = &all[&key(1)];
        assert!(e.made);
        assert_eq!((e.run.as_str(), e.boot.as_str()), ("run-a", "boot-b"));
        assert_eq!(e.invocation.as_deref(), Some(INV));
        assert_eq!(e.definition, DEF);
        assert!(!all[&key(2)].made);
        assert_eq!(all[&key(2)].boot, "boot-a");
        let bits = |p: &Path| std::fs::metadata(p).unwrap().mode() & 0o777;
        assert_eq!(bits(&h.dir()), 0o700);
        assert_eq!(bits(&h.dir().join(key(1))), 0o600);
        h.run(&["drop", &key(1)]).unwrap();
        // What is not there is removed already.
        h.run(&["drop", &key(1)]).unwrap();
        assert_eq!(h.list().1.len(), 1);
    });
}

/// An entry for several resources names each of them, also when it is written
/// again; as many as Sinter puts into one entry fit.
#[test]
fn an_entry_names_the_resources_it_stands_for() {
    everywhere(|h| {
        let many: Vec<String> = (0..1000).map(|n| format!("{n:032x}")).collect();
        let k = key(1);
        for (state, covers) in [("intent", &many[..]), ("owed", &many[..2]), ("owed", &[])] {
            let mut op = vec!["put", &k, "run-a", state, "command", "run", DEF, "-"];
            op.extend(covers.iter().map(String::as_str));
            h.run(&op).unwrap();
            let e = &h.list().1[&k];
            assert_eq!(e.covers, covers);
            assert_eq!(e.made, state == "owed");
        }
        for bad in ["x", "../x", "a b", "", &"g".repeat(32), &"0".repeat(31)] {
            let op = [
                "put", &k, "run-a", "owed", "command", "run", DEF, "-", &many[0], bad,
            ];
            assert_eq!(h.run(&op).unwrap_err(), "arguments", "{bad:?}");
            assert_eq!(h.list().1[&k].covers.len(), 0, "the entry is as it was");
        }
        let file = h.dir().join(&k);
        let text = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, format!("{text}for x\n")).unwrap();
        assert_eq!(h.run(&["list"]).unwrap_err(), "unsafe-entry");
    });
}

/// A write that was cut off leaves the entry before it and is no entry itself.
#[test]
fn a_write_that_was_cut_off_loses_nothing() {
    everywhere(|h| {
        h.put(1, "owed", INV).unwrap();
        let new = h.dir().join(".new");
        std::fs::write(&new, "format 1\nrun r").unwrap();
        mode(&new, 0o600);
        assert_eq!(h.list().1.len(), 1);
        h.put(2, "intent", "-").unwrap();
        assert_eq!(h.list().1.len(), 2);
        assert!(!new.exists());
    });
}

#[test]
fn what_is_not_as_sinter_makes_it_is_refused_and_not_repaired() {
    everywhere(|h| {
        h.put(1, "owed", INV).unwrap();
        let dir = h.dir();
        let entry = dir.join(key(1));
        let text = std::fs::read_to_string(&entry).unwrap();
        let every = |want: &str| {
            assert_eq!(h.run(&["list"]).unwrap_err(), want);
            assert_eq!(h.run(&["list"]).unwrap_err(), want, "not repaired");
        };
        for bad in [
            text.replace("format 1", "format 2"),
            text.replace("state owed", "state done"),
            text.replace("kind service", "kind other"),
            text.replace(DEF, "x"),
            text.replace("run run-a", "run a b"),
            format!("{text}more x\n"),
            text.lines().take(4).map(|l| format!("{l}\n")).collect(),
            String::new(),
        ] {
            std::fs::write(&entry, &bad).unwrap();
            every("unsafe-entry");
        }
        std::fs::write(&entry, &text).unwrap();
        assert_eq!(h.list().1.len(), 1);
        mode(&entry, 0o666);
        every("unsafe-entry");
        assert_eq!(h.run(&["drop", &key(1)]).unwrap_err(), "unsafe-entry");
        mode(&entry, 0o600);
        std::fs::hard_link(&entry, h.at.join("other-name")).unwrap();
        every("unsafe-entry");
        assert_eq!(h.put(1, "owed", INV).unwrap_err(), "unsafe-entry");
        std::fs::remove_file(h.at.join("other-name")).unwrap();
        symlink(&entry, dir.join(key(3))).unwrap();
        every("unsafe-entry");
        std::fs::remove_file(dir.join(key(3))).unwrap();
        std::fs::write(dir.join("notes"), "").unwrap();
        every("unknown-file");
        std::fs::remove_file(dir.join("notes")).unwrap();
        mode(&dir, 0o770);
        every("unsafe-directory");
        assert_eq!(h.put(2, "intent", "-").unwrap_err(), "unsafe-directory");
        mode(&dir, 0o700);
        // The directory is a link to one that would do.
        let moved = h.at.join("elsewhere");
        std::fs::rename(&dir, &moved).unwrap();
        symlink(&moved, &dir).unwrap();
        every("unsafe-directory");
    });
}

#[test]
fn an_entry_that_cannot_be_written_is_an_error() {
    if unsafe { libc::getuid() } == 0 {
        return; // root writes everywhere
    }
    everywhere(|h| {
        h.put(1, "owed", INV).unwrap();
        mode(&h.dir(), 0o500);
        assert_eq!(h.put(2, "intent", "-").unwrap_err(), "cannot-write");
        assert_eq!(h.run(&["drop", &key(1)]).unwrap_err(), "cannot-remove");
        assert_eq!(h.list().1.len(), 1);
        mode(&h.dir(), 0o700);
    });
}

#[test]
fn only_the_known_arguments_are_taken() {
    everywhere(|h| {
        for bad in [
            &[
                "put", "../x", "run-a", "owed", "service", "restart", DEF, "-",
            ][..],
            &[
                "put",
                &key(1),
                "a b",
                "owed",
                "service",
                "restart",
                DEF,
                "-",
            ],
            &[
                "put",
                &key(1),
                "run-a",
                "done",
                "service",
                "restart",
                DEF,
                "-",
            ],
            &["put", &key(1), "run-a", "owed", "service", "stop", DEF, "-"],
            &["put", &key(1), "run-a", "owed", "plugin", "run", DEF, "-"],
            &[
                "put",
                &key(1),
                "run-a",
                "owed",
                "service",
                "restart",
                "x",
                "-",
            ],
            &[
                "put",
                &key(1),
                "run-a",
                "owed",
                "service",
                "restart",
                DEF,
                "x",
            ],
            &["put", &key(1)],
            &["drop", "x"],
            &["drop"],
            &["list", "x"],
            &["other"],
        ] {
            assert_eq!(h.run(bad).unwrap_err(), "arguments", "{bad:?}");
        }
    });
}

/// Entries of a home directory that several hosts share stay apart, and a
/// host that cannot say which boot this is gives no answer.
#[test]
fn hosts_are_told_apart_and_an_unknown_boot_is_refused() {
    let h = Host::new("/bin/sh", false);
    h.put(1, "owed", INV).unwrap();
    std::fs::write(h.at.join("machine-id"), "fedcba9876543210\n").unwrap();
    assert_eq!(h.list().1.len(), 0);
    std::fs::write(h.at.join("machine-id"), "").unwrap();
    assert_eq!(h.run(&["list"]).unwrap_err(), "no-machine-id");
    h.boot("");
    assert_eq!(h.run(&["list"]).unwrap_err(), "no-boot-id");
}

/// A disk that did not take the entry, its name or the removal: said, so that
/// apply changes nothing (docs/design/v1.25.0/r2-sync.md). The `sync` of uutils
/// (Ubuntu 26.04) says yes to a plain call all the same.
#[test]
fn a_failed_write_to_the_disk_is_never_taken_for_done() {
    everywhere(|h| {
        h.put(1, "owed", INV).unwrap();
        h.put(2, "owed", INV).unwrap();
        let fake = |name: &str, version: &str, fails: &str| {
            program(
                &h.at.join("bin").join(name),
                &format!("#!/bin/sh\n[ \"$1\" = --version ] && {{ echo 'sync ({version}) 1'; exit 0; }}\ncase \"$*\" in {fails}) echo 'sync: Input/output error' >&2; exit 1;; esac\nexit 0\n"),
            )
        };
        for (gnu, content, name) in [
            (true, "'-- .new'", "'-- .'"),
            (false, "'-d -- .new'", "'-f -- .'"),
        ] {
            let set = |fails: &str| {
                if gnu {
                    fake("gnusync", "GNU coreutils", fails);
                } else {
                    fake("gnusync", "uutils coreutils", "none");
                    fake("sync", "uutils coreutils", fails);
                }
            };
            set(content);
            assert_eq!(h.put(3, "intent", "-").unwrap_err(), "cannot-write");
            assert_eq!(h.list().1.len(), 2);
            set(name);
            assert_eq!(h.put(2, "owed", INV).unwrap_err(), "cannot-write");
            let gone = key(if gnu { 1 } else { 2 });
            assert_eq!(h.run(&["drop", &gone]).unwrap_err(), "cannot-remove");
            set("none");
            h.put(1, "owed", INV).unwrap();
            h.put(2, "owed", INV).unwrap();
        }
    });
}

/// The directory of the entries is new, and the disk did not take its name.
#[test]
fn a_directory_that_did_not_get_to_the_disk_holds_no_entry() {
    everywhere(|h| {
        program(
            &h.at.join("bin/gnusync"),
            "#!/bin/sh\n[ \"$1\" = --version ] && echo 'sync (GNU coreutils) 1' && exit 0\nexit 1\n",
        );
        assert_eq!(h.put(1, "intent", "-").unwrap_err(), "cannot-write");
        // It is not left for the next run to find and believe.
        assert_eq!(h.put(1, "intent", "-").unwrap_err(), "cannot-write");
        std::fs::remove_file(h.at.join("bin/gnusync")).unwrap();
        assert_eq!(h.list().1.len(), 0);
        assert!(!h.at.join("home/.sinter-owed").exists());
        assert!(!h.at.join("var/lib/sinter").exists());
        h.put(1, "intent", "-").unwrap();
        assert_eq!(h.list().1.len(), 1);
    });
}
