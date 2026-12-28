//! `src/ondisk.sh` run by real shells with programs of the test in the place of
//! `gnusync` and `sync`: which program is asked, for what, and that a failure
//! is told and never covered by another call (docs/design/v1.25.0/r2-sync.md).
//! What the real programs do on a failing disk is checked in a virtual machine.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

const GNU: &str = "sync (GNU coreutils) 9.7";
const UUTILS: &str = "sync (uutils coreutils) 0.10.0";

struct Host {
    _dir: tempfile::TempDir,
    at: PathBuf,
}

impl Host {
    /// `programs`: name, what `--version` says, and shell text that runs for any
    /// other call, where `$*` are the arguments.
    fn new(programs: &[(&str, &str, &str)]) -> Host {
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().canonicalize().unwrap();
        for d in ["bin", "work/d/sub"] {
            std::fs::create_dir_all(at.join(d)).unwrap();
        }
        for f in ["work/f", "work/d/a", "work/d/sub/b"] {
            std::fs::write(at.join(f), "x").unwrap();
        }
        // The test decides which programs there are: none of the machine is seen.
        for p in ["grep", "find", "cat"] {
            let real = ["/usr/bin", "/bin"]
                .iter()
                .map(|d| PathBuf::from(d).join(p))
                .find(|x| x.exists())
                .unwrap();
            if p != "find" || cfg!(target_os = "linux") {
                std::os::unix::fs::symlink(real, at.join("bin").join(p)).unwrap();
            }
        }
        if !cfg!(target_os = "linux") {
            // BSD find has no -readable; every file of the test can be read.
            Self::program(
                &at,
                "find",
                "#!/bin/sh\nd=$1; while [ \"$1\" != -exec ]; do shift; done\nexec /usr/bin/find \"$d\" -type f \"$@\"\n",
            );
        }
        for (name, version, rest) in programs {
            Self::program(
                &at,
                name,
                &format!(
                    "#!/bin/sh\n[ \"$1\" = --version ] && {{ echo '{version}'; exit 0; }}\n\
                     echo \"{name} $*\" >> '{}/log'\n{rest}\n",
                    at.display()
                ),
            );
        }
        Host { _dir: dir, at }
    }

    fn program(at: &std::path::Path, name: &str, text: &str) {
        let p = at.join("bin").join(name);
        std::fs::write(&p, text).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Whether `call` succeeded, and the calls it made. The same in every shell,
    /// with `set -e` and without.
    fn run(&self, call: &str) -> (bool, Vec<String>) {
        let mut seen = None;
        for shell in ["/bin/sh", "/bin/dash", "/bin/bash"] {
            if !std::path::Path::new(shell).exists() {
                continue;
            }
            for flags in ["set -u", "set -eu"] {
                let log = self.at.join("log");
                let _ = std::fs::remove_file(&log);
                let o = Command::new(shell)
                    .arg("-c")
                    .arg(format!(
                        "{}\n{flags}\n{call} || {{ echo FAILED; exit 0; }}\necho DONE\n",
                        sinter::ondisk::FUNCTIONS
                    ))
                    .current_dir(self.at.join("work"))
                    .env_clear()
                    .env("PATH", self.at.join("bin"))
                    .output()
                    .unwrap();
                assert_eq!(String::from_utf8_lossy(&o.stderr), "", "{shell} {flags}");
                let done = match String::from_utf8_lossy(&o.stdout).trim() {
                    "DONE" => true,
                    "FAILED" => false,
                    other => panic!("{shell} {flags}: {other:?} {o:?}"),
                };
                let calls: Vec<String> = std::fs::read_to_string(&log)
                    .unwrap_or_default()
                    .lines()
                    .map(str::to_string)
                    .collect();
                // Without an operand it would hide a failure.
                assert!(calls.iter().all(|c| c.contains(" -- ")), "{calls:?}");
                let now = (done, calls);
                assert_eq!(seen.get_or_insert_with(|| now.clone()), &now, "{shell}");
            }
        }
        seen.unwrap()
    }
}

fn s(calls: &[&str]) -> Vec<String> {
    calls.iter().map(|c| c.to_string()).collect()
}

#[test]
fn gnu_sync_gets_the_very_file_and_directory() {
    let h = Host::new(&[("sync", GNU, "exit 0")]);
    assert_eq!(h.run("to_disk f"), (true, s(&["sync -- f"])));
    assert_eq!(h.run("to_disk f d"), (true, s(&["sync -- f d"])));
}

#[test]
fn ubuntu_26_04_uses_the_gnu_program_it_brings() {
    // uutils says yes to everything: it must not be asked.
    let h = Host::new(&[("gnusync", GNU, "exit 0"), ("sync", UUTILS, "exit 0")]);
    assert_eq!(h.run("to_disk f ."), (true, s(&["gnusync -- f ."])));
    let h = Host::new(&[
        (
            "gnusync",
            GNU,
            "echo \"sync: error syncing 'f': Input/output error\" >&2; exit 1",
        ),
        ("sync", UUTILS, "exit 0"),
    ]);
    assert_eq!(h.run("to_disk f"), (false, s(&["gnusync -- f"])));
    let (ok, calls) = h.run("tree_to_disk d");
    assert_eq!((ok, calls), (false, s(&["gnusync -- d"])));
}

#[test]
fn a_program_that_is_only_called_gnusync_is_not_believed() {
    let h = Host::new(&[("gnusync", UUTILS, "exit 0"), ("sync", UUTILS, "exit 0")]);
    assert_eq!(h.run("to_disk f"), (true, s(&["sync -d -- f"])));
}

#[test]
fn another_sync_gets_only_calls_that_report_a_failed_write() {
    let h = Host::new(&[("sync", UUTILS, "exit 0")]);
    assert_eq!(
        h.run("to_disk f d"),
        (true, s(&["sync -d -- f", "sync -f -- d", "sync -d -- d"]))
    );
    // As uutils does it: only -d and -f tell of the failure.
    let h = Host::new(&[("sync", UUTILS, "case $1 in -d|-f) exit 1;; esac; exit 0")]);
    assert_eq!(h.run("to_disk f"), (false, s(&["sync -d -- f"])));
    assert_eq!(h.run("to_disk d"), (false, s(&["sync -f -- d"])));
    assert_eq!(h.run("to_disk d f"), (false, s(&["sync -f -- d"])));
}

#[test]
fn only_a_file_system_that_cannot_do_it_for_a_directory_gets_the_whole_one() {
    let cannot = "[ \"$1\" = -f ] && exit 0\n\
                  echo \"sync: error syncing 'd': Invalid argument\" >&2; exit 1";
    let h = Host::new(&[("sync", GNU, cannot)]);
    assert_eq!(
        h.run("to_disk d"),
        (
            true,
            s(&["sync -- d", "sync -- d", "sync -f -- d", "sync -- d"])
        )
    );
    assert_eq!(
        h.run("to_disk d ."),
        (
            true,
            s(&[
                "sync -- d .",
                "sync -- d .",
                "sync -f -- d .",
                "sync -- d ."
            ])
        )
    );
    // With a file among them the other call might not tell of its data.
    assert_eq!(h.run("to_disk d f"), (false, s(&["sync -- d f"])));
    // One failed write among them, and a name that looks like the words.
    for said in [
        "sync: error syncing 'd': Invalid argument\nsync: error syncing 'f': Input/output error",
        "sync: error syncing 'x: Invalid argument': Input/output error",
        "",
    ] {
        let h = Host::new(&[(
            "sync",
            GNU,
            &format!("[ \"$1\" = -f ] && exit 0\necho \"{said}\" >&2; exit 1"),
        )]);
        assert_eq!(h.run("to_disk d"), (false, s(&["sync -- d"])), "{said}");
    }
}

#[test]
fn a_tree_is_the_file_system_once_and_then_every_file() {
    for (gnu, name) in [(true, "gnusync"), (false, "sync")] {
        let mut programs = vec![("sync", UUTILS, "exit 0")];
        if gnu {
            programs.push(("gnusync", GNU, "exit 0"));
        }
        let (ok, calls) = Host::new(&programs).run("tree_to_disk d");
        assert!(ok);
        let (each, first) = calls.split_last().unwrap();
        let want: &[&str] = if gnu {
            &["gnusync -- d", "gnusync -f -- d", "gnusync -- d"]
        } else {
            &["sync -f -- d", "sync -d -- d"]
        };
        assert_eq!(first, want);
        assert!(each.starts_with(&format!("{name} -d -- ")), "{each}");
        let mut files: Vec<_> = each.split(' ').skip(3).collect();
        files.sort();
        assert_eq!(files, ["d/a", "d/sub/b"]);
    }
    // Linux before 5.8: the file system says yes, one file says no.
    let h = Host::new(&[("sync", GNU, "[ \"$1\" = -d ] && exit 1; exit 0")]);
    let (ok, calls) = h.run("tree_to_disk d");
    assert_eq!((ok, calls.len()), (false, 4));
}

/// Linux says yes for the file system although its journal has just failed; the
/// question for the directory itself tells.
#[test]
fn a_file_system_that_says_yes_is_asked_for_the_directory_too() {
    let no = |word: &str| {
        format!("[ \"$1\" = -f ] && exit 0\necho \"sync: error syncing 'd': {word}\" >&2; exit 1")
    };
    for (version, told, calls) in [
        // GNU sync first: Linux 5.14 no longer tells it afterwards.
        (
            GNU,
            s(&["sync -- d"]),
            s(&["sync -- d", "sync -f -- d", "sync -- d"]),
        ),
        (
            UUTILS,
            s(&["sync -f -- d", "sync -d -- d"]),
            s(&["sync -f -- d", "sync -d -- d"]),
        ),
    ] {
        let h = Host::new(&[("sync", version, &no("Input/output error"))]);
        assert_eq!(h.run("system_to_disk d"), (false, told.clone()));
        assert_eq!(h.run("tree_to_disk d"), (false, told));
        for word in ["Invalid argument", "Invalid input"] {
            let h = Host::new(&[("sync", version, &no(word))]);
            assert_eq!(h.run("system_to_disk d"), (true, calls.clone()), "{word}");
        }
    }
    let h = Host::new(&[("sync", UUTILS, &no("Input/output error"))]);
    assert_eq!(
        h.run("to_disk d"),
        (false, s(&["sync -f -- d", "sync -d -- d"]))
    );
}

#[test]
fn without_any_program_nothing_is_taken_for_written() {
    let h = Host::new(&[]);
    assert_eq!(h.run("to_disk f"), (false, vec![]));
    assert_eq!(h.run("tree_to_disk d"), (false, vec![]));
}
