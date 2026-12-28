//! The operation `fetch` of the fixed staging script (v1.25.0), run for real on
//! a Linux host with a stand-in for `curl`: what the script does with the bytes
//! and the exit code it gets. Real `curl`, TLS and certificates are checked on
//! virtual machines (`docs/design/v1.25.0/r1-f.md`), not here.
#![cfg(target_os = "linux")]

use sinter::fsstage::SCRIPT;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// SHA-256 of `abc`.
const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

struct Work {
    _t: tempfile::TempDir,
    dir: PathBuf,
    curl: PathBuf,
}

/// A directory to stage in, and a `curl` that runs `body`.
fn work(body: &str) -> Work {
    let t = tempfile::tempdir().unwrap();
    let top = t.path().canonicalize().unwrap();
    // The stand-in runs under another uid when the test runs as root.
    fs::set_permissions(&top, fs::Permissions::from_mode(0o755)).unwrap();
    let dir = top.join("d");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let curl = top.join("curl");
    fs::write(&curl, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&curl, fs::Permissions::from_mode(0o755)).unwrap();
    Work { _t: t, dir, curl }
}

fn fetch(w: &Work, url: &str, sha: &str, max: &str, secs: &str) -> (i32, String) {
    assert_eq!(SCRIPT.matches("/usr/bin/curl").count(), 2);
    let script = SCRIPT.replace("/usr/bin/curl", w.curl.to_str().unwrap());
    let me = fs::metadata(&w.dir).unwrap();
    let (uid, gid) = (me.uid().to_string(), me.gid().to_string());
    let sh = std::env::var("SINTER_TEST_SH").unwrap_or_else(|_| "sh".to_string());
    let o = Command::new(sh)
        .args(["-c", &script, "sh", "fetch", w.dir.to_str().unwrap(), "-"])
        .args(["0640", &uid, &gid, "-", url, sha, max, secs])
        .env("https_proxy", "http://CANARY")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(!String::from_utf8_lossy(&o.stderr).contains("CANARY"));
    (o.status.code().unwrap_or(-1), out)
}

const URL: &str = "https://h.example/x";

#[test]
fn the_checked_content_is_staged_with_its_mode() {
    let w = work("printf abc");
    let (rc, out) = fetch(&w, URL, ABC, "3", "5");
    assert_eq!(rc, 0, "{out}");
    let payload = w.dir.join(out.split(' ').next().unwrap()).join("payload");
    assert_eq!(fs::read(&payload).unwrap(), b"abc");
    assert_eq!(fs::metadata(&payload).unwrap().mode() & 0o7777, 0o640);
}

#[test]
fn curl_gets_fixed_options_an_empty_environment_and_no_file() {
    // The stand-in writes what it was given; the digest cannot match, and the
    // size says that something came.
    let seen = tempfile::tempdir().unwrap();
    let log = seen.path().join("log");
    fs::set_permissions(seen.path(), fs::Permissions::from_mode(0o777)).unwrap();
    let w = work(&format!(
        "{{ printf '%s\\n' \"$@\"; env; id -u; id -G; ls -l /proc/self/fd | sed 's/.* -> /fd:/'; }} > {}; printf abc",
        log.display()
    ));
    let (rc, out) = fetch(&w, URL, ABC, "3", "5");
    assert_eq!(rc, 0, "{out}");
    let log = fs::read_to_string(log).unwrap();
    assert!(log.starts_with("-q\n"), "{log}");
    for opt in [
        "--proto\n=https",
        "--proto-redir\n=https",
        "--noproxy\n*",
        "--max-redirs\n5",
        "--tlsv1.2",
        "--fail",
    ] {
        assert!(log.contains(opt), "{opt}: {log}");
    }
    assert!(
        !log.contains("CANARY") && !log.contains("--insecure"),
        "{log}"
    );
    assert!(!log.contains("fd:") || !log.contains("payload"), "{log}");
    if unsafe { libc::geteuid() } == 0 {
        assert!(!log.lines().any(|l| l == "0"), "runs as root: {log}");
    }
}

#[test]
fn what_was_not_asked_for_is_not_staged_and_nothing_is_left() {
    for (body, max, secs, want) in [
        ("printf abd", "9", "5", "FETCH:digest:"),
        ("printf ''", "9", "5", "FETCH:digest:"),
        ("printf abcd", "3", "5", "FETCH:size"),
        ("exec cat /dev/zero", "100000", "60", "FETCH:size"),
        ("exit 63", "3", "5", "FETCH:size"),
        ("printf abc; exit 18", "3", "5", "FETCH:curl:18:0"),
        (
            "echo 'curl: (22) The requested URL returned error: 404 Not Found' >&2; exit 22",
            "3",
            "5",
            "FETCH:curl:22:404",
        ),
        (
            "echo 'curl: (22) The requested URL returned error: 503' >&2; exit 22",
            "3",
            "5",
            "FETCH:curl:22:503",
        ),
        (
            "echo 'CANARY returned error: CANARY' >&2; exit 22",
            "3",
            "5",
            "FETCH:curl:22:0",
        ),
        ("exit 60", "3", "5", "FETCH:curl:60:0"),
    ] {
        let w = work(body);
        let (rc, out) = fetch(&w, URL, ABC, max, secs);
        assert_eq!(rc, 6, "{body}: {out}");
        assert!(out.contains(want), "{body}: {out}");
        assert!(out.ends_with("CLEANUP:clean\n"), "{body}: {out}");
        assert!(!out.contains("CANARY"), "{out}");
        assert_eq!(fs::read_dir(&w.dir).unwrap().count(), 0, "{body}");
    }
}

#[test]
fn a_missing_curl_and_bad_arguments() {
    let w = work("");
    fs::remove_file(&w.curl).unwrap();
    let (rc, out) = fetch(&w, URL, ABC, "3", "5");
    assert_eq!((rc, out.as_str()), (6, "FETCH:no-curl\nCLEANUP:clean\n"));
    for (url, sha, max, secs) in [
        ("http://h/x", ABC, "3", "5"),
        ("-o/etc/x", ABC, "3", "5"),
        (URL, "abc", "3", "5"),
        (URL, &ABC.to_uppercase(), "3", "5"),
        (URL, ABC, "", "5"),
        (URL, ABC, "3", "5;id"),
    ] {
        let (rc, _) = fetch(&w, url, sha, max, secs);
        assert_eq!(rc, 3, "{url} {max} {secs}");
    }
    assert_eq!(fs::read_dir(&w.dir).unwrap().count(), 0);
}
