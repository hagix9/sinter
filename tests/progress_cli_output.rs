//! WP-PROGRESS S3/S4: what the CLI binary prints on a terminal.
//!
//! Progress is invisible everywhere except an eligible terminal run (text
//! format, stderr a terminal, `TERM` not `dumb`), where S4 draws one transient
//! line. Everywhere else (JSON, `TERM=dumb`) the bytes are exactly what a pipe
//! receives, and on an eligible run they are the same once the transient line
//! is removed (`tests/progress_tty.rs` covers the line itself on a stderr-only
//! pty). These tests run the real binary under a pseudo-terminal
//! (`script(1)`, as `cli_multihost.rs` does) and compare it with the piped
//! run of the same command line, stdout and stderr merged in the same order.
//!
//! Only target-free failures are used (a closed loopback port, a bad recipe),
//! so the comparison is the same on every OS. Success output is covered by the
//! pinned suites (`json_contract`, `cli`, `cli_multihost`), which are unchanged.
#![cfg(unix)]
mod common;
use common::ClosedPorts;

use std::io::Write as _;
use std::process::{Command, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_sinter")
}

struct Fx {
    dir: tempfile::TempDir,
    closed: ClosedPorts,
}

impl Fx {
    fn new() -> Self {
        Fx {
            dir: tempfile::tempdir().unwrap(),
            closed: ClosedPorts::reserve(2),
        }
    }

    fn write(&self, name: &str, body: &str) -> String {
        let p = self.dir.path().join(name);
        std::fs::write(&p, body).unwrap();
        p.display().to_string()
    }
}

const RECIPE: &str = "version: 1\ntargets:\n  groups: [web]\nresources:\n  - id: a\n    type: file\n    with:\n      path: /tmp/sinter-progress-s3/a\n      content: x\n";

/// The terminal run's bytes as the binary wrote them.
///
/// [`on_a_terminal`] turns the pty's output newline translation (`ONLCR`) off,
/// so no byte here was added by the terminal: every CR is one the binary wrote
/// (the transient line's `CR ESC[2K`), and a CR the binary wrote before a
/// newline stays and fails the comparison with the piped run. Stripping CRLF
/// back to LF instead is not exact on macOS: when a translated newline's CR
/// falls on the last byte of a 1024-byte output chunk (observed) the tty emits
/// it twice (`CR CR LF`), so whether an extra CR appears depends on the output
/// length (the temporary directory's path is part of the output).
fn normalized(bytes: Vec<u8>) -> String {
    let text = String::from_utf8_lossy(&bytes).into_owned();
    // macOS `script` echoes the EOF it sends on its closed stdin as "^D" plus
    // two backspaces; it is the harness, not the binary.
    text.strip_prefix("^D\u{8}\u{8}")
        .map(str::to_string)
        .unwrap_or(text)
}

/// Run by the shell inside the pty before the binary: output translation off,
/// so the terminal adds no CR (see [`normalized`]). If `stty` fails the binary
/// never runs and the comparison fails; it never passes unchecked.
const RAW_NEWLINES: &str = "stty -onlcr || exit 125";

/// The binary under a pty (stdout and stderr are the terminal), plain output.
fn on_a_terminal(args: &[&str], term: &str) -> Option<String> {
    let mut c = if cfg!(target_os = "linux") {
        let quote = |a: &str| format!("'{}'", a.replace('\'', "'\\''"));
        let line = std::iter::once(bin())
            .chain(args.iter().copied())
            .map(quote)
            .collect::<Vec<_>>()
            .join(" ");
        let mut c = Command::new("script");
        c.args(["-qec", &format!("{RAW_NEWLINES}; exec {line}"), "/dev/null"]);
        c
    } else {
        let mut c = Command::new("script");
        c.arg("-q")
            .arg("/dev/null")
            .arg("/bin/sh")
            .arg("-c")
            .arg(format!("{RAW_NEWLINES}; exec \"$0\" \"$@\""))
            .arg(bin())
            .args(args);
        c
    };
    c.env("TERM", term)
        .env("NO_COLOR", "1")
        .env_remove("CI")
        .env_remove("SINTER_PROGRESS")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = c.spawn().ok()?;
    drop(child.stdin.take().map(|mut i| i.flush()));
    Some(normalized(child.wait_with_output().ok()?.stdout))
}

/// The persistent output of a terminal run: every draw (`CR ESC[2K text`) and
/// erase (`CR ESC[2K`) of the transient progress line removed. A frame never
/// contains a newline and persistent text always ends with one.
///
/// The filter's invariant is exactly that: **persistent output is newline
/// terminated**. It can only fail an equality, never forge one (a frame left on
/// screen shares a segment with the newline-terminated text after it, so it
/// stays in the compared string); do not reuse it for output that may end
/// without a newline.
fn without_transient(stream: &str) -> String {
    stream
        .split("\r\x1b[2K")
        .filter(|seg| seg.contains('\n'))
        .collect()
}

/// The same command line with stdout and stderr on pipes, merged in order.
fn piped(args: &[&str]) -> (String, i32) {
    let o = Command::new("sh")
        .arg("-c")
        .arg("exec \"$0\" \"$@\" 2>&1")
        .arg(bin())
        .args(args)
        .env("TERM", "xterm")
        .env("NO_COLOR", "1")
        .env_remove("CI")
        .env_remove("SINTER_PROGRESS")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        o.status.code().unwrap(),
    )
}

#[test]
fn a_terminal_run_prints_exactly_what_a_piped_run_prints() {
    let f = Fx::new();
    let r = f.write("web.yaml", RECIPE);
    let bad = f.write("bad.yaml", "version: 2\n");
    let kh = f.write("known_hosts", "");
    let inv = f.write(
        "hosts.yaml",
        &format!(
            "hosts:\n  web01:\n    address: 127.0.0.1\n    port: {}\n    user: u\n    known_hosts: {kh}\n  web02:\n    address: 127.0.0.1\n    port: {}\n    user: u\n    known_hosts: {kh}\ngroups:\n  web:\n    hosts: [web01, web02]\n",
            f.closed.port(0), f.closed.port(1)
        ),
    );
    let port = f.closed.port(0).to_string();
    for phase in ["plan", "apply", "audit"] {
        for fmt in ["text", "json"] {
            let cases: Vec<Vec<&str>> = vec![
                // single execution, connection refused (exit 3)
                vec![
                    phase,
                    &r,
                    "--host",
                    "127.0.0.1",
                    "--port",
                    &port,
                    "--no-ssh-config",
                    "--known-hosts",
                    &kh,
                    "--format",
                    fmt,
                ],
                // resolve failure before any connection
                vec![phase, &r, "--host=-bad", "--no-ssh-config", "--format", fmt],
                // several executions, every one refused
                vec![
                    phase,
                    &r,
                    "--hosts",
                    &inv,
                    "--no-ssh-config",
                    "--format",
                    fmt,
                ],
                // invalid recipe: nothing starts
                vec![phase, &bad, "--format", fmt],
            ];
            for args in cases {
                let (want, code) = piped(&args);
                assert!(code != 0, "{args:?} should fail: {want}");
                for term in ["xterm", "dumb"] {
                    let Some(got) = on_a_terminal(&args, term) else {
                        common::skip_or_fail("script(1) unavailable");
                        return;
                    };
                    // S4: only an eligible run (text format, TERM not dumb) gains
                    // the transient line; everything else is byte-identical.
                    let eligible = fmt == "text" && term != "dumb";
                    if eligible {
                        assert_eq!(
                            without_transient(&got),
                            want,
                            "{args:?} on a terminal (TERM={term}) differs from the piped run once the transient line is removed"
                        );
                    } else {
                        assert_eq!(
                            got, want,
                            "{args:?} on a terminal (TERM={term}) differs from the piped run"
                        );
                        assert!(
                            !got.contains('\x1b'),
                            "{args:?}: no escape sequence on a terminal: {got:?}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn json_mode_on_a_terminal_adds_nothing_to_any_stream() {
    let f = Fx::new();
    let r = f.write("web.yaml", RECIPE);
    let kh = f.write("known_hosts", "");
    let port = f.closed.port(0).to_string();
    let args = [
        "plan",
        r.as_str(),
        "--host",
        "127.0.0.1",
        "--port",
        &port,
        "--no-ssh-config",
        "--known-hosts",
        &kh,
        "--format",
        "json",
    ];
    // Pre-report failure: stdout empty, exactly one `sinter:` line on stderr.
    let Some(got) = on_a_terminal(&args, "xterm") else {
        common::skip_or_fail("script(1) unavailable");
        return;
    };
    assert_eq!(got.lines().count(), 1, "{got:?}");
    assert!(
        got.starts_with("sinter: cannot connect to 127.0.0.1:"),
        "{got:?}"
    );
}
