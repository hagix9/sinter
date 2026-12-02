//! The observation batch script (DESIGN §69) on a real POSIX shell.
//!
//! Every item answered by a batch must be byte-for-byte the output its own
//! command produces: same exit status, same standard output, same standard
//! error. These tests run the same requests both ways and compare.
//!
//! * `local_shell_conformance` runs the remote command lines with the local
//!   `/bin/sh` exactly as `sshd` would run them (`sh -c <line>`), with the
//!   batch script interpreted by every POSIX shell present (`sh`, `dash`,
//!   `bash`). It needs `base64 -w0` and `env -C` (GNU coreutils; macOS has
//!   both too).
//! * `ssh_conformance` runs them on a real SSH target. It is `#[ignore]`d and
//!   needs `SINTER_OBSBATCH_SSH_HOST`, `_PORT`, `_USER`, `_KEY` and
//!   `_KNOWN_HOSTS` (host key verification stays on).
#![cfg(unix)]

#[path = "common/exec_stub.rs"]
mod exec_stub;
use sinter::executor::{build_remote_command_with, Completion, ExecRequest, Output};
use sinter::obsbatch;

fn req(program: &str, args: &[&str]) -> ExecRequest {
    let mut r = ExecRequest::new(program);
    r.args = args.iter().map(|s| s.to_string()).collect();
    r.env.insert(
        "PATH".to_string(),
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
    );
    r.env.insert("LANG".to_string(), "C.UTF-8".to_string());
    r.env.insert("LC_ALL".to_string(), "C.UTF-8".to_string());
    r
}

/// Item groups of one shape each: (fixed program and argv, items).
fn groups() -> Vec<(ExecRequest, Vec<&'static str>)> {
    let hostile = vec![
        "/etc/hosts",
        "/",
        "/nonexistent/a b",
        "/nonexistent/line\nbreak",
        "/nonexistent/it's",
        "/nonexistent/\"dq\"",
        "/nonexistent/$(touch /tmp/sinter-obsbatch-injected)",
        "/nonexistent/`id`",
        "/nonexistent/*",
        "/nonexistent/;exit 0",
        "-n",
        "",
    ];
    vec![
        (
            req("/usr/bin/stat", &["-c", "%F|%a|%u|%g|%s|%d|%i", "--"]),
            hostile.clone(),
        ),
        (
            req("/usr/bin/getent", &["-s", "files", "passwd"]),
            vec!["root", "sinter-no-such-account", "a b", "$(id)"],
        ),
        (
            req("/usr/bin/printf", &["%b"]),
            vec![
                "\\0\\377\\001binary",
                "",
                "two\\nlines\\n",
                "no newline",
            ],
        ),
        // Both streams, any exit status (the status is the item's length).
        (
            req(
                "/bin/sh",
                &[
                    "-c",
                    "printf %s \"$1\"; printf '%s\\n' \"$1\" >&2; exit ${#1}",
                    "sh",
                ],
            ),
            vec![
                "",
                "abc",
                // 125 characters: the highest status accepted from a batch.
                "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                // 126 and 130 characters: observed again by the item's own command.
                "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
            ],
        ),
        // A command killed by a signal: never accepted from a batch.
        (
            req("/bin/sh", &["-c", "kill -9 $$; echo unreachable", "sh"]),
            vec!["a", "b"],
        ),
        // A command that reads standard input sees none.
        (req("/bin/sh", &["-c", "cat; echo \"$1\"", "sh"]), vec!["x", "y"]),
    ]
}

fn item_req(prefix: &ExecRequest, item: &str) -> ExecRequest {
    let mut r = prefix.clone();
    r.args.push(item.to_string());
    r
}

fn identical(a: &Output, b: &Output) -> bool {
    a.completion == b.completion
        && a.stdout == b.stdout
        && a.stderr == b.stderr
        && !a.stdout_truncated
        && !a.stderr_truncated
}

/// Run every group as single commands and as one batch through `run`, with
/// `item_command` giving the batch's item command text, and compare.
fn conformance(
    run: &mut dyn FnMut(&ExecRequest) -> Output,
    item_command: &dyn Fn(&ExecRequest) -> String,
    shell: &str,
    encoder: Option<&str>,
) {
    for (prefix, items) in groups() {
        let singles: Vec<Output> = items.iter().map(|i| run(&item_req(&prefix, i))).collect();
        let values: Vec<String> = items.iter().map(|s| s.to_string()).collect();
        let mut batch = obsbatch::request(&item_command(&prefix), &values);
        batch.env = prefix.env.clone();
        batch.program = shell.to_string();
        if let Some(enc) = encoder {
            // Test only: the script with another encoder path.
            batch.args[1] = batch.args[1].replacen(
                "B=/usr/bin/base64",
                &format!("B={}", sinter::executor::shell_quote(enc)),
                1,
            );
        }
        let out = run(&batch);
        // Some shells report a killed job on their own standard error: the
        // batch is then rejected as a whole (fail closed), which is allowed
        // for the group whose items are killed by a signal, and only there.
        let killed = prefix.args.iter().any(|a| a.contains("kill -9"));
        if killed && obsbatch::parse(&out, items.len()).is_err() {
            assert!(!out.stderr.is_empty(), "{shell}: rejected without a reason");
            continue;
        }
        let parsed = obsbatch::parse(&out, items.len()).unwrap_or_else(|e| {
            panic!(
                "batch for {} rejected: {e}: stdout {:?} stderr {:?}",
                prefix.program,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        });
        for ((item, single), got) in items.iter().zip(&singles).zip(&parsed) {
            match got {
                Some(got) => assert!(
                    identical(got, single),
                    "{} {:?}: batch {:?} vs single {:?}",
                    prefix.program,
                    item,
                    got,
                    single
                ),
                None => assert!(
                    matches!(single.completion, Completion::Exited(c) if c > obsbatch::MAX_ACCEPTED_STATUS)
                        || matches!(single.completion, Completion::Signaled(_)),
                    "{} {:?}: refused although the single command gave {:?}",
                    prefix.program,
                    item,
                    single
                ),
            }
        }
        // The shell-reported statuses really were refused.
        for (single, got) in singles.iter().zip(&parsed) {
            if !matches!(single.completion, Completion::Exited(c) if c <= obsbatch::MAX_ACCEPTED_STATUS)
            {
                assert!(got.is_none(), "accepted {:?}", single);
            }
        }
    }
    let probe = run(&req(
        "/bin/sh",
        &[
            "-c",
            "test ! -e \"$1\"",
            "sh",
            "/tmp/sinter-obsbatch-injected",
        ],
    ));
    assert_eq!(
        probe.completion,
        Completion::Exited(0),
        "an item was executed as shell syntax"
    );
}

#[test]
fn local_shell_conformance() {
    let home = std::env::temp_dir().display().to_string();
    let line = |r: &ExecRequest| build_remote_command_with(r, false, false, &home);
    let mut run = |r: &ExecRequest| {
        let o = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(line(r))
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        use std::os::unix::process::ExitStatusExt;
        Output {
            completion: match (o.status.code(), o.status.signal()) {
                (Some(c), _) => Completion::Exited(c),
                (None, Some(s)) => Completion::Signaled(s),
                _ => unreachable!(),
            },
            stdout: o.stdout,
            stderr: o.stderr,
            stdout_truncated: false,
            stderr_truncated: false,
        }
    };
    // The script under every POSIX shell present (`dash` is Debian and
    // Ubuntu's `/bin/sh`; `bash` is the EL one).
    // An encoder other than GNU `base64 -w0` (macOS ends its output with a
    // line feed) must make every batch fail closed instead.
    let gnu = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg("printf ab | /usr/bin/base64 -w0")
        .output()
        .is_ok_and(|o| o.stdout == b"YWI=");
    let dir = tempfile::tempdir().unwrap();
    let shim = dir.path().join("b64");
    exec_stub::write_executable(
        &shim,
        "#!/bin/sh\n/usr/bin/base64 \"$@\" | /usr/bin/tr -d '\\n'\n",
    );
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut ran = 0;
    for shell in ["/bin/sh", "/bin/dash", "/bin/bash", "/usr/bin/dash"] {
        if !std::path::Path::new(shell).exists() {
            continue;
        }
        ran += 1;
        if gnu {
            conformance(&mut run, &line, shell, None);
            continue;
        }
        let (prefix, items) = &groups()[2];
        let values: Vec<String> = items.iter().map(|s| s.to_string()).collect();
        let mut batch = obsbatch::request(&line(prefix), &values);
        batch.env = prefix.env.clone();
        batch.program = shell.to_string();
        let out = run(&batch);
        assert_eq!(out.completion, Completion::Exited(97), "{shell}");
        assert!(obsbatch::parse(&out, items.len()).is_err(), "{shell}");
        // The script's own constructs under this shell, with an encoder that
        // behaves as GNU `base64 -w0` does (single line, no line feed).
        conformance(&mut run, &line, shell, Some(shim.to_str().unwrap()));
    }
    assert!(ran > 0);
}

#[test]
#[ignore]
fn ssh_conformance() {
    use sinter::engine::AgentSource;
    use sinter::executor::{Executor, SshConfig, SshExecutor};
    let var = |k: &str| std::env::var(format!("SINTER_OBSBATCH_SSH_{k}")).unwrap();
    let cfg = SshConfig {
        host: var("HOST"),
        port: var("PORT").parse().unwrap(),
        user: var("USER"),
        known_hosts: var("KNOWN_HOSTS").into(),
        identity_files: vec![var("KEY").into()],
        host_key_alias: None,
        agent: AgentSource::Disabled,
        identities_only: true,
    };
    let mut ex = Executor::Ssh(SshExecutor::connect(&cfg, false).unwrap());
    let texts: std::collections::BTreeMap<String, String> = groups()
        .iter()
        .map(|(p, _)| {
            (
                format!("{:?}", p.args),
                ex.batch_item_command(p).expect("ssh"),
            )
        })
        .collect();
    let item_command = |p: &ExecRequest| texts[&format!("{:?}", p.args)].clone();
    let mut run = |r: &ExecRequest| ex.run(r).unwrap();
    conformance(&mut run, &item_command, obsbatch::SHELL, None);
}
