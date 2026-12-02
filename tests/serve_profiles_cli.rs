//! Named tunnel profiles (ADR 0007): end-to-end tests of the real binary.
//! Nothing contacts OpenAI or any network: the tunnel client is a POSIX sh
//! stand-in that records its arguments and runs the `--mcp.command` it was
//! given against the real `sinter mcp`.
//!
//! Every platform: list, the disabled refusal, conflicting options, and the
//! MCP tool allowlist of `sinter mcp --allow-tools` on both protocol
//! revisions. Linux: `sinter serve --name` passes the profile's allowlist and
//! name to `sinter mcp` and the served tool list is narrowed.
#![cfg(unix)]

#[path = "common/exec_stub.rs"]
mod exec_stub;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const KEY_MARKER: &str = "sk-SYNTHETIC-PROFILES-CLI-0000000000";

const FAKE_CLIENT: &str = r#"#!/bin/sh
d=$(dirname "$0")
cmd=""
take=0
for a in "$@"; do
  if [ "$take" = 1 ]; then cmd="$a"; take=0; fi
  if [ "$a" = "--mcp.command" ]; then take=1; fi
done
if [ "$1" = "doctor" ]; then echo "CHECK fake PASS ok"; exit 0; fi
m='"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}'
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sinter_plan","arguments":{}}}' \
  "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\",\"params\":{$m}}" \
  | $cmd > "$d/mcp-out" 2> "$d/mcp-err"
echo "CMD $cmd" >> "$d/mcp-out"
exit 0
"#;

fn base_tmp() -> PathBuf {
    let t = std::env::temp_dir();
    if t.to_string_lossy().contains(' ') {
        PathBuf::from("/tmp")
    } else {
        t
    }
}

struct Env {
    dir: tempfile::TempDir,
}

impl Env {
    fn new() -> Env {
        let dir = tempfile::Builder::new()
            .prefix("profcli-")
            .tempdir_in(base_tmp())
            .unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let e = Env { dir };
        std::fs::create_dir(e.p("tunnels")).unwrap();
        std::fs::set_permissions(e.p("tunnels"), std::fs::Permissions::from_mode(0o755)).unwrap();
        e.file("tunnel-client", FAKE_CLIENT, 0o755);
        e.file(
            "targets.toml",
            "[targets.web]\nhost = \"web.invalid\"\nuser = \"reader\"\nknown_hosts = \"/nonexistent/known_hosts\"\n",
            0o644,
        );
        e
    }
    fn p(&self, n: &str) -> PathBuf {
        self.dir.path().join(n)
    }
    fn file(&self, n: &str, body: &str, mode: u32) -> PathBuf {
        let p = self.p(n);
        if body.starts_with("#!") {
            // a stand-in program: written by a separate process (V117-L29)
            exec_stub::write_executable_mode(&p, body, mode);
        } else {
            std::fs::write(&p, body).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        p
    }
    fn profile(&self, name: &str, n: u8, profile: &str, mcp: &str) {
        let key = self.file(&format!("key-{name}"), KEY_MARKER, 0o600);
        self.file(
            &format!("tunnels/{name}.toml"),
            &format!(
                "[profile]\n{profile}[tunnel]\nid = \"tunnel_{:0>32}\"\napi_key_file = \"{}\"\nclient = \"{}\"\n[mcp]\ntargets_file = \"{}\"\n{mcp}",
                n,
                key.display(),
                self.p("tunnel-client").display(),
                self.p("targets.toml").display()
            ),
            0o644,
        );
    }
    fn dir_arg(&self) -> String {
        self.p("tunnels").display().to_string()
    }
}

fn sinter(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sinter"))
        .args(args)
        .output()
        .unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[test]
fn list_shows_profiles_and_never_a_key() {
    let e = Env::new();
    e.profile(
        "prod",
        1,
        "enabled = true\nservice_user = \"tun-prod\"\n",
        "",
    );
    e.profile("dev", 2, "", "tools = [\"sinter_get_version\"]\n");
    e.file("tunnels/broken.toml", "[tunnel\n", 0o644);
    let o = sinter(&["serve", "list", "--profiles-dir", &e.dir_arg()]);
    let t = text(&o);
    assert_eq!(o.status.code(), Some(2), "a broken profile is exit 2: {t}");
    assert!(
        t.contains("prod") && t.contains("enabled") && t.contains("user=tun-prod"),
        "{t}"
    );
    assert!(
        t.contains("dev") && t.contains("disabled") && t.contains("tools=1"),
        "{t}"
    );
    assert!(t.contains("broken") && t.contains("INVALID"), "{t}");
    assert!(!t.contains(KEY_MARKER), "{t}");
}

#[test]
fn a_disabled_profile_is_refused_before_anything_starts() {
    let e = Env::new();
    e.profile("dev", 2, "enabled = false\n", "");
    let o = sinter(&["serve", "--name", "dev", "--profiles-dir", &e.dir_arg()]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("disabled"), "{}", text(&o));
    assert!(!e.p("mcp-out").exists(), "the client was not started");
    let o = sinter(&[
        "serve",
        "start",
        "--name",
        "dev",
        "--profiles-dir",
        &e.dir_arg(),
    ]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(
        text(&o).contains("refused: the profile is disabled"),
        "{}",
        text(&o)
    );
}

#[test]
fn conflicting_and_malformed_selections_are_refused() {
    let e = Env::new();
    for args in [
        vec!["serve", "--name", "prod", "--config", "/x.toml"],
        vec![
            "serve",
            "--name",
            "Bad_Name",
            "--profiles-dir",
            "/nonexistent",
        ],
        vec!["serve", "check", "--name", "a", "--all"],
        vec!["serve", "start"],
        vec!["serve", "stop", "--name", "../x"],
        vec!["serve", "check", "--config", "/x.toml", "--all"],
    ] {
        let o = sinter(&args);
        assert_ne!(o.status.code(), Some(0), "{args:?}: {}", text(&o));
    }
    let _ = e;
}

/// `sinter mcp --allow-tools`: the allowlist on tools/list and tools/call of
/// both protocol revisions, and an unknown name stops start-up.
#[test]
fn mcp_allow_tools_on_list_and_call_both_eras() {
    let m = r#""_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}"#;
    let input = format!(
        "{}\n{}\n{}\n{}\n{}\n",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sinter_plan","arguments":{}}}"#,
        format_args!(r#"{{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{{{m}}}}}"#),
        format_args!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"sinter_validate_manifest","arguments":{{"manifest":"x"}},{m}}}}}"#
        ),
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"sinter_get_version","arguments":{}}}"#,
    );
    let mut c = Command::new(env!("CARGO_BIN_EXE_sinter"))
        .args([
            "mcp",
            "--allow-tools",
            "sinter_get_version,sinter_list_targets",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    c.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    let o = c.wait_with_output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let lines: Vec<serde_json::Value> = String::from_utf8_lossy(&o.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let names = |v: &serde_json::Value| -> Vec<String> {
        v["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(
        names(&lines[0]),
        vec!["sinter_get_version", "sinter_list_targets"]
    );
    assert_eq!(lines[1]["error"]["code"], -32602, "{}", lines[1]);
    assert_eq!(names(&lines[2]), names(&lines[0]));
    assert_eq!(lines[3]["error"]["code"], -32602, "{}", lines[3]);
    assert_eq!(lines[4]["result"]["isError"], false, "{}", lines[4]);
    // Fail closed on an unknown name.
    let o = sinter(&["mcp", "--allow-tools", "sinter_apply"]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    let o = sinter(&["mcp", "--tunnel-profile", "Bad Name"]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
}

fn exe_is_command_safe() -> bool {
    let p = std::fs::canonicalize(env!("CARGO_BIN_EXE_sinter")).unwrap();
    p.to_str().is_some_and(|s| {
        s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'/' | b'.' | b'_' | b'-' | b'+' | b',' | b'@' | b'=' | b':'
                )
        })
    })
}

/// Linux: `sinter serve --name prod` runs the client with the profile's
/// allowlist and name in `--mcp.command`; the served tool list is narrowed
/// and a tool outside it is refused, on both revisions.
#[cfg(target_os = "linux")]
#[test]
fn serve_name_passes_the_profile_allowlist_to_mcp() {
    if !exe_is_command_safe() {
        eprintln!("SKIPPED: the sinter path is not command-safe");
        return;
    }
    let e = Env::new();
    e.profile(
        "prod",
        1,
        "enabled = true\n",
        "tools = [\"sinter_get_version\", \"sinter_list_targets\"]\n",
    );
    let o = sinter(&["serve", "--name", "prod", "--profiles-dir", &e.dir_arg()]);
    let t = text(&o);
    // The stand-in exits by itself after the exchange: exit 3 by design.
    assert_eq!(o.status.code(), Some(3), "{t}");
    assert!(!t.contains(KEY_MARKER), "{t}");
    let out = std::fs::read_to_string(e.p("mcp-out")).unwrap();
    assert!(
        out.contains("--allow-tools sinter_get_version,sinter_list_targets --tunnel-profile prod"),
        "{out}"
    );
    let lines: Vec<&str> = out.lines().collect();
    assert!(
        lines[0].contains("sinter_list_targets") && !lines[0].contains("sinter_plan\""),
        "{out}"
    );
    assert!(lines[1].contains("-32602"), "{out}");
    assert!(
        lines[2].contains("sinter_get_version") && !lines[2].contains("sinter_plan_host"),
        "{out}"
    );
}

#[test]
fn serve_check_all_reports_duplicate_tunnel_ids_when_the_path_is_safe() {
    if !exe_is_command_safe() {
        eprintln!("SKIPPED: the sinter path is not command-safe");
        return;
    }
    let e = Env::new();
    e.profile("prod", 1, "enabled = true\n", "");
    e.profile("staging", 1, "enabled = true\n", "");
    let o = sinter(&["serve", "check", "--all", "--profiles-dir", &e.dir_arg()]);
    let t = text(&o);
    assert_eq!(o.status.code(), Some(2), "{t}");
    assert_eq!(
        t.matches("REFUSED: uses the same tunnel ID").count(),
        2,
        "{t}"
    );
    assert!(!t.contains(KEY_MARKER), "{t}");
}
