//! `sinter mcp` as a tunnel client runs it (v1.25.0): the command line and the
//! environment come from `sinter serve`'s own functions, the client is a
//! synthetic relay on pipes. Nothing leaves this machine; the only network
//! peer is a loopback listener that never answers.

use serde_json::{json, Value};
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

const RECIPE: &str = "version: 1\nresources:\n  - id: motd\n    type: file\n    with:\n      path: /etc/motd\n      content: hi\n";
const TARGETS_AT: &str = "/x/targets.toml";

/// One tunnel: a `serve` configuration, its targets file and a home.
struct Tunnel {
    dir: tempfile::TempDir,
    args: Vec<String>,
    vars: Vec<(OsString, OsString)>,
}

impl Tunnel {
    fn new(tools: Option<&str>, target: &str, port: u16) -> Tunnel {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        for sub in ["home/.config/sinter", "cwd", "tmp"] {
            std::fs::create_dir_all(d.join(sub)).unwrap();
        }
        std::fs::write(d.join("known_hosts"), "").unwrap();
        std::fs::write(
            d.join("targets.toml"),
            format!(
                "[targets.{target}]\nhost = \"127.0.0.1\"\nport = {port}\nuser = \"nobody\"\nknown_hosts = \"{}\"\nsudo = false\n",
                d.join("known_hosts").display()
            ),
        )
        .unwrap();
        let tools = tools.map_or(String::new(), |t| format!("tools = [{t}]\n"));
        let cfg = sinter::serve::parse_config(&format!(
            "[tunnel]\nid = \"tunnel_synthetic\"\napi_key_file = \"/x/key\"\nclient = \"/x/tunnel-client\"\n[mcp]\ntargets_file = \"{TARGETS_AT}\"\n{tools}"
        ))
        .unwrap();
        let cmd = sinter::serve::mcp_command_for_profile(Path::new("/x/sinter"), &cfg, Some("one"))
            .unwrap();
        // The command may hold no space, a test directory may: the made-up
        // paths are replaced after the split.
        let real = d.join("targets.toml").display().to_string();
        let mut words = cmd.split(' ').map(|w| w.replace(TARGETS_AT, &real));
        assert_eq!(words.next().as_deref(), Some("/x/sinter"));
        let args = words.collect();
        let mut t = Tunnel {
            dir,
            args,
            vars: Vec::new(),
        };
        t.set("PATH", "/usr/bin:/bin");
        t.set("HOME", &t.at("home"));
        t.set("TMPDIR", &t.at("tmp"));
        t
    }

    fn at(&self, p: &str) -> String {
        self.dir.path().join(p).display().to_string()
    }

    fn set(&mut self, k: &str, v: &str) {
        self.vars.retain(|(n, _)| n != k);
        self.vars.push((k.into(), v.into()));
    }

    fn connect(&self) -> Client {
        self.connect_in(&self.at("cwd"))
    }

    fn connect_in(&self, cwd: &str) -> Client {
        let mut child = Command::new(env!("CARGO_BIN_EXE_sinter"))
            .args(&self.args)
            .env_clear()
            .envs(sinter::serve::client_env(self.vars.clone()))
            .current_dir(cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Client {
            stdin: child.stdin.take(),
            stdout: BufReader::new(child.stdout.take().unwrap()),
            child,
        }
    }

    fn staged(&self) -> Vec<String> {
        std::fs::read_dir(self.at("tmp"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect()
    }
}

struct Client {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl Client {
    fn send(&mut self, v: &Value) {
        let s = self.stdin.as_mut().unwrap();
        writeln!(s, "{v}").unwrap();
        s.flush().unwrap();
    }
    fn read(&mut self) -> Value {
        let mut l = String::new();
        self.stdout.read_line(&mut l).unwrap();
        serde_json::from_str(&l).unwrap_or_else(|e| panic!("{e}: {l:?}"))
    }
    fn ask(&mut self, v: &Value) -> Value {
        self.send(v);
        self.read()
    }
    fn tool(&mut self, id: Value, name: &str, args: Value) -> Value {
        self.ask(&call(id, name, args))
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn call(id: Value, name: &str, args: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
           "params": {"name": name, "arguments": args}})
}

fn text(v: &Value) -> &str {
    v["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("{v}"))
}

fn names(v: &Value) -> Vec<&str> {
    v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect()
}

fn list() -> Value {
    json!({"jsonrpc": "2.0", "id": "l", "method": "tools/list"})
}

/// What a session can see and do, as bytes.
fn answers(c: &mut Client) -> Vec<String> {
    let bad = "version: 1\nresources:\n  - type: bogus\n";
    [
        list(),
        call(json!(1), "sinter_get_version", json!({})),
        call(json!(2), "sinter_list_targets", json!({})),
        call(
            json!(3),
            "sinter_validate_manifest",
            json!({"manifest": RECIPE}),
        ),
        call(
            json!(4),
            "sinter_validate_manifest",
            json!({"manifest": bad}),
        ),
        call(
            json!(5),
            "sinter_validate_manifest",
            json!({"manifest": format!("{RECIPE}approval: {{mode: auto}}\n")}),
        ),
        call(
            json!(6),
            "sinter_plan_host",
            json!({"manifest": RECIPE, "target": "web01", "mode": "auto"}),
        ),
        call(
            json!(7),
            "sinter_request_apply",
            json!({"recipe": "a.yaml", "targets": ["web01"]}),
        ),
        call(
            json!(8),
            "sinter_apply",
            json!({"manifest": RECIPE, "approval": "auto"}),
        ),
    ]
    .iter()
    .map(|m| c.ask(m).to_string())
    .collect()
}

#[test]
fn auto_mode_changes_no_answer_of_the_tunnel_server() {
    let clean = Tunnel::new(None, "web01", 9);
    let want = answers(&mut clean.connect());
    assert!(want[3].contains("\\\"valid\\\": true"), "{}", want[3]);
    for refused in &want[5..] {
        assert!(
            refused.contains("\"error\"")
                || refused.contains("\"isError\":true")
                || refused.contains("\\\"valid\\\": false"),
            "{refused}"
        );
    }
    let auto = "version: 1\napproval:\n  mode: auto\n";
    for project in [auto, "approval: [broken\n"] {
        let mut t = Tunnel::new(None, "web01", 9);
        std::fs::write(t.at("cwd/sinter.yaml"), project).unwrap();
        let user = "[approval]\nmode = \"auto\"\n";
        std::fs::write(t.at("home/.config/sinter/config.toml"), user).unwrap();
        for k in ["SINTER_MODE", "SINTER_APPROVAL_MODE", "SINTER_APPROVE"] {
            t.set(k, "auto");
        }
        t.set("XDG_CONFIG_HOME", &t.at("home/.config"));
        assert_eq!(answers(&mut t.connect()), want);
        // Even past the environment filter of `serve`.
        let kept = sinter::serve::client_env(t.vars.clone());
        assert!(kept
            .iter()
            .all(|(k, _)| !k.to_str().unwrap().starts_with("SINTER") && k != "XDG_CONFIG_HOME"));
        let mut child = Command::new(env!("CARGO_BIN_EXE_sinter"))
            .args(&t.args)
            .env_clear()
            .envs(t.vars.clone())
            .current_dir(t.at("cwd"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut c = Client {
            stdin: child.stdin.take(),
            stdout: BufReader::new(child.stdout.take().unwrap()),
            child,
        };
        assert_eq!(answers(&mut c), want);
    }
    // The configuration of `serve` has no such key either.
    for add in [
        "[approval]\nmode = \"auto\"\n",
        "[operate]\nmode = \"auto\"\n",
    ] {
        let text = format!(
            "[tunnel]\nid = \"tunnel_synthetic\"\napi_key_file = \"/x/key\"\nclient = \"/x/c\"\n{add}"
        );
        assert!(sinter::serve::parse_config(&text).is_err(), "{add}");
    }
}

#[test]
fn parallel_tunnels_keep_their_tools_and_targets_apart() {
    let a = Tunnel::new(Some("\"sinter_get_version\""), "web01", 9);
    let b = Tunnel::new(
        Some("\"sinter_list_targets\", \"sinter_plan_host\""),
        "db01",
        9,
    );
    let (mut ca, mut cb) = (a.connect(), b.connect());
    for round in 0..3 {
        assert_eq!(names(&ca.ask(&list())), ["sinter_get_version"]);
        assert_eq!(names(&cb.ask(&list())).len(), 2);
        assert!(text(&ca.tool(json!(round), "sinter_get_version", json!({}))).contains("version"));
        // Each refuses what only the other one has.
        assert!(ca.tool(json!(round), "sinter_list_targets", json!({}))["error"].is_object());
        assert!(cb.tool(json!(round), "sinter_get_version", json!({}))["error"].is_object());
        let seen = cb.tool(json!(round), "sinter_list_targets", json!({}));
        assert!(text(&seen).contains("db01") && !text(&seen).contains("web01"));
        let other = cb.tool(
            json!(round),
            "sinter_plan_host",
            json!({"manifest": RECIPE, "target": "web01"}),
        );
        assert_eq!(other["result"]["isError"], true, "{other}");
    }
}

#[test]
fn conversations_on_one_connection_and_after_a_reconnect_share_nothing() {
    let t = Tunnel::new(None, "web01", 9);
    let marker = "synthetic-marker-41";
    let mut c = t.connect();
    // Two conversations use the same request id, sent before either is
    // answered; the answers come in order, each about its own manifest.
    let one = RECIPE.replace("content: hi", &format!("content: {marker}"));
    let two = RECIPE.replace("id: motd", "id: other");
    c.send(&call(
        json!("same"),
        "sinter_inspect_manifest",
        json!({"manifest": one}),
    ));
    c.send(&call(
        json!("same"),
        "sinter_inspect_manifest",
        json!({"manifest": two}),
    ));
    let (first, second) = (c.read(), c.read());
    assert!(text(&first).contains("motd"), "{first}");
    assert!(text(&second).contains("other") && !second.to_string().contains(marker));
    let before = answers(&mut c);
    assert!(!before.concat().contains(marker));
    // The server is killed; a new one needs no handshake and says the same.
    drop(c);
    let mut c = t.connect();
    assert_eq!(answers(&mut c), before);
    // A client that goes away in the middle of a message ends the server.
    write!(c.stdin.as_mut().unwrap(), "{{\"jsonrpc\":").unwrap();
    c.stdin = None;
    let end = Instant::now() + Duration::from_secs(10);
    while c.child.try_wait().unwrap().is_none() {
        assert!(Instant::now() < end, "the server outlived its client");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(t.staged().is_empty(), "{:?}", t.staged());
}

#[test]
fn a_server_killed_during_a_host_plan_leaves_no_manifest() {
    for tool in ["sinter_plan_host", "sinter_audit_host"] {
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        silent.set_nonblocking(true).unwrap();
        let t = Tunnel::new(None, "web01", silent.local_addr().unwrap().port());
        let mut c = t.connect();
        c.send(&call(
            json!(1),
            tool,
            json!({"manifest": RECIPE, "target": "web01"}),
        ));
        let end = Instant::now() + Duration::from_secs(20);
        let held = loop {
            match silent.accept() {
                Ok((s, _)) => break s,
                Err(_) => assert!(Instant::now() < end, "{tool}: the target was not contacted"),
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        drop(c);
        drop(held);
        assert!(t.staged().is_empty(), "{tool}: {:?}", t.staged());
    }
}

#[test]
fn a_host_tool_called_without_an_id_contacts_nothing() {
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    silent.set_nonblocking(true).unwrap();
    let t = Tunnel::new(None, "web01", silent.local_addr().unwrap().port());
    let mut c = t.connect();
    c.send(
        &json!({"jsonrpc": "2.0", "method": "tools/call", "params": {
        "name": "sinter_plan_host", "arguments": {"manifest": RECIPE, "target": "web01"}}}),
    );
    // The server is sequential: once it answers this, the call before is over.
    assert_eq!(
        c.ask(&json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}))["id"],
        2
    );
    assert!(silent.accept().is_err(), "the target was contacted");
}

#[test]
fn a_staging_failure_does_not_name_the_directory() {
    let mut t = Tunnel::new(None, "web01", 9);
    let gone = t.at("no-such-directory");
    t.set("TMPDIR", &gone);
    let v = t.connect().tool(
        json!(1),
        "sinter_validate_manifest",
        json!({"manifest": RECIPE}),
    );
    assert_eq!(v["result"]["isError"], true, "{v}");
    assert!(text(&v).contains("staging directory"), "{v}");
    assert!(!v.to_string().contains("no-such-directory"), "{v}");
}
