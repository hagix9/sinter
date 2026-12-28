//! The read-only boundary of the Core MCP host tools (v1.15.0 P6, M-4):
//! checked on the commands the engine actually sent, not on result text.
//!
//! The host tools take a scripted target here (`host_fake_target`; a build
//! always connects over SSH) and report the engine's mode, whether it could
//! produce a mutation permit, and every command it recorded (the SSH session
//! setup's own `getent passwd` and `id` lookups are not command records;
//! they are read-only). Every command
//! must be one of the observation forms below; anything else — a known
//! mutation or a command nobody listed — fails the test (no unknown command
//! is treated as safe).

use super::*;
use crate::executor::CommandRecord;
use std::cell::RefCell;

thread_local! {
    static FAKE: RefCell<Option<FakeTarget>> = const { RefCell::new(None) };
    static ENGINES: RefCell<Vec<(Mode, bool)>> = const { RefCell::new(Vec::new()) };
    static COMMANDS: RefCell<Vec<CommandRecord>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn take_fake() -> Option<FakeTarget> {
    FAKE.with(|f| f.borrow_mut().take())
}

pub(super) fn record_engine(engine: &mut Engine) {
    let permit = engine.fs.mutation_permit().is_ok();
    ENGINES.with(|e| e.borrow_mut().push((engine.opts.mode, permit)));
}

pub(super) fn record_commands(commands: &[CommandRecord]) {
    COMMANDS.with(|c| c.borrow_mut().extend(commands.iter().cloned()));
}

fn reset(fake: Option<FakeTarget>) {
    FAKE.with(|f| *f.borrow_mut() = fake);
    ENGINES.with(|e| e.borrow_mut().clear());
    COMMANDS.with(|c| c.borrow_mut().clear());
}

fn fake_left() -> bool {
    FAKE.with(|f| f.borrow().is_some())
}

fn engines() -> Vec<(Mode, bool)> {
    ENGINES.with(|e| e.borrow().clone())
}

fn commands() -> Vec<CommandRecord> {
    COMMANDS.with(|c| c.borrow().clone())
}

/// A known mutation, with what it is.
fn mutation(c: &CommandRecord) -> Option<&'static str> {
    let prog = c.program.rsplit('/').next().unwrap_or(&c.program);
    let has = |w: &str| c.args.iter().any(|a| a == w);
    let any_prefix = |p: &str| c.args.iter().any(|a| a.starts_with(p));
    match prog {
        "systemctl"
            if [
                "start",
                "stop",
                "restart",
                "reload",
                "try-restart",
                "reload-or-restart",
                "enable",
                "disable",
                "reenable",
                "mask",
                "unmask",
                "daemon-reload",
                "reset-failed",
                "set-property",
                "kill",
                "isolate",
                "edit",
                "preset",
            ]
            .iter()
            .any(|v| has(v)) =>
        {
            Some("systemctl change")
        }
        "nmcli"
            if has("connection")
                && [
                    "modify", "up", "down", "delete", "add", "reload", "load", "import",
                ]
                .iter()
                .any(|v| has(v)) =>
        {
            Some("nmcli change")
        }
        "busctl" if c.args.iter().any(|a| a.starts_with("Checkpoint")) => {
            Some("NetworkManager checkpoint")
        }
        "firewall-cmd"
            if any_prefix("--add-")
                || any_prefix("--remove-")
                || any_prefix("--change-")
                || any_prefix("--set-")
                || any_prefix("--new-")
                || any_prefix("--delete-")
                || has("--reload")
                || has("--complete-reload")
                || has("--runtime-to-permanent") =>
        {
            Some("firewalld change")
        }
        "apt-get" | "apt" | "dnf" | "yum" | "dnf5" | "zypper" => Some("package manager"),
        "dpkg" if !has("--dry-run") => Some("dpkg"),
        "rpm" if has("-e") || has("--erase") || has("-i") || has("-U") => Some("rpm change"),
        "rm" | "mv" | "cp" | "ln" | "mkdir" | "rmdir" | "chmod" | "chown" | "chgrp" | "touch"
        | "truncate" | "tee" | "install" | "setfattr" | "setfacl" | "mktemp" | "sed" => {
            Some("file change")
        }
        "dd" if any_prefix("of=") => Some("file change"),
        "useradd" | "usermod" | "userdel" | "groupadd" | "groupmod" | "groupdel" | "chpasswd"
        | "passwd" | "gpasswd" => Some("account change"),
        "sh" | "bash" | "dash" | "env" | "sudo" | "setpriv" | "psql" | "curl" | "wget" => {
            Some("command execution")
        }
        "sysctl"
            if has("-w")
                || has("-p")
                || has("--system")
                || has("--load")
                || c.args.iter().any(|a| a.contains('=')) =>
        {
            Some("kernel parameter change")
        }
        "localectl" | "hostnamectl" | "timedatectl"
            if c.args.iter().any(|a| a.starts_with("set-")) =>
        {
            Some("systemd setting change")
        }
        "modprobe" | "insmod" | "rmmod" if !has("-n") => Some("kernel module change"),
        "tuned-adm" if has("profile") || has("off") || has("auto_profile") => Some("TuneD change"),
        "update-crypto-policies" if has("--set") => Some("crypto policy change"),
        "busctl" if c.args.iter().any(|a| a == "call") && !nm_read_call(c) => {
            Some("D-Bus method call")
        }
        _ => None,
    }
}

/// NetworkManager's read-only D-Bus calls `nm_connection` makes (exact
/// argv: introspection, `GetPermissions`, `GetDeviceByIpIface <ifname>`).
fn nm_read_call(c: &CommandRecord) -> bool {
    let a = &c.args;
    *a == crate::nm::introspect_argv()
        || *a == crate::nm::call_argv("GetPermissions", &[])
        || (a.len() == 8
            && a[..6] == crate::nm::call_argv("GetDeviceByIpIface", &[])[..]
            && a[6] == "s")
}

/// The observation forms a host tool may send.
fn observation(c: &CommandRecord) -> bool {
    let prog = c.program.rsplit('/').next().unwrap_or(&c.program);
    let first = c.args.first().map(|s| s.as_str()).unwrap_or("");
    let a: Vec<&str> = c.args.iter().map(|s| s.as_str()).collect();
    // The fixed fact queries of F1 (exact argv, pinned in facts.rs).
    if crate::facts::FactQuery::from_argv(&c.program, &c.args).is_some() {
        return true;
    }
    match prog {
        "test" | "cat" | "stat" | "uname" | "hostname" | "id" | "readlink" | "sha256sum"
        | "getfattr" | "getfacl" | "dpkg-query" => true,
        "getent" => !c.args.iter().any(|a| a == "shadow" || a == "gshadow"),
        "systemctl" => first == "show",
        "rpm" => first == "-q",
        // `sysctl -n -- <name>`: prints one running value.
        "sysctl" => matches!(a.as_slice(), ["-n", "--", n] if !n.contains('=')),
        // `systemd-analyze cat-config sysctl.d`: prints the config files.
        "systemd-analyze" => a == ["cat-config", "sysctl.d"],
        // `locale -a`: lists the installed locales.
        "locale" => a == ["-a"],
        // The terse `nmcli` queries Sinter makes, with exactly its field
        // lists (no secret setting is among them): the device list, the
        // profile list, the active profiles and one profile by UUID.
        "nmcli" => {
            let profile = crate::nm::PROFILE_FIELDS.join(",");
            match a.as_slice() {
                ["-t", "-e", "yes", "-f", "DEVICE,TYPE", "device"]
                | ["-t", "-e", "yes", "-f", "NAME,UUID,TYPE", "connection", "show"]
                | ["-t", "-e", "yes", "-f", "NAME,UUID,DEVICE,STATE", "connection", "show", "--active"] => {
                    true
                }
                ["-t", "-e", "yes", "-f", f, "connection", "show", "uuid", u] => {
                    *f == profile && crate::nm::valid_uuid(u)
                }
                _ => false,
            }
        }
        "busctl" => nm_read_call(c),
        // v1.18.0 F3 probes (exact forms of `TargetFs::f3_observe`): the
        // first entry of a directory, a bounded read of mountinfo and a
        // no-follow bounded read (never an `of=`, never over MCP).
        "find" => matches!(
            a.as_slice(),
            [_, "-mindepth", "1", "-maxdepth", "1", "-print", "-quit"]
        ),
        "head" => {
            matches!(a.as_slice(), ["-c", n, "--", "/proc/self/mountinfo"] if n.parse::<u64>().is_ok())
        }
        "dd" => {
            matches!(a.as_slice(), [i, "iflag=nofollow,nonblock", b, "count=1", "status=none"]
                if i.starts_with("if=") && b.starts_with("bs="))
        }
        _ => false,
    }
}

/// Every command is an observation; none is a mutation.
fn assert_observation_only(cs: &[CommandRecord]) {
    assert!(!cs.is_empty(), "no command recorded");
    for c in cs {
        assert!(
            mutation(c).is_none(),
            "mutation sent ({}): {} {:?}",
            mutation(c).unwrap_or(""),
            c.program,
            c.args
        );
        assert!(
            observation(c),
            "unlisted command sent: {} {:?}",
            c.program,
            c.args
        );
    }
}

#[test]
fn the_mutation_detector_knows_the_mutating_commands() {
    let rec = |p: &str, a: &[&str]| CommandRecord {
        program: p.to_string(),
        args: a.iter().map(|s| s.to_string()).collect(),
        env: Default::default(),
        sudo: false,
        sensitive: false,
        timeout_secs: 0,
    };
    for (p, a) in [
        ("/usr/bin/systemctl", vec!["start", "--", "x.service"]),
        ("/usr/bin/systemctl", vec!["enable", "--", "x.service"]),
        ("/usr/bin/systemctl", vec!["daemon-reload"]),
        ("/usr/bin/systemctl", vec!["stop", "--", "x.service"]),
        ("/usr/bin/systemctl", vec!["restart", "--", "x.service"]),
        ("/usr/bin/systemctl", vec!["disable", "--", "x.service"]),
        ("/usr/bin/nmcli", vec!["connection", "down", "uuid", "u"]),
        ("/usr/bin/nmcli", vec!["connection", "delete", "uuid", "u"]),
        (
            "/usr/bin/nmcli",
            vec!["connection", "add", "type", "ethernet"],
        ),
        ("/usr/sbin/groupadd", vec!["appg"]),
        ("/usr/bin/rpm", vec!["-e", "nginx"]),
        ("/usr/bin/nmcli", vec!["connection", "modify", "uuid", "u"]),
        ("/usr/bin/nmcli", vec!["connection", "up", "uuid", "u"]),
        (
            "/usr/bin/firewall-cmd",
            vec!["--zone=public", "--remove-service=ssh"],
        ),
        ("/usr/bin/firewall-cmd", vec!["--reload"]),
        ("/usr/bin/apt-get", vec!["install", "-y", "nginx"]),
        ("/usr/bin/dnf", vec!["-y", "remove", "nginx"]),
        ("/bin/rm", vec!["-f", "/etc/x"]),
        ("/usr/sbin/useradd", vec!["appu"]),
        ("/bin/sh", vec!["-c", "x"]),
        ("/usr/bin/touch", vec!["/etc/marker"]),
        ("/usr/sbin/sysctl", vec!["-w", "vm.swappiness=10"]),
        ("/usr/sbin/sysctl", vec!["--system"]),
        ("/usr/bin/localectl", vec!["set-locale", "LANG=C.UTF-8"]),
        ("/usr/bin/timedatectl", vec!["set-timezone", "UTC"]),
        ("/usr/bin/hostnamectl", vec!["set-hostname", "web01"]),
        ("/usr/sbin/modprobe", vec!["--", "dummy"]),
        ("/usr/sbin/tuned-adm", vec!["profile", "balanced"]),
        ("/usr/bin/update-crypto-policies", vec!["--set", "FUTURE"]),
        (
            "/usr/bin/busctl",
            vec![
                "--system",
                "call",
                "org.freedesktop.NetworkManager",
                "/org/freedesktop/NetworkManager",
                "org.freedesktop.NetworkManager",
                "CheckpointCreate",
            ],
        ),
        ("/usr/bin/dnf", vec!["-q", "module", "list"]),
    ] {
        let c = rec(p, &a);
        assert!(mutation(&c).is_some(), "{p} {a:?}");
        assert!(!observation(&c), "{p} {a:?}");
    }
    // An unknown program is neither listed as an observation nor safe, and
    // an abbreviated nmcli form is not an observation either.
    assert!(!observation(&rec("/usr/local/bin/anything", &[])));
    assert!(!observation(&rec("/usr/bin/nmcli", &["con", "up", "x"])));
}

fn registry(dir: &Path) -> TargetRegistry {
    let p = dir.join("targets.toml");
    std::fs::write(
        &p,
        "[targets.web01]\nhost = \"192.0.2.10\"\nuser = \"admin\"\nknown_hosts = \"/nonexistent/known_hosts\"\nsudo = true\n",
    )
    .unwrap();
    TargetRegistry::load(&p).unwrap()
}

/// A host with nothing the manifest wants yet: every resource would change.
fn fake() -> FakeTarget {
    let mut t = FakeTarget::ubuntu2404()
        .as_root()
        .with_fake_fs()
        .with_fs_file("/etc/app.conf", "old\n");
    t.services.insert(
        "nginx.service".into(),
        ("loaded".into(), "inactive".into(), "disabled".into()),
    );
    t
}

/// The core resource types MCP accepts, each wanting a change, and a command
/// (the types added later are checked one by one below).
const CHANGING: &str = "version: 1
resources:
  - id: f
    type: file
    with: { path: /etc/app.conf, content: \"new\\n\", mode: \"0600\" }
  - id: d
    type: directory
    with: { path: /etc/appd }
  - id: l
    type: link
    with: { path: /etc/app-link, target: /etc/app.conf }
  - id: p
    type: package
    with: { name: nginx, state: present }
  - id: s
    type: service
    with: { name: nginx.service, state: running, enabled: true }
  - id: g
    type: group
    with: { name: appg }
  - id: u
    type: user
    with: { name: appu, group: appg }
  - id: c
    type: command
    with: { program: /usr/bin/touch, args: [/etc/marker] }
";

fn call(reg: &TargetRegistry, tool: &str, args: Value) -> Value {
    let msg = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": tool, "arguments": args },
    });
    handle(&msg, reg).expect("a response")
}

fn is_error(r: &Value) -> bool {
    r.get("error").is_some() || r["result"]["isError"] == json!(true)
}

fn body(r: &Value) -> Value {
    serde_json::from_str(r["result"]["content"][0]["text"].as_str().unwrap_or("{}"))
        .unwrap_or(Value::Null)
}

#[test]
fn plan_host_is_plan_mode_without_a_permit_and_sends_no_mutation() {
    let dir = tempfile::tempdir().unwrap();
    let reg = registry(dir.path());
    reset(Some(fake()));
    let r = call(
        &reg,
        "sinter_plan_host",
        json!({"manifest": CHANGING, "target": "web01"}),
    );
    assert!(!is_error(&r), "{r}");
    assert_eq!(
        engines(),
        [(Mode::Plan, false)],
        "Mode::Plan, no mutation permit"
    );
    let b = body(&r);
    assert_eq!(b["mode"], "plan");
    // The plan does see the changes it would make, so the observations ran.
    let changed = b["resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|x| x["change"] != "none")
        .count();
    assert!(changed >= 6, "{b}");
    let cs = commands();
    assert_observation_only(&cs);
    // The observations of every resource type ran (package, service,
    // account and file observations), so the check above saw real work.
    let progs: std::collections::BTreeSet<&str> = cs
        .iter()
        .map(|c| c.program.rsplit('/').next().unwrap_or(""))
        .collect();
    for p in ["dpkg-query", "systemctl", "getent", "stat"] {
        assert!(progs.contains(p), "{p} not observed: {progs:?}");
    }
    eprintln!("plan_host commands: {} ({:?})", cs.len(), progs);
    // The command resource was never executed.
    assert!(!cs.iter().any(|c| c.args.iter().any(|a| a == "/etc/marker")));
}

#[test]
fn audit_host_is_plan_mode_without_a_permit_and_sends_no_mutation() {
    let dir = tempfile::tempdir().unwrap();
    let reg = registry(dir.path());
    reset(Some(fake()));
    let r = call(
        &reg,
        "sinter_audit_host",
        json!({"manifest": CHANGING, "target": "web01"}),
    );
    assert!(!is_error(&r), "{r}");
    assert_eq!(engines(), [(Mode::Plan, false)]);
    let b = body(&r);
    let statuses: Vec<String> = b["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| format!("{}={}", x["id"], x["status"]))
        .collect();
    assert!(
        statuses
            .iter()
            .any(|s| s.contains("NOT_AUDITABLE") || s.contains("not_auditable")),
        "{statuses:?}"
    );
    let cs = commands();
    assert_observation_only(&cs);
    assert!(!cs.iter().any(|c| c.args.iter().any(|a| a == "/etc/marker")));
}

/// Re-audit N-01: an audit takes no backup, so a recipe whose
/// `backup.paths` cover a secret (its own sensitive file and the host's SSH
/// host keys) is audited, not refused by the backup secret boundary; plan of
/// the same recipe still is refused before anything runs.
#[test]
fn audit_host_is_not_refused_by_the_backup_secret_boundary() {
    const BACKUP_SECRET: &str = "version: 1
backup:
  paths: [/etc]
resources:
  - id: k
    type: file
    sensitive: true
    with: { path: /etc/app.key, content: \"synthetic\\n\", mode: \"0600\" }
";
    let dir = tempfile::tempdir().unwrap();
    let reg = registry(dir.path());
    reset(Some(fake()));
    let r = call(
        &reg,
        "sinter_audit_host",
        json!({"manifest": BACKUP_SECRET, "target": "web01"}),
    );
    assert!(!is_error(&r), "{r}");
    assert!(!r.to_string().contains("backup_covers_secret"), "{r}");
    assert_eq!(engines(), [(Mode::Plan, false)]);
    assert_observation_only(&commands());
    reset(Some(fake()));
    let r = call(
        &reg,
        "sinter_plan_host",
        json!({"manifest": BACKUP_SECRET, "target": "web01"}),
    );
    assert!(is_error(&r), "{r}");
    assert!(r.to_string().contains("backup_covers_secret"), "{r}");
    assert!(commands().is_empty(), "plan ran commands before refusing");
}

#[test]
fn an_apply_mode_engine_is_refused_by_the_audit_runner() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("m.yaml");
    std::fs::write(&p, CHANGING).unwrap();
    let model = load_model(&p).unwrap();
    let opts = RunOptions {
        mode: Mode::Apply,
        sudo: false,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(fake()),
    };
    let mut e = Engine::new(model, opts).unwrap();
    assert!(
        e.fs.mutation_permit().is_ok(),
        "an apply engine has a permit"
    );
    assert!(
        run_audit(e).is_err(),
        "run_audit refuses a mutation-capable engine"
    );
    // The host tools themselves never build one: their engines above are
    // Mode::Plan, and the source of both tools names only Mode::Plan.
    let src = include_str!("mcp.rs");
    assert!(
        !src.contains("Mode::Apply"),
        "src/mcp.rs must not name Mode::Apply"
    );
}

/// Manifests every host tool refuses before it connects, with a fragment of
/// the refusal each must give (the reason, not just any error).
fn refused_manifests() -> Vec<(&'static str, String)> {
    let r = |ty: &str, with: &str| {
        format!("version: 1\nresources:\n  - id: x\n    type: {ty}\n    with: {{ {with} }}\n")
    };
    vec![
        ("plugins", "version: 1\nplugins:\n  - id: firewalld\n    version: 0.3.0\nresources:\n  - id: x\n    type: firewalld.service\n    with: { zone: public, service: http }\n".to_string()),
        ("include", "version: 1\ninclude:\n  - other.yaml\nresources: []\n".to_string()),
        ("allow_writable_parents", "version: 1\nallow_writable_parents: [/opt/synthetic-app]\nresources:\n  - id: x\n    type: file\n    with: { path: /opt/synthetic-app/x, content: y }\n".to_string()),
        // v1.22.0 (DESIGN §1.6): an administrator allowance is never given
        // over MCP, for any rule.
        ("accept_risk writable-parent", "version: 1\nresources:\n  - id: x\n    type: file\n    accept_risk: [writable-parent]\n    with: { path: /opt/synthetic-app/x, content: y }\n".to_string()),
        ("accept_risk package-trust", "version: 1\nresources:\n  - id: x\n    type: ini_file\n    accept_risk: [package-trust]\n    with: { path: /etc/dnf/dnf.conf, section: main, key: gpgcheck, value: \"0\" }\n".to_string()),
        ("source", r("file", "path: /etc/x, source: /etc/shadow")),
        ("content secret", r("file", "path: /etc/x, content: { secret: s.age }")),
        ("password_hash secret", r("user", "name: appu, password_hash: { secret: s.age }")),
        ("shadow lock", r("user", "name: appu, password_locked: true")),
        ("shadow aging", r("user", "name: appu, password_aging: { max_days: 90 }")),
        ("shadow expiry", r("user", "name: appu, expires: never")),
        ("password_verifier secret", r("postgresql_role", "name: app, password_verifier: { secret: s.age }")),
        ("unknown type", r("bogus", "name: x")),
        ("firewalld type without plugin", r("firewalld.service", "zone: public, service: http")),
        ("systemd_timer", r("systemd_timer", "name: backup, on_calendar: daily")),
        ("file_merge", r("file_merge", "path: /etc/x, merge: line, line: x")),
        ("crypto_policy", r("crypto_policy", "policy: FUTURE")),
        ("hostname", r("hostname", "name: web01")),
        ("tuned", r("tuned", "profile: balanced")),
        ("kernel_module", r("kernel_module", "name: dummy")),
        (
            "selinux_boolean",
            r("selinux_boolean", "name: httpd_can_network_connect, value: true"),
        ),
        (
            "selinux_fcontext",
            r("selinux_fcontext", "target: /srv/a, setype: var_t"),
        ),
        (
            "selinux_port",
            r("selinux_port", "port: 8181, setype: http_port_t"),
        ),
        ("malformed", "version: 1\nresources: [\n".to_string()),
        ("not a mapping", "- just\n- a list\n".to_string()),
    ]
}

#[test]
fn refused_manifests_never_reach_the_host() {
    let dir = tempfile::tempdir().unwrap();
    let reg = registry(dir.path());
    for tool in ["sinter_plan_host", "sinter_audit_host"] {
        for (what, m) in refused_manifests() {
            reset(Some(fake()));
            let r = call(&reg, tool, json!({"manifest": m, "target": "web01"}));
            assert!(is_error(&r), "{tool} accepted {what}: {r}");
            let msg = body(&r)["error"]["message"]
                .as_str()
                .unwrap_or("")
                .to_string();
            let want = match what {
                "plugins" => "plugins",
                "include" => "include",
                "allow_writable_parents" => "allow_writable_parents",
                "accept_risk writable-parent" | "accept_risk package-trust" => {
                    "may not use \"accept_risk:\""
                }
                "source" => "source",
                "content secret" | "password_hash secret" | "password_verifier secret" => "decrypt",
                "shadow lock" | "shadow aging" | "shadow expiry" => "(shadow) is not read over MCP",
                "unknown type" | "firewalld type without plugin" => "unknown resource type",
                "systemd_timer" => "systemd_timer",
                "file_merge" => "file_merge",
                "crypto_policy" => "crypto_policy",
                "hostname" => "hostname",
                "tuned" => "tuned",
                "kernel_module" => "kernel_module",
                "selinux_boolean" => "selinux_boolean",
                "selinux_fcontext" => "selinux_fcontext",
                "selinux_port" => "selinux_port",
                _ => "",
            };
            assert!(
                msg.contains(want),
                "{tool} {what}: refused for another reason: {msg}"
            );
            assert!(fake_left(), "{tool} connected for {what}");
            assert!(
                engines().is_empty() && commands().is_empty(),
                "{tool} {what}"
            );
        }
    }
}

#[test]
fn caller_supplied_connection_details_and_unknown_arguments_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let reg = registry(dir.path());
    let ok = "version: 1\nresources: []\n";
    for tool in ["sinter_plan_host", "sinter_audit_host"] {
        for extra in [
            json!({"host": "203.0.113.9"}),
            json!({"port": 2222}),
            json!({"user": "root"}),
            json!({"sudo": false}),
            json!({"sudo": true}),
            json!({"known_hosts": "/dev/null"}),
            json!({"identity": "/tmp/key"}),
            json!({"identity_files": ["/tmp/key"]}),
            json!({"mode": "apply"}),
            json!({"approval": "x"}),
            json!({"anything": 1}),
        ] {
            reset(Some(fake()));
            let mut args = json!({"manifest": ok, "target": "web01"});
            for (k, v) in extra.as_object().unwrap() {
                args[k] = v.clone();
            }
            let r = call(&reg, tool, args.clone());
            assert!(is_error(&r), "{tool} accepted {extra}: {r}");
            assert!(body(&r).to_string().contains("unexpected parameter"), "{r}");
            assert!(
                fake_left() && engines().is_empty(),
                "{tool} connected with {extra}"
            );
        }
        // Unknown and malformed target names: refused, never a hostname.
        for target in ["web02", "192.0.2.10", "web01;reboot", "", "../x"] {
            reset(Some(fake()));
            let r = call(&reg, tool, json!({"manifest": ok, "target": target}));
            assert!(is_error(&r), "{tool} accepted target {target:?}");
            assert!(fake_left(), "{tool} connected for target {target:?}");
        }
    }
}

#[test]
fn unknown_tools_never_reach_the_host() {
    let dir = tempfile::tempdir().unwrap();
    let reg = registry(dir.path());
    for name in [
        "sinter_apply",
        "sinter_apply_host",
        "sinter_discover",
        "sinter_approve",
        "sinter_approvals",
        "sinter_plugin_install",
        "sinter_plugin_remove",
        "sinter_serve",
        "sinter_exec",
        "sinter_command",
        "",
    ] {
        reset(Some(fake()));
        let r = call(&reg, name, json!({"manifest": CHANGING, "target": "web01"}));
        assert!(is_error(&r), "{name}: {r}");
        assert!(fake_left() && engines().is_empty(), "{name} connected");
    }
    // The surface stays eight tools, each annotated read-only.
    assert_eq!(tool_names().len(), 8);
    for t in tools() {
        assert_eq!(
            t["annotations"]["readOnlyHint"],
            json!(true),
            "{}",
            t["name"]
        );
        assert_eq!(
            t["annotations"]["destructiveHint"],
            json!(false),
            "{}",
            t["name"]
        );
    }
}

#[test]
fn the_other_tools_keep_ignoring_unknown_arguments() {
    // Compatibility (documented): only the two host tools refuse unknown
    // arguments; the other six ignore them, as they always did.
    let dir = tempfile::tempdir().unwrap();
    let reg = registry(dir.path());
    let m = "version: 1\nresources: []\n";
    let os = "ID=ubuntu\nVERSION_ID=\"24.04\"\nNAME=\"Ubuntu\"\nID_LIKE=debian\n";
    for (tool, args) in [
        ("sinter_get_version", json!({"extra": 1})),
        ("sinter_list_targets", json!({"extra": 1})),
        (
            "sinter_classify_platform",
            json!({"os_release": os, "extra": 1}),
        ),
        (
            "sinter_validate_manifest",
            json!({"manifest": m, "extra": 1}),
        ),
        (
            "sinter_inspect_manifest",
            json!({"manifest": m, "extra": 1}),
        ),
        (
            "sinter_plan",
            json!({"manifest": m, "target": "ubuntu2404", "extra": 1}),
        ),
    ] {
        reset(None);
        let r = call(&reg, tool, args);
        assert!(!is_error(&r), "{tool}: {r}");
    }
}

// ---------------------------------------------------------------------------
// v1.17.0 Phase 1b: resource types offered read-only over MCP
// ---------------------------------------------------------------------------

/// The built-in types MCP refuses, and only those: every other built-in type
/// is offered (so a new built-in type is offered only after it is added to
/// one of the two lists here, with its own boundary test below).
#[test]
fn the_refused_types_are_exactly_the_listed_ones() {
    const REFUSED: &[&str] = &[
        "systemd_timer",
        "file_merge",
        "ini_file",
        "crypto_policy",
        "hostname",
        "kernel_module",
        "tuned",
        "selinux_boolean",
        "selinux_fcontext",
        "selinux_port",
    ];
    const OFFERED: &[&str] = &[
        "file",
        "directory",
        "link",
        "template",
        "command",
        "package",
        "service",
        "nm_connection",
        "dnf_repository",
        "dnf_module",
        "sysctl",
        "timezone",
        "locale",
        "postgresql_role",
        "user",
        "group",
    ];
    for t in crate::plugin::BUILTIN_RESOURCE_TYPES {
        let refused = mcp_refused_type(t).is_some();
        assert_eq!(refused, REFUSED.contains(t), "{t}");
        assert!(REFUSED.contains(t) ^ OFFERED.contains(t), "{t} unlisted");
    }
    assert_eq!(
        REFUSED.len() + OFFERED.len(),
        crate::plugin::BUILTIN_RESOURCE_TYPES.len()
    );
}

/// A synthetic value placed in what the target holds; it must never appear
/// in what a host tool returns.
const REPO_SECRET: &str = "SYNTHETIC-REPO-SECRET-0001";

/// One offered type: a manifest that wants a change on `target`, the
/// program whose observation must have run, and the id of the resource.
struct Case {
    ty: &'static str,
    manifest: String,
    target: fn() -> FakeTarget,
    /// The program plan's observation must have run, then audit's.
    observed: [&'static str; 2],
}

fn dnf_rocky9() -> FakeTarget {
    let mut t = FakeTarget::rocky9()
        .as_root()
        .with_fake_fs()
        .with_fs_dir("/usr/bin")
        .with_fs_dir("/etc/yum.repos.d")
        .with_fs_dir("/etc/dnf")
        .with_fs_dir("/etc/dnf/modules.d");
    t.fs.as_mut()
        .unwrap()
        .put_symlink("/usr/bin/dnf", "dnf-3", 0, 0);
    t
}

fn offered_cases() -> Vec<Case> {
    let m = |ty: &str, with: &str| {
        format!("version: 1\nresources:\n  - id: x\n    type: {ty}\n    with: {{ {with} }}\n")
    };
    vec![
        Case {
            ty: "dnf_repository",
            manifest: m(
                "dnf_repository",
                "name: crb, file: /etc/yum.repos.d/rocky.repo, enabled: true",
            ),
            target: || {
                dnf_rocky9().with_fs_file(
                    "/etc/yum.repos.d/rocky.repo",
                    &format!(
                        "[crb]\nname=CRB\nbaseurl=https://repo.example.invalid/crb/\ngpgcheck=1\nenabled=0\n\n[private]\nname=P\nbaseurl=https://repo.example.invalid/p/\nusername=synthetic\npassword={REPO_SECRET}\n"
                    ),
                )
            },
            observed: ["cat", "cat"],
        },
        Case {
            ty: "dnf_module",
            manifest: m("dnf_module", "name: nodejs, stream: \"20\", state: enabled"),
            target: dnf_rocky9,
            observed: ["stat", "stat"],
        },
        Case {
            ty: "sysctl",
            manifest: m("sysctl", "name: vm.swappiness, value: 10"),
            target: || {
                FakeTarget::ubuntu2404()
                    .as_root()
                    .with_fake_fs()
                    .with_sysctl(&[("vm.swappiness", "60")])
            },
            observed: ["sysctl", "sysctl"],
        },
        Case {
            ty: "timezone",
            manifest: m("timezone", "name: Asia/Tokyo"),
            target: || {
                FakeTarget::rocky9()
                    .as_root()
                    .with_fake_fs()
                    .with_timezones(&["UTC", "Asia/Tokyo"], Some("UTC"))
            },
            observed: ["readlink", "readlink"],
        },
        Case {
            ty: "locale",
            manifest: m("locale", "lang: en_US.UTF-8"),
            target: || {
                FakeTarget::rocky9()
                    .as_root()
                    .with_fake_fs()
                    .with_locales(&["C", "C.utf8", "en_US.utf8"], Some("LANG=C.UTF-8\n"))
            },
            observed: ["locale", "cat"],
        },
        Case {
            ty: "nm_connection",
            manifest: m(
                "nm_connection",
                "name: lan, ifname: eth1, ipv4: { method: manual, addresses: [192.0.2.10/24] }",
            ),
            target: || {
                let mut n = crate::fakesys::FakeNm::default();
                n.add(crate::fakesys::FakeNm::profile("lan", "eth1"));
                FakeTarget::ubuntu2404()
                    .as_root()
                    .with_nm(std::sync::Arc::new(std::sync::Mutex::new(n)))
            },
            observed: ["nmcli", "nmcli"],
        },
    ]
}

/// A modern-era server state over the same registry file.
fn modern_state(dir: &Path) -> modern::ServerState {
    modern::ServerState {
        targets: registry(dir),
        skills: None,
        operate: None,
        allowed_tools: None,
    }
}

/// The same call through the 2026-07-28 path (`_meta`): both eras share
/// `call_tool`, so the payload is the same.
fn call_modern(state: &modern::ServerState, tool: &str, args: Value) -> Value {
    let msg = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": tool,
            "arguments": args,
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": modern::MODERN_VERSION,
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "0" }
            }
        },
    });
    let mut frames = process_frame(msg, state);
    assert_eq!(frames.len(), 1, "{frames:?}");
    frames.remove(0)
}

#[test]
fn offered_types_plan_and_audit_on_a_host_with_observations_only() {
    let dir = tempfile::tempdir().unwrap();
    let reg = registry(dir.path());
    let state = modern_state(dir.path());
    for case in offered_cases() {
        let ty = case.ty;
        for tool in ["sinter_plan_host", "sinter_audit_host"] {
            reset(Some((case.target)()));
            let args = json!({"manifest": case.manifest, "target": "web01"});
            let r = call(&reg, tool, args.clone());
            assert!(!is_error(&r), "{tool} {ty}: {r}");
            assert_eq!(engines(), [(Mode::Plan, false)], "{tool} {ty}");
            let b = body(&r);
            let res = &b["resources"][0];
            assert_eq!(res["type"], ty, "{tool}: {b}");
            // The observation ran and saw the host differ from the manifest.
            if tool == "sinter_plan_host" {
                assert_eq!(res["change"], "changed", "{tool} {ty}: {b}");
                // F-02: no textual content crosses the host boundary.
                for x in b["resources"].as_array().unwrap() {
                    assert_ne!(x["diff"]["kind"], "text", "{tool} {ty}: {b}");
                }
            } else {
                assert_eq!(res["status"], "DRIFT", "{tool} {ty}: {b}");
            }
            let cs = commands();
            assert_observation_only(&cs);
            let want = case.observed[usize::from(tool == "sinter_audit_host")];
            assert!(
                cs.iter()
                    .any(|c| c.program.rsplit('/').next() == Some(want)),
                "{tool} {ty}: {want} not observed: {cs:?}"
            );
            let raw = r.to_string();
            assert!(!raw.contains(REPO_SECRET), "{tool} {ty} leaked: {raw}");
            // Both protocol eras give the same payload for the same call.
            reset(Some((case.target)()));
            let rm = call_modern(&state, tool, args);
            assert_eq!(rm["result"]["isError"], json!(false), "{tool} {ty}: {rm}");
            assert_eq!(
                rm["result"]["content"][0]["text"], r["result"]["content"][0]["text"],
                "{tool} {ty}: legacy and modern payloads differ"
            );
            assert_observation_only(&commands());
        }
    }
}

#[test]
fn a_repository_file_with_credentials_is_redacted_in_plan_and_audit() {
    // The declared section is fine, but the file holds credentials: the
    // whole resource is sensitive, so neither the old nor the new value of a
    // key is shown, and the synthetic password never is.
    let dir = tempfile::tempdir().unwrap();
    let reg = registry(dir.path());
    let manifest = "version: 1\nresources:\n  - id: x\n    type: dnf_repository\n    with: { name: private, file: /etc/yum.repos.d/rocky.repo, enabled: false }\n";
    let content = format!(
        "[private]\nname=P\nbaseurl=https://repo.example.invalid/p/\nusername=synthetic\npassword={REPO_SECRET}\nenabled=1\n"
    );
    for tool in ["sinter_plan_host", "sinter_audit_host"] {
        reset(Some(
            dnf_rocky9().with_fs_file("/etc/yum.repos.d/rocky.repo", &content),
        ));
        let r = call(&reg, tool, json!({"manifest": manifest, "target": "web01"}));
        assert!(!is_error(&r), "{tool}: {r}");
        let b = body(&r);
        let res = &b["resources"][0];
        assert_eq!(res["sensitive"], true, "{tool}: {b}");
        if tool == "sinter_plan_host" {
            assert_eq!(res["change"], "changed", "{b}");
            assert_eq!(res["diff"]["kind"], "redacted", "{b}");
        } else {
            assert_eq!(res["status"], "DRIFT", "{b}");
            for d in res["details"].as_array().unwrap() {
                assert_eq!(d["observed"], "[redacted]", "{b}");
            }
        }
        assert!(!r.to_string().contains(REPO_SECRET), "{tool}: {r}");
        assert_observation_only(&commands());
    }
}

#[test]
fn refused_types_are_refused_on_both_protocol_eras() {
    let dir = tempfile::tempdir().unwrap();
    let reg = registry(dir.path());
    let state = modern_state(dir.path());
    for (ty, _) in MCP_REFUSED_TYPES {
        let m =
            format!("version: 1\nresources:\n  - id: x\n    type: {ty}\n    with: {{ name: x }}\n");
        for tool in [
            "sinter_validate_manifest",
            "sinter_inspect_manifest",
            "sinter_plan_host",
            "sinter_audit_host",
        ] {
            reset(Some(fake()));
            let r = call_modern(&state, tool, json!({"manifest": m, "target": "web01"}));
            let legacy = call(&reg, tool, json!({"manifest": m, "target": "web01"}));
            assert!(is_error(&legacy), "{tool} {ty}: {legacy}");
            assert_eq!(
                legacy["result"]["content"][0]["text"], r["result"]["content"][0]["text"],
                "{tool} {ty}: legacy and modern refusals differ"
            );
            let text = r["result"]["content"][0]["text"].as_str().unwrap_or("");
            assert_eq!(r["result"]["isError"], json!(true), "{tool} {ty}: {r}");
            assert!(
                text.contains(&format!("may not use the {ty} resource type")),
                "{tool} {ty}: {text}"
            );
            assert!(fake_left() && engines().is_empty(), "{tool} {ty} connected");
        }
    }
}

// ---------------------------------------------------------------------------
// v1.18.0 R0 (Owner decision OD-2 plan A, 2026-12-06): a real-host MCP output
// never shows the value of `boot.id`; its status and an explicit marker stay.
// The CLI documents and the facts the run holds are unchanged.
// ---------------------------------------------------------------------------

/// A manifest that references `boot.id`, `kernel.version` and
/// `uptime_seconds` (only in `when`, so no diff carries a value).
const BOOT_REF: &str = "version: 1
resources:
  - id: f
    type: file
    when: facts.boot.id != \"\" && facts.kernel.version != \"\" && facts.uptime_seconds >= 0
    with: { path: /etc/app.conf, content: \"new\\n\" }
";

fn record<'a>(b: &'a Value, name: &str) -> Option<&'a Value> {
    b["fact_records"]
        .as_array()
        .expect("fact_records")
        .iter()
        .find(|r| r["name"] == name)
}

fn plan_host_body(manifest: &str, t: FakeTarget) -> (Value, String) {
    let dir = tempfile::tempdir().unwrap();
    let reg = registry(dir.path());
    reset(Some(t));
    let r = call(
        &reg,
        "sinter_plan_host",
        json!({"manifest": manifest, "target": "web01"}),
    );
    assert!(!is_error(&r), "{r}");
    let raw = r["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    (body(&r), raw)
}

#[test]
fn r0_plan_host_withholds_a_referenced_boot_id_and_keeps_the_other_facts() {
    let (b, raw) = plan_host_body(BOOT_REF, fake());
    let rec = record(&b, "boot.id").expect("a boot.id record: the recipe references it");
    assert_eq!(rec["status"], "ok", "{rec}");
    assert_eq!(rec["value_withheld"], true, "{rec}");
    assert!(rec.get("value").is_none(), "{rec}");
    assert_eq!(rec["source"], "/proc/sys/kernel/random/boot_id", "{rec}");
    // No derived value either: the boot id appears nowhere in the output.
    assert!(!raw.contains(crate::executor::FAKE_BOOT_ID), "{raw}");
    // kernel.version and uptime_seconds are shown as before (OD-2).
    for name in ["kernel.version", "uptime_seconds"] {
        let r = record(&b, name).expect(name);
        assert!(r.get("value_withheld").is_none(), "{r}");
        if r["status"] == "ok" {
            assert!(r.get("value").is_some(), "{r}");
        }
    }
}

#[test]
fn r0_plan_host_lists_no_unreferenced_boot_id() {
    let (b, raw) = plan_host_body(CHANGING, fake());
    assert!(record(&b, "boot.id").is_none(), "{b}");
    assert!(!raw.contains(crate::executor::FAKE_BOOT_ID));
}

#[test]
fn r0_plan_host_keeps_the_cause_of_an_unavailable_boot_id() {
    let (b, _) = plan_host_body(BOOT_REF, fake().without_boot_id());
    let rec = record(&b, "boot.id").expect("a boot.id record");
    assert_eq!(rec["status"], "unavailable", "{rec}");
    assert!(rec["cause"].is_string(), "{rec}");
    assert!(
        rec.get("value").is_none() && rec.get("value_withheld").is_none(),
        "{rec}"
    );
}

#[test]
fn r0_the_cli_document_and_the_offline_plan_keep_the_boot_id_value() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("r.yaml");
    std::fs::write(&p, BOOT_REF).unwrap();
    let model = crate::model::load_model(&p).unwrap();
    let report = Engine::new(
        model,
        RunOptions {
            mode: Mode::Plan,
            sudo: true,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(fake()),
        },
    )
    .unwrap()
    .run()
    .unwrap();
    // The facts the run holds keep the value (SR1, inputs digests).
    assert!(matches!(
        report
            .facts
            .records
            .get(&crate::facts::FactName::BootId)
            .map(|r| &r.status),
        Some(crate::facts::FactStatus::Ok(_))
    ));
    let boot = |v: &Value| {
        v["fact_records"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == "boot.id")
            .cloned()
            .unwrap()
    };
    // CLI plan/apply JSON: unchanged.
    let cli = crate::output::run_report_json(&report, "plan");
    assert_eq!(boot(&cli)["value"], crate::executor::FAKE_BOOT_ID);
    assert!(boot(&cli).get("value_withheld").is_none());
    // The offline MCP plan (synthetic facts) is unchanged; the host form
    // withholds the value.
    assert_eq!(
        boot(&plan_report_json(&report, false))["value"],
        crate::executor::FAKE_BOOT_ID
    );
    let host = plan_report_json(&report, true);
    assert!(boot(&host).get("value").is_none());
    assert_eq!(boot(&host)["value_withheld"], true);
    // Idempotent: masking a masked array again changes nothing.
    assert_eq!(
        withhold_fact_values(host["fact_records"].clone()),
        host["fact_records"]
    );
}

#[test]
fn r0_a_boot_id_collected_only_for_the_run_is_never_listed() {
    use crate::facts::{FactName, FactRecord, FactStatus};
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("r.yaml");
    std::fs::write(&p, BOOT_REF).unwrap();
    let model = crate::model::load_model(&p).unwrap();
    let mut report = Engine::new(
        model,
        RunOptions {
            mode: Mode::Plan,
            sudo: true,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(fake()),
        },
    )
    .unwrap()
    .run()
    .unwrap();
    // As an approval re-plan of a recipe that does not reference it
    // collects it (SR1): recorded, but unlisted.
    let rec: FactRecord = report.facts.records[&FactName::BootId].clone();
    assert!(matches!(rec.status, FactStatus::Ok(_)));
    report.facts.unlisted.insert(FactName::BootId);
    for v in [
        plan_report_json(&report, true),
        plan_report_json(&report, false),
        crate::output::run_report_json(&report, "apply"),
    ] {
        let t = v.to_string();
        assert!(!t.contains("\"boot.id\""), "{t}");
        assert!(!t.contains(crate::executor::FAKE_BOOT_ID), "{t}");
    }
    // The record itself stays for SR1.
    assert_eq!(report.facts.records[&FactName::BootId], rec);
}

// ---------------------------------------------------------------------------
// v1.18.0 F3 probes over MCP (design §10.6, OD-F2 (a))
// ---------------------------------------------------------------------------

/// `web01` with `probe_paths = ["/srv/**"]`.
fn registry_with_probe_paths(dir: &Path) -> TargetRegistry {
    let p = dir.join("targets.toml");
    std::fs::write(
        &p,
        "[targets.web01]\nhost = \"192.0.2.10\"\nuser = \"admin\"\nknown_hosts = \"/nonexistent/known_hosts\"\nsudo = true\nprobe_paths = [\"/srv/**\"]\n",
    )
    .unwrap();
    TargetRegistry::load(&p).unwrap()
}

/// A probed host: `/srv/data` (empty) and a link whose target is a canary.
fn probe_fake() -> FakeTarget {
    let mut t = fake();
    let fs = t.fs.as_mut().unwrap();
    fs.mkdir_node("/srv", 0o755, 0, 0);
    fs.mkdir_node("/srv/data", 0o750, 0, 0);
    fs.put_symlink("/srv/link", "/srv/CANARY-LINK-TARGET", 0, 0);
    t
}

const PROBED: &str = "version: 1
probes:
  d:
    type: directory
    path: /srv/data
  l:
    type: symlink
    path: /srv/link
resources:
  - id: f
    type: file
    when: probes.d.empty && probes.l.kind == \"symlink\"
    with: { path: /etc/app.conf, content: \"new\\n\" }
";

#[test]
fn f3_probes_inside_probe_paths_run_read_only_and_never_reach_the_output() {
    let dir = tempfile::tempdir().unwrap();
    let reg = registry_with_probe_paths(dir.path());
    for tool in ["sinter_plan_host", "sinter_audit_host"] {
        reset(Some(probe_fake()));
        let r = call(&reg, tool, json!({"manifest": PROBED, "target": "web01"}));
        assert!(!is_error(&r), "{tool}: {r}");
        assert_eq!(engines(), [(Mode::Plan, false)], "{tool}");
        let cs = commands();
        assert_observation_only(&cs);
        // The probes ran: the first entry of /srv/data and the link target.
        assert!(
            cs.iter().any(|c| c.program.ends_with("/find")
                && c.args.first().map(String::as_str) == Some("/srv/data")),
            "{tool}: no probe observation"
        );
        let text = r.to_string();
        assert!(!text.contains("CANARY-LINK-TARGET"), "{tool}: {text}");
        assert!(!text.contains("probe_records"), "{tool}: {text}");
        let b = body(&r);
        let f = &b["resources"][0];
        // The condition was true (the probes were read): the file is planned
        // or drifted, not skipped.
        assert_ne!(f["status"], "not_applicable", "{tool}: {b}");
        assert_ne!(f["change"], "none", "{tool}: {b}");
    }
}

#[test]
fn f3_probes_outside_the_profile_are_refused_before_contact() {
    let dir = tempfile::tempdir().unwrap();
    let plain = registry(dir.path());
    let dir2 = tempfile::tempdir().unwrap();
    let scoped = registry_with_probe_paths(dir2.path());
    let probe = |decl: &str, when: &str| {
        format!(
            "version: 1\nprobes:\n  p:\n{decl}resources:\n  - id: f\n    type: file\n    when: {when}\n    with: {{ path: /etc/app.conf, content: \"new\\n\" }}\n"
        )
    };
    let cases: Vec<(&str, &TargetRegistry, String, &str)> = vec![
        (
            "no probe_paths",
            &plain,
            probe("    type: directory\n    path: /srv/data\n", "probes.p.empty"),
            "lists no probe_paths",
        ),
        // M-1 (audit F3PG1A): the empty default allows no probe of any type,
        // including the types without a path.
        (
            "package, no probe_paths",
            &plain,
            probe("    type: package\n    name: openssh-server\n", "probes.p.installed"),
            "lists no probe_paths",
        ),
        (
            "service, no probe_paths",
            &plain,
            probe("    type: service\n    name: sshd\n", "probes.p.exists"),
            "lists no probe_paths",
        ),
        // A pathless type is refused even when probe_paths is set: the path
        // globs cannot bound it.
        (
            "package, probe_paths set",
            &scoped,
            probe("    type: package\n    name: openssh-server\n", "probes.p.installed"),
            "type package has no path",
        ),
        (
            "service, probe_paths set",
            &scoped,
            probe("    type: service\n    name: sshd\n", "probes.p.exists"),
            "type service has no path",
        ),
        (
            "outside probe_paths",
            &scoped,
            probe("    type: directory\n    path: /var/lib/x\n", "probes.p.empty"),
            "outside the target's probe_paths",
        ),
        (
            "always refused path",
            &scoped,
            probe("    type: file\n    path: /etc/ssh/sshd_config\n", "probes.p.kind == \"file\""),
            "always refused",
        ),
        (
            "read",
            &scoped,
            probe("    type: file\n    path: /srv/a\n    read: { max_bytes: 16 }\n", "probes.p.content == \"x\""),
            "read and digest are not available",
        ),
        (
            "digest",
            &scoped,
            probe("    type: file\n    path: /srv/a\n    digest: true\n", "probes.p.sha256 == \"x\""),
            "read and digest are not available",
        ),
        // v1.23.0: a check could look around or connect through the target.
        (
            "checks",
            &scoped,
            "version: 1\nchecks:\n  c: { type: tcp, host: db.example.test, port: 5432 }\n"
                .to_string(),
            "checks are not available over MCP or the Tunnel",
        ),
        (
            "bound outside when",
            &scoped,
            "version: 1\nprobes:\n  p:\n    type: directory\n    path: /srv/data\nresources:\n  - id: f\n    type: file\n    with: { path: /etc/app.conf, content: \"{{ probes.p.mode }}\\n\" }\n".to_string(),
            "used outside a when",
        ),
    ];
    for tool in ["sinter_plan_host", "sinter_audit_host"] {
        for (what, reg, m, want) in &cases {
            reset(Some(probe_fake()));
            let r = call(reg, tool, json!({"manifest": m, "target": "web01"}));
            assert!(is_error(&r), "{tool} accepted {what}: {r}");
            let msg = body(&r)["error"]["message"]
                .as_str()
                .unwrap_or("")
                .to_string();
            assert!(msg.contains(want), "{tool} {what}: {msg}");
            assert!(fake_left(), "{tool} connected for {what}");
            assert!(
                engines().is_empty() && commands().is_empty(),
                "{tool} {what}"
            );
        }
    }
    // The canned plan tool has no target profile: every probe is refused.
    let r = call(
        &plain,
        "sinter_plan",
        json!({"manifest": PROBED, "target": "rocky9"}),
    );
    assert!(is_error(&r), "{r}");
    let msg = body(&r)["error"]["message"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert!(
        msg.contains("probes are not available on this MCP tool"),
        "{msg}"
    );
}

#[test]
fn f3_probe_paths_in_the_targets_file_must_be_absolute() {
    let dir = tempfile::tempdir().unwrap();
    for bad in ["\"srv/**\"", "\"/srv/../etc/**\"", "\"/srv/\\u0001\""] {
        let p = dir.path().join("targets.toml");
        std::fs::write(
            &p,
            format!("[targets.web01]\nhost = \"192.0.2.10\"\nuser = \"admin\"\nknown_hosts = \"/nonexistent/known_hosts\"\nprobe_paths = [{bad}]\n"),
        )
        .unwrap();
        let Err(e) = TargetRegistry::load(&p) else {
            panic!("{bad} loaded")
        };
        assert!(e.message.contains("probe_paths"), "{bad}: {}", e.message);
    }
}

/// v1.22.0 P2D-F04: both host tools report a missing target program, never
/// with the address of the registered target, and stay read-only.
#[test]
fn a_missing_target_program_is_reported_without_the_address() {
    const M: &str = "version: 1
resources:
  - id: tools
    type: package
    with: { name: attr, state: present }
  - id: conf
    type: file
    with: { path: /etc/app.conf, content: \"new\\n\" }
";
    let dir = tempfile::tempdir().unwrap();
    let reg = registry(dir.path());
    for tool in ["sinter_plan_host", "sinter_audit_host"] {
        let mut t = fake();
        t.executables.remove("/usr/bin/getfattr");
        reset(Some(t));
        let r = call(&reg, tool, json!({"manifest": M, "target": "web01"}));
        assert!(!is_error(&r), "{tool}: {r}");
        assert!(!r.to_string().contains("192.0.2.10"), "{tool}: {r}");
        let n = &body(&r)["target_notices"][0];
        assert_eq!(n["tool"], "/usr/bin/getfattr", "{tool}: {r}");
        assert_eq!(n["target"]["address"], "[target]", "{tool}");
        assert_eq!(n["resources"], json!(["conf"]), "{tool}");
        if tool == "sinter_plan_host" {
            assert_eq!(n["deferred_resources"], json!(["conf"]));
            assert_eq!(n["installed_by"]["resource"], "tools");
        } else {
            assert_eq!(n["deferred_resources"], json!([]));
            assert_eq!(n["installed_by"], Value::Null);
        }
        assert_eq!(engines(), [(Mode::Plan, false)]);
        assert_observation_only(&commands());
        // Nothing missing: no such key.
        reset(Some(fake()));
        let r = call(&reg, tool, json!({"manifest": M, "target": "web01"}));
        assert!(body(&r).get("target_notices").is_none(), "{tool}: {r}");
    }
}

/// `--require-target-tools` belongs to `sinter apply` on the terminal: no
/// tool lists it and a request that carries it is refused before contact.
#[test]
fn require_target_tools_is_not_an_mcp_argument() {
    let dir = tempfile::tempdir().unwrap();
    let reg = registry(dir.path());
    let listed = handle(
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        &reg,
    )
    .unwrap()
    .to_string();
    assert!(!listed.contains("require_target_tools") && !listed.contains("require-target-tools"));
    for tool in ["sinter_plan_host", "sinter_audit_host"] {
        for key in ["require_target_tools", "require-target-tools"] {
            reset(Some(fake()));
            let mut args = json!({"manifest": CHANGING, "target": "web01"});
            args[key] = json!(true);
            let r = call(&reg, tool, args);
            assert!(is_error(&r), "{tool} {key}: {r}");
            assert!(fake_left(), "{tool} {key}: connected");
        }
        // Nor is it something a manifest can say.
        reset(Some(fake()));
        let r = call(
            &reg,
            tool,
            json!({"manifest": format!("{CHANGING}require_target_tools: true\n"), "target": "web01"}),
        );
        assert!(is_error(&r), "{tool}: {r}");
        assert!(fake_left(), "{tool}: connected");
    }
}

/// v1.25.0: the runner reports what the lock and the owed handlers of its apply
/// said; the public form has the states and ids, not the free text.
#[test]
fn the_report_of_an_apply_tells_the_lock_and_what_is_owed() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("r.yaml");
    std::fs::write(&p, BOOT_REF).unwrap();
    let mut report = Engine::new(
        crate::model::load_model(&p).unwrap(),
        RunOptions {
            mode: Mode::Plan,
            sudo: true,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(fake()),
        },
    )
    .unwrap()
    .run()
    .unwrap();
    let v = plan_report_json(&report, true);
    assert!(v.get("host_lock").is_none() && v.get("handlers_owed").is_none());
    report.host_lock = Some(crate::applylock::HostLockReport {
        unavailable: Some("LOCK_TEXT".into()),
        ..Default::default()
    });
    report.handlers_owed = Some(crate::owed::Report {
        unknown: Some("OWED_TEXT".into()),
        not_recorded: None,
        entries: vec![crate::owed::Item {
            key: "KEY_TEXT".into(),
            resource: Some("conf".into()),
            handler: Some("h".into()),
            run: "run-a".into(),
            fate: crate::owed::Fate::Kept,
            why: "WHY_TEXT".into(),
        }],
    });
    let full = plan_report_json(&report, false).to_string();
    let public = plan_report_json(&report, true);
    assert!(!full.contains("KEY_TEXT"));
    for t in ["LOCK_TEXT", "OWED_TEXT", "WHY_TEXT"] {
        assert!(full.contains(t), "{t}");
        assert!(!public.to_string().contains(t), "{t}");
    }
    assert_eq!(public["handlers_owed"]["state"], "unknown");
    assert_eq!(public["handlers_owed"]["entries"][0]["result"], "kept");
    assert!(public["host_lock"].is_object());
}
