//! v1.23.0: the running-state checks of audit (`checks:`), the comparison of
//! a file with the last start or reload of the service it notifies (FR-038)
//! and the detail levels, through the production loader and engine on the
//! scripted target. The programs themselves (`ss`, `find`, `curl`, ...) are
//! exercised on a real host, not here.
#![cfg(unix)]

mod common;

use common::*;
use sinter::audit::{run_audit, AuditReport};
use sinter::checks::{CheckResult, CheckStatus as S};
use sinter::engine::{Engine, Mode, RunOptions, TargetSpec};
use sinter::executor::FakeTarget;
use sinter::output::{audit_report_json, render_audit_detail, OutputFormat, RenderOptions};

fn opts(mode: Mode, t: FakeTarget) -> RunOptions {
    RunOptions {
        mode,
        sudo: false,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(t),
    }
}

fn recipe(body: &str) -> std::path::PathBuf {
    write_recipe(&trusted_root("checks"), "r.yaml", body)
}

fn load_err(body: &str) -> String {
    match sinter::model::load_model(&recipe(body)) {
        Ok(_) => panic!("loaded: {body}"),
        Err(e) => e.message,
    }
}

fn audit(body: &str, t: FakeTarget) -> AuditReport {
    let model =
        sinter::model::load_model(&recipe(body)).unwrap_or_else(|e| panic!("{}", e.message));
    run_audit(Engine::new(model, opts(Mode::Plan, t)).unwrap()).unwrap()
}

fn root() -> FakeTarget {
    FakeTarget::rocky9().as_root().with_fake_fs()
}

fn say(t: &mut FakeTarget, line: &str, code: i32, stdout: &str, stderr: &str) {
    t.manager.net.answers.insert(
        line.to_string(),
        (code, stdout.to_string(), stderr.to_string()),
    );
}

/// One check of `body` against scripted answers.
fn one(body: &str, t: FakeTarget) -> CheckResult {
    let r = audit(&format!("version: 1\nchecks:\n  c: {body}\n"), t);
    assert_eq!(r.checks.len(), 1);
    r.checks[0].clone()
}

const SS: &str = "/usr/bin/ss -H -l -n -p -t";
const LISTEN: &str = "\
LISTEN 0 511 0.0.0.0:8443 0.0.0.0:* users:((\"nginx\",pid=20,fd=6),(\"nginx\",pid=21,fd=6))
LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:((\"postgres\",pid=30,fd=5))
LISTEN 0 128 [::]:22 [::]:* users:((\"sshd\",pid=1,fd=3))
";
const SHOW: &str = "/usr/bin/systemctl show --property=ControlGroup --";

fn listening(t: &mut FakeTarget) {
    say(t, SS, 0, LISTEN, "");
    say(
        t,
        &format!("{SHOW} nginx"),
        0,
        "ControlGroup=/system.slice/nginx.service\n",
        "",
    );
    say(
        t,
        &format!("{SHOW} sshd"),
        0,
        "ControlGroup=/system.slice/sshd.service\n",
        "",
    );
    say(t, &format!("{SHOW} stopped"), 0, "ControlGroup=\n", "");
    say(
        t,
        "/usr/bin/cat -- /proc/1/cgroup",
        0,
        "0::/init.scope\n",
        "",
    );
    // cgroup v2 and, on EL 8, the systemd hierarchy of v1.
    say(
        t,
        "/usr/bin/cat -- /proc/20/cgroup",
        0,
        "0::/system.slice/nginx.service\n",
        "",
    );
    say(
        t,
        "/usr/bin/cat -- /proc/21/cgroup",
        0,
        "4:memory:/\n1:name=systemd:/system.slice/nginx.service/worker\n",
        "",
    );
    say(
        t,
        "/usr/bin/cat -- /proc/30/cgroup",
        0,
        "0::/system.slice/nginx.service-other.service\n",
        "",
    );
}

#[test]
fn a_port_is_judged_by_listener_address_and_service() {
    for (body, status, observed, why) in [
        ("{type: port, port: 8443}", S::Pass, "listening (nginx)", ""),
        (
            "{type: port, port: 8443, service: nginx}",
            S::Pass,
            "listening (nginx)",
            "",
        ),
        (
            "{type: port, port: 8443, address: 192.0.2.1}",
            S::Pass,
            "listening (nginx)",
            "",
        ),
        ("{type: port, port: 443}", S::Unhealthy, "not listening", ""),
        (
            "{type: port, port: 5432, address: 192.0.2.1}",
            S::Unhealthy,
            "not listening",
            "",
        ),
        // A unit whose name only starts like the expected one.
        (
            "{type: port, port: 5432, service: nginx}",
            S::Unhealthy,
            "listening (postgres)",
            "not part of nginx",
        ),
        (
            "{type: port, port: 8443, service: stopped}",
            S::Unhealthy,
            "listening (nginx)",
            "no running process",
        ),
        (
            "{type: port, port: 22, service: sshd}",
            S::NotConfirmed,
            "listening (sshd)",
            "socket activation",
        ),
    ] {
        let mut t = root();
        listening(&mut t);
        let c = one(body, t);
        assert_eq!(
            (c.status, c.observed.as_str()),
            (status, observed),
            "{body}: {c:?}"
        );
        assert!(c.reason.unwrap_or_default().contains(why), "{body}");
    }
}

#[test]
fn an_observation_that_fails_is_never_a_pass() {
    // Listeners without process names: not root.
    let mut t = root();
    listening(&mut t);
    say(&mut t, SS, 0, "LISTEN 0 511 *:8443 *:*\n", "");
    let c = one("{type: port, port: 8443, service: nginx}", t);
    assert_eq!(c.status, S::NotConfirmed);
    assert!(c.reason.unwrap().contains("--sudo"));
    // A failed, missing or unreadable program.
    for (code, text) in [(1, ""), (127, ""), (0, "garbage\n")] {
        let mut t = root();
        say(&mut t, SS, code, text, "");
        assert_eq!(one("{type: port, port: 1}", t).status, S::NotConfirmed);
    }
    let mut t = root();
    t.manager.net.ss_stat = Some(Default::default());
    let c = one("{type: port, port: 1}", t);
    assert!(c.reason.unwrap().contains("ss (package"));
}

const FIND: &str = "/usr/bin/find /proc -maxdepth 2 -path /proc/[0-9]*/exe -printf %h %l\\n";

#[test]
fn a_process_is_found_by_its_program_file() {
    let body = "{type: process, program: /usr/sbin/nginx}";
    let real = "/usr/bin/readlink -e -- /usr/sbin/nginx";
    let list =
        "/proc/20 /usr/sbin/nginx\n/proc/21 /usr/sbin/nginx (deleted)\n/proc/9 /usr/sbin/nginx2\n";
    let mut t = root();
    say(&mut t, real, 0, "/usr/sbin/nginx\n", "");
    say(&mut t, FIND, 1, list, "find: gone\n");
    let c = one(body, t);
    assert_eq!(c.status, S::Pass);
    assert_eq!(c.extra[0], ("PID", "20, 21".to_string()));
    assert!(c.extra[1].1.contains("1 of 2"));

    let mut t = root();
    say(&mut t, real, 0, "/usr/sbin/nginx\n", "");
    say(&mut t, FIND, 0, "/proc/9 /usr/sbin/nginx2\n", "");
    assert_eq!(one(body, t).status, S::Unhealthy);

    // Without root an empty answer proves nothing.
    let mut t = FakeTarget::rocky9().with_fake_fs();
    say(&mut t, real, 0, "/usr/sbin/nginx\n", "");
    say(&mut t, FIND, 1, "", "Permission denied\n");
    assert_eq!(one(body, t).status, S::NotConfirmed);
}

#[test]
fn mounts_and_interfaces() {
    let mut t = root();
    t.fs.as_mut().unwrap().mountinfo = Some(
        "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n40 22 8:17 / /data rw,noatime - xfs /dev/sdb1 rw\n"
            .into(),
    );
    for (body, status) in [
        (
            "{type: mount, path: /data, fstype: xfs, options: [rw, noatime]}",
            S::Pass,
        ),
        ("{type: mount, path: /data, options: [ro]}", S::Unhealthy),
        ("{type: mount, path: /data, fstype: ext4}", S::Unhealthy),
        ("{type: mount, path: /other}", S::Unhealthy),
    ] {
        assert_eq!(one(body, t.clone()).status, status, "{body}");
    }
    assert_eq!(
        one("{type: mount, path: /data}", root()).status,
        S::NotConfirmed
    );

    // The options of the file system count too: after an error the kernel
    // turns it read-only there, and the mount still says rw.
    let mut t = root();
    t.fs.as_mut().unwrap().mountinfo =
        Some("40 22 8:17 / /data rw,noatime - xfs /dev/sdb1 ro,prjquota\n".into());
    for (body, status) in [
        ("{type: mount, path: /data, options: [rw]}", S::Unhealthy),
        (
            "{type: mount, path: /data, options: [ro, prjquota]}",
            S::Pass,
        ),
        (
            "{type: mount, path: /data, options: [discard]}",
            S::Unhealthy,
        ),
    ] {
        assert_eq!(one(body, t.clone()).status, status, "{body}");
    }
}

const IP: &str = "/usr/sbin/ip -j addr show";
const LINKS: &str = r#"[{"ifname":"lo","operstate":"UNKNOWN","addr_info":[{"local":"127.0.0.1"}]},
{"ifname":"eth0","operstate":"UP","altnames":["enp1s0"],"addr_info":[{"local":"192.0.2.10"},{"local":"2001:db8::1"}]},
{"ifname":"eth1","operstate":"DOWN","addr_info":[]},{"ifname":"dummy0","operstate":"UNKNOWN","addr_info":[]}]"#;

/// A04: that an interface is not there needs a whole list without it.
#[test]
fn an_interface_is_absent_only_when_the_list_says_so() {
    let mut t = root();
    say(&mut t, IP, 0, LINKS, "");
    for (body, status, observed) in [
        (
            "{type: interface, name: eth0}",
            S::Pass,
            "up, 192.0.2.10, 2001:db8::1",
        ),
        (
            "{type: interface, name: enp1s0}",
            S::Pass,
            "up, 192.0.2.10, 2001:db8::1",
        ),
        (
            "{type: interface, name: eth0, address: 192.0.2.10}",
            S::Pass,
            "up, 192.0.2.10, 2001:db8::1",
        ),
        (
            "{type: interface, name: eth0, address: 192.0.2.1}",
            S::Unhealthy,
            "up, 192.0.2.10, 2001:db8::1",
        ),
        ("{type: interface, name: lo}", S::Pass, "unknown, 127.0.0.1"),
        ("{type: interface, name: eth1}", S::Unhealthy, "down"),
        ("{type: interface, name: dummy0}", S::Unhealthy, "unknown"),
        (
            "{type: interface, name: eth9}",
            S::Unhealthy,
            "no such interface",
        ),
    ] {
        let r = one(body, t.clone());
        assert_eq!(
            (r.status, r.observed.as_str()),
            (status, observed),
            "{body}"
        );
    }
    // No permission, no program, a failure, half an answer, an empty one:
    // not known, for an interface that is there and for one that is not.
    for (code, out, err) in [
        (1, "", "Permission denied"),
        (2, "", "Cannot open netlink socket"),
        (127, "", "not found"),
        (255, LINKS, "Dump terminated"),
        (0, &LINKS[..60], ""),
        (0, "", ""),
        (0, "[]", ""),
        (0, r#"[{"ifname":"eth0"}]"#, ""),
    ] {
        for name in ["eth0", "eth9"] {
            if out.contains("eth0\"}") && name == "eth9" {
                continue;
            }
            let mut t = root();
            say(&mut t, IP, code, out, err);
            let r = one(&format!("{{type: interface, name: {name}}}"), t);
            assert_eq!(r.status, S::NotConfirmed, "{name} exit {code} {out}");
            assert_eq!(r.observed, "not known");
        }
    }
}

/// `UNHEALTHY` needs an observation that worked (A04, the other types).
#[test]
fn a_failed_observation_is_never_unhealthy() {
    let find = "/usr/bin/find /proc -maxdepth 2 -path /proc/[0-9]*/exe -printf %h %l\\n";
    let real = "/usr/bin/readlink -e -- /usr/sbin/nginx";
    let process = "{type: process, program: /usr/sbin/nginx}";
    let one_process = "/proc/1 /usr/lib/systemd/systemd\n/proc/2 \n";
    let gone = "find: '/proc/2/exe': No such file or directory\nfind: '/proc/9': No such process\n";
    for (real_code, out, err, status) in [
        (0, one_process, gone, S::Unhealthy),
        (1, one_process, gone, S::Unhealthy),
        // Another process could not be read, nothing could, or the name of
        // the program itself is not known.
        (
            0,
            one_process,
            "find: '/proc/3/exe': Permission denied\n",
            S::NotConfirmed,
        ),
        (0, "/proc/1 \n", "", S::NotConfirmed),
        (0, "", "", S::NotConfirmed),
        (127, one_process, "", S::NotConfirmed),
    ] {
        let mut t = root();
        say(&mut t, real, real_code, "/usr/sbin/nginx\n", "");
        say(&mut t, find, 1, out, err);
        assert_eq!(one(process, t).status, status, "{real_code} {out} {err}");
    }

    let port = "{type: port, port: 80}";
    for (err, status) in [
        ("", S::Unhealthy),
        (
            "Cannot open netlink socket: Permission denied\n",
            S::NotConfirmed,
        ),
    ] {
        let mut t = root();
        say(&mut t, SS, 0, "", err);
        assert_eq!(one(port, t).status, status, "{err}");
    }
    // An IPv6 socket bound to an IPv4 address.
    let mut t = root();
    say(
        &mut t,
        SS,
        0,
        "LISTEN 0 1 [::ffff:127.0.0.1]:8005 *:*\n",
        "",
    );
    assert_eq!(
        one("{type: port, port: 8005, address: 127.0.0.1}", t).status,
        S::Pass
    );
    // The unit is not known to have no process.
    let mut t = root();
    listening(&mut t);
    say(&mut t, &format!("{SHOW} nginx"), 0, "", "");
    assert_eq!(
        one("{type: port, port: 8443, service: nginx}", t).status,
        S::NotConfirmed
    );

    // A host without IPv6 is not told of IPv6 addresses.
    let mut t = root();
    say(
        &mut t,
        "/usr/bin/timeout -k 2 10 /usr/bin/getent ahosts db.example.test",
        0,
        "192.0.2.5 STREAM\n",
        "",
    );
    let r = one(
        "{type: dns, name: db.example.test, addresses: ['2001:db8::5']}",
        t,
    );
    assert_eq!(r.status, S::NotConfirmed);
    assert!(r.reason.unwrap().contains("IPv6"));
}

/// An observation that could not be made at all is an error (exit 6), as for
/// a resource.
#[test]
fn a_lost_observation_is_an_error() {
    let mut r = mixed();
    r.checks[1].status = S::Error;
    assert_eq!((r.exit_code(), r.aggregate_label()), (6, "indeterminate"));
    let t = shown(&r, 0, OutputFormat::Text, false);
    assert!(
        t.contains("\nERROR web [port]\n") && t.contains("0 not_confirmed, 1 errors"),
        "{t}"
    );
    let j = audit_report_json(&r);
    assert_eq!(j["check_summary"]["errors"], 1);
    assert_eq!(j["checks"][1]["status"], "error");
    let e = sinter::summary::Entry::of_audit("web01", &Default::default(), &r);
    let s = sinter::summary::render(sinter::summary::Command::Audit, &[e], false);
    assert!(s.contains("RESULT: INDETERMINATE"), "{s}");
}

#[test]
fn checks_that_send_traffic() {
    let dns = "/usr/bin/timeout -k 2 10 /usr/bin/getent ahosts db.example.test";
    let tcp = format!(
        "/usr/bin/timeout -k 2 3 /usr/bin/bash -c {} sinter db.example.test 5432",
        r#"exec 3<>"/dev/tcp/$1/$2""#
    );
    let http = "/usr/bin/timeout -k 2 12 /usr/bin/curl -q --silent --globoff --proto =http,https --noproxy * --max-time 10 --user-agent sinter-audit --output /dev/null --write-out %{http_code} %{time_total} -- https://app.example.test:8443/health?token=hidden";
    let d = "{type: dns, name: db.example.test}";
    let d1 = "{type: dns, name: db.example.test, addresses: [192.0.2.5]}";
    let c = "{type: tcp, host: db.example.test, port: 5432, timeout_seconds: 3}";
    let h = "{type: http, url: 'https://app.example.test:8443/health?token=hidden'}";
    let a = "192.0.2.5     STREAM db.example.test\n192.0.2.5     DGRAM\n";
    for (body, line, code, out, err, status, observed) in [
        (d, dns, 0, a, "", S::Pass, "resolved (192.0.2.5)"),
        (d1, dns, 0, a, "", S::Pass, "resolved (192.0.2.5)"),
        (
            d1,
            dns,
            0,
            "192.0.2.6 STREAM\n",
            "",
            S::Unhealthy,
            "resolved (192.0.2.6)",
        ),
        (d, dns, 2, "", "", S::Unhealthy, "not resolved"),
        (d, dns, 124, "", "", S::Unhealthy, "no answer"),
        (d, dns, 127, "", "", S::NotConfirmed, "not known"),
        (c, &tcp, 0, "", "", S::Pass, "connected"),
        (
            c,
            &tcp,
            1,
            "",
            "bash: connect: Connection refused",
            S::Unhealthy,
            "connection refused",
        ),
        (c, &tcp, 124, "", "", S::Unhealthy, "no answer"),
        (
            c,
            &tcp,
            1,
            "",
            "bash: something new",
            S::NotConfirmed,
            "not known",
        ),
        (h, http, 0, "200 0.0124", "", S::Pass, "HTTP 200"),
        (h, http, 0, "503 0.1", "", S::Unhealthy, "HTTP 503"),
        (h, http, 0, "302 0.1", "", S::Unhealthy, "HTTP 302"),
        (h, http, 7, "000 0.0", "", S::Unhealthy, "no connection"),
        (
            h,
            http,
            28,
            "000 10.0",
            "",
            S::Unhealthy,
            "no complete answer",
        ),
        (
            h,
            http,
            60,
            "000 0.1",
            "",
            S::Unhealthy,
            "the certificate was not accepted",
        ),
        (h, http, 127, "", "", S::NotConfirmed, "not known"),
        (h, http, 2, "", "", S::NotConfirmed, "not known"),
        (h, http, 1, "000 0.0", "", S::NotConfirmed, "not known"),
        (h, http, 137, "", "", S::NotConfirmed, "not known"),
        (
            h,
            http,
            56,
            "000 0.0",
            "",
            S::Unhealthy,
            "no valid HTTP answer",
        ),
    ] {
        let mut t = root();
        say(&mut t, line, code, out, err);
        let r = one(body, t);
        assert_eq!(
            (r.status, r.observed.as_str()),
            (status, observed),
            "{body} exit {code}"
        );
        assert!(
            !format!("{r:?}").contains("hidden"),
            "a query is never shown"
        );
    }
}

#[test]
fn declarations_are_closed_and_static() {
    let c = |b: &str| load_err(&format!("version: 1\nchecks:\n  c: {b}\n"));
    for (body, why) in [
        (
            "{type: command, program: /bin/true}",
            "never runs a command",
        ),
        ("{port: 1}", "type is required"),
        ("{type: port}", "missing required field port"),
        ("{type: port, port: 0}", "from 1 to 65535"),
        ("{type: port, port: 1, command: x}", "unknown field"),
        ("{type: port, port: 1, protocol: sctp}", "tcp or udp"),
        ("{type: port, port: 1, service: --all}", "unit name"),
        ("{type: process, program: nginx}", "program"),
        ("{type: dns, name: '-x'}", "host name"),
        ("{type: tcp, host: 'a;b', port: 1}", "host name"),
        ("{type: http, url: 'file:///etc/shadow'}", "http://"),
        ("{type: http, url: 'http://u:p@h/'}", "password"),
        ("{type: http, url: 'http://-o/x'}", "invalid host"),
        ("{type: http, url: 'http://h/ x'}", "printable"),
        (
            "{type: http, url: 'http://h/', timeout_seconds: 600}",
            "from 1 to 60",
        ),
        (
            "{type: http, url: 'http://h/', method: POST}",
            "unknown field",
        ),
        (
            "{type: tcp, host: '{{ facts.hostname }}', port: 1}",
            "known when the recipe is loaded",
        ),
    ] {
        let e = c(body);
        assert!(e.contains(why), "{body}: {e}");
    }
    let secret = load_err(
        "version: 1\nvars:\n  t: {value: abc, sensitive: true}\nchecks:\n  c: {type: http, url: 'http://h/{{ vars.t }}'}\n",
    );
    assert!(
        secret.contains("sensitive") && !secret.contains("abc"),
        "{secret}"
    );
    // Variables form values; a port given as a string is still a number.
    let m = sinter::model::load_model(&recipe(
        "version: 1\nvars: {p: {value: 8443}}\nchecks:\n  c: {type: port, port: '{{ vars.p }}'}\n",
    ))
    .unwrap_or_else(|e| panic!("{}", e.message));
    assert_eq!(m.checks.len(), 1);
}

const SITE: &str = "version: 1
resources:
  - {id: conf, type: file, with: {path: /etc/app.conf, content: a, owner: root, group: root, mode: '0644'}, notify: [again]}
  - {id: app, type: service, with: {name: app, state: running}}
handlers:
  - {id: again, service: app, action: ACTION}
";

fn site(action: &str, active: &str, enter: &str, change: &str) -> AuditReport {
    let mut t = root().with_fs_dir("/etc");
    t.fs.as_mut()
        .unwrap()
        .put_file("/etc/app.conf", b"a", 0o644, 0, 0);
    t.services.insert(
        "app".into(),
        ("loaded".into(), "active".into(), "enabled".into()),
    );
    say(
        &mut t,
        "/usr/bin/systemctl show --property=ActiveState,ActiveEnterTimestamp,StateChangeTimestamp -- app",
        0,
        &format!("ActiveState={active}\nActiveEnterTimestamp={enter}\nStateChangeTimestamp={change}\n"),
        "",
    );
    audit(&SITE.replace("ACTION", action), t)
}

/// FR-038: the file is as declared and the service runs, so every resource
/// passes, but nothing started or reloaded the service since the file.
#[test]
fn a_file_newer_than_the_service_is_told_and_never_called_unhealthy() {
    let (old, new) = ("Thu 2001-01-04 00:00:00 UTC", "Thu 2098-01-02 00:00:00 UTC");
    for (action, active, enter, change, reported) in [
        ("reload", "active", old, old, true),
        ("reload", "active", old, new, false),
        ("restart", "active", old, new, true),
        ("restart", "active", new, new, false),
        ("reload", "inactive", old, old, false),
        // A time that cannot be read is told as such.
        ("reload", "active", "", "", true),
    ] {
        let r = site(action, active, enter, change);
        assert_eq!(r.summary.compliant, 2, "{}", r.render_text());
        assert_eq!(
            r.checks.len(),
            usize::from(reported),
            "{action} {active} {change:?}"
        );
        assert_eq!(r.exit_code(), 0);
        assert_eq!(r.unconfirmed(), usize::from(reported));
        for c in &r.checks {
            assert_eq!(c.status, S::NotConfirmed);
            assert!(!c.declared);
        }
    }
    let text = site("restart", "active", old, old).render_text();
    assert!(text.contains("NOT_CONFIRMED app [loaded_config]"), "{text}");
    assert!(
        text.contains("/etc/app.conf was written after the last start"),
        "{text}"
    );
    // The overall result does not read as if all had been verified.
    let e = sinter::summary::Entry::of_audit(
        "web01",
        &Default::default(),
        &site("restart", "active", old, old),
    );
    let s = sinter::summary::render(sinter::summary::Command::Audit, &[e], false);
    assert!(s.contains("RESULT: NO DRIFT, NOT ALL CONFIRMED"), "{s}");
    assert!(s.contains("Unverified: 1"), "{s}");
}

fn shown(r: &AuditReport, level: u8, format: OutputFormat, color: bool) -> String {
    let mut out = Vec::new();
    let o = RenderOptions {
        verbose: false,
        format,
        color,
    };
    render_audit_detail(r, &o, level, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

const MIXED: &str = "version: 1
vars:
  token: {value: s3cret-value, sensitive: true}
resources:
  - {id: pkg, type: package, with: {name: nano, state: present}}
  - {id: conf, type: file, with: {path: /etc/app.conf, content: a, owner: root, group: root, mode: '0600'}}
  - {id: hidden, type: file, with: {path: /etc/hidden, content: '{{ vars.token }}', owner: root, group: root, mode: '0600'}}
checks:
  web: {type: port, port: 8443, service: nginx}
  gone: {type: port, port: 443}
";

fn mixed() -> AuditReport {
    let mut t = root().with_fs_dir("/etc");
    let fs = t.fs.as_mut().unwrap();
    fs.put_file("/etc/app.conf", b"a", 0o644, 0, 0);
    fs.put_file("/etc/hidden", b"other", 0o600, 0, 0);
    t.packages.insert("nano".into());
    listening(&mut t);
    audit(MIXED, t)
}

#[test]
fn the_detail_levels_show_the_same_results() {
    let r = mixed();
    assert_eq!(r.exit_code(), 7);
    assert_eq!(r.aggregate_label(), "drift");
    let zero = shown(&r, 0, OutputFormat::Text, false);
    let one = shown(&r, 1, OutputFormat::Text, false);
    let two = shown(&r, 2, OutputFormat::Text, false);
    println!("{zero}\n{one}\n{two}");
    for (t, pass) in [(&zero, 1), (&one, 2), (&two, 2)] {
        for (word, n) in [("PASS ", pass), ("DRIFT ", 2), ("UNHEALTHY ", 1)] {
            let have = t.lines().filter(|l| l.starts_with(word)).count();
            assert_eq!(have, n, "{word}\n{t}");
        }
        assert!(t.contains("checks: 2 total, 1 pass, 1 unhealthy, 0 not_confirmed, 0 errors"));
        assert!(t.contains("status: drift"));
        assert!(!t.contains("s3cret-value") && !t.contains("other"), "{t}");
        assert!(!t.contains('\u{1b}'));
    }
    // Level 0 says what is wrong, and of a check that passed only the count.
    assert!(!zero.contains("8443"), "{zero}");
    assert!(zero.contains("    443/tcp: observed=not listening desired=listening"));
    assert!(!zero.contains("installed"));
    assert!(
        one.contains("installed 7.2-") || one.contains("installed"),
        "{one}"
    );
    assert!(one.contains("mode=0644 (expected 0600)"), "{one}");
    assert!(two.contains("Expected : listening, by nginx"), "{two}");
    assert!(two.contains("Expected : present"), "{two}");
    assert!(two.contains("PID      : 20, 21"), "{two}");
    assert_eq!(two, shown(&r, 5, OutputFormat::Text, false));
    // JSON has no levels; colour only adds escapes.
    let json = shown(&r, 0, OutputFormat::Json, true);
    assert_eq!(json, shown(&r, 2, OutputFormat::Json, true));
    assert!(!json.contains('\u{1b}'));
    assert!(shown(&r, 1, OutputFormat::Text, true).contains("\u{1b}[31mUNHEALTHY\u{1b}[0m"));
}

#[test]
fn json_only_grows() {
    let j = audit_report_json(&mixed());
    assert_eq!(j["summary"]["total"], 3);
    assert_eq!(j["check_summary"]["unhealthy"], 1);
    assert_eq!(j["checks"][0]["name"], "gone");
    assert_eq!(j["checks"][0]["status"], "unhealthy");
    let j = audit_report_json(&audit("version: 1\n", root()));
    assert!(j.get("checks").is_none() && j.get("check_summary").is_none());
}

#[test]
fn unhealthy_alone_ends_with_7_and_its_own_status() {
    let mut t = root();
    listening(&mut t);
    let r = audit("version: 1\nchecks:\n  c: {type: port, port: 443}\n", t);
    assert_eq!((r.exit_code(), r.aggregate_label()), (7, "unhealthy"));
    let e = sinter::summary::Entry::of_audit("web01", &Default::default(), &r);
    let s = sinter::summary::render(sinter::summary::Command::Audit, &[e], false);
    assert!(
        s.contains("UNHEALTHY CHECKS (1)") && s.contains("RESULT: UNHEALTHY"),
        "{s}"
    );
    let e = sinter::summary::Entry::of_audit("web01", &Default::default(), &mixed());
    let s = sinter::summary::render(sinter::summary::Command::Audit, &[e], false);
    assert!(s.contains("RESULT: DRIFT, UNHEALTHY"), "{s}");
}

/// Plan and apply read the declaration and do nothing with it; audit sends
/// only the fixed read-only forms.
#[test]
fn only_audit_looks_and_only_with_fixed_forms() {
    let p = recipe(MIXED);
    for mode in [Mode::Plan, Mode::Apply] {
        let model = sinter::model::load_model(&p).unwrap_or_else(|e| panic!("{}", e.message));
        let t = with_walkable_parents(&model, root().with_fs_dir("/etc"));
        let r = Engine::new(model, opts(mode, t)).unwrap().run().unwrap();
        assert!(r.commands.iter().all(|c| !c.program.ends_with("/ss")));
    }
    let r = mixed();
    let seen: Vec<String> = r
        .commands
        .iter()
        .map(|c| format!("{} {}", c.program, c.args.join(" ")))
        .filter(|c| c.contains("/ss ") || c.contains("cgroup") || c.contains("ControlGroup"))
        .collect();
    assert_eq!(
        seen,
        [
            SS.to_string(),
            SS.to_string(),
            format!("{SHOW} nginx"),
            "/usr/bin/cat -- /proc/20/cgroup".into(),
            "/usr/bin/cat -- /proc/21/cgroup".into(),
        ]
    );
}

#[test]
fn an_included_file_may_not_declare_checks() {
    let dir = trusted_root("checks-inc");
    write_recipe(
        &dir,
        "i.yaml",
        "version: 1\nchecks:\n  c: {type: port, port: 1}\n",
    );
    let p = write_recipe(&dir, "r.yaml", "version: 1\ninclude: [i.yaml]\n");
    let e = sinter::model::load_model(&p).expect_err("refused");
    assert!(e.message.contains("top-level recipe"), "{}", e.message);
}
