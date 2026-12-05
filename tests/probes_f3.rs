//! v1.18.0 F3 probes (design vars-facts-when-register-template.md §10):
//! closed, read-only observations of the target declared under `probes:`,
//! through the production loader and engine on the scripted target.
//!
//! What only a real host can show (the real `find`, `dd`, `stat -f` and
//! `/proc/self/mountinfo` of each platform, uutils coreutils) is NOT verified
//! here.
#![cfg(unix)]

mod common;

use common::*;
use sinter::engine::{AggregateStatus, Engine, Mode, RunOptions, RunReport, TargetSpec};
use sinter::executor::{Completion, FakeTarget, Output};
use sinter::probes::{FieldVal, ProbeStatus};
use sinter::result::{Change, Execution};
use sinter::value::Value;

fn out(code: i32, stdout: &str, stderr: &str) -> Output {
    Output {
        completion: Completion::Exited(code),
        stdout: stdout.as_bytes().to_vec(),
        stderr: stderr.as_bytes().to_vec(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

/// A root target with a scripted filesystem: `/srv/data` (empty, 0750),
/// `/srv/full` (one file), `/srv/a.txt` ("0123456789"), a link and a
/// group-writable `/srv/w`.
fn host() -> FakeTarget {
    let mut t = FakeTarget::rocky9().as_root().with_fake_fs();
    let fs = t.fs.as_mut().unwrap();
    fs.mkdir_node("/srv", 0o755, 0, 0);
    fs.mkdir_node("/srv/data", 0o750, 0, 0);
    fs.mkdir_node("/srv/pg", 0o700, 26, 26);
    fs.mkdir_node("/srv/full", 0o755, 0, 0);
    fs.put_file("/srv/full/x", b"x", 0o644, 0, 0);
    fs.put_file("/srv/a.txt", b"0123456789", 0o640, 0, 0);
    fs.put_symlink("/srv/link", "/srv/a.txt", 0, 0);
    fs.mkdir_node("/srv/w", 0o777, 0, 0);
    fs.put_file("/srv/w/x", b"x", 0o644, 0, 0);
    t
}

fn recipe(label: &str, body: &str) -> std::path::PathBuf {
    let dir = trusted_root(label);
    write_recipe(&dir, "r.yaml", body)
}

fn load_err(body: &str) -> String {
    let p = recipe("f3-load", body);
    match sinter::model::load_model(&p) {
        Ok(_) => panic!("loaded: {}", body),
        Err(e) => e.message,
    }
}

fn status<'a>(r: &'a RunReport, name: &str) -> &'a ProbeStatus {
    &r.facts
        .probes
        .records
        .get(name)
        .unwrap_or_else(|| panic!("no record of probe {}", name))
        .status
}

fn field(r: &RunReport, name: &str, f: &str) -> FieldVal {
    match status(r, name) {
        ProbeStatus::Ok(m) => m
            .get(f)
            .cloned()
            .unwrap_or_else(|| panic!("{}.{} missing", name, f)),
        ProbeStatus::Unavailable(c) => panic!("{} unavailable: {}", name, c),
    }
}

fn known(v: Value) -> FieldVal {
    FieldVal::Known(v)
}

fn s(v: &str) -> FieldVal {
    known(Value::Str(v.to_string()))
}

fn unavailable(r: &RunReport, name: &str) -> &'static str {
    match status(r, name) {
        ProbeStatus::Unavailable(c) => c,
        other => panic!("{} not unavailable: {:?}", name, other),
    }
}

/// Programs a probe (and the connection, the facts and a file resource's
/// plan) may run: observations only.
fn assert_read_only(r: &RunReport) {
    assert_eq!(mutation_command_count(r), 0, "a mutation was sent");
    for c in &r.commands {
        let prog = c.program.rsplit('/').next().unwrap_or(&c.program);
        assert!(
            [
                "stat",
                "find",
                "dd",
                "head",
                "readlink",
                "rpm",
                "dpkg-query",
                "systemctl",
                "cat",
                "test",
                "uname",
                "hostname",
                "id",
                "getent",
                "getfattr",
                "sha256sum",
                "systemd-detect-virt",
                "nproc",
            ]
            .contains(&prog),
            "unexpected command {} {:?}",
            c.program,
            c.args
        );
        if prog == "dd" {
            assert!(c.args.iter().all(|a| !a.starts_with("of=")), "{:?}", c.args);
            assert!(c.args.contains(&"iflag=nofollow,nonblock".to_string()));
        }
    }
}

const MOUNTINFO: &str =
    "22 1 253:0 / / rw,relatime shared:1 - xfs /dev/mapper/rl-root rw,seclabel\n\
                         40 22 253:2 / /srv rw,nosuid,nodev shared:2 - ext4 /dev/vdb1 rw\n";

#[test]
fn every_probe_type_reports_its_fields_and_runs_only_observations() {
    let mut t = host()
        .with_package("nginx")
        .with_service("nginx.service", ("loaded", "active", "enabled"));
    {
        let fs = t.fs.as_mut().unwrap();
        fs.mountinfo = Some(MOUNTINFO.to_string());
        fs.statfs.insert(
            "/srv/data".to_string(),
            "250|4096|1000|ext2/ext3".to_string(),
        );
    }
    let p = recipe(
        "f3-all",
        "version: 1
probes:
  d: { type: directory, path: /srv/data }
  pg: { type: directory, path: /srv/pg }
  full: { type: directory, path: /srv/full }
  f: { type: file, path: /srv/a.txt }
  l: { type: symlink, path: /srv/link }
  any: { type: path, path: /srv/none }
  pkg: { type: package, name: nginx }
  nopkg: { type: package, name: absent-pkg }
  svc: { type: service, name: nginx.service }
  m: { type: mount, path: /srv }
  notm: { type: mount, path: /srv/data }
  fs: { type: free_space, path: /srv/data }
resources:
  - id: on
    type: file
    when: probes.d.empty && !probes.full.empty && probes.pkg.installed && probes.svc.active_state == \"active\" && probes.m.is_mountpoint && probes.fs.avail_bytes > 0
    with: { path: /etc/app/on.conf, content: \"x\\n\" }
  - id: off
    type: file
    when: probes.nopkg.installed || probes.notm.is_mountpoint || probes.any.kind != \"absent\"
    with: { path: /etc/app/off.conf, content: \"x\\n\" }
",
    );
    let r = run_recipe_fake(&p, Mode::Plan, false, t);
    assert_eq!(field(&r, "d", "kind"), s("directory"));
    assert_eq!(field(&r, "d", "uid"), known(Value::Int(0)));
    assert_eq!(field(&r, "d", "mode"), s("0750"));
    assert_eq!(field(&r, "pg", "uid"), known(Value::Int(26)));
    assert_eq!(field(&r, "pg", "gid"), known(Value::Int(26)));
    assert_eq!(field(&r, "pg", "mode"), s("0700"));
    assert_eq!(field(&r, "d", "empty"), known(Value::Bool(true)));
    assert_eq!(field(&r, "full", "empty"), known(Value::Bool(false)));
    assert_eq!(field(&r, "f", "kind"), s("file"));
    assert_eq!(field(&r, "f", "size"), known(Value::Int(10)));
    assert_eq!(field(&r, "f", "empty"), known(Value::Null));
    assert_eq!(field(&r, "l", "kind"), s("symlink"));
    assert_eq!(field(&r, "l", "target"), s("/srv/a.txt"));
    assert_eq!(field(&r, "any", "kind"), s("absent"));
    assert_eq!(field(&r, "any", "uid"), known(Value::Null));
    assert_eq!(field(&r, "pkg", "installed"), known(Value::Bool(true)));
    assert_eq!(field(&r, "nopkg", "installed"), known(Value::Bool(false)));
    assert_eq!(field(&r, "svc", "exists"), known(Value::Bool(true)));
    assert_eq!(field(&r, "svc", "active_state"), s("active"));
    assert_eq!(field(&r, "svc", "enabled"), s("enabled"));
    assert_eq!(field(&r, "m", "is_mountpoint"), known(Value::Bool(true)));
    assert_eq!(field(&r, "m", "fstype"), s("ext4"));
    assert_eq!(field(&r, "m", "source"), s("/dev/vdb1"));
    assert_eq!(
        field(&r, "notm", "is_mountpoint"),
        known(Value::Bool(false))
    );
    assert_eq!(
        field(&r, "fs", "avail_bytes"),
        known(Value::Int(250 * 4096))
    );
    assert_eq!(
        field(&r, "fs", "size_bytes"),
        known(Value::Int(1000 * 4096))
    );
    assert_eq!(field(&r, "fs", "fstype"), s("ext2/ext3"));
    assert_eq!(
        find(&r, "on").change,
        Change::Changed,
        "{:?}",
        find(&r, "on")
    );
    assert_eq!(
        find(&r, "off").change,
        Change::None,
        "{:?}",
        find(&r, "off")
    );
    assert!(!find(&r, "off").unknown);
    assert_read_only(&r);
    // Each record names its source and the observing identity; the
    // document lists the records without the collection time.
    let rec = &r.facts.probes.records["d"];
    assert_eq!(rec.identity, "root");
    assert_eq!(rec.generation, 0);
    assert!(rec.source.contains("/srv/data"), "{}", rec.source);
    let j = sinter::output::run_report_json(&r, "plan");
    let pr = j["probe_records"].as_array().expect("probe_records");
    assert_eq!(pr.len(), 12);
    let drec = pr.iter().find(|x| x["name"] == "d").unwrap();
    assert_eq!(drec["status"], "ok");
    assert_eq!(drec["refresh"], "snapshot");
    assert_eq!(drec["fields"]["empty"], true);
    let fsrec = pr.iter().find(|x| x["name"] == "fs").unwrap();
    assert_eq!(
        fsrec["volatile_fields"],
        serde_json::json!(["avail_bytes", "size_bytes"])
    );
    assert!(!j.to_string().contains("collected_at"));
}

#[test]
fn a_recipe_without_probes_has_no_probe_records_and_runs_no_probe() {
    let p = recipe(
        "f3-none",
        "version: 1\nresources:\n  - id: f\n    type: file\n    with: { path: /etc/app/f.conf, content: x }\n",
    );
    let r = run_recipe_fake(&p, Mode::Plan, false, host());
    let j = sinter::output::run_report_json(&r, "plan");
    assert!(j.get("probe_records").is_none(), "{}", j);
    assert!(!r
        .commands
        .iter()
        .any(|c| c.program.ends_with("/find") || c.program.ends_with("/head")));
}

#[test]
fn absent_symlink_permission_parent_and_incomplete_are_told_apart() {
    let t = host()
        .with_observations_at(
            "stat",
            "/srv/secret",
            vec![out(
                1,
                "",
                "stat: cannot statx '/srv/secret': Permission denied\n",
            )],
        )
        .with_observations_at(
            "stat",
            "/srv/slow",
            vec![Output {
                completion: Completion::Indeterminate {
                    started: true,
                    reason: "timed out".to_string(),
                },
                stdout: Vec::new(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
            }],
        );
    let p = recipe(
        "f3-causes",
        "version: 1
probes:
  gone: { type: path, path: /srv/none }
  below: { type: path, path: /srv/none/deeper/x }
  link: { type: path, path: /srv/link }
  secret: { type: path, path: /srv/secret }
  w: { type: path, path: /srv/w/x }
  slow: { type: path, path: /srv/slow }
  fsabsent: { type: free_space, path: /srv/none }
  fslink: { type: free_space, path: /srv/link }
resources:
  - id: f
    type: file
    when: probes.secret.kind == \"absent\"
    with: { path: /etc/app/f.conf, content: \"x\\n\" }
",
    );
    let r = run_recipe_fake(&p, Mode::Plan, false, t.clone());
    assert_eq!(field(&r, "gone", "kind"), s("absent"));
    assert_eq!(field(&r, "below", "kind"), s("absent"));
    // A link is reported as a link, never followed.
    assert_eq!(field(&r, "link", "kind"), s("symlink"));
    assert_eq!(field(&r, "link", "size"), known(Value::Int(10)));
    assert_eq!(unavailable(&r, "secret"), "permission_denied");
    assert_eq!(unavailable(&r, "w"), "untrusted_parent");
    assert_eq!(unavailable(&r, "slow"), "incomplete");
    assert_eq!(unavailable(&r, "fsabsent"), "absent");
    assert_eq!(unavailable(&r, "fslink"), "symlink");
    // A probe that could not be taken is Unknown, never "absent".
    let f = find(&r, "f");
    assert!(f.unknown, "{:?}", f);
    assert_eq!(f.change, Change::None);
    let why = f.reason.clone().unwrap_or_default();
    assert!(
        why.contains("probe_unavailable: probes.secret, permission_denied"),
        "{}",
        why
    );
    // apply: failed before the change, nothing written.
    let t2 = host().with_observations_at(
        "stat",
        "/srv/secret",
        vec![out(
            1,
            "",
            "stat: cannot statx '/srv/secret': Permission denied\n",
        )],
    );
    let a = run_recipe_fake(&p, Mode::Apply, false, t2);
    let f = find(&a, "f");
    assert_eq!(f.execution, Execution::Failed, "{:?}", f);
    assert!(
        f.reason
            .as_deref()
            .unwrap_or("")
            .contains("probe_unavailable"),
        "{:?}",
        f.reason
    );
    assert_eq!(mutation_command_count(&a), 0);
    assert_ne!(a.status, AggregateStatus::Success);
}

#[test]
fn read_and_digest_are_bounded_sensitive_and_never_printed() {
    let p = |max: usize| {
        recipe(
            "f3-read",
            &format!(
                "version: 1
probes:
  c: {{ type: file, path: /srv/a.txt, read: {{ max_bytes: {max} }}, digest: true }}
resources:
  - id: f
    type: file
    when: probes.c.content == \"0123456789\" && probes.c.sha256 == \"84d89877f0d4041efb6bf91a16f0248f2fd573e6af05c19f96bedb9f882f7882\"
    with: {{ path: /etc/app/f.conf, content: \"x\\n\" }}
"
            ),
        )
    };
    // At the limit: read, and the condition decides.
    let r = run_recipe_fake(&p(10), Mode::Plan, false, host());
    assert!(matches!(field(&r, "c", "content"), FieldVal::Sensitive(_)));
    assert!(matches!(field(&r, "c", "sha256"), FieldVal::Sensitive(_)));
    assert_eq!(find(&r, "f").change, Change::Changed, "{:?}", find(&r, "f"));
    assert_read_only(&r);
    // The canary never reaches the document, the debug form or a reason.
    let j = sinter::output::run_report_json(&r, "plan").to_string();
    assert!(!j.contains("0123456789"), "{}", j);
    assert!(!j.contains("84d89877f0d4041e"), "{}", j);
    assert!(!format!("{:?}", r.facts.probes).contains("0123456789"));
    assert!(!format!("{:?}", r.resources).contains("0123456789"));
    // One byte under the file's size: too large, Unknown, nothing read.
    let r = run_recipe_fake(&p(9), Mode::Plan, false, host());
    assert_eq!(
        field(&r, "c", "content"),
        FieldVal::Unavailable("too_large")
    );
    assert!(find(&r, "f").unknown);
    // Not UTF-8: the content is unavailable, the digest is still taken.
    let mut t = host();
    t.fs.as_mut()
        .unwrap()
        .put_file("/srv/a.txt", b"\xff\xfe0123", 0o644, 0, 0);
    let r = run_recipe_fake(&p(10), Mode::Plan, false, t);
    assert_eq!(field(&r, "c", "content"), FieldVal::Unavailable("not_utf8"));
    assert!(matches!(field(&r, "c", "sha256"), FieldVal::Sensitive(_)));
    // A link is never read through.
    let lp = recipe(
        "f3-read-link",
        "version: 1\nprobes:\n  c: { type: path, path: /srv/link, read: { max_bytes: 64 } }\nresources: []\n",
    );
    let r = run_recipe_fake(&lp, Mode::Plan, false, host());
    assert_eq!(field(&r, "c", "content"), known(Value::Null));
    assert!(!r.commands.iter().any(|c| c.program.ends_with("/dd")));
}

#[test]
fn a_file_swapped_while_read_is_unavailable() {
    // The lstat after the read sees another object.
    let stat_before = "regular file|640|0|0|10|64768|500|2026-12-05 12:00:00.000000000 +0000|2026-12-05 12:00:00.000000000 +0000\n";
    let stat_after = "regular file|640|0|0|10|64768|501|2026-12-05 12:00:00.000000000 +0000|2026-12-05 12:00:00.000000000 +0000\n";
    let t = host().with_observations_at(
        "stat",
        "/srv/a.txt",
        vec![out(0, stat_before, ""), out(0, stat_after, "")],
    );
    let p = recipe(
        "f3-swap",
        "version: 1\nprobes:\n  c: { type: file, path: /srv/a.txt, read: { max_bytes: 64 } }\nresources: []\n",
    );
    let r = run_recipe_fake(&p, Mode::Plan, false, t);
    assert_eq!(
        field(&r, "c", "content"),
        FieldVal::Unavailable("changed_during_observation")
    );
}

#[test]
fn the_declarations_are_closed_and_checked_when_loading() {
    let one = |decl: &str, when: &str| {
        format!(
            "version: 1\nprobes:\n  p: {decl}\nresources:\n  - id: f\n    type: file\n    when: {when}\n    with: {{ path: /etc/app/f.conf, content: x }}\n"
        )
    };
    for (body, want) in [
        (one("{ type: command, path: /x }", "1 == 1"), "type"),
        (one("{ type: shell, path: /x }", "1 == 1"), "type"),
        (
            one("{ type: file, path: /x, argv: [/bin/true] }", "1 == 1"),
            "argv",
        ),
        (one("{ type: file, path: /x, cmd: id }", "1 == 1"), "cmd"),
        (one("{ type: file, path: relative }", "1 == 1"), "path"),
        (one("{ type: package, name: \"-rf\" }", "1 == 1"), "name"),
        (
            one(
                "{ type: file, path: /x, read: { max_bytes: 65537 } }",
                "1 == 1",
            ),
            "max_bytes",
        ),
        (
            one("{ type: file, path: /x, read: { max_bytes: 0 } }", "1 == 1"),
            "max_bytes",
        ),
        (
            one("{ type: file, path: /x, refresh: always }", "1 == 1"),
            "refresh",
        ),
        (
            one("{ type: file, path: /x }", "probes.p.nope == 1"),
            "not a field",
        ),
        (
            one("{ type: file, path: /x }", "probes.q.kind == \"file\""),
            "not a declared probe",
        ),
        (
            one("{ type: file, path: /x }", "probes.p.content == \"x\""),
            "read: { max_bytes",
        ),
        (
            one("{ type: file, path: /x }", "probes.p.sha256 == \"x\""),
            "digest: true",
        ),
        (
            one("{ type: package, name: nginx }", "probes.p.kind == \"x\""),
            "not a field",
        ),
    ] {
        let m = load_err(&body);
        assert!(m.contains(want), "{}: {}", body, m);
    }
    // A sensitive field outside a `when` is refused.
    let m = load_err(
        "version: 1\nprobes:\n  p: { type: file, path: /x, read: { max_bytes: 8 } }\nresources:\n  - id: f\n    type: file\n    with: { path: /etc/app/f.conf, content: \"{{ probes.p.content }}\" }\n",
    );
    assert!(m.contains("sensitive"), "{}", m);
    // 64 probes load; 65 do not.
    let many = |n: usize| {
        let mut b = String::from("version: 1\nprobes:\n");
        for i in 0..n {
            b.push_str(&format!("  p{i}: {{ type: path, path: /srv/p{i} }}\n"));
        }
        b.push_str("resources: []\n");
        b
    };
    let ok = recipe("f3-64", &many(64));
    assert!(sinter::model::load_model(&ok).is_ok());
    let m = load_err(&many(65));
    assert!(m.contains("64"), "{}", m);
}

#[test]
fn a_change_makes_overlapping_probes_stale_and_on_use_reads_again_in_apply() {
    let body = |refresh: &str| {
        format!(
            "version: 1
probes:
  d: {{ type: directory, path: /srv/data, refresh: {refresh} }}
  other: {{ type: directory, path: /srv/full }}
resources:
  - id: put
    type: file
    with: {{ path: /srv/data/new, content: \"x\\n\" }}
  - id: after
    type: file
    when: \"!probes.d.empty\"
    with: {{ path: /etc/app/after.conf, content: \"x\\n\" }}
  - id: untouched
    type: file
    when: \"!probes.other.empty\"
    with: {{ path: /etc/app/untouched.conf, content: \"x\\n\" }}
"
        )
    };
    for refresh in ["snapshot", "on_use"] {
        let p = recipe("f3-stale", &body(refresh));
        // plan: the snapshot; the change before makes `d` stale.
        let r = run_recipe_fake(&p, Mode::Plan, false, host());
        let f = find(&r, "after");
        assert!(f.unknown, "{refresh}: {:?}", f);
        let why = f.reason.clone().unwrap_or_default();
        assert!(
            why.contains("probe_stale: probes.d after put changed"),
            "{}",
            why
        );
        // A probe of another path stays valid.
        assert_eq!(find(&r, "untouched").change, Change::Changed);
        let finds = |r: &RunReport| {
            r.commands
                .iter()
                .filter(|c| {
                    c.program.ends_with("/find")
                        && c.args.first().map(String::as_str) == Some("/srv/data")
                })
                .count()
        };
        assert_eq!(finds(&r), 1, "plan reads the snapshot once");
        let a = run_recipe_fake(&p, Mode::Apply, false, host());
        let f = find(&a, "after");
        if refresh == "on_use" {
            // Read again right before `after`: no longer empty.
            assert_eq!(f.execution, Execution::Succeeded, "{:?}", f);
            assert_eq!(finds(&a), 2);
            assert_eq!(a.facts.probes.records["d"].generation, 1);
        } else {
            assert_eq!(f.execution, Execution::Failed, "{:?}", f);
            assert!(f.reason.as_deref().unwrap_or("").contains("probe_stale"));
            assert_eq!(finds(&a), 1);
        }
    }
}

fn audit(p: &std::path::Path, t: FakeTarget) -> sinter::audit::AuditReport {
    let model = sinter::model::load_model(p).unwrap();
    let engine = Engine::new(
        model,
        RunOptions {
            mode: Mode::Plan,
            sudo: false,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(t),
        },
    )
    .unwrap();
    sinter::audit::run_audit(engine).unwrap()
}

#[test]
fn audit_reports_an_unavailable_probe_as_an_error_of_the_resource() {
    let t = || {
        host().with_observations_at(
            "stat",
            "/srv/secret",
            vec![out(
                1,
                "",
                "stat: cannot statx '/srv/secret': Permission denied\n",
            )],
        )
    };
    let p = recipe(
        "f3-audit",
        "version: 1
probes:
  secret: { type: path, path: /srv/secret }
  d: { type: directory, path: /srv/data }
resources:
  - id: w
    type: file
    when: probes.secret.kind == \"absent\"
    with: { path: /etc/app/w.conf, content: x }
  - id: b
    type: file
    with: { path: /etc/app/b.conf, content: \"{{ probes.secret.mode }}\" }
  - id: ok
    type: file
    when: probes.d.empty
    with: { path: /etc/app/ok.conf, content: x }
",
    );
    let a = audit(&p, t());
    let j = sinter::output::audit_report_json(&a);
    let res = j["resources"].as_array().unwrap();
    let by = |id: &str| res.iter().find(|r| r["id"] == id).unwrap().clone();
    assert_eq!(by("w")["status"], "error", "{}", j);
    assert!(by("w")["reason"]
        .as_str()
        .unwrap()
        .contains("probe_unavailable: probes.secret, permission_denied"));
    assert_eq!(by("b")["status"], "error", "{}", j);
    assert_eq!(by("ok")["status"], "drift", "{}", j);
    assert!(j["probe_records"].is_array(), "{}", j);
}

/// Audit F3PG1A L-1: `find` started on a link prints nothing (GNU findutils
/// exits 0), so a directory replaced by a link around `find` would read as
/// empty. The directory is looked at again after `find`: the field is then
/// unavailable, never `empty: true`.
#[test]
fn a_directory_swapped_for_a_link_around_find_is_not_empty() {
    let mut t = host();
    // `find` answers as on a link: nothing, exit 0.
    t.observation_overrides
        .insert("find".into(), vec![out(0, "", "")].into());
    // The swap, seen by the `lstat` after `find` (the first `lstat` of the
    // path is the probe's own).
    t.fs_events.push(sinter::executor::FsEvent {
        program: "stat".into(),
        arg: "/srv/full".into(),
        nth: 1,
        seen: 0,
        fired: false,
        actions: vec![
            sinter::executor::FsEventAction::Remove {
                path: "/srv/full/x".into(),
            },
            sinter::executor::FsEventAction::Remove {
                path: "/srv/full".into(),
            },
            sinter::executor::FsEventAction::PutSymlink {
                path: "/srv/full".into(),
                target: "/srv/data".into(),
                uid: 0,
                gid: 0,
            },
        ],
    });
    let p = recipe(
        "f3-swap",
        "version: 1\nprobes:\n  d: { type: directory, path: /srv/full }\nresources: []\n",
    );
    let r = run_recipe_fake(&p, Mode::Plan, false, t);
    assert_eq!(
        field(&r, "d", "empty"),
        FieldVal::Unavailable("changed_during_observation")
    );
}

// ---------------------------------------------------------------------------
// Audit FINAL-INTEGRATION M-1 / L-1 / I-1: a `syntax: 2` template body (T1)
// reads probes in control tags, filtered interpolations and function calls;
// those references are collected from the parsed expressions, like facts.
// ---------------------------------------------------------------------------

/// A recipe whose template `t.tmpl` (`syntax: 2`) is `body`; probe `c` reads
/// the content and digest of a 0600 file, `e` is its stat.
fn syntax2_recipe(label: &str, body: &str) -> std::path::PathBuf {
    let dir = trusted_root(label);
    std::fs::write(dir.join("t.tmpl"), body).unwrap();
    write_recipe(
        &dir,
        "r.yaml",
        "version: 1
probes:
  c: { type: file, path: /srv/a.txt, read: { max_bytes: 64 }, digest: true }
  e: { type: path, path: /srv/a.txt }
resources:
  - id: t
    type: template
    with:
      path: /etc/app/out.conf
      source: t.tmpl
      syntax: 2
",
    )
}

#[test]
fn syntax2_template_bodies_cannot_read_sensitive_probe_fields() {
    for (label, body) in [
        // fa-c0: plain interpolation (refused before the fix as well).
        ("fi-c0", "x={{ probes.c.content }}\n"),
        // fa-c1: a filtered interpolation.
        ("fi-c1", "x={{ probes.c.content | lower }}\n"),
        // fa-c2: a control-tag condition (a boolean oracle).
        (
            "fi-c2",
            "{% if probes.c.content == \"0123456789\" %}LEAKED\n{% endif %}",
        ),
        // fa-c3: sha256 in a function call inside a condition.
        (
            "fi-c3",
            "{% if length(probes.c.sha256) == 64 %}LEAKED\n{% endif %}",
        ),
    ] {
        let p = syntax2_recipe(label, body);
        let e = match sinter::model::load_model(&p) {
            Ok(_) => panic!("{label}: loaded"),
            Err(e) => e.message,
        };
        assert!(
            e.contains("is sensitive and may be read only in a when condition"),
            "{label}: {e}"
        );
        assert!(!e.contains("0123456789"), "{label}: {e}");
        // Nothing is written: apply never starts.
        assert!(
            try_run_recipe_fake(&p, Mode::Apply, false, host()).is_err(),
            "{label}"
        );
    }
    // An undeclared probe in a control tag is a load error too.
    let p = syntax2_recipe(
        "fi-c7",
        "{% if probes.nope.kind == \"file\" %}x\n{% endif %}",
    );
    let Err(e) = sinter::model::load_model(&p) else {
        panic!("fi-c7: loaded");
    };
    let e = e.message;
    assert!(e.contains("is not a declared probe"), "{e}");
}

/// A non-sensitive probe field in a control tag is collected as a bound
/// reference (fa-c5), so the MCP rule "a probe only in a when" counts it
/// (I-1) and the approval paths see it like any other.
#[test]
fn syntax2_control_tag_probe_references_are_bound() {
    let p = syntax2_recipe(
        "fi-c5",
        "{% if probes.e.kind == \"file\" %}present\n{% endif %}",
    );
    let m = sinter::model::load_model(&p).unwrap();
    let bound = &m.resources[0].fact_refs.probes_bound;
    assert!(bound.contains("e.kind"), "{bound:?}");
    let why = sinter::probes::mcp_refusals(&m, Some(&["/srv/**".to_string()]));
    assert!(
        why.iter()
            .any(|w| w.contains("probes.e.kind is used outside a when")),
        "{why:?}"
    );
}

/// L-1 (fa-a3): a probe read only in a syntax 2 control tag that cannot be
/// taken makes the audit of the resource an `error` naming the probe, not
/// `not_auditable` for a register.
#[test]
fn audit_reports_an_unavailable_probe_in_a_syntax2_control_tag_as_an_error() {
    let dir = trusted_root("fi-a3");
    std::fs::write(
        dir.join("t.tmpl"),
        "{% if probes.secret.kind == \"absent\" %}a{% endif %}\n",
    )
    .unwrap();
    let p = write_recipe(
        &dir,
        "r.yaml",
        "version: 1
probes:
  secret: { type: path, path: /srv/secret }
resources:
  - id: t
    type: template
    with:
      path: /etc/app/out.conf
      source: t.tmpl
      syntax: 2
",
    );
    let t = host().with_observations_at(
        "stat",
        "/srv/secret",
        vec![out(
            1,
            "",
            "stat: cannot statx '/srv/secret': Permission denied\n",
        )],
    );
    let a = audit(&p, t);
    let j = sinter::output::audit_report_json(&a);
    let r = &j["resources"][0];
    assert_eq!(r["status"], "error", "{j}");
    assert!(
        r["reason"]
            .as_str()
            .unwrap_or("")
            .contains("probe_unavailable: probes.secret, permission_denied"),
        "{j}"
    );
}
