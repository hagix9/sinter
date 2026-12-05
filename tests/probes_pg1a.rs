//! v1.18.0 PG1a (design vars-facts-when-register-template.md §15.3, §15.5):
//! the `postgresql_data_dir` probe classifies a PostgreSQL data directory
//! without following anything, through the production loader and engine on
//! the scripted target. The dedicated `postgresql_cluster` resource (PG1b)
//! and every real-host behaviour of `initdb` are NOT part of this.
#![cfg(unix)]

mod common;

use common::*;
use sinter::engine::{Mode, RunReport};
use sinter::executor::{Completion, FakeTarget, Output};
use sinter::probes::{FieldVal, ProbeStatus};
use sinter::result::{Change, Execution};
use sinter::value::Value;

const DATA: &str = "/var/lib/pgsql/17/data";

fn out(code: i32, stdout: &str, stderr: &str) -> Output {
    Output {
        completion: Completion::Exited(code),
        stdout: stdout.as_bytes().to_vec(),
        stderr: stderr.as_bytes().to_vec(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

/// A root target with the `postgres` account (26:26) and the parents of the
/// data directory, which does not exist yet.
fn base() -> FakeTarget {
    let mut t = FakeTarget::rocky9()
        .as_root()
        .with_fake_fs()
        .with_group("postgres", 26)
        .with_user("postgres", 26, 26, "/var/lib/pgsql", "/bin/bash");
    let fs = t.fs.as_mut().unwrap();
    for d in ["/var", "/var/lib", "/var/lib/pgsql", "/var/lib/pgsql/17"] {
        fs.mkdir_node(d, 0o755, 0, 0);
    }
    t
}

/// Build a data directory: `entries` are (relative path, kind) with kind
/// `d` (directory), `f:<content>` (file) or `l:<target>` (link).
fn with_data(mode: u32, uid: u32, gid: u32, entries: &[(&str, &str)]) -> FakeTarget {
    let mut t = base();
    let fs = t.fs.as_mut().unwrap();
    fs.mkdir_node(DATA, mode, uid, gid);
    for (rel, kind) in entries {
        let p = format!("{}/{}", DATA, rel);
        if *kind == "d" {
            fs.mkdir_node(&p, 0o700, 26, 26);
        } else if let Some(c) = kind.strip_prefix("f:") {
            fs.put_file(&p, c.as_bytes(), 0o600, 26, 26);
        } else if let Some(target) = kind.strip_prefix("l:") {
            fs.put_symlink(&p, target, 26, 26);
        } else {
            panic!("{}", kind);
        }
    }
    t
}

/// An initialised PostgreSQL 17 data directory.
fn initialized() -> Vec<(&'static str, &'static str)> {
    vec![
        ("PG_VERSION", "f:17\n"),
        ("base", "d"),
        ("global", "d"),
        ("global/pg_control", "f:control"),
    ]
}

fn recipe(extra: &str) -> std::path::PathBuf {
    let dir = trusted_root("pg1a");
    write_recipe(
        &dir,
        "r.yaml",
        &format!(
            "version: 1
probes:
  pg: {{ type: postgresql_data_dir, path: {DATA}, major_version: 17{extra} }}
resources:
  - id: initdb
    type: command
    when: probes.pg.state == \"absent\" || probes.pg.state == \"empty\"
    with:
      program: /usr/pgsql-17/bin/postgresql-17-setup
      args: [initdb]
      creates: {DATA}/PG_VERSION
"
        ),
    )
}

fn plan(t: FakeTarget) -> RunReport {
    run_recipe_fake(&recipe(""), Mode::Plan, false, t)
}

fn fields(r: &RunReport) -> std::collections::BTreeMap<&'static str, FieldVal> {
    match &r.facts.probes.records["pg"].status {
        ProbeStatus::Ok(m) => m.clone(),
        ProbeStatus::Unavailable(c) => panic!("unavailable: {}", c),
    }
}

fn state(r: &RunReport) -> String {
    match &fields(r)["state"] {
        FieldVal::Known(Value::Str(s)) => s.clone(),
        other => panic!("{:?}", other),
    }
}

fn initialized_field(r: &RunReport) -> bool {
    fields(r)["initialized"] == FieldVal::Known(Value::Bool(true))
}

fn unavailable(r: &RunReport) -> &'static str {
    match &r.facts.probes.records["pg"].status {
        ProbeStatus::Unavailable(c) => c,
        other => panic!("not unavailable: {:?}", other),
    }
}

#[test]
fn every_row_of_the_classification() {
    let mut pg16 = initialized();
    pg16[0] = ("PG_VERSION", "f:16\n");
    let mut running = initialized();
    running.push(("postmaster.pid", "f:1234\n"));
    let mut not_init_running = vec![("postmaster.pid", "f:1234\n"), ("base", "d")];
    not_init_running.push(("x", "f:x"));
    let cases: Vec<(&str, FakeTarget, &str, bool)> = vec![
        ("absent", base(), "absent", false),
        ("empty 0700", with_data(0o700, 26, 26, &[]), "empty", false),
        ("empty 0750", with_data(0o750, 26, 26, &[]), "empty", false),
        (
            "initialized",
            with_data(0o700, 26, 26, &initialized()),
            "initialized",
            true,
        ),
        (
            "version mismatch",
            with_data(0o700, 26, 26, &pg16),
            "version_mismatch",
            false,
        ),
        (
            "no PG_VERSION",
            with_data(0o700, 26, 26, &[("base", "d")]),
            "not_empty_unrecognized",
            false,
        ),
        (
            "PG_VERSION a directory",
            with_data(0o700, 26, 26, &[("PG_VERSION", "d")]),
            "not_empty_unrecognized",
            false,
        ),
        (
            "PG_VERSION a link",
            with_data(0o700, 26, 26, &[("PG_VERSION", "l:/tmp/v")]),
            "not_empty_unrecognized",
            false,
        ),
        (
            "PG_VERSION not a version",
            with_data(0o700, 26, 26, &[("PG_VERSION", "f:seventeen\n")]),
            "not_empty_unrecognized",
            false,
        ),
        (
            "no pg_control",
            with_data(0o700, 26, 26, &[("PG_VERSION", "f:17\n"), ("global", "d")]),
            "not_empty_unrecognized",
            false,
        ),
        (
            "global a link",
            with_data(
                0o700,
                26,
                26,
                &[("PG_VERSION", "f:17\n"), ("global", "l:/srv/elsewhere")],
            ),
            "not_empty_unrecognized",
            false,
        ),
        (
            "lost+found only",
            with_data(0o700, 26, 26, &[("lost+found", "d")]),
            "not_empty_unrecognized",
            false,
        ),
        (
            "owner root",
            with_data(0o700, 0, 26, &[]),
            "bad_ownership",
            false,
        ),
        (
            "group root",
            with_data(0o700, 26, 0, &[]),
            "bad_ownership",
            false,
        ),
        (
            "mode 0755",
            with_data(0o755, 26, 26, &[]),
            "bad_ownership",
            false,
        ),
        (
            "mode 0770",
            with_data(0o770, 26, 26, &[]),
            "bad_ownership",
            false,
        ),
        (
            "running",
            with_data(0o700, 26, 26, &running),
            "running",
            true,
        ),
        (
            "running, not initialised",
            with_data(0o700, 26, 26, &not_init_running),
            "running",
            false,
        ),
    ];
    for (what, t, want, init) in cases {
        let r = plan(t);
        assert_eq!(state(&r), want, "{what}");
        assert_eq!(initialized_field(&r), init, "{what}");
        assert_eq!(mutation_command_count(&r), 0, "{what}");
        // The generic `when` plans initdb only for absent and empty.
        let c = find(&r, "initdb");
        assert!(
            !c.unknown || want == "absent" || want == "empty",
            "{what}: {:?}",
            c
        );
        if !["absent", "empty"].contains(&want) {
            assert_eq!(c.change, Change::None, "{what}: {:?}", c);
        }
    }
    // The fields of an initialised directory.
    let r = plan(with_data(0o700, 26, 26, &initialized()));
    let f = fields(&r);
    assert_eq!(f["pg_version"], FieldVal::Known(Value::Str("17".into())));
    assert_eq!(f["uid"], FieldVal::Known(Value::Int(26)));
    assert_eq!(f["gid"], FieldVal::Known(Value::Int(26)));
    assert_eq!(f["mode"], FieldVal::Known(Value::Str("0700".into())));
    // Absent: no owner, group or mode, and the owner is not looked up.
    let r = plan(base());
    assert_eq!(fields(&r)["uid"], FieldVal::Known(Value::Null));
    assert!(!r
        .commands
        .iter()
        .any(|c| c.program.ends_with("/getent") && c.args.iter().any(|a| a == "postgres")));
}

#[test]
fn the_priority_order_decides_overlapping_conditions() {
    // A link wins over everything (even when the link is owned by root).
    let mut t = base();
    t.fs.as_mut()
        .unwrap()
        .put_symlink(DATA, "/srv/pgdata", 0, 0);
    let r = plan(t);
    assert_eq!(state(&r), "symlink");
    assert!(!r
        .commands
        .iter()
        .any(|c| c.args.iter().any(|a| a.starts_with(&format!("{}/", DATA)))));
    // A file where the directory should be.
    let mut t = base();
    t.fs.as_mut().unwrap().put_file(DATA, b"x", 0o600, 26, 26);
    assert_eq!(state(&plan(t)), "not_empty_unrecognized");
    // Wrong ownership wins over a valid PG_VERSION, a running server and an
    // empty directory; the contents are not looked at.
    let mut entries = initialized();
    entries.push(("postmaster.pid", "f:1\n"));
    let r = plan(with_data(0o755, 26, 26, &entries));
    assert_eq!(state(&r), "bad_ownership");
    assert!(!initialized_field(&r));
    assert!(!r
        .commands
        .iter()
        .any(|c| c.args.iter().any(|a| a.contains("PG_VERSION"))));
    // A running server wins over a version mismatch.
    let mut entries = initialized();
    entries[0] = ("PG_VERSION", "f:16\n");
    entries.push(("postmaster.pid", "f:1\n"));
    assert_eq!(state(&plan(with_data(0o700, 26, 26, &entries))), "running");
    // A different owner name changes what is expected.
    let t = with_data(0o700, 26, 26, &[]).with_user("pgadmin", 27, 26, "/home/pgadmin", "/bin/sh");
    let r = run_recipe_fake(&recipe(", owner: pgadmin"), Mode::Plan, false, t);
    assert_eq!(state(&r), "bad_ownership");
}

#[test]
fn an_unobservable_directory_is_unknown_never_a_state() {
    let denied = |p: &str| {
        out(
            1,
            "",
            &format!("stat: cannot statx '{}': Permission denied\n", p),
        )
    };
    // The directory itself.
    let t = base().with_observations_at("stat", DATA, vec![denied(DATA)]);
    let r = plan(t);
    assert_eq!(unavailable(&r), "permission_denied");
    let c = find(&r, "initdb");
    assert!(c.unknown, "{:?}", c);
    assert!(c
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("probe_unavailable: probes.pg, permission_denied"));
    // apply: the command fails before it runs; nothing is executed.
    let t = base().with_observations_at("stat", DATA, vec![denied(DATA)]);
    let a = run_recipe_fake(&recipe(""), Mode::Apply, false, t);
    let c = find(&a, "initdb");
    assert_eq!(c.execution, Execution::Failed, "{:?}", c);
    assert!(!a
        .commands
        .iter()
        .any(|c| c.program.contains("postgresql-17-setup")));
    // An entry inside cannot be read: unavailable, not "not initialised".
    let pv = format!("{}/PG_VERSION", DATA);
    let t = with_data(0o700, 26, 26, &initialized()).with_observations_at(
        "stat",
        &pv,
        vec![denied(&pv)],
    );
    assert_eq!(unavailable(&plan(t)), "permission_denied");
    // PG_VERSION is there but reading it fails: unavailable.
    let t = with_data(0o700, 26, 26, &initialized()).with_observations(
        "dd",
        vec![out(1, "", "dd: failed to open: Permission denied\n")],
    );
    assert_eq!(unavailable(&plan(t)), "permission_denied");
    // The first entry cannot be listed.
    let t = with_data(0o700, 26, 26, &initialized()).with_observations_at(
        "find",
        "-quit",
        vec![out(1, "", "find: Permission denied\n")],
    );
    assert_eq!(unavailable(&plan(t)), "permission_denied");
    // The owner does not exist on the target.
    let t = with_data(0o700, 26, 26, &[]);
    let r = run_recipe_fake(&recipe(", owner: nosuchuser"), Mode::Plan, false, t);
    assert_eq!(unavailable(&r), "owner_lookup_failed");
    // A timeout.
    let t = base().with_observations_at(
        "stat",
        DATA,
        vec![Output {
            completion: Completion::Indeterminate {
                started: true,
                reason: "timed out".into(),
            },
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        }],
    );
    assert_eq!(unavailable(&plan(t)), "incomplete");
}

#[test]
fn a_directory_that_changes_while_observed_is_unavailable() {
    // The second lstat of the directory sees another inode.
    let line = |ino: u32| {
        format!(
            "directory|700|26|26|4096|64768|{}|2026-12-05 12:00:00.000000000 +0000|2026-12-05 12:00:00.000000000 +0000\n",
            ino
        )
    };
    let t = with_data(0o700, 26, 26, &initialized()).with_observations_at(
        "stat",
        DATA,
        vec![out(0, &line(900), ""), out(0, &line(901), "")],
    );
    assert_eq!(unavailable(&plan(t)), "changed_during_observation");
}

#[test]
fn the_declaration_is_closed() {
    let dir = trusted_root("pg1a-load");
    for (decl, want) in [
        ("{ type: postgresql_data_dir, path: /d }", "major_version"),
        (
            "{ type: postgresql_data_dir, path: /d, major_version: 0 }",
            "major_version",
        ),
        (
            "{ type: postgresql_data_dir, path: /d, major_version: \"17\" }",
            "major_version",
        ),
        ("{ type: postgresql_data_dir, major_version: 17 }", "path"),
        (
            "{ type: postgresql_data_dir, path: /d, major_version: 17, owner: \"-x\" }",
            "owner",
        ),
        (
            "{ type: postgresql_data_dir, path: /d, major_version: 17, group: \"a b\" }",
            "group",
        ),
        (
            "{ type: postgresql_data_dir, path: /d, major_version: 17, read: { max_bytes: 4 } }",
            "read",
        ),
        (
            "{ type: postgresql_data_dir, path: /d, major_version: 17, setup: initdb }",
            "setup",
        ),
    ] {
        let p = write_recipe(
            &dir,
            "r.yaml",
            &format!("version: 1\nprobes:\n  pg: {decl}\nresources: []\n"),
        );
        let m = match sinter::model::load_model(&p) {
            Ok(_) => panic!("loaded {}", decl),
            Err(e) => e.message,
        };
        assert!(m.contains(want), "{decl}: {m}");
    }
    let p = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nprobes:\n  pg: { type: postgresql_data_dir, path: /d, major_version: 17 }\nresources:\n  - id: f\n    type: file\n    when: probes.pg.kind == \"x\"\n    with: { path: /etc/app/f, content: x }\n",
    );
    let m = sinter::model::load_model(&p)
        .err()
        .map(|e| e.message)
        .unwrap();
    assert!(m.contains("not a field"), "{m}");
}

/// The published example (examples/bundles/postgresql-pgdg17/04_initdb.yaml)
/// uses the probe; its `when` runs initdb only for absent or empty.
#[test]
fn the_published_example_runs_initdb_only_for_absent_or_empty() {
    let ex: std::path::PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "examples",
        "bundles",
        "postgresql-pgdg17",
        "04_initdb.yaml",
    ]
    .iter()
    .collect();
    let text = std::fs::read_to_string(&ex).unwrap();
    assert!(text.contains("type: postgresql_data_dir"), "{}", text);
    assert!(
        text.contains("probes.pg.state == \"absent\" || probes.pg.state == \"empty\""),
        "{}",
        text
    );
    assert!(
        text.contains("creates: /var/lib/pgsql/17/data/PG_VERSION"),
        "{}",
        text
    );
    let dir = trusted_root("pg1a-example");
    let p = write_recipe(&dir, "r.yaml", &text);
    for (t, runs) in [
        (base(), true),
        (with_data(0o700, 26, 26, &[]), true),
        (with_data(0o700, 26, 26, &initialized()), false),
        (with_data(0o700, 26, 26, &[("base", "d")]), false),
        (with_data(0o755, 26, 26, &[]), false),
    ] {
        let r = run_recipe_fake(&p, Mode::Plan, true, t);
        let c = find(&r, "pg_initdb");
        if runs {
            assert!(c.unknown || c.change != Change::None, "{:?}", c);
        } else {
            assert_eq!(c.change, Change::None, "{:?}", c);
            assert!(!c.unknown, "{:?}", c);
        }
    }
}

/// `postgresql_role` is unchanged by the probe: a role guarded by the
/// probe's `initialized` is created on an initialised, running cluster, and
/// skipped while the directory is not initialised.
#[test]
fn postgresql_role_works_beside_the_probe() {
    let dir = trusted_root("pg1a-role");
    let p = write_recipe(
        &dir,
        "r.yaml",
        &format!(
            "version: 1
probes:
  pg: {{ type: postgresql_data_dir, path: {DATA}, major_version: 17 }}
resources:
  - id: role
    type: postgresql_role
    when: probes.pg.initialized
    with: {{ name: app }}
"
        ),
    );
    let mut entries = initialized();
    entries.push(("postmaster.pid", "f:1\n"));
    let mut t = with_data(0o700, 26, 26, &entries);
    t.pg = sinter::fakesys::FakePostgres::running(170000);
    let a = run_recipe_fake(&p, Mode::Apply, true, t);
    assert_eq!(state(&a), "running");
    let r = find(&a, "role");
    assert_eq!(r.execution, Execution::Succeeded, "{:?}", r);
    assert_eq!(r.change, Change::Changed, "{:?}", r);
    // Not initialised: skipped, the server is not asked.
    let mut t = with_data(0o700, 26, 26, &[]);
    t.pg = sinter::fakesys::FakePostgres::running(170000);
    let a = run_recipe_fake(&p, Mode::Apply, true, t);
    let r = find(&a, "role");
    assert_eq!(r.change, Change::None, "{:?}", r);
    assert!(!a.commands.iter().any(|c| c.program.ends_with("/psql")));
}
