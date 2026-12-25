//! Backup directories per host and one copy per state (`backup.timestamp`,
//! DESIGN §40.12), on a scripted target. The real script, with real files,
//! attributes and races, is tested in `tests/backup_dedup.rs` (Linux).
#![cfg(unix)]

use sinter::backup::{BackupReport, BackupStatus};
use sinter::engine::{Engine, Mode, RunOptions, RunReport, TargetSpec};
use sinter::error::{ErrorKind, SinterError};
use sinter::executor::FakeTarget;
use sinter::fakesys::FakeFs;
use sinter::model::load_model;

const CANARY: &str = "BACKUP_CANARY_DO_NOT_PRINT";

fn base() -> FakeTarget {
    let mut t = FakeTarget::ubuntu2404().with_fake_fs().as_root();
    let fs = t.fs.as_mut().unwrap();
    for (path, mode) in [
        ("/var", 0o755),
        ("/var/backups", 0o755),
        ("/etc", 0o755),
        ("/etc/app", 0o755),
        ("/tmp", 0o1777),
        ("/root", 0o700),
    ] {
        fs.mkdir_node(path, mode, 0, 0);
    }
    fs.put_file("/etc/app/a", CANARY.as_bytes(), 0o640, 0, 0);
    fs.put_file("/etc/app/b", b"b", 0o640, 0, 0);
    t
}

fn again(fs: FakeFs) -> FakeTarget {
    let mut t = base();
    t.fs = Some(fs);
    t
}

struct Run<'a> {
    mode: Mode,
    host: &'a str,
    id: &'a str,
    project: Option<bool>,
}

fn run(r: Run, backup: &str, t: FakeTarget) -> Result<RunReport, SinterError> {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("r.yaml");
    std::fs::write(
        &p,
        format!("version: 1\nbackup:\n{backup}resources:\n  - id: f\n    type: file\n    with: {{ path: /etc/app/new, content: x }}\n"),
    )
    .unwrap();
    Engine::new(
        load_model(&p)?,
        RunOptions {
            mode: r.mode,
            sudo: false,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(t),
        },
    )
    .unwrap()
    .with_backup_run_id(r.id.to_string())
    .with_backup_timestamp(r.project)
    .with_backup_host(r.host.to_string())
    .run()
}

fn apply(host: &str, id: &str, backup: &str, t: FakeTarget) -> Result<RunReport, SinterError> {
    run(
        Run {
            mode: Mode::Apply,
            host,
            id,
            project: None,
        },
        backup,
        t,
    )
}

fn plan(host: &str, backup: &str, t: FakeTarget) -> Result<RunReport, SinterError> {
    run(
        Run {
            mode: Mode::Plan,
            host,
            id: "plan",
            project: None,
        },
        backup,
        t,
    )
}

fn report(r: &RunReport) -> &BackupReport {
    r.backup.as_ref().unwrap()
}

const LATEST: &str = "  directory: /var/backups/s\n  timestamp: false\n  paths: [/etc/app/a]\n";
const DATED: &str = "  directory: /var/backups/s\n  timestamp: true\n  paths: [/etc/app/a]\n";
const HOME: &str = "/var/backups/s/web01";

fn backups_of(fs: &FakeFs) -> Vec<String> {
    fs.nodes
        .keys()
        .filter(|k| k.starts_with("/var/backups/s/") && !k.contains("/.sinter-"))
        .cloned()
        .collect()
}

#[test]
fn the_first_run_keeps_the_original_name_under_the_host() {
    let r = apply("web01", "r1", LATEST, base()).unwrap();
    let b = report(&r);
    assert_eq!(b.entries[0].status, BackupStatus::BackedUp);
    let at = format!("{HOME}/latest/etc/app/a");
    assert_eq!(b.entries[0].destination.as_deref(), Some(&*at));
    assert_eq!(b.entries[0].store.as_deref(), Some(HOME));
    assert_eq!(b.directories, [HOME]);
    let fs = r.fake_fs.unwrap();
    assert!(fs.nodes.contains_key(&at));
    assert_eq!(fs.nodes[HOME].mode & 0o777, 0o700);
    assert!(!fs.nodes.keys().any(|k| k.contains("sinter-stage")));
}

#[test]
fn the_same_state_is_kept_once_and_a_change_dates_the_older_one() {
    let mut fs = apply("web01", "r0", LATEST, base())
        .unwrap()
        .fake_fs
        .unwrap();
    let first = backups_of(&fs);
    for i in 1..=10 {
        let r = apply("web01", &format!("r{i}"), LATEST, again(fs)).unwrap();
        assert_eq!(report(&r).entries[0].status, BackupStatus::Unchanged);
        assert_eq!(report(&r).entries[0].previous, None);
        fs = r.fake_fs.unwrap();
    }
    assert_eq!(backups_of(&fs), first);

    // Content, then only the mode, then only the owner: three generations.
    // The scripted clock stands still, so the dated names collide.
    for (i, (content, mode, uid)) in [("new", 0o640, 0), ("new", 0o600, 0), ("new", 0o600, 7)]
        .into_iter()
        .enumerate()
    {
        fs.put_file("/etc/app/a", content.as_bytes(), mode, uid, 0);
        let r = apply("web01", &format!("c{i}"), LATEST, again(fs)).unwrap();
        let e = &report(&r).entries[0];
        assert_eq!(e.status, BackupStatus::Updated);
        let previous = e.previous.clone().unwrap();
        fs = r.fake_fs.unwrap();
        assert!(previous.starts_with(&format!("{HOME}/latest/etc/app/a.2")));
        assert!(fs.nodes.contains_key(&previous));
        let now = &fs.nodes[&format!("{HOME}/latest/etc/app/a")];
        assert_eq!((now.mode & 0o777, now.uid), (mode, uid));
    }
    assert_eq!(backups_of(&fs).len(), first.len() + 3);
}

#[test]
fn a_source_that_is_gone_leaves_its_last_backup() {
    let mut fs = apply("web01", "r0", LATEST, base())
        .unwrap()
        .fake_fs
        .unwrap();
    fs.nodes.remove("/etc/app/a");
    let r = apply("web01", "r1", LATEST, again(fs)).unwrap();
    assert_eq!(report(&r).entries[0].status, BackupStatus::Absent);
    assert!(r
        .fake_fs
        .unwrap()
        .nodes
        .contains_key(&format!("{HOME}/latest/etc/app/a")));
}

#[test]
fn timestamp_true_keeps_a_directory_per_run_under_the_host() {
    let fs = apply("web01", "r1", DATED, base())
        .unwrap()
        .fake_fs
        .unwrap();
    let r = apply("web01", "r2", DATED, again(fs)).unwrap();
    assert_eq!(
        report(&r).entries[0].destination.as_deref(),
        Some("/var/backups/s/web01/r2/etc/app/a")
    );
    assert_eq!(report(&r).entries[0].status, BackupStatus::BackedUp);
    assert!(r
        .fake_fs
        .unwrap()
        .nodes
        .contains_key("/var/backups/s/web01/r1/etc/app/a"));
}

#[test]
fn the_default_is_one_copy_per_state() {
    let plain = "  directory: /var/backups/s\n  paths: [/etc/app/a]\n";
    let r = apply("web01", "r1", plain, base()).unwrap();
    assert_eq!(
        report(&r).entries[0].destination.as_deref(),
        Some("/var/backups/s/web01/latest/etc/app/a")
    );
    assert_eq!(report(&r).directories, [HOME]);
    // The run layout of v1.22 and earlier is not written any more, and a store
    // that has it, or the undated copies of v1.23.0, keeps them untouched.
    let mut fs = r.fake_fs.unwrap();
    assert!(!fs.nodes.contains_key("/var/backups/s/r1"));
    let old = [
        "/var/backups/s/r0/etc/app/a",
        "/var/backups/s/web01/etc/app/a",
    ];
    for at in ["/var/backups/s/r0", HOME] {
        for d in ["", "/etc", "/etc/app"] {
            fs.mkdir_node(&format!("{at}{d}"), 0o700, 0, 0);
        }
    }
    for p in old {
        fs.put_file(p, b"before", 0o600, 0, 0);
    }
    let r = apply("web01", "r2", plain, again(fs)).unwrap();
    assert_eq!(report(&r).entries[0].status, BackupStatus::Unchanged);
    let fs = r.fake_fs.unwrap();
    for p in old {
        assert_eq!(fs.file_bytes(p).as_deref(), Some(&b"before"[..]), "{p}");
    }
    // The project file's setting applies to a recipe that says nothing, and
    // a recipe's own setting wins over it.
    for (project, own, want) in [
        (false, "", "/var/backups/s/web01/latest/etc/app/a"),
        (true, "", "/var/backups/s/web01/r1/etc/app/a"),
        (
            false,
            "  timestamp: true\n",
            "/var/backups/s/web01/r1/etc/app/a",
        ),
        (
            true,
            "  timestamp: false\n",
            "/var/backups/s/web01/latest/etc/app/a",
        ),
    ] {
        let r = run(
            Run {
                mode: Mode::Apply,
                host: "web01",
                id: "r1",
                project: Some(project),
            },
            &format!("  directory: /var/backups/s\n{own}  paths: [/etc/app/a]\n"),
            base(),
        )
        .unwrap();
        assert_eq!(report(&r).entries[0].destination.as_deref(), Some(want));
    }
}

#[test]
fn hosts_are_apart_and_a_name_cannot_lead_elsewhere() {
    let mut fs = base().fs.unwrap();
    let mut seen = std::collections::BTreeSet::new();
    let long = "x".repeat(300);
    for host in [
        "web01",
        "web_01",
        "db/01",
        "db_01",
        "../../etc",
        "..",
        ".",
        "/etc",
        "-rf",
        "a b",
        "a\nb",
        "ホスト",
        ".sinter-host",
        &long,
        "",
    ] {
        let r = apply(host, "r1", LATEST, again(fs))
            .unwrap_or_else(|e| panic!("{host:?}: {}", e.message));
        let store = report(&r).entries[0].store.clone().unwrap();
        fs = r.fake_fs.unwrap();
        let name = store.strip_prefix("/var/backups/s/").unwrap();
        assert!(
            !name.contains('/') && !name.starts_with(['.', '-']),
            "{name}"
        );
        assert!(name.len() < 200);
        assert!(seen.insert(store.clone()), "{host:?} shares {store}");
        assert!(fs.nodes.contains_key(&format!("{store}/latest/etc/app/a")));
    }
}

#[test]
fn a_directory_of_another_machine_or_with_other_content_is_refused() {
    // The scripted marker holds the host name only: another name in it stands
    // for another machine.
    let mut fs = apply("web01", "r1", LATEST, base())
        .unwrap()
        .fake_fs
        .unwrap();
    fs.put_file(&format!("{HOME}/.sinter-host"), b"other", 0o600, 0, 0);
    let mut alien = base().fs.unwrap();
    alien.mkdir_node("/var/backups/s", 0o700, 0, 0);
    alien.mkdir_node(HOME, 0o700, 0, 0);
    alien.put_file(&format!("{HOME}/mine"), b"x", 0o600, 0, 0);
    for (fs, says) in [(fs, "another machine"), (alien, "not from Sinter")] {
        for backup in [LATEST, DATED] {
            let before = backups_of(&fs);
            let e = plan("web01", backup, again(fs.clone())).err().unwrap();
            assert!(e.message.contains(says), "{}", e.message);
            let e = apply("web01", "r2", backup, again(fs.clone()))
                .err()
                .unwrap();
            assert_eq!(e.kind, ErrorKind::Apply);
            assert!(e.message.contains(says), "{}", e.message);
            assert!(e.message.contains("no resource was executed"));
            assert_eq!(backups_of(&fs), before);
        }
    }
}

#[test]
fn a_path_cannot_take_the_name_of_another_backup() {
    let mut fs = apply("web01", "r0", LATEST, base())
        .unwrap()
        .fake_fs
        .unwrap();
    fs.put_file("/etc/app/a", b"2", 0o640, 0, 0);
    let r = apply("web01", "r1", LATEST, again(fs)).unwrap();
    let dated = report(&r).entries[0].previous.clone().unwrap();
    let mut fs = r.fake_fs.unwrap();
    // A file of the very name an older backup has here.
    let source = dated
        .strip_prefix(&format!("{HOME}/latest"))
        .unwrap()
        .to_string();
    fs.put_file(&source, b"3", 0o640, 0, 0);
    let recipe =
        |p: &str| format!("  directory: /var/backups/s\n  timestamp: false\n  paths: [{p}]\n");
    // And a path below a file that is a backup, and one above a backup.
    let mut below = fs.clone();
    below.nodes.remove("/etc/app/a");
    below.mkdir_node("/etc/app/a", 0o755, 0, 0);
    below.put_file("/etc/app/a/x", b"4", 0o640, 0, 0);
    for (fs, p) in [
        (fs.clone(), source.as_str()),
        (below, "/etc/app/a/x"),
        (fs, "/etc/app"),
    ] {
        let old = backups_of(&fs);
        assert!(plan("web01", &recipe(p), again(fs.clone())).is_err(), "{p}");
        let e = apply("web01", "r2", &recipe(p), again(fs.clone()))
            .err()
            .unwrap();
        assert!(e.message.contains("backup store:"), "{p}: {}", e.message);
        assert_eq!(backups_of(&fs), old);
    }
    let e = apply("web01", "r3", &recipe("/.sinter-host"), base())
        .err()
        .unwrap();
    assert!(e.message.contains("Sinter's own"), "{}", e.message);
}

#[test]
fn a_failed_copy_keeps_the_earlier_backups_and_stops_the_apply() {
    let two =
        "  directory: /var/backups/s\n  timestamp: false\n  paths: [/etc/app/a, /etc/app/b]\n";
    let mut fs = apply("web01", "r0", two, base()).unwrap().fake_fs.unwrap();
    let before = backups_of(&fs);
    // An object no backup copies.
    fs.nodes.remove("/etc/app/b");
    fs.mkdir_node("/etc/app/b", 0o755, 9, 9);
    let e = apply("web01", "r1", two, again(fs)).err().unwrap();
    assert!(
        e.message
            .contains("the earlier backups of this path are kept"),
        "{}",
        e.message
    );
    let b = e.backup.unwrap();
    assert_eq!(b.entries[0].status, BackupStatus::Unchanged);
    assert_eq!(b.entries[1].status, BackupStatus::Failed);
    // The record says where the copy made before the failure is.
    assert_eq!(b.directories, [HOME]);
    assert_eq!(b.directory.as_deref(), Some(HOME));
    assert!(!before.is_empty());
}

#[test]
fn plan_names_the_place_and_changes_nothing() {
    let r = plan("web01", LATEST, base()).unwrap();
    let e = &report(&r).entries[0];
    assert_eq!(e.status, BackupStatus::Planned);
    assert_eq!(
        e.destination.as_deref(),
        Some("/var/backups/s/web01/latest/etc/app/a")
    );
    assert!(!r.fake_fs.unwrap().nodes.contains_key("/var/backups/s"));
    let r = plan("web01", DATED, base()).unwrap();
    assert_eq!(report(&r).entries[0].store.as_deref(), Some(HOME));
    assert_eq!(report(&r).entries[0].destination, None);
    // With a store that is there already.
    let fs = apply("web01", "r0", LATEST, base())
        .unwrap()
        .fake_fs
        .unwrap();
    let before: Vec<_> = fs.nodes.keys().cloned().collect();
    let r = plan("web01", LATEST, again(fs)).unwrap();
    let after: Vec<_> = r.fake_fs.unwrap().nodes.keys().cloned().collect();
    assert_eq!(before, after);
}

#[test]
fn the_setting_is_a_boolean_and_nothing_prints_content() {
    for bad in ["\"no\"", "1", "[]"] {
        let e = plan(
            "h",
            &format!("  timestamp: {bad}\n  paths: [/etc/app/a]\n"),
            base(),
        )
        .err()
        .unwrap();
        assert_eq!(e.kind, ErrorKind::Schema, "{bad}");
        assert!(e.message.contains("true or false"), "{}", e.message);
    }
    use sinter::output::{render_apply, OutputFormat, RenderOptions};
    let r = apply("web01", "r1", LATEST, base()).unwrap();
    for format in [OutputFormat::Text, OutputFormat::Json] {
        let mut out = Vec::new();
        let ro = RenderOptions {
            verbose: true,
            format,
            color: false,
        };
        render_apply(&r, &ro, &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("web01/latest/etc/app/a"), "{out}");
        assert!(!out.contains(CANARY));
    }
}
