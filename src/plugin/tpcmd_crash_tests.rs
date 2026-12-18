//! v1.19.0 G-1 S7: crash points of every store command (TG-13-h..r,
//! G-TEST-DESIGN-R4-DELTA §2.1), lock refusals of every command (TG-13-aa),
//! readers racing writers (TG-13-y), and the processes the commands start
//! (TG-09-a).
//!
//! A crash stops the command at the named point without undo, as if the
//! process had been killed there. For each command and point: (1) what the
//! loader sees is wholly the state before or wholly the state after the
//! command, never a mixture; (2) `verify` reports at most orphans; (3) the
//! command run again reaches the state after it, and leaves no orphan file.

use super::*;

/// What a reader of the signed and development stores sees: generation and,
/// per pin, the key, the loader's verdict and the allowed mutate operations.
fn seen(e: &Env) -> Vec<String> {
    let mut v = Vec::new();
    for (kind, file, dev) in [
        (Kind::ThirdParty, STORE, false),
        (Kind::Dev, "dev/dev.toml", true),
    ] {
        let Some(bytes) = e.r.bytes(file) else {
            v.push(format!("{}: absent", file));
            continue;
        };
        let s = super::super::tpstore::parse(&bytes, kind).unwrap();
        v.push(format!("{}: generation {}", file, s.generation));
        for k in &s.publisher_key {
            v.push(format!("  key {} {:?}", &k.key[..8], k.state));
        }
        for p in &s.package {
            let mut ops: Vec<String> = s
                .mutate_grant
                .iter()
                .filter(|g| {
                    g.id == p.id
                        && g.version == p.version
                        && g.key == p.key
                        && g.catalog_sha256 == p.catalog_sha256
                })
                .flat_map(|g| g.ops.iter().map(|o| o.op.clone()))
                .collect();
            ops.sort();
            v.push(format!(
                "  {}@{} {} loads={} mutate={:?}",
                p.id,
                p.version,
                &p.key[..8.min(p.key.len())],
                e.loads(&p.version, dev).is_ok(),
                ops
            ));
        }
    }
    v
}

fn findings(e: &Env) -> Vec<String> {
    let r = stores_report(&e.spec(), true, true, Path::new(KEYGEN)).unwrap();
    for p in &r.plugins {
        assert!(
            matches!(p.status, "installed" | "retired-key" | "revoked-key"),
            "{}@{}: {} {:?}",
            p.id,
            p.version,
            p.status,
            p.reason
        );
    }
    r.findings
}

/// One store command: how to prepare the root, and the command itself
/// (plan and execute; `Err` when the plan refuses).
struct Case {
    name: &'static str,
    points: &'static [&'static str],
    prep: fn(&Env, &Keys),
    cmd: fn(&Env, &Keys) -> std::result::Result<TpReport, String>,
}

struct Keys {
    k1: Key,
    k2: Key,
}

fn run_install(e: &Env, r: &InstallRequest) -> std::result::Result<TpReport, String> {
    let plan = plan_install(&e.spec(), r).map_err(|x| x.message)?;
    if plan.nothing_to_do() {
        return Ok(plan.report_planned(false, None));
    }
    Ok(execute_install(&e.spec(), r, &plan))
}

fn run_store(
    e: &Env,
    plan: &dyn Fn() -> crate::error::Result<StorePlan>,
    done: &'static str,
) -> std::result::Result<TpReport, String> {
    let p = plan().map_err(|x| x.message)?;
    if p.nothing_to_do() {
        return Ok(p.report_planned(false, None));
    }
    Ok(execute_store(&e.spec(), &p, plan, done))
}

fn v1(e: &Env, k: &Key) -> InstallRequest {
    req(&e.pkg("0.1.0", Some(k), &|c| c))
}

fn installed_v1(e: &Env, k: &Keys) {
    let mut r = v1(e, &k.k1);
    r.allow_mutate = vec!["set_on_persistent".into()];
    assert_eq!(install(e, &r).result, "installed");
}

fn the_ref() -> PluginRef {
    PluginRef {
        id: ID.into(),
        version: "0.1.0".into(),
    }
}

const PRE: &[&str] = &[
    "after-dirs",
    "after-first-data",
    "before-commit",
    "before-prev",
    "after-prev",
    "after-rename",
];
const STORE_ONLY: &[&str] = &["after-dirs", "before-prev", "after-prev", "after-rename"];

fn cases() -> Vec<Case> {
    vec![
        Case {
            name: "install",
            points: PRE,
            prep: |_, _| {},
            cmd: |e, k| run_install(e, &v1(e, &k.k1)),
        },
        Case {
            name: "update",
            points: PRE,
            prep: installed_v1,
            cmd: |e, k| {
                let mut r = InstallRequest::new(e.pkg("0.2.0", Some(&k.k1), &|c| c), true);
                r.keep_mutate = true;
                run_install(e, &r)
            },
        },
        Case {
            name: "re-pin",
            points: &[
                "after-first-data",
                "before-commit",
                "before-prev",
                "after-rename",
                "after-first-cleanup",
            ],
            prep: |e, k| {
                installed_v1(e, k);
                let mut s = e.r.store();
                s.publisher_key.push(pk(PUBLISHER, &k.k2, KeyState::Active));
                write_store(&e.r, &s);
            },
            cmd: |e, k| {
                run_install(
                    e,
                    &InstallRequest::new(e.pkg("0.1.0", Some(&k.k2), &|c| c), true),
                )
            },
        },
        Case {
            name: "remove",
            points: &[
                "after-dirs",
                "before-prev",
                "after-prev",
                "after-rename",
                "after-first-cleanup",
            ],
            prep: installed_v1,
            cmd: |e, _| {
                run_store(
                    e,
                    &|| plan_remove(&e.spec(), &the_ref(), Kind::ThirdParty, false),
                    "removed",
                )
            },
        },
        Case {
            name: "permit",
            points: STORE_ONLY,
            prep: installed_v1,
            cmd: |e, _| {
                run_store(
                    e,
                    &|| {
                        plan_permit(
                            &e.spec(),
                            &the_ref(),
                            false,
                            true,
                            &["set_off_persistent".to_string()],
                            &[],
                            false,
                        )
                    },
                    "permitted",
                )
            },
        },
        Case {
            name: "unpermit",
            points: STORE_ONLY,
            prep: installed_v1,
            cmd: |e, _| {
                run_store(
                    e,
                    &|| plan_permit(&e.spec(), &the_ref(), false, false, &[], &[], true),
                    "unpermitted",
                )
            },
        },
        Case {
            name: "publisher add",
            points: STORE_ONLY,
            prep: |_, _| {},
            cmd: |e, k| {
                run_store(
                    e,
                    &|| {
                        plan_publisher_key(
                            &e.spec(),
                            "other-dev",
                            &k.k2.public_file,
                            None,
                            false,
                            false,
                            false,
                            None,
                        )
                    },
                    "added",
                )
            },
        },
        Case {
            name: "publisher revoke",
            points: STORE_ONLY,
            prep: installed_v1,
            cmd: |e, _| run_store(e, &|| plan_revoke(&e.spec(), PUBLISHER, None), "revoked"),
        },
        Case {
            name: "publisher rotate",
            points: STORE_ONLY,
            prep: installed_v1,
            cmd: |e, k| {
                run_store(
                    e,
                    &|| {
                        plan_publisher_key(
                            &e.spec(),
                            PUBLISHER,
                            &k.k2.public_file,
                            None,
                            false,
                            true,
                            true,
                            None,
                        )
                    },
                    "rotated",
                )
            },
        },
    ]
}

fn fresh(k: &Keys) -> Env {
    env_with(&k.k1)
}

#[test]
fn every_store_command_survives_a_crash_at_every_point() {
    let k = Keys {
        k1: key("k1"),
        k2: key("k2"),
    };
    let mut checked = 0;
    for c in cases() {
        // The state after the command, from an identical root.
        let twin = fresh(&k);
        (c.prep)(&twin, &k);
        let rep = (c.cmd)(&twin, &k).unwrap_or_else(|m| panic!("{}: {}", c.name, m));
        assert!(
            !matches!(rep.result, "refused" | "partial" | "crashed"),
            "{}: {} {:?}",
            c.name,
            rep.result,
            rep.messages
        );
        let after = seen(&twin);
        for point in c.points {
            let what = format!("{} at {}", c.name, point);
            let e = fresh(&k);
            (c.prep)(&e, &k);
            let before = seen(&e);
            assert_ne!(before, after, "{}: the command changes nothing", what);
            fault::crash_at(point);
            let rep = (c.cmd)(&e, &k);
            fault::clear();
            let rep = rep.unwrap_or_else(|m| panic!("{}: {}", what, m));
            assert!(
                matches!(rep.result, "crashed" | "partial"),
                "{}: the point was not reached ({})",
                what,
                rep.result
            );
            // (1) wholly before or wholly after
            let now = seen(&e);
            let post = matches!(*point, "after-rename" | "after-first-cleanup");
            assert_eq!(&now, if post { &after } else { &before }, "{}", what);
            // (2) verify: at most orphans of the interrupted command
            for f in findings(&e) {
                assert!(
                    f.starts_with("orphan-") || f.starts_with("stale-prev"),
                    "{}: {}",
                    what,
                    f
                );
            }
            // (3) run again: the state after, and no orphan file left
            let again = (c.cmd)(&e, &k);
            if post {
                if let Ok(r) = &again {
                    assert!(
                        !matches!(r.result, "partial" | "crashed"),
                        "{}: again {} {:?}",
                        what,
                        r.result,
                        r.messages
                    );
                }
            } else {
                let r = again.unwrap_or_else(|m| panic!("{}: again: {}", what, m));
                assert!(
                    !matches!(r.result, "refused" | "partial" | "crashed"),
                    "{}: again {} {:?}",
                    what,
                    r.result,
                    r.messages
                );
            }
            // (a cleanup run may commit again: compare without generations)
            let no_gen = |v: Vec<String>| -> Vec<String> {
                v.into_iter()
                    .filter(|l| !l.contains("generation"))
                    .collect()
            };
            assert_eq!(
                no_gen(seen(&e)),
                no_gen(after.clone()),
                "{}: after running again",
                what
            );
            if c.name == "remove" && post {
                // the pin is gone: `remove ID@VERSION` again removes what
                // the tombstone's digests name (Δ-6)
                let _ = run_store(
                    &e,
                    &|| plan_remove(&e.spec(), &the_ref(), Kind::ThirdParty, false),
                    "removed",
                );
            }
            // (R6 G1-N07: orphan-dir counts too; before R6 the signature file
            // of an interrupted remove stayed, and its directory with it)
            let left: Vec<String> = findings(&e)
                .into_iter()
                .filter(|f| f.starts_with("orphan-"))
                .collect();
            if c.name == "re-pin" && *point == "after-rename" {
                // Known limit: the old signature file, whose removal the
                // crash skipped, stays as an orphan that verify reports
                // (nothing references it; no command removes it).
                assert!(
                    left.len() == 1 && left[0].ends_with(".sig"),
                    "{}: {:?}",
                    what,
                    left
                );
            } else {
                assert!(left.is_empty(), "{}: {:?}", what, left);
            }
            checked += 1;
        }
    }
    assert_eq!(checked, 42);
}

/// TG-13-r: a development install crashed at any point never changes
/// third-party.toml (byte for byte), and the development store is wholly
/// old or new.
#[test]
fn a_crashed_development_install_never_touches_the_signed_store() {
    for point in [
        "after-dirs",
        "after-first-data",
        "before-commit",
        "before-prev",
        "after-rename",
    ] {
        let e = env();
        let p = e.pkg("0.1.0", None, &|c| c);
        let mut r = req(&p);
        r.unsigned = true;
        fault::crash_at(point);
        let rep = run_install(&e, &r).unwrap();
        fault::clear();
        assert!(matches!(rep.result, "crashed" | "partial"), "{}", point);
        assert!(e.r.bytes(STORE).is_none(), "{}", point);
        assert_eq!(
            e.loads("0.1.0", true).is_ok(),
            point == "after-rename",
            "{}",
            point
        );
        let again = run_install(&e, &r).unwrap();
        assert!(!matches!(again.result, "refused" | "partial"), "{}", point);
        assert!(e.loads("0.1.0", true).is_ok());
        assert!(e.r.bytes(STORE).is_none());
    }
}

/// TG-13-aa: every command refuses while another holds the root's `.lock`,
/// and no file of the root changes (trust.toml included).
#[test]
fn every_command_refuses_while_the_lock_is_held() {
    let k = Keys {
        k1: key("k1"),
        k2: key("k2"),
    };
    for c in cases() {
        let e = fresh(&k);
        (c.prep)(&e, &k);
        e.r.put("trust.toml", b"format = 1\n");
        let files = |e: &Env| -> Vec<(String, Vec<u8>)> {
            let mut v = Vec::new();
            for p in walk(&e.r.root) {
                let rel = p.strip_prefix(&e.r.root).unwrap().display().to_string();
                if rel != ".lock" {
                    v.push((rel, std::fs::read(&p).unwrap()));
                }
            }
            v.sort();
            v
        };
        let before = files(&e);
        let root = e.spec().open().unwrap();
        let held = root.lock(".lock").unwrap();
        let rep = (c.cmd)(&e, &k);
        drop(held);
        match rep {
            Ok(r) => {
                assert_eq!(r.result, "refused", "{}", c.name);
                assert!(
                    r.messages.iter().any(|m| m.0.contains("lock")),
                    "{}: {:?}",
                    c.name,
                    r.messages
                );
            }
            Err(m) => panic!("{}: refused at planning: {}", c.name, m),
        }
        assert_eq!(files(&e), before, "{}", c.name);
    }
}

fn walk(d: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for x in std::fs::read_dir(d).unwrap() {
        let p = x.unwrap().path();
        if std::fs::symlink_metadata(&p).unwrap().is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

/// One committed state: generation, the key a reader would accept 0.1.0
/// under (none when revoked or absent), and its allowed mutate operations.
type Committed = (u64, Option<String>, Vec<String>);

/// TG-13-y: one thread runs store commands in a pseudo-random order, another
/// loads continuously. Every accepted load matches one committed store
/// (its key and allowed mutate operations are those of some generation);
/// every refusal is a known one. No mixture is ever seen.
#[test]
fn readers_never_see_a_mixture_of_two_commits() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    let k = Keys {
        k1: key("k1"),
        k2: key("k2"),
    };
    let e = Arc::new(fresh(&k));
    installed_v1(&e, &k);
    // committed states: generation -> (pin key, allowed ops of 0.1.0)
    let committed: Arc<Mutex<Vec<Committed>>> = Arc::new(Mutex::new(Vec::new()));
    let record = |e: &Env, c: &Mutex<Vec<Committed>>| {
        let s = e.r.store();
        let pin = s.package.iter().find(|p| p.version == "0.1.0");
        let mut ops: Vec<String> = s
            .mutate_grant
            .iter()
            .filter(|g| {
                pin.is_some_and(|p| {
                    g.id == p.id
                        && g.version == p.version
                        && g.key == p.key
                        && g.catalog_sha256 == p.catalog_sha256
                })
            })
            .flat_map(|g| g.ops.iter().map(|o| o.op.clone()))
            .collect();
        ops.sort();
        let revoked = pin.is_some_and(|p| {
            s.publisher_key
                .iter()
                .any(|k| k.key == p.key && k.state == KeyState::Revoked)
        });
        c.lock().unwrap().push((
            s.generation,
            pin.filter(|_| !revoked).map(|p| p.key.clone()),
            ops,
        ));
    };
    record(&e, &committed);
    let stop = Arc::new(AtomicBool::new(false));
    let reader = {
        let (e, stop) = (e.clone(), stop.clone());
        std::thread::spawn(move || {
            let mut seen = Vec::new();
            while !stop.load(Ordering::SeqCst) {
                match e.loads("0.1.0", false) {
                    Ok(set) => {
                        let c = set.catalogs.values().next().unwrap();
                        let o = c.origin().unwrap();
                        let mut ops: Vec<String> = c
                            .ops()
                            .filter(|op| {
                                op.class() == super::super::OpClass::Mutate && op.is_enabled()
                            })
                            .map(|op| op.id().to_string())
                            .collect();
                        ops.sort();
                        seen.push(Ok((o.generation, o.key.clone(), ops)));
                    }
                    Err(m) => seen.push(Err(m)),
                }
            }
            seen
        })
    };
    // 200 commands in a fixed pseudo-random order (a small LCG)
    let mut x: u32 = 12345;
    let mut ran = 0;
    for _ in 0..200 {
        x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        let r = match (x >> 16) % 6 {
            0 => run_store(
                &e,
                &|| {
                    plan_permit(
                        &e.spec(),
                        &the_ref(),
                        false,
                        true,
                        &["set_off_persistent".to_string()],
                        &[],
                        false,
                    )
                },
                "permitted",
            ),
            1 => run_store(
                &e,
                &|| plan_permit(&e.spec(), &the_ref(), false, false, &[], &[], true),
                "unpermitted",
            ),
            2 => run_store(
                &e,
                &|| {
                    plan_permit(
                        &e.spec(),
                        &the_ref(),
                        false,
                        true,
                        &["set_on_persistent".to_string()],
                        &[],
                        false,
                    )
                },
                "permitted",
            ),
            3 => {
                // update to 0.2.0 and back out of it again
                let mut r = InstallRequest::new(e.pkg("0.2.0", Some(&k.k1), &|c| c), true);
                r.keep_mutate = true;
                run_install(&e, &r)
            }
            4 => run_store(
                &e,
                &|| {
                    plan_remove(
                        &e.spec(),
                        &PluginRef {
                            id: ID.into(),
                            version: "0.2.0".into(),
                        },
                        Kind::ThirdParty,
                        true,
                    )
                },
                "removed",
            ),
            _ => {
                // re-pin 0.1.0 under the other key and back (rotation)
                let s = e.r.store();
                let cur = s.package.iter().find(|p| p.version == "0.1.0").unwrap();
                let next = if cur.key == k.k1.fp { &k.k2 } else { &k.k1 };
                if !s.publisher_key.iter().any(|p| p.key == next.fp) {
                    run_store(
                        &e,
                        &|| {
                            plan_publisher_key(
                                &e.spec(),
                                PUBLISHER,
                                &next.public_file,
                                None,
                                false,
                                true,
                                false,
                                None,
                            )
                        },
                        "rotated",
                    )
                } else {
                    run_install(
                        &e,
                        &InstallRequest::new(e.pkg("0.1.0", Some(next), &|c| c), true),
                    )
                }
            }
        };
        if let Ok(r) = &r {
            assert!(
                !matches!(r.result, "partial" | "crashed"),
                "{} {:?}",
                r.result,
                r.messages
            );
            if r.result != "refused" {
                ran += 1;
            }
        }
        record(&e, &committed);
    }
    // finally revoke: later loads are refused
    for key in [&k.k1, &k.k2] {
        if e.r.store().publisher_key.iter().any(|p| p.key == key.fp) {
            let r = run_store(
                &e,
                &|| plan_revoke(&e.spec(), PUBLISHER, Some(&key.fp)),
                "revoked",
            )
            .unwrap();
            assert_eq!(r.result, "revoked", "{:?}", r.messages);
        }
    }
    std::thread::sleep(std::time::Duration::from_millis(20));
    stop.store(true, Ordering::SeqCst);
    let seen = reader.join().unwrap();
    let committed = committed.lock().unwrap();
    assert!(ran > 100, "{} commands took effect", ran);
    let (mut ok, mut refused) = (0, 0);
    for s in &seen {
        match s {
            Ok((g, key, ops)) => {
                ok += 1;
                let matches = committed
                    .iter()
                    .any(|(cg, ck, co)| cg == g && ck.as_ref() == key.as_ref() && co == ops);
                assert!(matches, "generation {} key {:?} ops {:?}", g, key, ops);
            }
            Err(m) => {
                refused += 1;
                assert!(
                    [
                        "changed while it was read",
                        "revoked",
                        "missing",
                        "does not match the sha256",
                        "No such file",
                        "not trusted",
                    ]
                    .iter()
                    .any(|k| m.contains(k)),
                    "unknown refusal: {}",
                    m
                );
            }
        }
    }
    assert!(ok > 0, "no load was accepted ({} refused)", refused);
}

/// TG-09-a: install, update, remove, verify and the store commands start no
/// process except the configured ssh-keygen (here a recording wrapper), and
/// the store code has no other way to start one.
#[test]
fn the_store_commands_start_no_process_but_ssh_keygen() {
    for (file, src) in [
        ("tpcmd.rs", include_str!("tpcmd.rs")),
        ("tpcmd_grants.rs", include_str!("tpcmd_grants.rs")),
        ("tpcmd_describe.rs", include_str!("tpcmd_describe.rs")),
        ("tpstore.rs", include_str!("tpstore.rs")),
        ("package.rs", include_str!("package.rs")),
        ("tier.rs", include_str!("tier.rs")),
    ] {
        for bad in [
            "Command::new",
            "process::Command",
            "libc::exec",
            "libc::fork",
            "posix_spawn",
        ] {
            assert!(!src.contains(bad), "{} uses {}", file, bad);
        }
    }
    // the store code reaches sshsig only for parsing and for
    // `keygen_verify` (ssh-keygen -Y verify of the path it is given); it
    // never signs, reads a private key or runs ssh
    let store_code = [
        include_str!("tpcmd.rs"),
        include_str!("tpcmd_grants.rs"),
        include_str!("tpstore.rs"),
        include_str!("package.rs"),
        include_str!("tier.rs"),
    ]
    .concat();
    for bad in ["keygen_sign", "public_blob_of", "openssh_version"] {
        assert!(!store_code.contains(bad), "{}", bad);
    }

    // at run time: a recording ssh-keygen wrapper sees only signature checks
    let k = key("p");
    let e = env_with(&k);
    let dir = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()
        .unwrap();
    let log = dir.path().join("calls");
    let wrapper = dir.path().join("ssh-keygen");
    std::fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$1 $2\" >> '{}'\nexec {} \"$@\"\n",
            log.display(),
            KEYGEN
        ),
    )
    .unwrap();
    mode(&wrapper, 0o700);
    let mut r = req(&e.pkg("0.1.0", Some(&k), &|c| c));
    r.keygen = wrapper.clone();
    assert_eq!(install(&e, &r).result, "installed");
    let mut u = InstallRequest::new(e.pkg("0.2.0", Some(&k), &|c| c), true);
    u.keygen = wrapper.clone();
    assert_eq!(install(&e, &u).result, "updated");
    let rep = stores_report(&e.spec(), true, true, &wrapper).unwrap();
    assert_eq!(rep.plugins.len(), 2);
    let calls = std::fs::read_to_string(&log).unwrap();
    assert!(!calls.is_empty());
    for c in calls.lines() {
        assert!(c.starts_with("-Y verify"), "{}", c);
    }
}

// ---------------------------------------------------------------------------
// v1.19.0 R6 G1-M05 / G1-M06: who owns the undo before the commit, and what
// it may remove.
// ---------------------------------------------------------------------------

/// Arm a failure after the last data file of an install was linked (its
/// name exists, then the directory's fsync fails): a failure before the
/// commit that has something to undo.
fn fail_after_the_last_data_file(k: &Key) {
    super::super::protect::hooks::fail_at(&[&format!("sync-after-link:{}", signature_name(&k.fp))]);
}

/// G1-M05: the undo of a failed command runs while it still holds the
/// root's `.lock`. Another process that takes the lock as soon as it is
/// released (here: at the `after-unlock` seam) never sees the files the
/// failed command is about to take back, so it cannot keep them as "same
/// bytes" and commit a store that names them, only to have them removed
/// under it. Before the fix the undo ran after the lock was released and
/// the other process's committed plugin lost its data files.
#[test]
fn the_undo_before_the_commit_runs_while_the_lock_is_held() {
    use std::cell::RefCell;
    use std::rc::Rc;
    let k = key("p");
    let e = env_with(&k);
    let p = e.pkg("0.1.0", Some(&k), &|c| c);
    let plan = plan_install(&e.spec(), &req(&p)).unwrap();
    let cat =
        e.r.root
            .join("third-party/catalogs/example_sebool-0.1.0.catalog.toml");
    let seen: Rc<RefCell<Option<(bool, TpReport)>>> = Rc::default();
    let (seen2, root, boundary, pkg) = (
        seen.clone(),
        e.r.root.clone(),
        e.r.boundary.clone(),
        p.clone(),
    );
    super::seam::at("after-unlock", move || {
        super::super::protect::hooks::clear();
        let spec = RootSpec {
            path: root,
            boundary: Some(boundary),
        };
        let still_there = cat.exists();
        // the other process: plan and install the same package now
        let other = plan_install(&spec, &req(&pkg)).unwrap();
        let rep = execute_install(&spec, &req(&pkg), &other);
        *seen2.borrow_mut() = Some((still_there, rep));
    });
    fail_after_the_last_data_file(&k);
    let rep = execute_install(&e.spec(), &req(&p), &plan);
    super::super::protect::hooks::clear();
    super::seam::clear();
    let (still_there, other) = seen.borrow_mut().take().expect("the seam ran");
    assert_eq!(other.result, "installed", "{:?}", other.messages);
    // the other process's committed plugin must still load
    assert!(
        e.loads("0.1.0", false).is_ok(),
        "the committed plugin lost its data files: {:?} / {:?}",
        rep.messages,
        e.loads("0.1.0", false).err()
    );
    assert!(
        !still_there,
        "the failed command's files were still there after it released the lock"
    );
    assert_eq!(rep.result, "refused", "{:?}", rep.messages);
    let r = stores_report(&e.spec(), false, true, Path::new(KEYGEN)).unwrap();
    assert_eq!((r.problems, r.findings.len()), (0, 0), "{:?}", r);
}

/// G1-M05: nothing is ever undone once the store was committed (a failure
/// after the commit is `partial`, and the committed plugin keeps its files).
#[test]
fn a_failure_after_the_commit_undoes_nothing() {
    let k = key("p");
    let e = env_with(&k);
    let p = e.pkg("0.1.0", Some(&k), &|c| c);
    let plan = plan_install(&e.spec(), &req(&p)).unwrap();
    let g0 = e.r.store().generation;
    super::seam::at("before-undo", || panic!("an undo after the commit"));
    super::super::protect::hooks::fail_at(&["sync-after-rename:third-party.toml"]);
    let rep = execute_install(&e.spec(), &req(&p), &plan);
    super::super::protect::hooks::clear();
    super::seam::clear();
    assert_eq!(
        (rep.result, rep.exit_code()),
        ("partial", 5),
        "{:?}",
        rep.messages
    );
    assert!(e.loads("0.1.0", false).is_ok());
    // TG-13-s (R10): the user is told the change is in effect and only its
    // durability is unconfirmed; nothing claims it was refused or taken back.
    let msgs: Vec<&str> = rep.messages.iter().map(|m| m.0.as_str()).collect();
    assert!(
        msgs.contains(
            &"third-party.toml is in effect, but its directory could not be synced (durability not confirmed)"
        ),
        "{:?}",
        msgs
    );
    for wrong in [
        "nothing was changed",
        "could not undo",
        "taken back",
        "rolled back",
        "simulated crash",
    ] {
        assert!(
            msgs.iter().all(|m| !m.contains(wrong)),
            "{}: {:?}",
            wrong,
            msgs
        );
    }
    // The commit stands: the report names the new generation, which is the
    // one on disk (one step past the one planned against), and no verify
    // verdict is claimed for a command that stopped after the commit.
    assert_eq!(rep.generation, Some(g0 + 1), "{:?}", msgs);
    assert_eq!(e.r.store().generation, g0 + 1);
    assert_eq!(rep.verify, None);
}

/// G1-M06: the undo removes a file only when it is still the very file the
/// command placed (same inode, one link, its bytes), opened from the root's
/// descriptor without following a link; anything else is left in place and
/// the result is `partial`, never a removal of an unrelated file. The placed
/// file's descriptor stays open until the undo decision, so unlinking and
/// recreating the file with the same bytes cannot reuse its inode number.
#[test]
fn the_undo_never_removes_what_it_did_not_place() {
    use std::os::unix::fs::MetadataExt;
    let k = key("p");
    // (a) the placed catalog was replaced by another file (other bytes)
    // (b) catalogs/ was replaced by a symbolic link to an unrelated
    //     directory holding a file of the same name
    // (c) the placed catalog got a second hard link
    // (d) the placed catalog was unlinked and recreated with the same bytes
    for case in ["other-bytes", "linked-dir", "hard-link", "recreated"] {
        let e = env_with(&k);
        let p = e.pkg("0.1.0", Some(&k), &|c| c);
        let plan = plan_install(&e.spec(), &req(&p)).unwrap();
        let name = "example_sebool-0.1.0.catalog.toml";
        let cats = e.r.root.join("third-party/catalogs");
        let outside = e.r.boundary.join(format!("unrelated-{}", case));
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join(name), CAT).unwrap();
        let (c2, o2) = (cats.clone(), outside.clone());
        super::seam::at("before-undo", move || match case {
            "other-bytes" => {
                std::fs::remove_file(c2.join(name)).unwrap();
                std::fs::write(c2.join(name), b"someone else's file").unwrap();
                std::fs::set_permissions(
                    c2.join(name),
                    std::os::unix::fs::PermissionsExt::from_mode(0o600),
                )
                .unwrap();
            }
            "recreated" => {
                let path = c2.join(name);
                let before = std::fs::symlink_metadata(&path).unwrap();
                let b = std::fs::read(&path).unwrap();
                std::fs::remove_file(&path).unwrap();
                std::fs::write(&path, b).unwrap();
                std::fs::set_permissions(
                    &path,
                    std::os::unix::fs::PermissionsExt::from_mode(0o600),
                )
                .unwrap();
                let after = std::fs::symlink_metadata(&path).unwrap();
                assert_ne!(
                    (before.dev(), before.ino()),
                    (after.dev(), after.ino()),
                    "recreated: the placed inode must stay allocated while the undo is pending"
                );
            }
            "linked-dir" => {
                std::fs::rename(&c2, c2.with_extension("moved")).unwrap();
                std::os::unix::fs::symlink(&o2, &c2).unwrap();
            }
            _ => {
                std::fs::hard_link(c2.join(name), o2.join("second-link")).unwrap();
            }
        });
        fail_after_the_last_data_file(&k);
        let rep = execute_install(&e.spec(), &req(&p), &plan);
        super::super::protect::hooks::clear();
        super::seam::clear();
        assert_eq!(
            (rep.result, rep.exit_code()),
            ("partial", 5),
            "{}: {:?}",
            case,
            rep.messages
        );
        assert!(
            rep.messages.iter().any(|m| m.0.contains("could not undo")),
            "{}: {:?}",
            case,
            rep.messages
        );
        // the unrelated file is untouched
        assert_eq!(
            std::fs::read(outside.join(name)).unwrap(),
            CAT.as_bytes(),
            "{}",
            case
        );
        match case {
            "other-bytes" => assert_eq!(
                std::fs::read(cats.join(name)).unwrap(),
                b"someone else's file"
            ),
            "recreated" => assert_eq!(std::fs::read(cats.join(name)).unwrap(), CAT.as_bytes()),
            "linked-dir" => assert!(cats.with_extension("moved").join(name).exists()),
            _ => {
                assert!(cats.join(name).exists());
                assert!(outside.join("second-link").exists());
            }
        }
        // the store was never changed
        assert_eq!(e.r.store().generation, 1, "{}", case);
        assert!(e.loads("0.1.0", false).is_err(), "{}", case);
    }
}

// ---------------------------------------------------------------------------
// v1.19.0 R6 G1-N03: a temporary name that cannot be removed again.
// ---------------------------------------------------------------------------

/// G1-N03: when the temporary name of a placed file cannot be removed, the
/// command says so apart from its outcome (the file itself is published),
/// the leftover is never removed by a later command, and `verify` lists it
/// as `orphan-temp` (also inside a package directory and beside the store
/// files). A leftover after the link is a second hard link of the new file:
/// where the stored manifest is concerned, `verify` refuses it.
#[test]
fn a_temporary_file_left_behind_is_reported_and_kept() {
    let k = key("p");
    let e = env_with(&k);
    let p = e.pkg("0.1.0", Some(&k), &|c| c);
    let plan = plan_install(&e.spec(), &req(&p)).unwrap();
    super::super::protect::hooks::fail_at(&["unlink-temp:example_sebool-0.1.0.catalog.toml"]);
    let rep = execute_install(&e.spec(), &req(&p), &plan);
    super::super::protect::hooks::clear();
    // the install itself took effect
    assert_eq!(
        (rep.result, rep.exit_code()),
        ("installed", 0),
        "{:?}",
        rep.messages
    );
    assert!(e.loads("0.1.0", false).is_ok());
    assert_eq!(
        rep.messages
            .iter()
            .filter(|m| m.0.contains(
                "temporary name of example_sebool-0.1.0.catalog.toml could not be removed"
            ))
            .count(),
        1,
        "{:?}",
        rep.messages
    );
    let list = |rel: &str| -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(e.r.root.join(rel))
            .unwrap()
            .map(|x| x.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.contains(".tmp-"))
            .collect();
        v.sort();
        v
    };
    let in_cats = list("third-party/catalogs");
    assert_eq!(in_cats.len(), 1);
    // a temporary name inside a package directory is orphan-temp as well
    let pkg_tmp = "third-party/packages/example_sebool-0.1.0/.sinter-plugin.toml.tmp-1-00000000";
    e.r.put(pkg_tmp, b"x");
    let mut f = findings(&e);
    f.sort();
    assert_eq!(
        f,
        vec![
            format!("orphan-temp third-party/catalogs/{}", in_cats[0]),
            format!("orphan-temp {}", pkg_tmp),
        ]
    );
    // a later remove never removes them (they are not recorded files); it
    // commits, and keeps the catalog that has a second link (partial)
    let rep = store_cmd(
        &e,
        &|| plan_remove(&e.spec(), &the_ref(), Kind::ThirdParty, false),
        "removed",
    );
    assert_eq!(
        (rep.result, rep.exit_code()),
        ("partial", 5),
        "{:?}",
        rep.messages
    );
    assert!(e.r.store().package.is_empty());
    assert!(e.exists("third-party/catalogs/example_sebool-0.1.0.catalog.toml"));
    assert_eq!(list("third-party/catalogs"), in_cats);
    assert!(e.exists(pkg_tmp));
    // temporary files of the store file are reported too
    e.r.put(".third-party.toml.tmp-1-00000000", b"x");
    e.r.put(".third-party.toml.prev.tmp-1-00000000", b"x");
    e.r.put(".trust.toml.tmp-1-00000000", b"x"); // first-party: not a store temp
    let f = findings(&e);
    assert!(
        f.contains(&"orphan-temp .third-party.toml.tmp-1-00000000".to_string()),
        "{:?}",
        f
    );
    assert!(
        f.contains(&"orphan-temp .third-party.toml.prev.tmp-1-00000000".to_string()),
        "{:?}",
        f
    );
    assert!(!f.iter().any(|x| x.contains("trust.toml")), "{:?}", f);

    // the stored manifest with a leftover second link: verify refuses it
    let e = env_with(&k);
    let plan = plan_install(&e.spec(), &req(&p)).unwrap();
    super::super::protect::hooks::fail_at(&["unlink-temp:sinter-plugin.toml"]);
    let rep = execute_install(&e.spec(), &req(&p), &plan);
    super::super::protect::hooks::clear();
    assert_eq!(rep.result, "installed", "{:?}", rep.messages);
    let v = stores_report(&e.spec(), false, true, Path::new(KEYGEN)).unwrap();
    assert_eq!(v.plugins[0].status, "signature-invalid", "{:?}", v);
    assert!(
        v.plugins[0]
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("more than one hard link")),
        "{:?}",
        v
    );
    assert!(
        v.findings.iter().any(|f| f.starts_with(
            "orphan-temp third-party/packages/example_sebool-0.1.0/.sinter-plugin.toml.tmp-"
        )),
        "{:?}",
        v.findings
    );
}

/// G1-N03: before the commit, a file whose temporary name was left behind
/// has two hard links, so the undo refuses to remove it (it cannot prove
/// the second name is not someone else's); both stay, the result is
/// `partial` (exit 5), never `refused` ("nothing was changed"), and verify
/// lists them.
#[test]
fn a_temporary_file_left_behind_makes_a_failed_command_partial() {
    let k = key("p");
    let e = env_with(&k);
    let p = e.pkg("0.1.0", Some(&k), &|c| c);
    let plan = plan_install(&e.spec(), &req(&p)).unwrap();
    super::super::protect::hooks::fail_at(&[
        "unlink-temp:example_sebool-0.1.0.catalog.toml",
        &format!("sync-after-link:{}", signature_name(&k.fp)),
    ]);
    let rep = execute_install(&e.spec(), &req(&p), &plan);
    super::super::protect::hooks::clear();
    assert_eq!(
        (rep.result, rep.exit_code()),
        ("partial", 5),
        "{:?}",
        rep.messages
    );
    assert!(
        rep.messages
            .iter()
            .any(|m| m.0.contains("could not undo")
                && m.0.contains("example_sebool-0.1.0.catalog.toml")),
        "{:?}",
        rep.messages
    );
    // the other placed files were taken back; the store is unchanged
    assert!(!e.exists("third-party/plugins"));
    assert!(!e.exists("third-party/packages"));
    assert_eq!(e.r.store().generation, 1);
    let mut f = findings(&e);
    f.sort();
    assert_eq!(f.len(), 2, "{:?}", f);
    assert_eq!(
        f[0],
        "orphan-file third-party/catalogs/example_sebool-0.1.0.catalog.toml"
    );
    assert!(
        f[1].starts_with(
            "orphan-temp third-party/catalogs/.example_sebool-0.1.0.catalog.toml.tmp-"
        ),
        "{:?}",
        f
    );
}

// ---------------------------------------------------------------------------
// v1.19.0 R6 G1-M02: the lock file and hard links.
// ---------------------------------------------------------------------------

/// G1-M02: a `.lock` that is a second hard link of another file of this
/// user is refused before any mode change (both when it cannot be opened,
/// the `fchmodat` path, and when it opens with another mode, the `fchmod`
/// path), so the other file's mode never changes. A lone lock file with a
/// wrong mode is still set back to 0600.
#[test]
fn a_hard_linked_lock_file_is_refused_and_its_other_name_untouched() {
    use std::os::unix::fs::PermissionsExt;
    let k = key("p");
    for m in [0o000, 0o644, 0o400] {
        let e = env_with(&k);
        let other = e.r.boundary.join(format!("someone-elses-file-{:o}", m));
        std::fs::write(&other, b"data").unwrap();
        std::fs::set_permissions(&other, std::fs::Permissions::from_mode(m)).unwrap();
        let lock = e.r.root.join(".lock");
        let _ = std::fs::remove_file(&lock);
        std::fs::hard_link(&other, &lock).unwrap();
        let root = e.spec().open().unwrap();
        let err = match root.lock(".lock") {
            Ok(_) => panic!("mode {:o}: a hard-linked lock file was accepted", m),
            Err(x) => x.message,
        };
        let now = std::fs::symlink_metadata(&other).unwrap().mode() & 0o7777;
        assert_eq!(
            now, m,
            "mode {:o}: the other name's mode changed ({})",
            m, err
        );
        assert!(
            err.contains("more than one hard link") || err.contains("cannot open"),
            "mode {:o}: {}",
            m,
            err
        );
        // a store command refuses as well, and writes nothing
        let p = e.pkg("0.1.0", Some(&k), &|c| c);
        let plan = plan_install(&e.spec(), &req(&p)).unwrap();
        let rep = execute_install(&e.spec(), &req(&p), &plan);
        assert_eq!(rep.result, "refused", "{:?}", rep.messages);
        assert_eq!(
            std::fs::symlink_metadata(&other).unwrap().mode() & 0o7777,
            m
        );
        std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    // a lone lock file with a wrong mode: set back to 0600, as before
    let e = env_with(&k);
    let lock = e.r.root.join(".lock");
    std::fs::write(&lock, b"").unwrap();
    for m in [0o000, 0o644] {
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(m)).unwrap();
        let root = e.spec().open().unwrap();
        drop(root.lock(".lock").unwrap());
        assert_eq!(
            std::fs::symlink_metadata(&lock).unwrap().mode() & 0o7777,
            0o600
        );
    }
}

// ---------------------------------------------------------------------------
// v1.19.0 R6 G1-N07: what an interrupted remove or re-pin leaves.
// ---------------------------------------------------------------------------

/// G1-N07: the tombstone records the stored signature's digest, so a remove
/// interrupted after its commit, run again, removes the signature file
/// (only with those bytes) and the package directory, and nothing is left.
#[test]
fn an_interrupted_remove_run_again_removes_the_signature_too() {
    let k = Keys {
        k1: key("k1"),
        k2: key("k2"),
    };
    for point in ["after-rename", "after-first-cleanup"] {
        let e = fresh(&k);
        installed_v1(&e, &k);
        let sig = format!(
            "third-party/packages/example_sebool-0.1.0/{}",
            signature_name(&k.k1.fp)
        );
        let sig_sha = super::super::protect::sha256_hex(&e.r.bytes(&sig).unwrap());
        fault::crash_at(point);
        let rep = run_store(
            &e,
            &|| plan_remove(&e.spec(), &the_ref(), Kind::ThirdParty, false),
            "removed",
        )
        .unwrap();
        fault::clear();
        assert_eq!(rep.result, "partial", "{}", point);
        let s = e.r.store();
        assert_eq!(
            s.tombstone[0].signature_sha256.as_deref(),
            Some(sig_sha.as_str()),
            "{}",
            point
        );
        let plan = plan_remove(&e.spec(), &the_ref(), Kind::ThirdParty, false).unwrap();
        assert!(
            plan.text()
                .contains(&format!("remove file (if unchanged): {}", sig)),
            "{}: {}",
            point,
            plan.text()
        );
        let again = run_store(
            &e,
            &|| plan_remove(&e.spec(), &the_ref(), Kind::ThirdParty, false),
            "removed",
        )
        .unwrap();
        assert_eq!(again.result, "removed", "{}: {:?}", point, again.messages);
        assert!(
            !e.exists("third-party/packages/example_sebool-0.1.0"),
            "{}",
            point
        );
        assert_eq!(findings(&e), Vec::<String>::new(), "{}", point);
    }
    // a signature file with other bytes than the tombstone's is kept
    let e = fresh(&k);
    installed_v1(&e, &k);
    fault::crash_at("after-rename");
    let _ = run_store(
        &e,
        &|| plan_remove(&e.spec(), &the_ref(), Kind::ThirdParty, false),
        "removed",
    );
    fault::clear();
    let sig = format!(
        "third-party/packages/example_sebool-0.1.0/{}",
        signature_name(&k.k1.fp)
    );
    e.r.put(&sig, b"other bytes");
    let again = run_store(
        &e,
        &|| plan_remove(&e.spec(), &the_ref(), Kind::ThirdParty, false),
        "removed",
    )
    .unwrap();
    assert!(
        again.messages.iter().any(|m| m.0.contains("kept")),
        "{:?}",
        again.messages
    );
    assert_eq!(e.r.bytes(&sig).unwrap(), b"other bytes");
}

/// G1-N07, known limit kept and pinned precisely: a re-pin interrupted
/// after its commit leaves the old key's signature file. No record names
/// it, so no command removes it: the loader is unaffected, `verify` reports
/// it as `orphan-file` while the version is pinned, the update cannot be
/// run again (the version is pinned with the new key), and a later remove
/// says in its plan that it keeps the file, removes everything recorded,
/// and leaves the directory, which `verify` then reports as `orphan-dir`.
#[test]
fn an_interrupted_re_pin_leaves_one_reported_signature_file() {
    let k = Keys {
        k1: key("k1"),
        k2: key("k2"),
    };
    let e = fresh(&k);
    installed_v1(&e, &k);
    let mut s = e.r.store();
    s.publisher_key.push(pk(PUBLISHER, &k.k2, KeyState::Active));
    write_store(&e.r, &s);
    let old_sig = format!(
        "third-party/packages/example_sebool-0.1.0/{}",
        signature_name(&k.k1.fp)
    );
    let old_bytes = e.r.bytes(&old_sig).unwrap();
    let u = InstallRequest::new(e.pkg("0.1.0", Some(&k.k2), &|c| c), true);
    fault::crash_at("after-rename");
    let rep = run_install(&e, &u).unwrap();
    fault::clear();
    assert_eq!(rep.result, "partial");
    assert!(e.loads("0.1.0", false).is_ok());
    assert_eq!(e.r.store().package[0].key, k.k2.fp);
    assert_eq!(findings(&e), vec![format!("orphan-file {}", old_sig)]);
    assert!(run_install(&e, &u)
        .unwrap_err()
        .contains("already installed"));
    let plan = plan_remove(&e.spec(), &the_ref(), Kind::ThirdParty, false).unwrap();
    assert!(
        plan.text().contains(&format!(
            "keep file (no record names it; never removed): {}",
            old_sig
        )),
        "{}",
        plan.text()
    );
    let rep = run_store(
        &e,
        &|| plan_remove(&e.spec(), &the_ref(), Kind::ThirdParty, false),
        "removed",
    )
    .unwrap();
    assert_eq!(rep.result, "removed", "{:?}", rep.messages);
    assert_eq!(e.r.bytes(&old_sig).unwrap(), old_bytes);
    assert_eq!(
        findings(&e),
        vec!["orphan-dir third-party/packages/example_sebool-0.1.0".to_string()]
    );
}

/// G1-N07: the tombstone's signature digest is validated (a digest in the
/// signed store, absent in the development store; absent is accepted for
/// tombstones written before R6).
#[test]
fn a_tombstone_signature_digest_is_validated() {
    let tb = |sig: Option<&str>, key: &str| Tombstone {
        id: ID.into(),
        version: "0.1.0".into(),
        key: key.into(),
        manifest_sha256: "a".repeat(64),
        signature_sha256: sig.map(|s| s.to_string()),
        catalog_sha256: "b".repeat(64),
        plugin_sha256: "c".repeat(64),
        removed_at: T.into(),
    };
    let store = |t: Tombstone| Store {
        tombstone: vec![t],
        ..Store::default()
    };
    let k = "d".repeat(64);
    let good = "e".repeat(64);
    assert!(validate(&store(tb(Some(&good), &k)), Kind::ThirdParty).is_ok());
    assert!(validate(&store(tb(None, &k)), Kind::ThirdParty).is_ok());
    assert!(validate(&store(tb(Some("xyz"), &k)), Kind::ThirdParty).is_err());
    assert!(validate(&store(tb(None, UNSIGNED)), Kind::Dev).is_ok());
    assert!(validate(&store(tb(Some(&good), UNSIGNED)), Kind::Dev).is_err());
    // it round-trips through the store's bytes
    let s = store(tb(Some(&good), &k));
    let bytes = to_bytes(&s, Kind::ThirdParty).unwrap();
    assert_eq!(
        parse(&bytes, Kind::ThirdParty).unwrap().tombstone,
        s.tombstone
    );
}
