//! Unit tests of the pure parts of v1.18.0 F3 probes (the engine path:
//! tests/probes_f3.rs).

use super::*;

fn spec(name: &str, ptype: ProbeType, path: Option<&str>) -> ProbeSpec {
    ProbeSpec {
        name: name.to_string(),
        ptype,
        path: path.map(str::to_string),
        target: None,
        read_max: None,
        digest: false,
        refresh_on_use: false,
        major_version: None,
        owner: None,
        group: None,
    }
}

#[test]
fn mountinfo_is_parsed_with_escapes_and_any_odd_line_is_malformed() {
    let t = "22 1 253:0 / / rw,relatime shared:1 - xfs /dev/mapper/rl-root rw\n\
             41 22 0:50 / /mnt/with\\040space rw,nosuid - tmpfs tmp\\011fs rw\n\
             42 22 0:51 / /srv rw - ext4 /dev/vdb1 rw\n\
             43 42 0:52 / /srv rw,noexec - xfs /dev/vdc1 rw\n";
    let e = parse_mountinfo(t).unwrap();
    assert_eq!(e.len(), 4);
    assert_eq!(e[1].mount_point, "/mnt/with space");
    assert_eq!(e[1].source, "tmp\tfs");
    // The topmost mount of a mount point wins.
    let f = mount_fields(&e, "/srv");
    assert_eq!(f["fstype"], FieldVal::Known(Value::Str("xfs".into())));
    assert_eq!(
        f["options"],
        FieldVal::Known(Value::List(vec![
            Value::Str("rw".into()),
            Value::Str("noexec".into())
        ]))
    );
    let f = mount_fields(&e, "/srv/data");
    assert_eq!(f["is_mountpoint"], FieldVal::Known(Value::Bool(false)));
    assert_eq!(parse_mountinfo("").unwrap().len(), 0);
    for bad in [
        "22 1 253:0 / / rw - xfs /dev/x rw",          // no final newline
        "22 1 253:0 / / rw xfs /dev/x rw\n",          // no separator
        "22 1 / / - xfs /dev/x rw\n",                 // too few fields
        "22 1 253:0 / relative rw - xfs /dev/x rw\n", // not absolute
        "22 1 253:0 / /a\\04 rw - xfs /dev/x rw\n",   // short escape
        "22 1 253:0 / /a\\777 rw - xfs /dev/x rw\n",  // escape over a byte
        "22 1 253:0 / /a rw - xfs\n",                 // no source
    ] {
        assert_eq!(parse_mountinfo(bad), Err(cause::MALFORMED), "{:?}", bad);
    }
}

#[test]
fn statfs_needs_exactly_one_well_formed_line() {
    let f = parse_statfs(b"10|4096|20|xfs\n").unwrap();
    assert_eq!(f["avail_bytes"], FieldVal::Known(Value::Int(40960)));
    assert_eq!(f["size_bytes"], FieldVal::Known(Value::Int(81920)));
    for bad in [
        &b"10|4096|20|xfs"[..],
        b"10|4096|20|xfs\n\n",
        b"10|4096|20\n",
        b"10|4096|20|xfs|x\n",
        b"-1|4096|20|xfs\n",
        b"1|4096|20|\n",
        b"18446744073709551615|4096|20|xfs\n",
        b"1|4096|20|x\x01\n",
        b"\xff|1|1|xfs\n",
    ] {
        assert!(parse_statfs(bad).is_err(), "{:?}", bad);
    }
}

#[test]
fn paths_overlap_on_component_boundaries_only() {
    assert!(paths_overlap("/srv/data", "/srv/data"));
    assert!(paths_overlap("/srv/data/x", "/srv/data"));
    assert!(paths_overlap("/srv", "/srv/data"));
    assert!(paths_overlap("/", "/srv"));
    assert!(!paths_overlap("/srv/database", "/srv/data"));
    assert!(!paths_overlap("/srv/a", "/srv/b"));
}

#[test]
fn invalidation_is_confined_for_path_resources_and_total_for_others() {
    let mut set = ProbeSet::new(vec![
        spec("d", ProbeType::Directory, Some("/srv/data")),
        spec("o", ProbeType::Directory, Some("/srv/other")),
        spec("pkg", ProbeType::Package, None),
    ]);
    set.invalidate("file", Some("/srv/data/x"), "put");
    assert_eq!(set.stale.keys().collect::<Vec<_>>(), ["d"]);
    set.invalidate("template", Some("/etc/x"), "t");
    assert_eq!(set.stale.len(), 1);
    set.invalidate("command", None, "c");
    assert_eq!(set.stale.len(), 3);
    assert_eq!(set.stale["o"], "c");
    // A stale probe reads Unknown (probe_stale), naming the resource.
    let v = set.lookup("o", "kind").unwrap();
    let info = v.reason.unwrap();
    assert_eq!(info.reason.code(), "probe_stale");
    assert_eq!(info.known_after.as_deref(), Some("c"));
    // Not collected: unavailable.
    let mut fresh = ProbeSet::new(vec![spec("d", ProbeType::Directory, Some("/srv/data"))]);
    let v = fresh.lookup("d", "kind").unwrap();
    assert_eq!(v.reason.unwrap().reason.code(), "probe_unavailable");
    // An unknown field or probe is an error, never a guess.
    assert!(fresh.lookup("d", "content").is_err());
    assert!(fresh.lookup("x", "kind").is_err());
    // Recording a probe again clears its staleness.
    fresh.stale.insert("d".into(), "r".into());
    fresh.record(ProbeRecord {
        name: "d".into(),
        ptype: ProbeType::Directory,
        source: String::new(),
        identity: "root".into(),
        collected_at: crate::facts::CollectedAt::since(std::time::Instant::now()),
        generation: 1,
        status: ProbeStatus::Unavailable(cause::PERMISSION_DENIED),
    });
    assert!(fresh.stale.is_empty());
}

#[test]
fn sensitive_values_are_never_in_records_json_or_debug() {
    let mut s = spec("c", ProbeType::File, Some("/srv/c"));
    s.read_max = Some(64);
    s.digest = true;
    let mut set = ProbeSet::new(vec![s]);
    let mut f = BTreeMap::new();
    f.insert("kind", FieldVal::Known(Value::Str("file".into())));
    f.insert(
        "content",
        FieldVal::Sensitive(SensitiveValue(Value::Str("CANARY-CONTENT".into()))),
    );
    f.insert(
        "sha256",
        FieldVal::Sensitive(SensitiveValue(Value::Str("CANARY-DIGEST".into()))),
    );
    set.record(ProbeRecord {
        name: "c".into(),
        ptype: ProbeType::File,
        source: "probe c".into(),
        identity: "root".into(),
        collected_at: crate::facts::CollectedAt::since(std::time::Instant::now()),
        generation: 0,
        status: ProbeStatus::Ok(f),
    });
    let j = set.records_json().to_string();
    assert!(!j.contains("CANARY"), "{}", j);
    assert!(j.contains("\"kind\":\"file\""), "{}", j);
    assert!(!format!("{:?}", set).contains("CANARY"));
    // The expression still sees the value, marked sensitive.
    let v = set.lookup("c", "content").unwrap();
    assert!(v.sensitive);
}

#[test]
fn package_and_unit_names_are_operands_never_options() {
    for ok in [
        "nginx",
        "postgresql17-server",
        "nginx.service",
        "a@b.service",
    ] {
        assert!(valid_target_name(ok), "{}", ok);
    }
    for bad in ["", "-rf", "a b", "a/b", "a\nb", &"x".repeat(257)] {
        assert!(!valid_target_name(bad), "{:?}", bad);
    }
}

#[test]
fn every_type_has_a_closed_key_and_field_set() {
    for t in ProbeType::ALL {
        assert_eq!(ProbeType::from_name(t.name()), Some(t));
        assert!(t.keys().contains(&"type"));
        assert!(t.keys().contains(&"refresh"));
        assert!(!t
            .keys()
            .iter()
            .any(|k| ["command", "argv", "shell", "cmd"].contains(k)));
    }
    assert_eq!(ProbeType::from_name("command"), None);
    assert!(field_sensitive("content") && field_sensitive("sha256"));
    assert!(!field_sensitive("kind"));
}

#[test]
fn pg_version_is_one_line_of_digits() {
    assert_eq!(parse_pg_version(b"17\n").as_deref(), Some("17"));
    assert_eq!(parse_pg_version(b"9.6\n").as_deref(), Some("9.6"));
    assert_eq!(parse_pg_version(b"17").as_deref(), Some("17"));
    for bad in [
        &b""[..],
        b"\n",
        b"17\n\n",
        b" 17\n",
        b"17 \n",
        b"v17\n",
        b"1..7\n",
        b"17.\n",
        b"\xff\n",
    ] {
        assert_eq!(parse_pg_version(bad), None, "{:?}", bad);
    }
}

#[test]
fn pg_classification_follows_the_design_order() {
    let base = PgObservation {
        dir: EntryKind::Dir,
        ownership_ok: true,
        empty: false,
        postmaster_pid: false,
        pg_version: PgVersionObs::Content(Some("17".into())),
        global_dir: true,
        pg_control_file: true,
    };
    assert_eq!(classify_pg(&base, 17), ("initialized", true));
    assert_eq!(classify_pg(&base, 16), ("version_mismatch", false));
    let o = PgObservation {
        dir: EntryKind::Symlink,
        ownership_ok: false,
        ..base.clone()
    };
    assert_eq!(classify_pg(&o, 17), ("symlink", false));
    let o = PgObservation {
        ownership_ok: false,
        postmaster_pid: true,
        ..base.clone()
    };
    assert_eq!(classify_pg(&o, 17), ("bad_ownership", false));
    let o = PgObservation {
        postmaster_pid: true,
        ..base.clone()
    };
    assert_eq!(classify_pg(&o, 17), ("running", true));
    let o = PgObservation {
        postmaster_pid: true,
        pg_version: PgVersionObs::Absent,
        ..base.clone()
    };
    assert_eq!(classify_pg(&o, 17), ("running", false));
    let o = PgObservation {
        pg_control_file: false,
        ..base.clone()
    };
    assert_eq!(classify_pg(&o, 17), ("not_empty_unrecognized", false));
    let o = PgObservation {
        pg_version: PgVersionObs::NotRegular,
        ..base.clone()
    };
    assert_eq!(classify_pg(&o, 17), ("not_empty_unrecognized", false));
    let o = PgObservation {
        pg_version: PgVersionObs::Content(None),
        ..base.clone()
    };
    assert_eq!(classify_pg(&o, 17), ("not_empty_unrecognized", false));
    let o = PgObservation {
        empty: true,
        pg_version: PgVersionObs::Absent,
        global_dir: false,
        pg_control_file: false,
        ..base.clone()
    };
    assert_eq!(classify_pg(&o, 17), ("empty", false));
    let o = PgObservation {
        dir: EntryKind::Absent,
        ..base.clone()
    };
    assert_eq!(classify_pg(&o, 17), ("absent", false));
    let o = PgObservation {
        dir: EntryKind::File,
        ..base.clone()
    };
    assert_eq!(classify_pg(&o, 17), ("not_empty_unrecognized", false));
    for s in PG_STATES {
        assert_ne!(*s, "unobservable");
    }
}

/// Audit F3PG1A L-2: the `refresh: on_use` re-reads have a time budget as
/// well as a count, both checked before each re-read.
#[test]
fn refresh_re_reads_stop_at_the_count_or_the_time_budget() {
    use std::time::Duration;
    let budget = Duration::from_secs(REFRESH_BUDGET_SECS);
    assert_eq!(refresh_refusal(0, Duration::ZERO), None);
    assert_eq!(
        refresh_refusal(MAX_REFRESHES - 1, budget - Duration::from_millis(1)),
        None
    );
    assert_eq!(
        refresh_refusal(MAX_REFRESHES, Duration::ZERO),
        Some(cause::BUDGET)
    );
    assert_eq!(refresh_refusal(0, budget), Some(cause::BUDGET));
    assert_eq!(
        refresh_refusal(1, budget + Duration::from_secs(30)),
        Some(cause::BUDGET)
    );
}
