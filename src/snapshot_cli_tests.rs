//! `sinter snapshot verify|explain|render` (V19-MIG-06/07). Snapshots come
//! from the real writer (`discover::snapshot`) over a hand-built discovery
//! with synthetic data only.

use super::*;
use std::os::unix::fs::PermissionsExt;

const HOST: &str = "web01";
const AT: &str = "2026-12-06T00:00:00Z";

fn res(id: &str, t: &str, collector: &str, key: &str, with: &[(&str, Value)]) -> IrResource {
    IrResource {
        id: id.into(),
        type_: t.into(),
        with: with
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect(),
        collector: collector.into(),
        source_key: key.into(),
        value_sha256: Some("0".repeat(64)),
    }
}

fn st(v: &str) -> Value {
    Value::Str(v.into())
}

fn coll(id: &str) -> CollectorRun {
    CollectorRun {
        id: id.into(),
        argv: vec!["/usr/bin/true".into()],
        exit_status: Some(0),
        output_sha256: None,
    }
}

/// A discovery with every resource type the writer produces.
fn discovery() -> Discovery {
    Discovery {
        resources: vec![
            res(
                "pkg-httpd",
                "package",
                "packages.dnf-userinstalled",
                "package:httpd",
                &[("name", st("httpd")), ("state", st("present"))],
            ),
            res(
                "svc-httpd.service",
                "service",
                "units.list-unit-files",
                "unit:httpd.service",
                &[
                    ("name", st("httpd.service")),
                    ("enabled", Value::Bool(true)),
                ],
            ),
            res(
                "group-app",
                "group",
                "accounts.group",
                "group:app",
                &[("name", st("app")), ("gid", Value::Int(1001))],
            ),
            res(
                "user-app",
                "user",
                "accounts.passwd",
                "user:app",
                &[
                    ("name", st("app")),
                    ("uid", Value::Int(1001)),
                    ("group", st("app")),
                    ("home", st("/home/app")),
                    ("shell", st("/bin/bash")),
                ],
            ),
            res(
                "file-etc-motd",
                "file",
                "files.read:/etc/motd",
                "file:/etc/motd",
                &[
                    ("path", st("/etc/motd")),
                    ("owner", st("0")),
                    ("group", st("0")),
                    ("mode", st("0644")),
                    ("content", st("Welcome \"test\" host\n\tindented \\ line\n")),
                ],
            ),
            res(
                "dir-srv-app",
                "directory",
                "files.stat:/srv/app",
                "directory:/srv/app",
                &[
                    ("path", st("/srv/app")),
                    ("owner", st("1001")),
                    ("group", st("1001")),
                    ("mode", st("0750")),
                ],
            ),
            res(
                "link-etc-localtime",
                "link",
                "files.readlink:/etc/localtime",
                "link:/etc/localtime",
                &[
                    ("path", st("/etc/localtime")),
                    ("target", st("../usr/share/zoneinfo/UTC")),
                ],
            ),
        ],
        collectors: vec![
            coll("packages.dnf-userinstalled"),
            coll("units.list-unit-files"),
            coll("accounts.passwd"),
            coll("accounts.group"),
            coll("files.stat:/etc/motd"),
            coll("files.read:/etc/motd"),
            coll("files.stat:/srv/app"),
            coll("files.stat:/etc/localtime"),
            coll("files.readlink:/etc/localtime"),
        ],
        unsupported: vec![
            Unsupported {
                kind: "file".into(),
                key: "/etc/shadow".into(),
                reason: "excluded: secret-bearing name".into(),
            },
            Unsupported {
                kind: "file".into(),
                key: "/etc/app.conf".into(),
                reason: "excluded: credential assignment".into(),
            },
        ],
        warnings: vec!["a synthetic warning".into()],
        associations: vec![],
    }
}

fn cfg() -> DiscoverConfig {
    DiscoverConfig {
        profiles: discover::Profile::all(),
        include_paths: vec![],
        host_label: HOST.into(),
        collected_at: AT.into(),
    }
}

fn facts() -> crate::facts::Facts {
    let mut f = crate::facts::Facts::empty_for_tests();
    f.os_id = "rocky".into();
    f.os_family = "redhat".into();
    f.os_version = "10.1".into();
    f.arch = "aarch64".into();
    f
}

fn snapshot_json() -> J {
    discover::snapshot(&discovery(), &cfg(), &facts(), &[])
}

fn bytes_of(v: &J) -> Vec<u8> {
    format!("{}\n", serde_json::to_string_pretty(v).unwrap()).into_bytes()
}

fn private_dir() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    d
}

fn write_snapshot(dir: &Path, v: &J) -> PathBuf {
    let p = dir.join("web01.snapshot.json");
    crate::securefile::create_exclusive(&p, &bytes_of(v), 0o600).unwrap();
    p
}

fn err_of(v: &J) -> Invalid {
    parse(&bytes_of(v)).expect_err("must be refused")
}

#[test]
fn real_writer_output_parses_and_decodes_every_value() {
    let s = parse(&bytes_of(&snapshot_json())).unwrap();
    assert_eq!(s.host, HOST);
    assert_eq!(s.collected_at, AT);
    assert_eq!(s.facts.os_id, "rocky");
    assert_eq!(s.resources.len(), 7);
    let d = discovery();
    for (a, b) in s.resources.iter().zip(&d.resources) {
        assert_eq!(a.id, b.id);
        assert_eq!(a.type_, b.type_);
        assert_eq!(a.with, b.with, "{}", a.id);
        assert_eq!(a.collector, b.collector);
        assert_eq!(a.source_key, b.source_key);
    }
    assert_eq!(s.unsupported, d.unsupported);
    assert_eq!(s.warnings, d.warnings);
}

#[test]
fn render_equals_direct_discover_output_plus_header_lines() {
    let s = parse(&bytes_of(&snapshot_json())).unwrap();
    let (_, text) = render_text(&s);
    let direct = discover::render_yaml(&discovery(), &cfg());
    // Same lines as the direct writer, plus only comment lines.
    let added: Vec<&str> = {
        let direct_lines: Vec<&str> = direct.lines().collect();
        let mut it = direct_lines.iter().peekable();
        let mut added = Vec::new();
        for l in text.lines() {
            if it.peek() == Some(&&l) {
                it.next();
            } else {
                added.push(l);
            }
        }
        assert!(it.next().is_none(), "every direct line is kept in order");
        added
    };
    assert!(!added.is_empty());
    assert!(added.iter().all(|l| l.starts_with("# ")), "{added:?}");
    assert!(text.starts_with("# Sinter discover candidate recipe: NOT APPLIED"));
    assert!(text.contains(&format!("# snapshot sha256: {}", s.sha256)));
}

#[test]
fn decode_scalar_accepts_only_the_canonical_writer_form() {
    for v in [
        Value::Str("plain".into()),
        Value::Str("true".into()),
        Value::Str("12".into()),
        Value::Str("a\"b\\c\nd\te\u{1}f\u{7f}g\u{85}h\u{2028}i".into()),
        Value::Str(String::new()),
        Value::Bool(true),
        Value::Bool(false),
        Value::Int(0),
        Value::Int(-5),
        Value::Int(i64::MAX),
    ] {
        let enc = match &v {
            Value::Str(s) => discover::quote(s),
            Value::Bool(b) => b.to_string(),
            Value::Int(n) => n.to_string(),
            _ => unreachable!(),
        };
        assert_eq!(decode_scalar(&enc), Some(v.clone()), "{enc}");
    }
    for bad in [
        "",
        "plain",
        "\"unterminated",
        "\"a\"b\"",
        "\"\\q\"",
        "\"\\x4\"",
        "\"\\x41\"",
        "\"\\u0041\"",
        "\"\\u00e9\"",
        "+1",
        "01",
        "-0",
        "1.5",
        "True",
        "\"a\" # x",
        " \"a\"",
    ] {
        assert_eq!(decode_scalar(bad), None, "{bad:?}");
    }
}

#[test]
fn unknown_or_missing_schema_is_refused_with_its_own_advice() {
    for schema in [json!("sinter-discover-snapshot/2"), json!(1), J::Null] {
        let mut v = snapshot_json();
        v["schema"] = schema;
        let e = err_of(&v);
        assert!(e.unknown_schema, "{e}");
    }
    let mut v = snapshot_json();
    v.as_object_mut().unwrap().remove("schema");
    assert!(err_of(&v).unknown_schema);
    // A newer schema with other keys still gets the schema message.
    let mut v = snapshot_json();
    v["schema"] = json!("sinter-discover-snapshot/2");
    v["new_key"] = json!(1);
    assert!(err_of(&v).unknown_schema);
}

#[test]
fn structural_refusals() {
    type Mutate = fn(&mut J);
    let cases: &[(&str, Mutate)] = &[
        ("unknown top key", |v| v["extra"] = json!(1)),
        ("missing top key", |v| {
            v.as_object_mut().unwrap().remove("warnings");
        }),
        ("applied true", |v| v["applied"] = json!(true)),
        ("bad time", |v| {
            v["collected_at"] = json!("2026-12-06 00:00:00")
        }),
        ("empty host", |v| v["host"] = json!("")),
        ("control in host", |v| v["host"] = json!("web\n01")),
        ("unknown type", |v| v["ir"][0]["type"] = json!("command")),
        ("extra with key", |v| {
            v["ir"][0]["with"]["version"] = json!("\"1.0\"")
        }),
        ("missing with key", |v| {
            v["ir"][0]["with"].as_object_mut().unwrap().remove("state");
        }),
        ("non-canonical scalar", |v| {
            v["ir"][0]["with"]["name"] = json!("httpd")
        }),
        ("wrong kind", |v| {
            v["ir"][2]["with"]["gid"] = json!("\"1001\"")
        }),
        ("bad package name", |v| {
            v["ir"][0]["with"]["name"] = json!("\"-rf\"")
        }),
        ("state absent", |v| {
            v["ir"][0]["with"]["state"] = json!("\"absent\"")
        }),
        ("enabled false", |v| {
            v["ir"][1]["with"]["enabled"] = json!("false")
        }),
        ("bad unit", |v| {
            v["ir"][1]["with"]["name"] = json!("\"a@.service\"")
        }),
        ("template", |v| {
            v["ir"][3]["with"]["home"] = json!("\"/home/{{ x }}\"")
        }),
        ("relative path", |v| {
            v["ir"][5]["with"]["path"] = json!("\"srv/app\"")
        }),
        ("dotdot path", |v| {
            v["ir"][5]["with"]["path"] = json!("\"/srv/../etc\"")
        }),
        ("bad mode", |v| {
            v["ir"][5]["with"]["mode"] = json!("\"755\"")
        }),
        ("bad owner", |v| {
            v["ir"][5]["with"]["owner"] = json!("\"root\"")
        }),
        ("secret name", |v| {
            v["ir"][4]["with"]["path"] = json!("\"/etc/ssl/server.key\"");
            v["ir"][4]["source_key"] = json!("file:/etc/ssl/server.key");
            v["ir"][4]["collector"] = json!("files.read:/etc/ssl/server.key");
        }),
        ("id prefix", |v| v["ir"][0]["id"] = json!("svc-httpd")),
        ("id chars", |v| v["ir"][0]["id"] = json!("pkg-ht tpd")),
        ("duplicate id", |v| v["ir"][1]["id"] = json!("pkg-httpd")),
        ("source key mismatch", |v| {
            v["ir"][0]["source_key"] = json!("package:nginx")
        }),
        ("collector mismatch", |v| {
            v["ir"][0]["collector"] = json!("units.list-unit-files")
        }),
        ("collector not listed", |v| {
            v["collectors"].as_array_mut().unwrap().remove(0);
        }),
        ("float", |v| v["collectors"][0]["exit_status"] = json!(0.5)),
        ("bad digest", |v| {
            v["collectors"][0]["output_sha256"] = json!("ABC")
        }),
        (
            "bad artifact id",
            |v| v["artifacts"] = json!([{"artifact_id": "x", "file_name": null, "ciphertext_sha256": "0".repeat(64)}]),
        ),
        (
            "artifact path",
            |v| v["artifacts"] = json!([{"artifact_id": "a".repeat(32), "file_name": "../a.age", "ciphertext_sha256": "0".repeat(64)}]),
        ),
        ("duplicate artifact", |v| {
            let a = json!({"artifact_id": "a".repeat(32), "file_name": null, "ciphertext_sha256": "0".repeat(64)});
            v["artifacts"] = json!([a.clone(), a]);
        }),
        ("bad unsupported kind", |v| {
            v["unsupported"][0]["kind"] = json!("File X")
        }),
    ];
    for (name, m) in cases {
        let mut v = snapshot_json();
        m(&mut v);
        let e = err_of(&v);
        assert!(!e.unknown_schema, "{name}: {e}");
    }
}

#[test]
fn stored_content_is_reclassified_and_never_echoed() {
    const CANARY: &str = "SINTERCANARY-snapshot-7f3e";
    let mut v = snapshot_json();
    let secret = format!("password = {}\n", CANARY);
    v["ir"][4]["with"]["content"] = json!(discover::quote(&secret));
    let e = err_of(&v);
    assert!(e.to_string().contains("re-classified"), "{e}");
    assert!(!e.to_string().contains(CANARY));
    let mut v = snapshot_json();
    v["ir"][4]["with"]["content"] = json!(discover::quote(
        "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n"
    ));
    assert!(err_of(&v).to_string().contains("re-classified"));
}

#[test]
fn duplicate_keys_trailing_data_and_size_are_refused() {
    let text = String::from_utf8(bytes_of(&snapshot_json())).unwrap();
    let dup = text.replacen(
        "\"host\": \"web01\",",
        "\"host\": \"web01\",\n  \"host\": \"x\",",
        1,
    );
    assert_ne!(dup, text);
    assert!(parse(dup.as_bytes()).is_err());
    assert!(parse(format!("{}{{}}", text).as_bytes()).is_err());
    assert!(parse(b"[]").is_err());
    let big = vec![b' '; MAX_SNAPSHOT_BYTES + 1];
    assert!(parse(&big).unwrap_err().to_string().contains("64 MiB"));
}

#[test]
fn explain_text_and_json_show_summary_but_no_content() {
    let d = private_dir();
    let mut v = snapshot_json();
    // A forged warning with a credential: withheld, never echoed.
    v["warnings"] = json!(["token=SINTERCANARY-warn-91ab"]);
    let p = write_snapshot(d.path(), &v);
    let mut out = Vec::new();
    assert_eq!(explain(&p, false, &mut out).unwrap(), 0);
    let t = String::from_utf8(out).unwrap();
    for want in [
        "host: web01",
        "os: rocky 10.1 (family redhat, arch aarch64)",
        "packages (manually installed) (1):",
        "  httpd",
        "  httpd.service",
        "app (gid 1001)",
        "app (uid 1001, group app, home /home/app, shell /bin/bash)",
        "/etc/motd (mode 0644, owner 0, group 0, 37 bytes of content)",
        "/srv/app (mode 0750, owner 1001, group 1001)",
        "/etc/localtime -> ../usr/share/zoneinfo/UTC",
        "file /etc/shadow: excluded: secret-bearing name",
        "by reason: excluded: credential assignment 1, excluded: secret-bearing name 1",
        "<withheld: secret-like text>",
        "nothing was applied",
    ] {
        assert!(t.contains(want), "missing {want:?} in\n{t}");
    }
    assert!(!t.contains("Welcome"), "file content must not be shown");
    assert!(!t.contains("SINTERCANARY"));

    let mut out = Vec::new();
    assert_eq!(explain(&p, true, &mut out).unwrap(), 0);
    let j: J = serde_json::from_slice(&out).unwrap();
    assert_eq!(j["schema"], EXPLAIN_SCHEMA);
    assert_eq!(j["counts"]["packages"], 1);
    assert_eq!(j["counts"]["not_taken_in"], 2);
    assert_eq!(j["files"][0]["content_bytes"], 37);
    assert_eq!(j["users"][0]["uid"], 1001);
    let s = String::from_utf8(out).unwrap();
    assert!(!s.contains("Welcome") && !s.contains("SINTERCANARY"));
}

#[test]
fn render_writes_a_new_candidate_once_and_never_overwrites() {
    let d = private_dir();
    let p = write_snapshot(d.path(), &snapshot_json());
    let o = d.path().join("candidate.yaml");
    let mut out = Vec::new();
    assert_eq!(render(&p, &o, &mut out).unwrap(), 0);
    let text = std::fs::read_to_string(&o).unwrap();
    assert!(text.contains("NOT APPLIED"));
    assert!(text.contains("sinter snapshot render"));
    let mode = std::fs::metadata(&o).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    // The candidate loads with the recipe loader.
    let m = crate::model::load_model(&o).unwrap();
    assert_eq!(m.resources.len(), 7);
    let msg = String::from_utf8(out).unwrap();
    assert!(msg.contains("7 candidate resources"), "{msg}");
    // A second render to the same name is refused and leaves it unchanged.
    let e = render(&p, &o, &mut Vec::new()).unwrap_err();
    assert_eq!(e.kind.exit_code(), 2);
    assert!(e.message.contains("never overwrites"));
    assert_eq!(std::fs::read_to_string(&o).unwrap(), text);
    // No provenance or temporary file is left beside it.
    let names: Vec<String> = std::fs::read_dir(d.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names.len(), 2, "{names:?}");
}

#[test]
fn render_refuses_invalid_snapshot_and_writes_nothing() {
    let d = private_dir();
    let mut v = snapshot_json();
    v["applied"] = json!(true);
    let p = write_snapshot(d.path(), &v);
    let o = d.path().join("candidate.yaml");
    let e = render(&p, &o, &mut Vec::new()).unwrap_err();
    assert_eq!(e.kind.exit_code(), 2);
    assert!(e.message.contains("write a new one"), "{}", e.message);
    assert!(!o.exists());
}

#[test]
fn render_refuses_an_output_link_and_an_open_directory() {
    let d = private_dir();
    let p = write_snapshot(d.path(), &snapshot_json());
    let link = d.path().join("link.yaml");
    std::os::unix::fs::symlink("/nonexistent-target", &link).unwrap();
    assert_eq!(
        render(&p, &link, &mut Vec::new())
            .unwrap_err()
            .kind
            .exit_code(),
        2
    );
    let open = d.path().join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    let e = render(&p, &open.join("r.yaml"), &mut Vec::new()).unwrap_err();
    assert_eq!(e.kind.exit_code(), 2);
    assert!(!open.join("r.yaml").exists());
}

#[test]
fn input_file_checks() {
    let d = private_dir();
    let p = write_snapshot(d.path(), &snapshot_json());
    // Group-writable.
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o620)).unwrap();
    let e = verify(&p, &mut Vec::new()).unwrap_err();
    assert_eq!(e.kind.exit_code(), 2);
    assert!(e.message.contains("chmod 600"), "{}", e.message);
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    // A second hard link.
    let h = d.path().join("hard.json");
    std::fs::hard_link(&p, &h).unwrap();
    assert_eq!(verify(&p, &mut Vec::new()).unwrap_err().kind.exit_code(), 2);
    std::fs::remove_file(&h).unwrap();
    // A symbolic link to the snapshot.
    let l = d.path().join("link.json");
    std::os::unix::fs::symlink(&p, &l).unwrap();
    let e = verify(&l, &mut Vec::new()).unwrap_err();
    assert_eq!(e.kind.exit_code(), 2);
    assert!(e.message.contains("symbolic link"), "{}", e.message);
    // Missing file.
    assert_eq!(
        verify(&d.path().join("absent.json"), &mut Vec::new())
            .unwrap_err()
            .kind
            .exit_code(),
        2
    );
    // A directory.
    assert_eq!(
        verify(d.path(), &mut Vec::new())
            .unwrap_err()
            .kind
            .exit_code(),
        2
    );
    // And the good file.
    let mut out = Vec::new();
    assert_eq!(verify(&p, &mut out).unwrap(), 0);
    let t = String::from_utf8(out).unwrap();
    assert!(t.starts_with("snapshot verify: OK"), "{t}");
    assert!(t.contains("7 resources, 2 not taken in, 1 warnings, 0 encrypted artifacts"));
}

fn with_artifact(file_name: &str, digest: &str) -> J {
    let mut v = snapshot_json();
    v["artifacts"] = json!([{
        "artifact_id": "0123456789abcdef0123456789abcdef",
        "file_name": file_name,
        "ciphertext_sha256": digest,
    }]);
    v
}

/// A binary age file to one synthetic recipient (generated in the test).
fn age_bytes() -> Vec<u8> {
    let g = crate::secrets::generate_identity();
    crate::secrets::encrypt_to_recipients(b"synthetic", &[g.recipient]).unwrap()
}

#[test]
fn artifact_beside_the_snapshot_is_checked_by_digest_and_header() {
    let d = private_dir();
    let bytes = age_bytes();
    let digest = crate::risk::approval::sha256_hex(&bytes);
    crate::securefile::create_exclusive(&d.path().join("web01.age"), &bytes, 0o600).unwrap();
    let p = write_snapshot(d.path(), &with_artifact("web01.age", &digest));
    let mut out = Vec::new();
    assert_eq!(verify(&p, &mut out).unwrap(), 0);
    let t = String::from_utf8(out).unwrap();
    assert!(
        t.contains("ciphertext SHA-256 and age header match (no sidecar)"),
        "{t}"
    );

    // Another digest: refused (a substituted artifact).
    let d2 = private_dir();
    crate::securefile::create_exclusive(&d2.path().join("web01.age"), &bytes, 0o600).unwrap();
    let p2 = write_snapshot(d2.path(), &with_artifact("web01.age", &"f".repeat(64)));
    let e = verify(&p2, &mut Vec::new()).unwrap_err();
    assert_eq!(e.kind.exit_code(), 2);
    assert!(e.message.contains("does not match"), "{}", e.message);

    // Not beside the snapshot: reported as NOT CHECKED, exit 0.
    let d3 = private_dir();
    let p3 = write_snapshot(d3.path(), &with_artifact("web01.age", &digest));
    let mut out = Vec::new();
    assert_eq!(verify(&p3, &mut out).unwrap(), 0);
    assert!(String::from_utf8(out).unwrap().contains("NOT CHECKED"));

    // Not an age file.
    let d4 = private_dir();
    let junk = b"not age".to_vec();
    crate::securefile::create_exclusive(&d4.path().join("web01.age"), &junk, 0o600).unwrap();
    let p4 = write_snapshot(
        d4.path(),
        &with_artifact("web01.age", &crate::risk::approval::sha256_hex(&junk)),
    );
    assert_eq!(
        verify(&p4, &mut Vec::new()).unwrap_err().kind.exit_code(),
        2
    );
}

#[test]
fn snapshot_with_artifact_renders_header_lines_only() {
    let d = private_dir();
    let p = write_snapshot(d.path(), &with_artifact("web01.age", &"a".repeat(64)));
    let o = d.path().join("r.yaml");
    render(&p, &o, &mut Vec::new()).unwrap();
    let text = std::fs::read_to_string(&o).unwrap();
    assert!(text.contains(
        "# encrypted artifact (not part of this recipe; use `sinter secrets restore-recipe --expect-sha256`): id 0123456789abcdef0123456789abcdef file web01.age"
    ));
}

#[test]
fn empty_discovery_round_trips() {
    let v = discover::snapshot(&Discovery::default(), &cfg(), &facts(), &[]);
    let d = private_dir();
    let p = write_snapshot(d.path(), &v);
    let o = d.path().join("r.yaml");
    render(&p, &o, &mut Vec::new()).unwrap();
    assert!(std::fs::read_to_string(&o)
        .unwrap()
        .contains("resources: []"));
}

/// v1.19.0: a snapshot written with an association profile carries the
/// additive `associations` key; verify/explain accept it after checking it,
/// and still refuse anything else unknown or inconsistent.
fn assoc_snapshot() -> J {
    use crate::discover::assoc::Association;
    let mut d = discovery();
    d.associations = vec![
        Association {
            kind: "unit".into(),
            owner: "httpd.service".into(),
            path: "/etc/systemd/system/httpd.service.d/10-limits.conf".into(),
            role: "drop_in".into(),
            state: "unconfirmed".into(),
            source_key: None,
            reason: Some("not read: a synthetic reason".into()),
            handler_candidate: None,
        },
        Association {
            kind: "package".into(),
            owner: "httpd".into(),
            path: "".into(),
            role: "environment_file".into(),
            state: "unconfirmed".into(),
            source_key: None,
            reason: None,
            handler_candidate: Some("restart httpd.service".into()),
        },
    ];
    let mut c = cfg();
    c.profiles.insert(discover::Profile::UnitConfig);
    discover::snapshot(&d, &c, &facts(), &[])
}

#[test]
fn associations_key_is_accepted_after_checks_and_shown_by_explain() {
    let v = assoc_snapshot();
    assert!(v.get("associations").is_some(), "writer must add the key");
    let s = parse(&bytes_of(&v)).expect("snapshot with associations parses");
    assert_eq!(s.associations.len(), 2);
    assert!(parse(&bytes_of(&snapshot_json()))
        .unwrap()
        .associations
        .is_empty());

    let dir = private_dir();
    let p = write_snapshot(dir.path(), &v);
    let mut out = Vec::new();
    assert_eq!(explain(&p, false, &mut out).unwrap(), 0);
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("configuration associations"), "{}", text);
    assert!(text.contains("unit httpd.service -> /etc/systemd/system/httpd.service.d/10-limits.conf (drop_in): unconfirmed"), "{}", text);
    let mut out = Vec::new();
    assert_eq!(explain(&p, true, &mut out).unwrap(), 0);
    let j: J = serde_json::from_slice(&out).unwrap();
    assert_eq!(j["associations"].as_array().unwrap().len(), 2);

    // Refusals: unknown state, a candidate without a resource, a source_key
    // on a non-candidate, an unknown key in an entry, a relative path.
    let mut bad1 = v.clone();
    bad1["associations"][0]["state"] = J::String("fine".into());
    assert!(err_of(&bad1).at.ends_with(".state"));
    let mut bad2 = v.clone();
    bad2["associations"][0]["candidate"] = J::Bool(true);
    bad2["associations"][0]["source_key"] = J::String("file:/nowhere".into());
    assert!(err_of(&bad2).at.ends_with(".source_key"));
    let mut bad3 = v.clone();
    bad3["associations"][0]["source_key"] = J::String("package:httpd".into());
    assert!(err_of(&bad3).at.ends_with(".source_key"));
    let mut bad4 = v.clone();
    bad4["associations"][0]["extra"] = J::Bool(true);
    assert!(err_of(&bad4).what.contains("unknown key"));
    let mut bad5 = v.clone();
    bad5["associations"][0]["path"] = J::String("etc/x".into());
    assert!(err_of(&bad5).at.ends_with(".path"));
    let mut bad6 = v.clone();
    bad6["associations"] = J::Bool(true);
    assert_eq!(err_of(&bad6).at, "associations");
    // A candidate naming a real resource is accepted.
    let mut ok = v.clone();
    ok["associations"][0]["candidate"] = J::Bool(true);
    ok["associations"][0]["source_key"] = J::String("package:httpd".into());
    assert!(parse(&bytes_of(&ok)).is_ok());
}

// ---------------------------------------------------------------------------
// diff (V19-MIG-08)
// ---------------------------------------------------------------------------

fn changed_snapshot(change: impl FnOnce(&mut Discovery)) -> J {
    let mut d = discovery();
    change(&mut d);
    discover::snapshot(&d, &cfg(), &facts(), &[])
}

fn write_named(dir: &Path, name: &str, v: &J) -> PathBuf {
    let p = dir.join(name);
    crate::securefile::create_exclusive(&p, &bytes_of(v), 0o600).unwrap();
    p
}

fn run_diff(old: &J, new: &J, cross: bool, output: diff::DiffOutput) -> Result<(u8, String)> {
    let d = private_dir();
    let o = write_named(d.path(), "old.json", old);
    let n = write_named(d.path(), "new.json", new);
    let mut out = Vec::new();
    let code = diff::diff(&o, &n, cross, output, &mut out)?;
    Ok((code, String::from_utf8(out).unwrap()))
}

fn set(r: &mut IrResource, k: &str, v: Value) {
    r.with.insert(k.into(), v);
}

/// Every kind of change the comparison knows, with a content canary that
/// must never be shown.
fn every_change(d: &mut Discovery) {
    // Plain words: the classifier takes it in, so the snapshot holds it.
    const CANARY: &str = "SINTERCANARY plain marker text";
    d.resources.retain(|r| r.id != "pkg-httpd");
    d.resources.push(res(
        "svc-chronyd.service",
        "service",
        "units.list-unit-files",
        "unit:chronyd.service",
        &[
            ("name", st("chronyd.service")),
            ("enabled", Value::Bool(true)),
        ],
    ));
    for r in d.resources.iter_mut() {
        match r.id.as_str() {
            "group-app" => set(r, "gid", Value::Int(2001)),
            "user-app" => set(r, "shell", st("/bin/sh")),
            "file-etc-motd" => {
                set(r, "mode", st("0600"));
                set(r, "content", st(&format!("hello {CANARY}\n")));
            }
            "link-etc-localtime" => set(r, "target", st("../usr/share/zoneinfo/Asia/Tokyo")),
            _ => {}
        }
    }
    // /srv/app changes kind: a directory becomes a symbolic link.
    d.resources.retain(|r| r.id != "dir-srv-app");
    d.resources.push(res(
        "link-srv-app",
        "link",
        "files.readlink:/srv/app",
        "link:/srv/app",
        &[("path", st("/srv/app")), ("target", st("/data/app"))],
    ));
    d.collectors.push(coll("files.readlink:/srv/app"));
}

#[test]
fn diff_of_identical_snapshots_is_exit_0() {
    let v = snapshot_json();
    let (code, t) = run_diff(&v, &v, false, diff::DiffOutput::Text).unwrap();
    assert_eq!(code, 0);
    assert!(
        t.contains("summary: no differences (7 items unchanged)"),
        "{t}"
    );
    assert!(
        t.starts_with("OLD ") && t.contains("old.json: host web01, collected"),
        "{t}"
    );
    let (code, j) = run_diff(&v, &v, false, diff::DiffOutput::Json).unwrap();
    assert_eq!(code, 0);
    let j: J = serde_json::from_str(&j).unwrap();
    assert_eq!(j["schema"], diff::DIFF_SCHEMA);
    assert_eq!(j["different"], false);
    assert_eq!(j["summary"]["unchanged"], 7);
    assert_eq!(j["items"], json!([]));
    let (code, q) = run_diff(&v, &v, false, diff::DiffOutput::Quiet).unwrap();
    assert_eq!((code, q.as_str()), (0, ""));
}

#[test]
fn diff_reports_every_change_in_a_fixed_order_and_never_content() {
    let old = snapshot_json();
    let new = changed_snapshot(every_change);
    let (code, t) = run_diff(&old, &new, false, diff::DiffOutput::Text).unwrap();
    assert_eq!(code, diff::EXIT_DIFFERENT);
    let want = [
        "packages:\n  - httpd\n",
        "units:\n  + chronyd.service\n",
        "groups:\n  ~ app: gid 1001 -> 2001\n",
        "users:\n  ~ app: shell /bin/bash -> /bin/sh\n",
        "files:\n  ~ /etc/motd: mode 0644 -> 0600\n  ~ /etc/motd: content differs (content is not shown)\n",
        "links:\n  ~ /etc/localtime: target ../usr/share/zoneinfo/UTC -> ../usr/share/zoneinfo/Asia/Tokyo\n  ~ /srv/app: kind directory -> link\n",
        "summary: 8 differences (1 added, 1 removed, 6 changed), 1 items unchanged\n",
    ];
    let mut at = 0;
    for w in want {
        let i = t[at..]
            .find(w)
            .unwrap_or_else(|| panic!("missing {w:?} in order in\n{t}"));
        at += i + w.len();
    }
    assert!(!t.contains("SINTERCANARY") && !t.contains("Welcome"), "{t}");

    let (code, j) = run_diff(&old, &new, false, diff::DiffOutput::Json).unwrap();
    assert_eq!(code, diff::EXIT_DIFFERENT);
    assert!(!j.contains("SINTERCANARY") && !j.contains("Welcome"));
    let j: J = serde_json::from_str(&j).unwrap();
    assert_eq!(j["summary"]["differences"], 8);
    let items = j["items"].as_array().unwrap();
    let areas: Vec<&str> = items.iter().map(|i| i["area"].as_str().unwrap()).collect();
    assert_eq!(
        areas,
        ["packages", "units", "groups", "users", "files", "files", "links", "links"]
    );
    assert_eq!(items[0]["change"], "removed");
    assert_eq!(items[0]["old"]["kind"], "package");
    assert_eq!(items[2]["field"], "gid");
    assert_eq!(
        (&items[2]["old"], &items[2]["new"]),
        (&json!(1001), &json!(2001))
    );
    assert_eq!(items[5]["field"], "content");
    assert_eq!((&items[5]["old"], &items[5]["new"]), (&J::Null, &J::Null));
    assert_eq!(items[7]["field"], "kind");

    // Deterministic: the order of the stored items does not matter.
    let mut shuffled = new.clone();
    shuffled["ir"].as_array_mut().unwrap().reverse();
    let (_, a) = run_diff(&old, &new, false, diff::DiffOutput::Text).unwrap();
    let (_, b) = run_diff(&old, &shuffled, false, diff::DiffOutput::Text).unwrap();
    let strip = |s: &str| s.lines().skip(2).collect::<Vec<_>>().join("\n");
    assert_eq!(strip(&a), strip(&b));
    // Reversed direction: additions and removals swap.
    let (code, r) = run_diff(&new, &old, false, diff::DiffOutput::Text).unwrap();
    assert_eq!(code, diff::EXIT_DIFFERENT);
    assert!(
        r.contains("packages:\n  + httpd\n") && r.contains("  - chronyd.service"),
        "{r}"
    );
}

#[test]
fn diff_withholds_secret_like_values() {
    let old = snapshot_json();
    let new = changed_snapshot(|d| {
        for r in d.resources.iter_mut() {
            if r.id == "link-etc-localtime" {
                set(r, "target", st("password=SINTERCANARY-diff-link-0a9b"));
            }
        }
    });
    for output in [diff::DiffOutput::Text, diff::DiffOutput::Json] {
        let (code, t) = run_diff(&old, &new, false, output).unwrap();
        assert_eq!(code, diff::EXIT_DIFFERENT);
        assert!(!t.contains("SINTERCANARY"), "{t}");
        assert!(t.contains("<withheld: secret-like text>"), "{t}");
    }
}

#[test]
fn diff_refuses_two_hosts_or_platforms_without_cross_host() {
    let old = snapshot_json();
    let mut other = snapshot_json();
    other["host"] = json!("web02");
    let e = run_diff(&old, &other, false, diff::DiffOutput::Text).unwrap_err();
    assert_eq!(e.kind.exit_code(), 2);
    assert!(
        e.message.contains("different hosts (web01 and web02)"),
        "{}",
        e.message
    );
    assert!(e.message.contains("--cross-host"), "{}", e.message);
    let (code, t) = run_diff(&old, &other, true, diff::DiffOutput::Text).unwrap();
    assert_eq!(code, 0);
    assert!(
        t.contains("compared across hosts (--cross-host): different hosts"),
        "{t}"
    );

    let mut newer_os = snapshot_json();
    newer_os["facts"]["os_version"] = json!("10.2");
    let e = run_diff(&old, &newer_os, false, diff::DiffOutput::Quiet).unwrap_err();
    assert!(
        e.message
            .contains("different platforms (rocky 10.1 aarch64 and rocky 10.2 aarch64)"),
        "{}",
        e.message
    );
    // The Sinter version that wrote a snapshot is not a reason to refuse.
    let mut newer_sinter = snapshot_json();
    newer_sinter["sinter_version"] = json!("1.99.0");
    assert_eq!(
        run_diff(&old, &newer_sinter, false, diff::DiffOutput::Quiet)
            .unwrap()
            .0,
        0
    );
}

/// The result of every output form: (exit of text, json, quiet; JSON doc).
fn diff_all(old: &J, new: &J) -> (u8, String, J) {
    let (t_code, t) = run_diff(old, new, false, diff::DiffOutput::Text).unwrap();
    let (j_code, j) = run_diff(old, new, false, diff::DiffOutput::Json).unwrap();
    let (q_code, q) = run_diff(old, new, false, diff::DiffOutput::Quiet).unwrap();
    assert_eq!((t_code, j_code), (q_code, q_code), "text/json/quiet exits");
    assert_eq!(q, "");
    let doc: J = serde_json::from_str(&j).unwrap();
    assert_eq!(doc["exit_code"], json!(q_code));
    assert_eq!(
        doc["determined"],
        json!(doc["result"] != "not_determined"),
        "{doc}"
    );
    (q_code, format!("{t}\n{j}"), doc)
}

/// Asserts a `not_determined` result: exit 7, never "no differences", and the
/// area counted as not comparable.
fn assert_not_determined(old: &J, new: &J, area: &str, count: usize) -> (String, J) {
    let (code, both, j) = diff_all(old, new);
    assert_eq!(code, diff::EXIT_DIFFERENT, "{both}");
    assert_eq!(j["result"], "not_determined");
    assert_eq!(j["determined"], false);
    assert_eq!(j["different"], false);
    assert_eq!(j["items"], json!([]));
    let u = j["not_comparable"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["area"] == area)
        .unwrap()
        .clone();
    assert_eq!(u["count"], json!(count), "{u}");
    assert_eq!(j["summary"]["not_comparable"], json!(count));
    assert!(!both.contains("summary: no differences"), "{both}");
    assert!(
        both.contains("result: not_determined (exit 7): not reported as the same"),
        "{both}"
    );
    (both, j)
}

#[test]
fn diff_never_decrypts_artifacts_and_equal_ones_only_by_id_and_digest() {
    let a = "1".repeat(64);
    let b = "2".repeat(64);
    let (code, t, j) = diff_all(&with_artifact("x.age", &a), &with_artifact("x.age", &a));
    assert_eq!(code, 0, "{t}");
    assert_eq!(j["result"], "same");
    assert!(
        t.contains("encrypted artifacts: 1 in OLD, 1 in NEW, all the same (by artifact id and ciphertext SHA-256; never decrypted)"),
        "{t}"
    );
    assert_eq!(j["not_compared"]["artifacts"]["identical_ciphertext"], 1);
    assert_eq!(j["not_compared"]["artifacts"]["reason"], "encrypted");

    // Another ciphertext under the same id: not decrypted, so not determined.
    let (t, j) = assert_not_determined(
        &with_artifact("x.age", &a),
        &with_artifact("x.age", &b),
        "artifacts",
        1,
    );
    assert!(
        t.contains("  ~ artifact 0123456789abcdef0123456789abcdef: ciphertext SHA-256 differs (not decrypted)"),
        "{t}"
    );
    assert_eq!(j["not_compared"]["artifacts"]["identical_ciphertext"], 0);
    let e = &j["not_comparable"][0]["entries"][0];
    assert_eq!(e["change"], "changed");
    assert_eq!(e["old"]["ciphertext_sha256"], json!(a));
    assert_eq!(e["new"]["ciphertext_sha256"], json!(b));

    // An artifact on one side only, in either direction.
    let none = snapshot_json();
    let (t, _) = assert_not_determined(&none, &with_artifact("x.age", &a), "artifacts", 1);
    assert!(
        t.contains("  + artifact 0123456789abcdef0123456789abcdef (only in NEW; not decrypted)"),
        "{t}"
    );
    let (t, _) = assert_not_determined(&with_artifact("x.age", &a), &none, "artifacts", 1);
    assert!(
        t.contains("  - artifact 0123456789abcdef0123456789abcdef (only in OLD; not decrypted)"),
        "{t}"
    );
    // The file name is a location, not the artifact: same id and digest is equal.
    let (code, _, _) = diff_all(&with_artifact("x.age", &a), &with_artifact("y.age", &a));
    assert_eq!(code, 0);
}

#[test]
fn diff_compares_items_not_taken_in_by_content_not_count() {
    let old = snapshot_json();
    // Same count (2), one entry replaced.
    let new = changed_snapshot(|d| {
        d.unsupported[1] = Unsupported {
            kind: "file".into(),
            key: "/etc/other.conf".into(),
            reason: "excluded: credential assignment".into(),
        };
    });
    let (t, j) = assert_not_determined(&old, &new, "not_taken_in", 2);
    assert!(
        t.contains("items not taken in: 2 in OLD, 2 in NEW, 1 the same (by kind, key and reason; their state is in neither snapshot); 2 not comparable"),
        "{t}"
    );
    assert!(
        t.contains("  - file /etc/app.conf: excluded: credential assignment\n  + file /etc/other.conf: excluded: credential assignment\n"),
        "{t}"
    );
    let u = &j["not_comparable"][1];
    assert_eq!(
        (u["old"].clone(), u["new"].clone(), u["same"].clone()),
        (json!(2), json!(2), json!(1))
    );
    assert_eq!(u["entries"][0]["old"]["key"], "/etc/app.conf");
    assert_eq!(u["entries"][1]["new"]["key"], "/etc/other.conf");
    // Only the reason differs: still not the same entry.
    let reason = changed_snapshot(|d| d.unsupported[0].reason = "excluded: another reason".into());
    assert_not_determined(&old, &reason, "not_taken_in", 2);
    // A duplicated entry is counted with its multiplicity.
    let dup = changed_snapshot(|d| {
        let first = d.unsupported[0].clone();
        d.unsupported[1] = first;
    });
    assert_not_determined(&old, &dup, "not_taken_in", 2);
}

#[test]
fn diff_compares_warnings_by_text() {
    let old = snapshot_json();
    let new = changed_snapshot(|d| d.warnings = vec!["another synthetic warning".into()]);
    let (t, j) = assert_not_determined(&old, &new, "warnings", 2);
    assert!(
        t.contains("warnings: 1 in OLD, 1 in NEW, 0 the same (by text); 2 not comparable\n"),
        "{t}"
    );
    assert!(
        t.contains("  - a synthetic warning\n  + another synthetic warning\n"),
        "{t}"
    );
    assert_eq!(
        j["not_comparable"][2]["entries"][1]["new"],
        "another synthetic warning"
    );
}

#[test]
fn diff_compares_associations_by_their_full_stored_record() {
    // The reader keeps every stored key, including reason, handler candidate
    // and source key.
    let a = assoc_snapshot();
    let s = parse(&bytes_of(&a)).unwrap();
    assert_eq!(
        s.associations[0].reason.as_deref(),
        Some("not read: a synthetic reason")
    );
    assert_eq!(
        s.associations[1].handler_candidate.as_deref(),
        Some("restart httpd.service")
    );
    assert_eq!(s.associations[0].source_key, None);

    // Identical association records: same.
    let (code, t, j) = diff_all(&a, &a);
    assert_eq!(code, 0, "{t}");
    assert_eq!(j["result"], "same");
    assert!(
        t.contains("configuration associations: 2 in OLD, 2 in NEW, all the same (by the full stored record)\n"),
        "{t}"
    );

    // One stored field differs (each in turn): not_determined, never same.
    let mut why = a.clone();
    why["associations"][0]["reason"] = json!("not read: another synthetic reason");
    let (t, j) = assert_not_determined(&a, &why, "associations", 2);
    assert!(
        t.contains("  - unit httpd.service -> /etc/systemd/system/httpd.service.d/10-limits.conf: drop_in, unconfirmed, reason not read: a synthetic reason\n"),
        "{t}"
    );
    assert!(
        t.contains(", reason not read: another synthetic reason\n"),
        "{t}"
    );
    let e = &j["not_comparable"][3]["entries"];
    assert_eq!(e[0]["old"]["reason"], "not read: a synthetic reason");
    assert_eq!(e[1]["new"]["reason"], "not read: another synthetic reason");

    let mut handler = a.clone();
    handler["associations"][1]["handler_candidate"] = json!("reload httpd.service");
    let (t, _) = assert_not_determined(&a, &handler, "associations", 2);
    assert!(
        t.contains(", handler candidate reload httpd.service\n"),
        "{t}"
    );

    let mut cand_a = a.clone();
    cand_a["associations"][1]["candidate"] = json!(true);
    cand_a["associations"][1]["source_key"] = json!("package:httpd");
    let mut cand_b = cand_a.clone();
    cand_b["associations"][1]["source_key"] = json!("unit:httpd.service");
    assert_eq!(diff_all(&cand_a, &cand_a).0, 0);
    let (t, _) = assert_not_determined(&cand_a, &cand_b, "associations", 2);
    assert!(
        t.contains(", candidate, source key unit:httpd.service"),
        "{t}"
    );

    let mut state = a.clone();
    state["associations"][0]["state"] = json!("confirmed");
    assert_not_determined(&a, &state, "associations", 2);

    // A record on one side only.
    let (t, j) = assert_not_determined(&snapshot_json(), &a, "associations", 2);
    assert!(
        t.contains("  + package httpd -> -: environment_file, unconfirmed, handler candidate restart httpd.service\n"),
        "{t}"
    );
    assert_eq!(j["not_comparable"][3]["entries"][0]["change"], "added");

    // A secret-like stored reason is withheld.
    let mut secret = a.clone();
    secret["associations"][0]["reason"] = json!("password=SINTERCANARY-diff-assoc-3f2d");
    let (t, _) = assert_not_determined(&a, &secret, "associations", 2);
    assert!(!t.contains("SINTERCANARY"), "{t}");
    assert!(t.contains("reason <withheld: secret-like text>"), "{t}");
}

#[test]
fn diff_states_scope_and_not_in_scope_every_time() {
    let v = snapshot_json();
    let (code, t, j) = diff_all(&v, &v);
    assert_eq!(code, 0);
    assert_eq!(
        (j["result"].clone(), j["determined"].clone()),
        (json!("same"), json!(true))
    );
    for line in [
        "compared:\n  packages: presence\n  units: presence\n  groups: presence, gid\n",
        "  files: presence, kind, mode, owner, group, whether the content differs\n",
        "encrypted artifacts: none in either snapshot\n",
        "items not taken in: 2 in OLD, 2 in NEW, all the same (by kind, key and reason; their state is in neither snapshot)\n",
        "warnings: 1 in OLD, 1 in NEW, all the same (by text)\n",
        "configuration associations: none in either snapshot\n",
        "not in scope: package versions, unit preset, unit runtime state, file §5.2 state (never stored in a snapshot, so observed in neither; does not decide the result)\n",
        "summary: no differences (7 items unchanged)\nresult: same (exit 0)\n",
    ] {
        assert!(t.contains(line), "missing {line:?} in\n{t}");
    }
    assert_eq!(j["not_in_scope"]["affects_result"], false);
    assert_eq!(
        j["not_in_scope"]["items"],
        json!([
            "package versions",
            "unit preset",
            "unit runtime state",
            "file §5.2 state"
        ])
    );
    assert_eq!(j["compared_scope"].as_array().unwrap().len(), 7);
    let areas: Vec<&str> = j["not_comparable"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["area"].as_str().unwrap())
        .collect();
    assert_eq!(
        areas,
        ["artifacts", "not_taken_in", "warnings", "associations"]
    );

    // A compared difference wins over what could not be compared.
    let new = changed_snapshot(|d| {
        every_change(d);
        d.warnings.clear();
    });
    let (code, t, j) = diff_all(&v, &new);
    assert_eq!(code, diff::EXIT_DIFFERENT);
    assert_eq!(
        (j["result"].clone(), j["determined"].clone()),
        (json!("different"), json!(true))
    );
    assert_eq!(j["summary"]["not_comparable"], 1);
    assert!(t.contains("result: different (exit 7)\n"), "{t}");
    assert!(t.contains("not in scope: package versions"), "{t}");
}

#[test]
fn diff_never_shows_content_or_secret_like_values_of_uncompared_entries() {
    let old = snapshot_json();
    let new = changed_snapshot(|d| {
        d.warnings = vec!["password=SINTERCANARY-diff-warning-5c1e".into()];
        d.unsupported[0].key = "/etc/token=SINTERCANARY-diff-key-77aa".into();
        for r in d.resources.iter_mut() {
            if r.id == "file-etc-motd" {
                set(r, "content", st("hello SINTERCANARY plain body\n"));
            }
        }
    });
    let (code, t, _) = diff_all(&old, &new);
    assert_eq!(code, diff::EXIT_DIFFERENT);
    assert!(!t.contains("SINTERCANARY") && !t.contains("Welcome"), "{t}");
    assert!(t.contains("<withheld: secret-like text>"), "{t}");
    // Without the content change the result is not_determined, still withheld.
    let new = changed_snapshot(|d| {
        d.warnings = vec!["password=SINTERCANARY-diff-warning-5c1e".into()];
    });
    let (t, _) = assert_not_determined(&old, &new, "warnings", 2);
    assert!(!t.contains("SINTERCANARY"), "{t}");
    assert!(t.contains("  + <withheld: secret-like text>\n"), "{t}");
}

#[test]
fn diff_checks_both_inputs_like_verify() {
    let d = private_dir();
    let good = write_named(d.path(), "good.json", &snapshot_json());
    let mut forged = snapshot_json();
    forged["applied"] = json!(true);
    let bad_path = write_named(d.path(), "bad.json", &forged);
    for (o, n) in [(&good, &bad_path), (&bad_path, &good)] {
        let e = diff::diff(o, n, false, diff::DiffOutput::Text, &mut Vec::new()).unwrap_err();
        assert_eq!(e.kind.exit_code(), 2);
        assert!(e.message.contains("bad.json is invalid"), "{}", e.message);
    }
    std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o644)).unwrap();
    let open = d.path().join("open.json");
    crate::securefile::create_exclusive(&open, &bytes_of(&snapshot_json()), 0o600).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o666)).unwrap();
    let e = diff::diff(&good, &open, false, diff::DiffOutput::Text, &mut Vec::new()).unwrap_err();
    assert!(
        e.message.contains("writable by group or others"),
        "{}",
        e.message
    );
}

#[test]
fn diff_refuses_one_path_as_two_kinds() {
    // `verify` accepts it (distinct source keys); the comparison would hide a
    // difference, so diff refuses it.
    let forged = changed_snapshot(|d| {
        d.resources.push(res(
            "link-srv-app",
            "link",
            "files.readlink:/srv/app",
            "link:/srv/app",
            &[("path", st("/srv/app")), ("target", st("/data/app"))],
        ));
        d.collectors.push(coll("files.readlink:/srv/app"));
    });
    let e = run_diff(&snapshot_json(), &forged, false, diff::DiffOutput::Text).unwrap_err();
    assert_eq!(e.kind.exit_code(), 2);
    assert!(
        e.message
            .contains("NEW: path /srv/app is recorded as two kinds"),
        "{}",
        e.message
    );
}

/// v1.21.1 G2-PEM: a file at a `.pem` or `*.pub` name is accepted when its
/// content is only public certificates or keys (as discover takes it in),
/// and refused otherwise, like any other secret-bearing name.
#[test]
fn pem_files_are_accepted_by_content() {
    let cert = crate::collect_class::pem_fixtures::all_public()[0]
        .1
        .clone();
    let ssh = crate::collect_class::pem_fixtures::ssh_line();
    let with_file = |path: &str, content: &str| {
        let mut d = discovery();
        d.resources[4].with.insert("path".into(), st(path));
        d.resources[4].with.insert("content".into(), st(content));
        d.resources[4].source_key = format!("file:{path}");
        d.resources[4].collector = format!("files.read:{path}");
        d.collectors[5].id = format!("files.read:{path}");
        discover::snapshot(&d, &cfg(), &facts(), &[])
    };
    for (path, content) in [
        ("/etc/pki/tls/certs/site.pem", cert.as_str()),
        ("/etc/pki/tls/certs/site.crt", cert.as_str()),
        ("/root/.ssh/id_ed25519.pub", ssh.as_str()),
    ] {
        let v = with_file(path, content);
        assert!(parse(&bytes_of(&v)).is_ok(), "{path}");
    }
    for (path, content) in [
        ("/etc/pki/tls/certs/site.pem", "plain text\n"),
        (
            "/etc/pki/tls/certs/site.pem",
            "-----BEGIN PRIVATE KEY-----\nsinter-synthetic-test\n-----END PRIVATE KEY-----\n",
        ),
        ("/etc/pki/tls/certs/site.key", cert.as_str()),
        ("/root/.ssh/id_ed25519", ssh.as_str()),
    ] {
        let v = with_file(path, content);
        let e = err_of(&v);
        assert!(
            format!("{e:?}").contains("secret-bearing name")
                || format!("{e:?}").contains("re-classified"),
            "{path}: {e:?}"
        );
        assert!(
            !format!("{e:?}").contains("sinter-synthetic-test"),
            "{path}"
        );
    }
}
