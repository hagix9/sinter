//! `sinter snapshot verify|explain|render|diff` through the binary (V19-MIG-06/07/08):
//! exit codes, messages and the help text. Synthetic snapshot only; no host
//! is contacted.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

fn sinter(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_sinter"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn private_dir() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    d
}

/// The shape `sinter discover --snapshot` writes (synthetic values).
fn snapshot(schema: &str) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "schema": schema,
        "sinter_version": "1.18.1",
        "host": "web01",
        "collected_at": "2026-12-06T00:00:00Z",
        "applied": false,
        "facts": {"os_id": "debian", "os_family": "debian", "os_version": "13", "arch": "x86_64"},
        "ir": [
            {"id": "pkg-nginx", "type": "package",
             "with": {"name": "\"nginx\"", "state": "\"present\""},
             "collector": "packages.apt-mark", "source_key": "package:nginx"},
            {"id": "svc-nginx.service", "type": "service",
             "with": {"enabled": "true", "name": "\"nginx.service\""},
             "collector": "units.list-unit-files", "source_key": "unit:nginx.service"}
        ],
        "collectors": [
            {"id": "packages.apt-mark", "argv": ["/usr/bin/apt-mark", "showmanual"],
             "exit_status": 0, "output_sha256": "0000000000000000000000000000000000000000000000000000000000000000"},
            {"id": "units.list-unit-files", "argv": ["/usr/bin/systemctl"], "exit_status": 0, "output_sha256": null}
        ],
        "unsupported": [{"kind": "file", "key": "/etc/shadow", "reason": "excluded: secret-bearing name"}],
        "warnings": [],
        "artifacts": []
    }))
    .unwrap()
}

fn write(dir: &Path, name: &str, text: &str) {
    let p = dir.join(name);
    std::fs::write(&p, text).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn verify_explain_render_happy_path() {
    let d = private_dir();
    write(d.path(), "s.json", &snapshot("sinter-discover-snapshot/1"));
    let (code, out, err) = sinter(d.path(), &["snapshot", "verify", "s.json"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("snapshot verify: OK s.json"), "{out}");
    assert!(out.contains("2 resources, 1 not taken in"), "{out}");

    let (code, out, err) = sinter(d.path(), &["snapshot", "explain", "s.json"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("host: web01"), "{out}");
    assert!(out.contains("  nginx\n"), "{out}");
    assert!(out.contains("file /etc/shadow: excluded: secret-bearing name"));

    let (code, out, err) = sinter(
        d.path(),
        &["snapshot", "explain", "s.json", "--format", "json"],
    );
    assert_eq!(code, 0, "{err}");
    let j: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(j["schema"], "sinter-discover-snapshot-explain/1");
    assert_eq!(j["packages"][0], "nginx");

    let (code, _, err) = sinter(
        d.path(),
        &["snapshot", "explain", "s.json", "--format", "yaml"],
    );
    assert_eq!(code, 2, "{err}");

    let (code, out, err) = sinter(
        d.path(),
        &["snapshot", "render", "s.json", "--output", "r.yaml"],
    );
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("2 candidate resources written to r.yaml"),
        "{out}"
    );
    let r = std::fs::read_to_string(d.path().join("r.yaml")).unwrap();
    assert!(r.starts_with("# Sinter discover candidate recipe: NOT APPLIED"));
    // The candidate validates offline.
    let (code, _, err) = sinter(d.path(), &["validate", "r.yaml"]);
    assert_eq!(code, 0, "{err}");
    // Never over an existing file.
    let (code, _, err) = sinter(
        d.path(),
        &["snapshot", "render", "s.json", "--output", "r.yaml"],
    );
    assert_eq!(code, 2);
    assert!(err.contains("never overwrites"), "{err}");
}

#[test]
fn refusals_exit_2_with_advice() {
    let d = private_dir();
    write(
        d.path(),
        "new.json",
        &snapshot("sinter-discover-snapshot/2"),
    );
    let (code, _, err) = sinter(d.path(), &["snapshot", "verify", "new.json"]);
    assert_eq!(code, 2);
    assert!(err.contains("unknown schema"), "{err}");
    assert!(
        err.contains("use the Sinter version that wrote it"),
        "{err}"
    );

    let edited = snapshot("sinter-discover-snapshot/1").replace("\"\\\"nginx\\\"\"", "\"nginx\"");
    write(d.path(), "edited.json", &edited);
    let (code, _, err) = sinter(d.path(), &["snapshot", "verify", "edited.json"]);
    assert_eq!(code, 2);
    assert!(err.contains("ir[0].with.name"), "{err}");
    assert!(
        err.contains("write a new one with sinter discover --snapshot"),
        "{err}"
    );
    for cmd in ["explain", "render"] {
        let mut args = vec!["snapshot", cmd, "edited.json"];
        if cmd == "render" {
            args.extend(["--output", "x.yaml"]);
        }
        let (code, _, _) = sinter(d.path(), &args);
        assert_eq!(code, 2, "{cmd}");
    }
    assert!(!d.path().join("x.yaml").exists());

    write(
        d.path(),
        "open.json",
        &snapshot("sinter-discover-snapshot/1"),
    );
    std::fs::set_permissions(
        d.path().join("open.json"),
        std::fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    let (code, _, err) = sinter(d.path(), &["snapshot", "verify", "open.json"]);
    assert_eq!(code, 2);
    assert!(err.contains("chmod 600"), "{err}");

    let (code, _, _) = sinter(d.path(), &["snapshot", "verify", "absent.json"]);
    assert_eq!(code, 2);
}

#[test]
fn help_lists_the_snapshot_commands() {
    let d = private_dir();
    let (code, out, _) = sinter(d.path(), &["--help"]);
    assert_eq!(code, 0);
    assert!(out.contains("snapshot"), "{out}");
    let (code, out, _) = sinter(d.path(), &["snapshot", "--help"]);
    assert_eq!(code, 0);
    for c in ["verify", "explain", "render", "diff"] {
        assert!(out.contains(c), "{out}");
    }
}

#[test]
fn diff_exit_codes_and_quiet() {
    let d = private_dir();
    let base = snapshot("sinter-discover-snapshot/1");
    write(d.path(), "a.json", &base);
    write(d.path(), "b.json", &base);
    let mut v: serde_json::Value = serde_json::from_str(&base).unwrap();
    v["ir"].as_array_mut().unwrap().truncate(1);
    write(
        d.path(),
        "c.json",
        &serde_json::to_string_pretty(&v).unwrap(),
    );
    v["host"] = serde_json::json!("web02");
    write(
        d.path(),
        "other.json",
        &serde_json::to_string_pretty(&v).unwrap(),
    );

    let (code, out, err) = sinter(d.path(), &["snapshot", "diff", "a.json", "b.json"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("summary: no differences"), "{out}");

    let (code, out, err) = sinter(d.path(), &["snapshot", "diff", "a.json", "c.json"]);
    assert_eq!(code, 7, "{err}");
    assert!(out.contains("units:\n  - nginx.service\n"), "{out}");

    let (code, out, _) = sinter(d.path(), &["snapshot", "diff", "-q", "a.json", "c.json"]);
    assert_eq!((code, out.as_str()), (7, ""));

    let (code, out, _) = sinter(
        d.path(),
        &["snapshot", "diff", "a.json", "c.json", "--format", "json"],
    );
    assert_eq!(code, 7);
    let j: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(j["schema"], "sinter-discover-diff/1");
    assert_eq!(j["items"][0]["change"], "removed");

    let (code, _, err) = sinter(d.path(), &["snapshot", "diff", "a.json", "other.json"]);
    assert_eq!(code, 2);
    assert!(err.contains("--cross-host"), "{err}");
    let (code, _, err) = sinter(
        d.path(),
        &["snapshot", "diff", "--cross-host", "a.json", "other.json"],
    );
    assert_eq!(code, 7, "{err}");

    // --quiet and --format exclude each other; an unknown format is refused.
    let (code, _, _) = sinter(
        d.path(),
        &[
            "snapshot", "diff", "-q", "--format", "json", "a.json", "b.json",
        ],
    );
    assert_eq!(code, 2);
    let (code, _, _) = sinter(
        d.path(),
        &["snapshot", "diff", "--format", "yaml", "a.json", "b.json"],
    );
    assert_eq!(code, 2);
    let (code, _, _) = sinter(d.path(), &["snapshot", "diff", "a.json", "absent.json"]);
    assert_eq!(code, 2);
}

/// B2-A-M01: nothing compared differs, but an entry outside the compared
/// fields does (same count): `not_determined`, exit 7 in every form.
#[test]
fn diff_not_determined_exits_7_in_text_json_and_quiet() {
    let d = private_dir();
    let base = snapshot("sinter-discover-snapshot/1");
    write(d.path(), "a.json", &base);
    let mut v: serde_json::Value = serde_json::from_str(&base).unwrap();
    v["unsupported"][0]["key"] = serde_json::json!("/etc/gshadow");
    write(
        d.path(),
        "u.json",
        &serde_json::to_string_pretty(&v).unwrap(),
    );
    let mut v: serde_json::Value = serde_json::from_str(&base).unwrap();
    v["artifacts"] = serde_json::json!([{
        "artifact_id": "0123456789abcdef0123456789abcdef",
        "file_name": "web01.age",
        "ciphertext_sha256": "1".repeat(64),
    }]);
    write(
        d.path(),
        "art1.json",
        &serde_json::to_string_pretty(&v).unwrap(),
    );
    v["artifacts"][0]["ciphertext_sha256"] = serde_json::json!("2".repeat(64));
    write(
        d.path(),
        "art2.json",
        &serde_json::to_string_pretty(&v).unwrap(),
    );

    for (o, n) in [
        ("a.json", "u.json"),
        ("art1.json", "art2.json"),
        ("a.json", "art1.json"),
    ] {
        let (code, out, err) = sinter(d.path(), &["snapshot", "diff", o, n]);
        assert_eq!(code, 7, "{o} {n}: {err}");
        assert!(!out.contains("summary: no differences"), "{out}");
        assert!(out.contains("result: not_determined (exit 7)"), "{out}");
        assert!(out.contains("not in scope: package versions"), "{out}");
        let (code, out, _) = sinter(d.path(), &["snapshot", "diff", "-q", o, n]);
        assert_eq!((code, out.as_str()), (7, ""));
        let (code, out, _) = sinter(d.path(), &["snapshot", "diff", "--format", "json", o, n]);
        assert_eq!(code, 7);
        let j: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(j["result"], "not_determined");
        assert_eq!(j["determined"], false);
        assert_eq!(j["exit_code"], 7);
    }
    // The identical pair is `same` in every form.
    write(d.path(), "b.json", &base);
    let (code, out, _) = sinter(
        d.path(),
        &["snapshot", "diff", "--format", "json", "a.json", "b.json"],
    );
    assert_eq!(code, 0);
    let j: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (j["result"].as_str(), j["determined"].as_bool()),
        (Some("same"), Some(true))
    );
    let (code, out, _) = sinter(
        d.path(),
        &["snapshot", "diff", "-q", "art1.json", "art1.json"],
    );
    assert_eq!((code, out.as_str()), (0, ""));
}
