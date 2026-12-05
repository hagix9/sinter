//! `sinter plugin describe` (v1.18.0 P1, plugin-platform §3.4): read-only,
//! embedded first-party data only. No plugin root is opened and no host is
//! contacted.

use std::process::{Command, Output};

fn sinter(args: &[&str], home: &std::path::Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sinter"))
        .args(args)
        .env("HOME", home)
        .env_remove("XDG_CONFIG_HOME")
        .output()
        .unwrap()
}

#[test]
fn describe_shows_an_embedded_plugin_without_a_plugin_root() {
    let d = tempfile::tempdir().unwrap();
    // HOME has no plugin root: describe never needs one.
    let o = sinter(&["plugin", "describe", "firewalld@0.3.0"], d.path());
    assert_eq!(o.status.code(), Some(0), "{:?}", o);
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        out.contains("plugin firewalld@0.3.0 (format 1, first-party"),
        "{}",
        out
    );
    assert!(out.contains("type firewalld.port (facet)"), "{}", out);
    assert!(
        out.contains("MCP and tunnel: plugin types are refused"),
        "{}",
        out
    );
    assert!(!d.path().join(".config").exists());

    let o = sinter(
        &[
            "plugin",
            "describe",
            "firewalld@0.1.0",
            "firewalld.service",
            "--json",
        ],
        d.path(),
    );
    assert_eq!(o.status.code(), Some(0));
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(j["command"], "describe");
    assert_eq!(j["plugin"]["format"], 1);
    assert_eq!(j["plugin"]["types"].as_array().unwrap().len(), 1);
    assert_eq!(j["plugin"]["mcp"], "refused");
    let codes: Vec<&str> = j["plugin"]["reason_codes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["emitted"] == true)
        .map(|c| c["code"].as_str().unwrap())
        .collect();
    // `emitted` is what this Sinter can produce (DESIGN §38.18): since P3
    // the publication pipeline, effect probe and restore (OD-P4) codes are
    // emitted.
    assert_eq!(
        codes,
        [
            "plugin_refused",
            "os_unsupported",
            "schema_refused",
            "path_refused",
            "observe_failed",
            "validation_failed",
            "validation_unknown",
            "publish_failed",
            "publish_unknown",
            "reload_failed",
            "reload_not_effective",
            "reload_unknown",
            "restored",
            "restore_impossible",
            "restore_failed",
            "restore_unknown"
        ]
    );

    // The format-2 Nginx plugin (v1.18.0 P3) is described from the bundle too.
    let o = sinter(&["plugin", "describe", "nginx@0.1.0", "--json"], d.path());
    assert_eq!(o.status.code(), Some(0), "{:?}", o);
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(j["plugin"]["format"], 2);
    let types: Vec<&str> = j["plugin"]["types"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(types, ["nginx.install", "nginx.site"]);
    // And the format-2 Apache plugin (v1.18.0 P4).
    let o = sinter(&["plugin", "describe", "apache@0.1.0", "--json"], d.path());
    assert_eq!(o.status.code(), Some(0), "{:?}", o);
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(j["plugin"]["format"], 2);
    let types: Vec<&str> = j["plugin"]["types"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(types, ["apache.install", "apache.vhost"]);
    assert!(!d.path().join(".config").exists());
}

#[test]
fn describe_refuses_unknown_plugins_types_and_languages() {
    let d = tempfile::tempdir().unwrap();
    for (args, needle) in [
        (
            vec!["plugin", "describe", "nginx@0.2.0"],
            "plugin_refused: nginx@0.2.0 is not a first-party plugin",
        ),
        (
            vec!["plugin", "describe", "firewalld@0.3.0", "firewalld.nope"],
            "schema_refused: plugin firewalld@0.3.0 has no type firewalld.nope",
        ),
        (
            vec!["plugin", "describe", "firewalld@0.3.0", "--lang", "fr"],
            "--lang is en or ja",
        ),
        (vec!["plugin", "describe", "firewalld"], "plugin describe:"),
    ] {
        let o = sinter(&args, d.path());
        assert_eq!(o.status.code(), Some(2), "{:?}", args);
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains(needle), "{:?}: {}", args, err);
        assert!(o.stdout.is_empty(), "{:?}", args);
    }
}
