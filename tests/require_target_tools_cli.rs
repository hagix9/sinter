//! v1.22.0 (P2D-F04): `--require-target-tools` on the command line. It is an
//! option of `sinter apply` only; every other use is a usage error (exit 2)
//! decided before anything is contacted (the synthetic host does not exist).
#![cfg(unix)]

mod common;

use common::*;
use std::process::Command;

fn sinter(args: &[&str]) -> (Option<i32>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_sinter"))
        .args(args)
        .env_remove("SINTER_PROJECT")
        .output()
        .unwrap();
    (
        out.status.code(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

const HOST: &str = "synthetic-host.invalid";

#[test]
fn plan_and_audit_refuse_it_before_any_contact() {
    let dir = trusted_root("require-target-tools");
    let r = write_recipe(&dir, "r.yaml", "version: 1\nresources: []\n");
    for cmd in ["plan", "audit"] {
        let (code, out) = sinter(&[
            cmd,
            r.to_str().unwrap(),
            "--host",
            HOST,
            "--require-target-tools",
        ]);
        assert_eq!(code, Some(2), "{cmd}: {out}");
        assert!(
            out.contains("--require-target-tools is for apply"),
            "{cmd}: {out}"
        );
    }
}

#[test]
fn no_other_command_has_it() {
    let dir = trusted_root("require-target-tools-other");
    let r = write_recipe(&dir, "r.yaml", "version: 1\nresources: []\n");
    for args in [
        vec!["validate", r.to_str().unwrap(), "--require-target-tools"],
        vec!["mcp", "serve", "--require-target-tools"],
        vec!["serve", "--require-target-tools"],
        vec!["runner", "--require-target-tools"],
    ] {
        let (code, out) = sinter(&args);
        assert_eq!(code, Some(2), "{args:?}: {out}");
    }
}

#[test]
fn the_help_of_apply_names_it() {
    let (code, out) = sinter(&["apply", "--help"]);
    assert_eq!(code, Some(0));
    assert!(out.contains("--require-target-tools"), "{out}");
    assert!(out.contains("Sinter never installs it"), "{out}");
}
