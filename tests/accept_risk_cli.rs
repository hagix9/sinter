//! v1.22.0 (DESIGN §1.6, safe-system-config-edit §4.2): `--accept-risk` on
//! the command line. It exists on `sinter plan` and `sinter apply` only, takes
//! the closed list of rule ids, and every misuse is a usage error (exit 2)
//! decided before anything is read from a target or contacted (the synthetic
//! host below does not exist).
#![cfg(unix)]

mod common;

use common::*;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_sinter")
}

fn sinter(args: &[&str]) -> (Option<i32>, String) {
    let out = Command::new(bin())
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
fn audit_refuses_the_flag_before_any_contact() {
    let dir = trusted_root("accept-risk-audit");
    let r = write_recipe(&dir, "r.yaml", "version: 1\nresources: []\n");
    let (code, out) = sinter(&[
        "audit",
        r.to_str().unwrap(),
        "--host",
        HOST,
        "--accept-risk",
        "package-trust",
    ]);
    assert_eq!(code, Some(2), "{out}");
    assert!(out.contains("--accept-risk is for plan and apply"), "{out}");
}

#[test]
fn other_commands_do_not_have_the_flag() {
    let dir = trusted_root("accept-risk-validate");
    let r = write_recipe(&dir, "r.yaml", "version: 1\nresources: []\n");
    let (code, out) = sinter(&[
        "validate",
        r.to_str().unwrap(),
        "--accept-risk",
        "package-trust",
    ]);
    assert_eq!(code, Some(2), "validate: {out}");
    assert!(out.contains("--accept-risk"), "validate: {out}");
}

#[test]
fn an_unknown_rule_is_a_usage_error_listing_the_valid_rules() {
    let dir = trusted_root("accept-risk-unknown");
    let r = write_recipe(&dir, "r.yaml", "version: 1\nresources: []\n");
    for cmd in ["plan", "apply"] {
        let (code, out) = sinter(&[
            cmd,
            r.to_str().unwrap(),
            "--host",
            HOST,
            "--accept-risk",
            "weaker-everything",
        ]);
        assert_eq!(code, Some(2), "{cmd}: {out}");
        assert!(
            out.contains("weaker-everything")
                && out.contains("package-trust, crypto-policy-weaker, writable-parent"),
            "{cmd}: {out}"
        );
    }
}

#[test]
fn the_help_of_plan_and_apply_names_the_flag() {
    for cmd in ["plan", "apply"] {
        let (code, out) = sinter(&[cmd, "--help"]);
        assert_eq!(code, Some(0), "{cmd}: {out}");
        assert!(out.contains("--accept-risk <RULE>"), "{cmd}: {out}");
    }
}
