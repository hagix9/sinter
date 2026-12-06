//! Binary-level checks of `sinter secrets inspect` / `restore-recipe`
//! (v1.18.0 MIG-E4): exit codes of usage refusals, the mandatory pin, and
//! that no flag or environment variable moves the recipient allow-list.
//! Synthetic data only; nothing is decrypted here.
#![cfg(unix)]

use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_sinter")
}

fn tmp() -> tempfile::TempDir {
    tempfile::Builder::new().prefix("rrcli-").tempdir().unwrap()
}

#[test]
fn help_lists_the_offline_commands() {
    let o = Command::new(bin())
        .args(["secrets", "--help"])
        .output()
        .unwrap();
    let s = String::from_utf8_lossy(&o.stdout);
    assert!(
        s.contains("inspect") && s.contains("restore-recipe"),
        "{}",
        s
    );
    let o = Command::new(bin())
        .args(["secrets", "restore-recipe", "--help"])
        .output()
        .unwrap();
    let s = String::from_utf8_lossy(&o.stdout);
    assert!(s.contains("--expect-sha256") && s.contains("--confirm-source-host-key"));
    // No option names an allow-list path or an alternative prompter.
    assert!(!s.contains("allow-list") && !s.contains("recipients-allow"));
}

#[test]
fn restore_recipe_without_a_pin_exits_2_before_reading_anything() {
    let d = tmp();
    let id = sinter::secrets::generate_identity();
    let o = Command::new(bin())
        .args(["secrets", "restore-recipe"])
        .arg(d.path().join("missing.age"))
        .arg("--identity")
        .arg(d.path().join("missing-identity"))
        .args(["--target-host", "web1", "--output-dir"])
        .arg(d.path().join("out"))
        .args(["--recipient", &id.recipient.to_text()])
        .env_remove("SINTER_IDENTITY")
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(String::from_utf8_lossy(&o.stderr).contains("--expect-sha256"));
    assert!(!d.path().join("out").exists());
    // An unknown option to move the allow-list is a usage error.
    let o = Command::new(bin())
        .args([
            "secrets",
            "restore-recipe",
            "x.age",
            "--allow-list",
            "/tmp/x",
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn inspect_of_a_missing_artifact_exits_2() {
    let d = tmp();
    let o = Command::new(bin())
        .args(["secrets", "inspect"])
        .arg(d.path().join("nope.age"))
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
}
