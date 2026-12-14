//! `sinter discover` command line (DESIGN §46.1): every refusal happens
//! before any host is contacted (the hosts here are unroutable or absent).

use std::os::unix::fs::PermissionsExt;
use std::process::Command;

fn sinter(dir: &std::path::Path, args: &[&str]) -> (i32, String, String) {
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
    std::fs::write(
        d.path().join("hosts.yaml"),
        "hosts:\n  web01:\n    address: 192.0.2.10\n  web02:\n    address: 192.0.2.11\ngroups:\n  web: [web01, web02]\n  one: [web01]\n",
    )
    .unwrap();
    d
}

#[test]
fn exactly_one_host() {
    let d = private_dir();
    for args in [
        vec!["discover", "--output", "r.yaml"],
        vec!["discover", "@web", "--output", "r.yaml"],
        vec!["discover", "web01,web02", "--output", "r.yaml"],
        vec!["discover", "nosuch", "--output", "r.yaml"],
        vec![
            "discover",
            "--host",
            "192.0.2.10",
            "web01",
            "--output",
            "r.yaml",
        ],
        vec![
            "discover",
            "--host",
            "192.0.2.10",
            "--inventory",
            "hosts.yaml",
            "--output",
            "r.yaml",
        ],
    ] {
        let (code, _, err) = sinter(d.path(), &args);
        assert_eq!(code, 2, "{args:?}: {err}");
    }
    assert!(!d.path().join("r.yaml").exists());
}

#[test]
fn output_is_required_and_never_overwritten() {
    let d = private_dir();
    let (code, _, _) = sinter(d.path(), &["discover", "web01"]);
    assert_eq!(code, 2, "--output is required");
    std::fs::write(d.path().join("r.yaml"), "keep").unwrap();
    let (code, _, err) = sinter(d.path(), &["discover", "web01", "--output", "r.yaml"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("already exists"), "{err}");
    assert_eq!(
        std::fs::read_to_string(d.path().join("r.yaml")).unwrap(),
        "keep"
    );
    std::fs::write(d.path().join("s.yaml.discover.json"), "keep").unwrap();
    let (code, _, _) = sinter(d.path(), &["discover", "web01", "--output", "s.yaml"]);
    assert_eq!(code, 2);
    std::os::unix::fs::symlink("/nonexistent", d.path().join("t.yaml")).unwrap();
    let (code, _, _) = sinter(d.path(), &["discover", "web01", "--output", "t.yaml"]);
    assert_eq!(code, 2);
}

#[test]
fn bad_options_are_refused_before_contact() {
    let d = private_dir();
    for args in [
        vec![
            "discover",
            "web01",
            "--output",
            "r.yaml",
            "--include-path",
            "etc/motd",
        ],
        vec![
            "discover",
            "web01",
            "--output",
            "r.yaml",
            "--include-path",
            "/etc/../shadow",
        ],
        vec![
            "discover",
            "web01",
            "--output",
            "r.yaml",
            "--include-path",
            "/etc/a",
            "--include-path",
            "/etc/a",
        ],
        vec![
            "discover",
            "web01",
            "--output",
            "r.yaml",
            "--profile",
            "units",
            "--include-path",
            "/etc/a",
        ],
        vec![
            "discover",
            "web01",
            "--output",
            "r.yaml",
            "--profile",
            "firewalld",
        ],
    ] {
        let (code, _, err) = sinter(d.path(), &args);
        assert_eq!(code, 2, "{args:?}: {err}");
    }
}

#[test]
fn discover_is_listed_but_plan_and_apply_options_are_not_accepted() {
    let d = private_dir();
    let (code, out, _) = sinter(d.path(), &["discover", "--help"]);
    assert_eq!(code, 0);
    assert!(out.contains("--include-path") && out.contains("--output"));
    for opt in ["--approval", "--format", "--vars-file"] {
        let (code, _, _) = sinter(
            d.path(),
            &["discover", "web01", "--output", "r.yaml", opt, "x"],
        );
        assert_eq!(code, 2, "{opt}");
    }
}

// ---------------------------------------------------------------------------
// v1.18.0 MIG: encrypted collection options (design §9.1); every refusal is
// before contact. Synthetic recipients only.
// ---------------------------------------------------------------------------

fn synthetic_recipient() -> String {
    sinter::secrets::generate_identity().recipient.to_text()
}

#[test]
fn secret_options_need_a_secrets_mode_and_a_purpose() {
    let d = private_dir();
    let r = synthetic_recipient();
    for args in [
        vec![
            "discover",
            "web01",
            "--output",
            "r.yaml",
            "--include-secret",
            "/srv/app",
        ],
        vec![
            "discover",
            "web01",
            "--output",
            "r.yaml",
            "--allow-host-keys",
        ],
        vec![
            "discover",
            "web01",
            "--output",
            "r.yaml",
            "--recipient",
            r.as_str(),
        ],
        vec![
            "discover",
            "web01",
            "--output",
            "r.yaml",
            "--secrets-output",
            "a.age",
        ],
        vec![
            "discover",
            "web01",
            "--secrets",
            "encrypt",
            "--include-secret",
            "/srv/app",
            "--recipient",
            r.as_str(),
            "--secrets-output",
            "a.age",
        ],
        vec![
            "discover",
            "web01",
            "--secrets",
            "preview",
            "--include-secret",
            "/srv/app",
        ],
        vec!["discover", "web01", "--secrets", "bogus"],
    ] {
        let (code, _, err) = sinter(d.path(), &args);
        assert_eq!(code, 2, "{args:?}: {err}");
    }
    let left: Vec<_> = std::fs::read_dir(d.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n != "hosts.yaml")
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn secret_selection_refusals_before_contact() {
    let d = private_dir();
    let r = synthetic_recipient();
    let base = |extra: &[&str]| {
        let mut v: Vec<String> = [
            "discover",
            "web01",
            "--secrets",
            "encrypt",
            "--secret-purpose",
            "restore",
            "--recipient",
            &r,
            "--secrets-output",
            "a.age",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        v.extend(extra.iter().map(|s| s.to_string()));
        v
    };
    for extra in [
        vec!["--include-secret", "/etc/shadow"],
        vec!["--include-secret", "/etc/gshadow-"],
        vec!["--include-secret", "/proc/self"],
        vec!["--include-secret", "relative/path"],
        vec!["--include-secret", "/srv/a", "--include-secret", "/srv/a/b"],
        vec!["--include-secret", "/etc/ssh/ssh_host_ed25519_key"],
        vec![
            "--include-secret",
            "/srv/app",
            "--exclude-secret",
            "[unclosed",
        ],
        vec!["--include-password-hash", "bad name"],
        vec![],
    ] {
        let args = base(&extra);
        let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let (code, _, err) = sinter(d.path(), &refs);
        assert_eq!(code, 2, "{extra:?}: {err}");
    }
    // A bad recipient and an artifact name that is not *.age.
    for args in [
        vec![
            "discover",
            "web01",
            "--secrets",
            "encrypt",
            "--secret-purpose",
            "restore",
            "--include-secret",
            "/srv/app",
            "--recipient",
            "age1notarecipient",
            "--secrets-output",
            "a.age",
        ],
        vec![
            "discover",
            "web01",
            "--secrets",
            "encrypt",
            "--secret-purpose",
            "restore",
            "--include-secret",
            "/srv/app",
            "--recipient",
            r.as_str(),
            "--secrets-output",
            "a.txt",
        ],
    ] {
        let (code, _, err) = sinter(d.path(), &args);
        assert_eq!(code, 2, "{args:?}: {err}");
    }
    assert!(!d.path().join("a.age").exists());
}

#[test]
fn preview_writes_nothing_and_snapshot_is_never_overwritten() {
    let d = private_dir();
    let (code, _, err) = sinter(
        d.path(),
        &[
            "discover",
            "web01",
            "--secrets",
            "preview",
            "--secret-purpose",
            "restore",
            "--include-secret",
            "/srv/app",
            "--snapshot",
            "s.json",
        ],
    );
    assert_eq!(code, 2, "{err}");
    std::fs::write(d.path().join("s.json"), "keep").unwrap();
    let (code, _, err) = sinter(
        d.path(),
        &[
            "discover",
            "web01",
            "--output",
            "r.yaml",
            "--snapshot",
            "s.json",
        ],
    );
    assert_eq!(code, 2, "{err}");
    assert_eq!(
        std::fs::read_to_string(d.path().join("s.json")).unwrap(),
        "keep"
    );
}

/// The production confirmation and allow-list cannot be moved: main.rs
/// uses `TtyPrompter` and `AllowList::system()` and nothing else (design
/// §15.3), and no environment variable is consulted for either.
#[test]
fn main_uses_the_tty_prompter_and_the_fixed_allow_list() {
    let main = include_str!("../src/main.rs");
    let start = main.find("fn discover_command(").unwrap();
    let end = main[start..].find("fn approvals_command(").unwrap() + start;
    let body = &main[start..end];
    assert!(body.contains("sinter::secrets_cli::TtyPrompter"));
    assert!(body.contains("sinter::secrets_cli::AllowList::system()"));
    assert!(!body.contains("AllowList::at"));
    assert!(!body.contains("env::var"));
    assert!(!main.contains("SINTER_DISCOVER_ALLOWLIST"));
    let sc = include_str!("../src/secrets_cli.rs");
    let at = sc
        .find("pub(crate) fn at(")
        .or_else(|| sc.find("pub fn at("))
        .unwrap();
    assert!(
        sc[..at].trim_end().ends_with("#[cfg(test)]")
            || sc[at.saturating_sub(200)..at].contains("#[cfg(test)]")
    );
}

// ---------------------------------------------------------------------------
// v1.19.0 batch 1: association profiles and the inventory candidate; every
// refusal is before contact.
// ---------------------------------------------------------------------------

#[test]
fn association_profiles_and_inventory_candidate_refusals_before_contact() {
    let d = private_dir();
    std::fs::write(d.path().join("inv.yaml"), "keep").unwrap();
    for args in [
        vec![
            "discover",
            "web01",
            "--output",
            "r.yaml",
            "--profile",
            "unit-config",
        ],
        vec![
            "discover",
            "web01",
            "--output",
            "r.yaml",
            "--profile",
            "accounts,package-config",
        ],
        vec![
            "discover",
            "web01",
            "--output",
            "r.yaml",
            "--inventory-candidate",
            "inv.yaml",
        ],
        vec![
            "discover",
            "web01",
            "--output",
            "r.yaml",
            "--inventory-candidate",
            ".hidden.yaml",
        ],
        vec![
            "discover",
            "web01",
            "--secrets",
            "preview",
            "--secret-purpose",
            "restore",
            "--include-secret",
            "/srv/app",
            "--inventory-candidate",
            "new.yaml",
        ],
    ] {
        let (code, _, err) = sinter(d.path(), &args);
        assert_eq!(code, 2, "{args:?}: {err}");
    }
    assert_eq!(
        std::fs::read_to_string(d.path().join("inv.yaml")).unwrap(),
        "keep"
    );
    assert!(!d.path().join("r.yaml").exists());
    assert!(!d.path().join("new.yaml").exists());
    let (code, out, _) = sinter(d.path(), &["discover", "--help"]);
    assert_eq!(code, 0);
    assert!(out.contains("--inventory-candidate") && out.contains("unit-config"));
}
