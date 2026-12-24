//! How `sinter approve REQUEST` asks for the approval of an ordinary request
//! (v1.23.0 P1-A, DESIGN §43.4).
//!
//! The mode is the user's own setting: `[approval] mode` of
//! `$XDG_CONFIG_HOME/sinter/config.toml` (else `~/.config/sinter/config.toml`),
//! or `sinter approve --mode` for one approval. Nothing else can set it: not a
//! recipe, a project file, an inventory, a managed host or a plugin.
//!
//! The mode changes only what the approver types. The request's integrity, the
//! content digest, the binding to host and content, the expiry, the single use
//! and the ledger are the same in every mode, and every mode needs a terminal.
//! A request with a connection-risk resource (class R or C) or an accepted
//! risk ([`needs_code`]) always asks for a code: `confirm` and `auto` are
//! raised to `short` for it. Tunnel approvals (`--sign`, `--cosign`), run
//! cancellations and plugin confirmations do not read this setting.

use crate::error::{Result, SinterError};
use serde::Deserialize;
use std::ffi::OsString;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Largest settings file read.
const MAX_SETTINGS: u64 = 64 * 1024;

/// The characters of a short code: no `0`/`O`, `1`/`I`/`L`, `2`/`Z`, `5`/`S`,
/// `8`/`B` or `U`/`V` pair to mix up.
const ALPHABET: &[u8; 24] = b"ACDEFGHJKMNPQRTVWXY34679";

/// Length of a short code.
pub const SHORT_LEN: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The first 16 hex digits of the content digest (the default).
    Strict,
    /// A 4-character code shown on its own line.
    Short,
    /// `y` or `N`.
    Confirm,
    /// No question.
    Auto,
}

impl Mode {
    pub const NAMES: [&'static str; 4] = ["strict", "short", "confirm", "auto"];

    pub fn label(self) -> &'static str {
        match self {
            Mode::Strict => "strict",
            Mode::Short => "short",
            Mode::Confirm => "confirm",
            Mode::Auto => "auto",
        }
    }

    pub fn parse(s: &str) -> Option<Mode> {
        [Mode::Strict, Mode::Short, Mode::Confirm, Mode::Auto]
            .into_iter()
            .find(|m| m.label() == s)
    }

    /// The mode used for a request: `confirm` and `auto` never apply to one
    /// that needs a code.
    pub fn for_request(self, needs_code: bool) -> Mode {
        match self {
            Mode::Confirm | Mode::Auto if needs_code => Mode::Short,
            m => m,
        }
    }
}

/// Whether a request is more than an ordinary one: a resource that can cut
/// the management connection (class R or C), or a risk the administrator
/// accepts in this run. Fail closed: a request whose resources cannot be read
/// needs a code.
pub fn needs_code(req: &serde_json::Value) -> bool {
    let Some(rs) = req["content"]["resources"].as_array() else {
        return true;
    };
    rs.iter()
        .any(|r| !matches!(r["class"].as_str(), Some("-" | "N")))
        || req["summary"]
            .get("allowances")
            .is_some_and(|a| a.as_array().is_none_or(|a| !a.is_empty()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileSettings {
    #[serde(default)]
    approval: ApprovalSection,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ApprovalSection {
    mode: Option<String>,
}

fn bad(p: &Path, what: impl std::fmt::Display) -> SinterError {
    SinterError::schema(format!("user settings {}: {what}", p.display()))
}

/// `$XDG_CONFIG_HOME/sinter/config.toml` when that variable is an absolute
/// path, else `$HOME/.config/sinter/config.toml`; `None` when neither is.
pub fn settings_path(xdg_config_home: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    let xdg = xdg_config_home
        .map(PathBuf::from)
        .filter(|p| p.is_absolute());
    let base = match xdg {
        Some(x) => x,
        None => home
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())?
            .join(".config"),
    };
    Some(base.join("sinter").join("config.toml"))
}

/// The mode the settings file names. `None`: there is no file, or it names
/// none. Anything wrong with the file is an error, never a weaker mode: it
/// must be a regular file of this user that nobody else can write, in a
/// directory of the same kind, with only known keys.
pub fn from_settings(p: &Path) -> Result<Option<Mode>> {
    let mut f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(bad(
                p,
                format!("cannot be opened ({e}); a symbolic link is not followed"),
            ))
        }
    };
    let m = f.metadata().map_err(|e| bad(p, e))?;
    if !m.is_file() {
        return Err(bad(p, "is not a regular file"));
    }
    if let Some(dir) = p.parent() {
        check_owned(dir, &std::fs::metadata(dir).map_err(|e| bad(dir, e))?)?;
    }
    check_owned(p, &m)?;
    if m.len() > MAX_SETTINGS {
        return Err(bad(p, "is too large"));
    }
    let mut text = String::new();
    Read::by_ref(&mut f)
        .take(MAX_SETTINGS + 1)
        .read_to_string(&mut text)
        .map_err(|e| bad(p, e))?;
    parse_settings(&text).map_err(|e| bad(p, e))
}

fn check_owned(p: &Path, m: &std::fs::Metadata) -> Result<()> {
    // SAFETY: geteuid has no preconditions.
    if m.uid() != unsafe { libc::geteuid() } {
        return Err(bad(p, "is not owned by this user"));
    }
    if m.permissions().mode() & 0o022 != 0 {
        return Err(bad(p, "can be written by group or others (use chmod go-w)"));
    }
    Ok(())
}

fn parse_settings(text: &str) -> std::result::Result<Option<Mode>, String> {
    let s: FileSettings = toml::from_str(text).map_err(|e| e.message().to_string())?;
    match s.approval.mode {
        None => Ok(None),
        Some(m) => Mode::parse(&m)
            .map(Some)
            .ok_or_else(|| format!("approval.mode must be one of {}", Mode::NAMES.join(", "))),
    }
}

/// The mode of this approval and where it came from: `--mode`, else the
/// settings file, else `strict`.
pub fn resolve(cli: Option<&str>, settings: Option<&Path>) -> Result<(Mode, String)> {
    if let Some(m) = cli {
        let mode = Mode::parse(m).ok_or_else(|| {
            SinterError::schema(format!("--mode must be one of {}", Mode::NAMES.join(", ")))
        })?;
        return Ok((mode, "--mode".to_string()));
    }
    if let Some(p) = settings {
        if let Some(m) = from_settings(p)? {
            return Ok((m, p.display().to_string()));
        }
    }
    Ok((Mode::Strict, "default".to_string()))
}

/// A new random short code.
pub fn short_code() -> Result<String> {
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|e| SinterError::schema(format!("cannot read random bytes: {e}")))?;
    let mut out = String::new();
    let mut b = [0u8; 1];
    while out.len() < SHORT_LEN {
        f.read_exact(&mut b)
            .map_err(|e| SinterError::schema(format!("cannot read random bytes: {e}")))?;
        // 240 is the largest multiple of the alphabet: no character is favoured.
        if b[0] < 240 {
            out.push(ALPHABET[b[0] as usize % ALPHABET.len()] as char);
        }
    }
    Ok(out)
}

/// Whether `answer` is the short code (letter case does not matter).
pub fn code_matches(answer: &str, code: &str) -> bool {
    code.len() == SHORT_LEN && answer.trim().eq_ignore_ascii_case(code)
}

/// Whether `answer` is a yes. Anything else, an empty answer included, is no.
pub fn is_yes(answer: &str) -> bool {
    matches!(answer.trim(), "y" | "Y" | "yes" | "YES" | "Yes")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn file(dir: &Path, text: &str, mode: u32) -> PathBuf {
        let p = dir.join("config.toml");
        std::fs::write(&p, text).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    fn private_dir() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        d
    }

    #[test]
    fn without_a_setting_the_mode_is_strict() {
        let d = private_dir();
        let p = d.path().join("config.toml");
        assert_eq!(resolve(None, None).unwrap().0, Mode::Strict);
        assert_eq!(resolve(None, Some(&p)).unwrap().0, Mode::Strict);
        for text in ["", "[approval]\n"] {
            let p = file(d.path(), text, 0o600);
            assert_eq!(resolve(None, Some(&p)).unwrap().0, Mode::Strict);
        }
    }

    #[test]
    fn the_file_sets_the_mode_and_the_command_line_wins() {
        let d = private_dir();
        for (name, mode) in
            Mode::NAMES
                .iter()
                .zip([Mode::Strict, Mode::Short, Mode::Confirm, Mode::Auto])
        {
            let p = file(d.path(), &format!("[approval]\nmode = \"{name}\"\n"), 0o644);
            let (m, from) = resolve(None, Some(&p)).unwrap();
            assert_eq!(m, mode);
            assert!(from.ends_with("config.toml"));
            assert_eq!(resolve(Some("strict"), Some(&p)).unwrap().0, Mode::Strict);
        }
        assert!(resolve(Some("none"), None).is_err());
    }

    #[test]
    fn a_wrong_or_untrusted_file_is_an_error_and_never_a_weaker_mode() {
        let d = private_dir();
        for text in [
            "[approval]\nmode = \"off\"\n",
            "[approval]\nmode = \"AUTO\"\n",
            "[approval]\nmode = true\n",
            "[approval]\nmodes = \"auto\"\n",
            "[aproval]\nmode = \"auto\"\n",
            "mode = \"auto\"\n",
            "not toml",
        ] {
            let p = file(d.path(), text, 0o600);
            assert!(from_settings(&p).is_err(), "{text}");
        }
        for mode in [0o620, 0o602, 0o666] {
            let p = file(d.path(), "[approval]\nmode = \"auto\"\n", mode);
            assert!(from_settings(&p).is_err(), "{mode:o}");
        }
        let p = file(d.path(), "[approval]\nmode = \"auto\"\n", 0o600);
        let link = d.path().join("link.toml");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(from_settings(&link).is_err());
        assert!(from_settings(d.path()).is_err());
        // A directory others can write lets them replace the file.
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(from_settings(&p).is_err());
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(from_settings(&p).unwrap(), Some(Mode::Auto));
    }

    #[test]
    fn the_settings_path_follows_the_other_user_files() {
        let os = |s: &str| Some(OsString::from(s));
        let p = |a, b| settings_path(a, b).map(|p| p.display().to_string());
        assert_eq!(p(os("/x"), os("/h")).unwrap(), "/x/sinter/config.toml");
        assert_eq!(
            p(os("rel"), os("/h")).unwrap(),
            "/h/.config/sinter/config.toml"
        );
        assert_eq!(p(None, os("rel")), None);
    }

    #[test]
    fn a_request_with_a_risk_always_needs_a_code() {
        let req = |class: serde_json::Value| json!({"content": {"resources": [{"class": "-"}, {"class": class}]}, "summary": {}});
        assert!(!needs_code(&req(json!("-"))));
        assert!(!needs_code(&req(json!("N"))));
        for c in [json!("R"), json!("C"), json!("X"), json!(null)] {
            assert!(needs_code(&req(c)));
        }
        assert!(needs_code(&json!({})));
        let mut r = req(json!("-"));
        r["summary"]["allowances"] = json!([]);
        assert!(!needs_code(&r));
        r["summary"]["allowances"] = json!([{"rule": "writable-parent"}]);
        assert!(needs_code(&r));
        r["summary"]["allowances"] = json!("x");
        assert!(needs_code(&r));

        for m in [Mode::Confirm, Mode::Auto] {
            assert_eq!(m.for_request(true), Mode::Short);
            assert_eq!(m.for_request(false), m);
        }
        assert_eq!(Mode::Strict.for_request(true), Mode::Strict);
        assert_eq!(Mode::Short.for_request(true), Mode::Short);
    }

    #[test]
    fn a_short_code_is_random_readable_and_must_match_whole() {
        let codes: std::collections::BTreeSet<String> =
            (0..64).map(|_| short_code().unwrap()).collect();
        assert!(codes.len() > 50, "codes repeat: {}", codes.len());
        for c in &codes {
            assert_eq!(c.len(), SHORT_LEN);
            assert!(c.bytes().all(|b| ALPHABET.contains(&b)));
        }
        assert!(code_matches("ac34\n", "AC34"));
        for wrong in ["", "AC3", "AC344", "y", "AC 34"] {
            assert!(!code_matches(wrong, "AC34"), "{wrong:?}");
        }
        assert!(!code_matches("", ""));
    }

    #[test]
    fn only_yes_is_yes() {
        assert!(is_yes("y\n") && is_yes("Y") && is_yes("yes"));
        for no in ["", "\n", "n", "N", "ok", "yy", "はい"] {
            assert!(!is_yes(no), "{no:?}");
        }
    }
}
