//! How an approval of a connection-risk run is given (v1.23.0 P1-A, v1.24.0
//! B1, DESIGN §43.4).
//!
//! The first of these that names a mode decides ([`effective`]): `--mode`; the
//! project file (`approval.mode`, [`crate::project`]); the user's own
//! `[approval] mode` of `$XDG_CONFIG_HOME/sinter/config.toml` (else
//! `~/.config/sinter/config.toml`), a default only; `confirm`. Nothing else can
//! set it: not a recipe, a bundle, an included or a variables file, an
//! inventory, a managed host or a plugin.
//!
//! `auto` asks nothing, also for a dangerous request ([`needs_code`]), and
//! works without a terminal; `sinter apply` then makes, approves and uses the
//! request itself. The other modes ask, on a terminal only, and `confirm` asks
//! for a code when the request is dangerous. The mode changes only who or what
//! answers: the request's integrity, the content digest, the binding to host
//! and content, the expiry, the single use, the ledger and every refusal are
//! the same in every mode.
//!
//! MCP, the tunnel (`--sign`, `--cosign`, the runner), run cancellations and
//! plugin confirmations never read this setting: no remote or AI path gains
//! anything by it.
//!
//! A project file can come with a cloned repository, and its owner is then the
//! user who cloned it: the trust checks say nothing about who wrote it. The
//! line that names the file, `--mode` and `--no-config` are for that case.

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
    /// The first 16 hex digits of the content digest.
    Strict,
    /// A 4-character code shown on its own line.
    Short,
    /// `y` or `N` (the default since v1.24.0; `strict` before).
    Confirm,
    /// No question and no code; works without a terminal.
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

    /// What a request is asked with: `confirm` asks for a code when the request
    /// needs one. `auto` asks nothing for any request.
    pub fn for_request(self, needs_code: bool) -> Mode {
        match self {
            Mode::Confirm if needs_code => Mode::Short,
            m => m,
        }
    }
}

/// What named the mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// `--mode`.
    CommandLine,
    /// The project file at this path.
    Project(PathBuf),
    /// The user's own settings file at this path.
    User(PathBuf),
    /// Nothing named one.
    Default,
}

/// The mode in effect and what named it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effective {
    pub mode: Mode,
    pub source: Source,
}

impl Effective {
    /// The line shown before an operation: `approval: auto (./sinter.yaml)`. A
    /// file of the current directory is shown relative to it. The caller
    /// escapes control characters (a path can hold them).
    pub fn line(&self) -> String {
        let shown = match &self.source {
            Source::CommandLine => "--mode".to_string(),
            Source::Default => "default".to_string(),
            Source::Project(p) | Source::User(p) => std::env::current_dir()
                .ok()
                .and_then(|d| p.strip_prefix(d).ok().map(|r| format!("./{}", r.display())))
                .unwrap_or_else(|| p.display().to_string()),
        };
        format!("approval: {} ({shown})", self.mode.label())
    }

    /// `{mode, source, file}` for JSON output, the approval record and the
    /// ledger; `source` is `command_line`, `project_file`, `user_settings` or
    /// `default`, and `file` is only there for a file.
    pub fn json(&self) -> serde_json::Value {
        let (source, file) = match &self.source {
            Source::CommandLine => ("command_line", None),
            Source::Project(p) => ("project_file", Some(p)),
            Source::User(p) => ("user_settings", Some(p)),
            Source::Default => ("default", None),
        };
        let mut v = serde_json::json!({"mode": self.mode.label(), "source": source});
        if let Some(p) = file {
            v["file"] = p.display().to_string().into();
        }
        v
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

/// The mode named by `--mode` (`cli`), else by the project file (its path and
/// mode, already read and checked), else by the user's settings file, else
/// `confirm`. The settings file is read only when it decides.
fn resolve(
    cli: Option<&str>,
    project: Option<(&Path, Mode)>,
    settings: Option<&Path>,
) -> Result<Effective> {
    let of = |mode, source| Ok(Effective { mode, source });
    if let Some(m) = cli {
        let mode = Mode::parse(m).ok_or_else(|| {
            SinterError::schema(format!("--mode must be one of {}", Mode::NAMES.join(", ")))
        })?;
        return of(mode, Source::CommandLine);
    }
    if let Some((p, m)) = project {
        return of(m, Source::Project(p.to_path_buf()));
    }
    if let Some(p) = settings {
        if let Some(m) = from_settings(p)? {
            return of(m, Source::User(p.to_path_buf()));
        }
    }
    of(Mode::Confirm, Source::Default)
}

/// The mode in effect for a command of the local CLI: `cli` is its `--mode`,
/// `config` its `--config` and `no_config` its `--no-config`. The project file
/// is read and checked also when `--mode` decides. Anything wrong with a file
/// that is read (its type, owner or permissions, an unknown key or value) is an
/// error, never another mode. Never call this for an MCP or tunnel operation.
pub fn effective(cli: Option<&str>, config: Option<&Path>, no_config: bool) -> Result<Effective> {
    let project = crate::project::load_project_for_approval(config, no_config)?;
    let settings = settings_path(
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("HOME"),
    );
    resolve(
        cli,
        project
            .as_ref()
            .and_then(|p| Some((p.path.as_path(), p.approval_mode?))),
        settings.as_deref(),
    )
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

    const ALL: [Mode; 4] = [Mode::Strict, Mode::Short, Mode::Confirm, Mode::Auto];

    #[test]
    fn without_a_setting_the_mode_is_confirm() {
        let d = private_dir();
        let p = d.path().join("config.toml");
        let default = Effective {
            mode: Mode::Confirm,
            source: Source::Default,
        };
        assert_eq!(resolve(None, None, None).unwrap(), default);
        assert_eq!(resolve(None, None, Some(&p)).unwrap(), default);
        for text in ["", "[approval]\n"] {
            let p = file(d.path(), text, 0o600);
            assert_eq!(resolve(None, None, Some(&p)).unwrap(), default);
        }
    }

    #[test]
    fn the_first_that_names_a_mode_decides_for_every_combination() {
        let d = private_dir();
        let project = Path::new("/p/sinter.yaml");
        let some = || ALL.into_iter().map(Some).chain([None]);
        for cli in some() {
            for pm in some() {
                for um in some() {
                    let text = um.map_or(String::new(), |m: Mode| {
                        format!("[approval]\nmode = \"{}\"\n", m.label())
                    });
                    let p = file(d.path(), &text, 0o600);
                    let got =
                        resolve(cli.map(Mode::label), pm.map(|m| (project, m)), Some(&p)).unwrap();
                    let want = match (cli, pm, um) {
                        (Some(m), _, _) => (m, Source::CommandLine),
                        (None, Some(m), _) => (m, Source::Project(project.to_path_buf())),
                        (None, None, Some(m)) => (m, Source::User(p)),
                        (None, None, None) => (Mode::Confirm, Source::Default),
                    };
                    assert_eq!((got.mode, got.source), want, "{cli:?} {pm:?} {um:?}");
                }
            }
        }
    }

    #[test]
    fn the_settings_file_is_read_only_when_it_decides() {
        let d = private_dir();
        let p = file(d.path(), "[approval]\nmode = \"off\"\n", 0o600);
        let project = Some((Path::new("/p/sinter.yaml"), Mode::Auto));
        assert!(resolve(None, None, Some(&p)).is_err());
        assert!(resolve(None, project, Some(&p)).is_ok());
        assert!(resolve(Some("auto"), None, Some(&p)).is_ok());
        assert!(resolve(Some("off"), project, None).is_err());
    }

    #[test]
    fn the_line_and_the_json_name_the_mode_and_its_source() {
        let here = std::env::current_dir().unwrap().join("sinter.yaml");
        let e = |mode, source| Effective { mode, source };
        let project = e(Mode::Auto, Source::Project(here.clone()));
        assert_eq!(project.line(), "approval: auto (./sinter.yaml)");
        assert_eq!(
            project.json(),
            json!({"mode": "auto", "source": "project_file", "file": here.display().to_string()})
        );
        let user = e(Mode::Short, Source::User("/u/config.toml".into()));
        assert_eq!(user.line(), "approval: short (/u/config.toml)");
        assert_eq!(user.json()["source"], "user_settings");
        let cli = e(Mode::Strict, Source::CommandLine);
        assert_eq!(cli.line(), "approval: strict (--mode)");
        assert_eq!(
            cli.json(),
            json!({"mode": "strict", "source": "command_line"})
        );
        let default = e(Mode::Confirm, Source::Default);
        assert_eq!(default.line(), "approval: confirm (default)");
        assert_eq!(default.json()["source"], "default");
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
            let got = resolve(None, None, Some(&p)).unwrap();
            assert_eq!((got.mode, got.source), (mode, Source::User(p.clone())));
            let cli = resolve(Some("strict"), None, Some(&p)).unwrap();
            assert_eq!(cli.mode, Mode::Strict);
        }
        assert!(resolve(Some("none"), None, None).is_err());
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
    fn a_request_with_a_risk_needs_a_code_unless_nothing_is_asked() {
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

        assert_eq!(Mode::Confirm.for_request(true), Mode::Short);
        for m in ALL {
            assert_eq!(m.for_request(false), m);
        }
        for m in [Mode::Strict, Mode::Short, Mode::Auto] {
            assert_eq!(m.for_request(true), m);
        }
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
