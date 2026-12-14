//! `ini_file`: declared keys in named sections of one INI-style text file.
//!
//! Pure: field rules, value rules and the decision what to write. The file
//! is read and edited with [`crate::inifile`], the strict one-section reader
//! that `dnf_repository` uses: every managed section is parsed strictly (a
//! duplicate key, a line that is not `key=value`, an ambiguous indented
//! line or a repeated section header is a refusal), and everything outside
//! the managed keys is reproduced byte for byte.
//!
//! A setting is `present` (the key holds the declared value) or `absent`
//! (the key and its continuation lines are removed). A missing file is
//! created only with `create: true`; a missing section of an existing file
//! is added only with `create_sections: true`.
//!
//! No message built here quotes a declared value or file content: either
//! can hold credentials. Messages name rules, line numbers, the path and
//! the section and key names the recipe wrote.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Result, SinterError};
use crate::expressions::has_interpolation;
use crate::inifile::{self, Doc, Section};
use crate::value::Value;

/// Every field `with` accepts.
pub const FIELDS: &[&str] = &[
    "path",
    "settings",
    "create",
    "create_sections",
    "owner",
    "group",
    "mode",
];

/// The fields of one entry of `settings`.
pub const SETTING_FIELDS: &[&str] = &["section", "key", "value", "state"];

/// Most entries of `settings`.
pub const MAX_SETTINGS: usize = 256;
const MAX_VALUE_BYTES: usize = 4096;

/// A section name: 1-64 bytes of `[A-Za-z0-9_.:@+ -]`, not starting or
/// ending with a space.
pub fn valid_section(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && !s.starts_with(' ')
        && !s.ends_with(' ')
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'@' | b'+' | b' ' | b'-')
        })
}

/// A key: 1-128 bytes of `[A-Za-z0-9_.-]` (what [`crate::inifile`] reads).
pub fn valid_key(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Why a value cannot be written, or `None`. The text names the rule, never
/// the value. An empty value is allowed (`key=`).
pub fn value_problem(s: &str) -> Option<&'static str> {
    let unsafe_char = |c: char| {
        c.is_control()
            || matches!(
                c,
                '\u{0085}'
                    | '\u{2028}'
                    | '\u{2029}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
            )
    };
    if s.len() > MAX_VALUE_BYTES {
        Some("is longer than 4096 bytes")
    } else if s.chars().any(unsafe_char) {
        Some(
            "must be one line without control characters (also no tab), Unicode line or \
             paragraph separators or bidirectional controls",
        )
    } else if s.starts_with(' ') || s.ends_with(' ') {
        // The value of an existing line is compared without surrounding
        // blanks, so such a value would be rewritten on every run.
        Some("may not start or end with a space")
    } else {
        None
    }
}

/// Key names whose value is treated as a credential: a managed key whose
/// name contains one of these (in any letter case) makes the resource's
/// values withheld from plan, apply and audit output.
const CREDENTIAL_WORDS: &[&str] = &[
    "pass",
    "secret",
    "token",
    "credential",
    "apikey",
    "api_key",
    "private",
    "auth",
];

/// Whether `key` names something that is likely a credential.
pub fn credential_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    CREDENTIAL_WORDS.iter().any(|w| k.contains(w)) || k == "username" || k == "user"
}

/// One managed key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    pub section: String,
    pub key: String,
    /// `Some(value)` for `state: present`, `None` for `state: absent`.
    pub value: Option<String>,
}

/// A checked `ini_file` declaration (`path`, `owner`, `group` and `mode`
/// are checked by the caller).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IniSpec {
    pub create: bool,
    pub create_sections: bool,
    pub settings: Vec<Setting>,
}

fn bad(ctx: &str, msg: &str) -> SinterError {
    SinterError::schema(format!("{}: ini_file {}", ctx, msg))
}

fn pending(v: &Value, lenient: bool) -> bool {
    lenient && matches!(v, Value::Str(s) if has_interpolation(s))
}

impl IniSpec {
    /// Check the fields other than `path`, `owner`, `group` and `mode`.
    ///
    /// With `lenient` (the declaration as written), a `value` that still
    /// carries `{{ ... }}` is not judged and `Ok(None)` says the declaration
    /// is completed only when evaluated. `section`, `key`, `state`, `create`
    /// and `create_sections` must be literal.
    pub fn check(
        with: &BTreeMap<String, Value>,
        ctx: &str,
        lenient: bool,
    ) -> Result<Option<IniSpec>> {
        for k in with.keys() {
            if !FIELDS.contains(&k.as_str()) {
                return Err(bad(ctx, &format!("has unknown field {}", k)));
            }
        }
        let flag = |key: &str| -> Result<bool> {
            match with.get(key) {
                None | Some(Value::Null) => Ok(false),
                Some(Value::Bool(b)) => Ok(*b),
                Some(_) => Err(bad(ctx, &format!("{} must be a literal boolean", key))),
            }
        };
        let create = flag("create")?;
        let create_sections = flag("create_sections")?;
        let items = match with.get("settings") {
            None | Some(Value::Null) => {
                return Err(bad(
                    ctx,
                    "requires settings (a list of section/key entries)",
                ))
            }
            Some(Value::List(items)) => items,
            Some(_) => {
                return Err(bad(
                    ctx,
                    "settings must be a list of entries with section, key and value or state",
                ))
            }
        };
        if items.is_empty() {
            return Err(bad(ctx, "settings must not be empty"));
        }
        if items.len() > MAX_SETTINGS {
            return Err(bad(
                ctx,
                &format!("settings has more than {} entries", MAX_SETTINGS),
            ));
        }
        let mut deferred = false;
        let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
        let mut settings = Vec::new();
        for (n, item) in items.iter().enumerate() {
            let at = format!("settings[{}]", n);
            let Value::Map(m) = item else {
                return Err(bad(
                    ctx,
                    &format!("{} must be a map with section, key and value or state", at),
                ));
            };
            for k in m.keys() {
                if !SETTING_FIELDS.contains(&k.as_str()) {
                    return Err(bad(ctx, &format!("{} has unknown field {}", at, k)));
                }
            }
            let literal = |key: &str| -> Result<Option<String>> {
                match m.get(key) {
                    None | Some(Value::Null) => Ok(None),
                    Some(Value::Str(s)) if !has_interpolation(s) => Ok(Some(s.clone())),
                    Some(Value::Str(_)) => Err(bad(
                        ctx,
                        &format!(
                            "{}.{} must be literal (no {{{{ ... }}}}): it identifies what the \
                             resource owns",
                            at, key
                        ),
                    )),
                    Some(_) => Err(bad(ctx, &format!("{}.{} must be a string", at, key))),
                }
            };
            let section =
                literal("section")?.ok_or_else(|| bad(ctx, &format!("{} requires section", at)))?;
            if !valid_section(&section) {
                return Err(bad(
                    ctx,
                    &format!(
                        "{}.section must be 1-64 characters of [A-Za-z0-9_.:@+ -] without \
                         leading or trailing space (sectionless keys are not supported)",
                        at
                    ),
                ));
            }
            let key = literal("key")?.ok_or_else(|| bad(ctx, &format!("{} requires key", at)))?;
            if !valid_key(&key) {
                return Err(bad(
                    ctx,
                    &format!("{}.key must be 1-128 characters of [A-Za-z0-9_.-]", at),
                ));
            }
            let absent = match literal("state")?.as_deref() {
                None | Some("present") => false,
                Some("absent") => true,
                Some(_) => {
                    return Err(bad(ctx, &format!("{}.state must be present or absent", at)))
                }
            };
            let value = match m.get("value") {
                None | Some(Value::Null) if absent => None,
                None | Some(Value::Null) => {
                    return Err(bad(
                        ctx,
                        &format!(
                            "{} requires value for state present (use \"\" for an empty value, \
                             or state: absent to remove the key)",
                            at
                        ),
                    ))
                }
                Some(_) if absent => {
                    return Err(bad(
                        ctx,
                        &format!("{} has state absent, which takes no value", at),
                    ))
                }
                Some(v) if pending(v, lenient) => {
                    deferred = true;
                    None
                }
                Some(Value::Str(s)) => {
                    if let Some(why) = value_problem(s) {
                        return Err(bad(ctx, &format!("{}.value {}", at, why)));
                    }
                    Some(s.clone())
                }
                Some(_) => {
                    return Err(bad(
                        ctx,
                        &format!(
                            "{}.value must be a string (quote a number or a boolean)",
                            at
                        ),
                    ))
                }
            };
            if !seen.insert((section.clone(), key.clone())) {
                return Err(bad(
                    ctx,
                    &format!(
                        "declares key {} of section [{}] more than once (settings[{}])",
                        key, section, n
                    ),
                ));
            }
            settings.push(Setting {
                section,
                key,
                value,
            });
        }
        if deferred {
            return Ok(None);
        }
        Ok(Some(IniSpec {
            create,
            create_sections,
            settings,
        }))
    }

    /// The managed sections in the order of their first setting.
    fn sections(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for s in &self.settings {
            if !out.contains(&s.section.as_str()) {
                out.push(&s.section);
            }
        }
        out
    }

    fn in_section<'a>(&'a self, section: &'a str) -> impl Iterator<Item = &'a Setting> + 'a {
        self.settings.iter().filter(move |s| s.section == section)
    }

    /// Whether a managed key name looks like a credential.
    pub fn manages_credential_key(&self) -> bool {
        self.settings.iter().any(|s| credential_key(&s.key))
    }
}

/// Refuse paths whose files other resources own with their own rules.
/// DNF's and RPM's configuration (`file_merge`'s list) keeps package
/// signature checking; NetworkManager's keyfiles are managed with
/// `nm_connection`, which judges the connection risk.
pub fn protected_path_problem(path: &str) -> Option<&'static str> {
    const TREES: [&str; 8] = [
        "/etc/yum.repos.d",
        "/etc/distro.repos.d",
        "/etc/dnf",
        "/etc/yum",
        "/etc/rpm",
        "/etc/pki/rpm-gpg",
        "/etc/NetworkManager",
        "/usr/lib/NetworkManager",
    ];
    let inside = |tree: &str| {
        path.strip_prefix(tree)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    if path == "/etc/yum.conf" || TREES[..6].iter().any(|t| inside(t)) {
        return Some(
            "ini_file does not edit DNF or RPM configuration: repositories are managed with \
             dnf_repository (which keeps package signature checking) or a whole file resource",
        );
    }
    if TREES[6..].iter().any(|t| inside(t)) {
        return Some(
            "ini_file does not edit NetworkManager configuration: connection profiles are \
             managed with nm_connection (which judges the connection risk) or a whole file \
             resource",
        );
    }
    None
}

/// One managed key that differs: `(dimension, observed, desired)`. The
/// dimension is `[section] key`.
pub type Drift = (String, String, String);

/// What an `ini_file` means for the file as it is now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// Empty when every managed key is as declared.
    pub drift: Vec<Drift>,
    /// The whole new file, when it has to change.
    pub new_content: Option<String>,
    /// The file (before or after) holds credentials, or a managed key looks
    /// like one: no value may be shown.
    pub credentials: bool,
}

const NOT_SET: &str = "(not set)";
const ABSENT: &str = "(absent)";

fn dimension(s: &Setting) -> String {
    format!("[{}] {}", s.section, s.key)
}

/// Parse `text` and read `section` strictly, with the managed keys checked
/// for a letter-case twin (a reader that ignores case would see two values).
fn read_section(
    path: &str,
    text: &str,
    section: &str,
    managed: &[&str],
) -> std::result::Result<Option<Section>, String> {
    let refused = |e: inifile::IniError| format!("{} is not read: {}", path, e.0);
    let doc = Doc::parse(text).map_err(refused)?;
    let sec = doc.section(section).map_err(refused)?;
    if let Some(sec) = &sec {
        for k in &sec.keys {
            if managed
                .iter()
                .any(|m| *m != k.name && m.eq_ignore_ascii_case(&k.name))
            {
                return Err(format!(
                    "{} is not read: section [{}] has a key that differs from a managed key \
                     only in letter case (line {})",
                    path,
                    section,
                    k.first + 1
                ));
            }
        }
    }
    Ok(sec)
}

/// The drift of every managed key against `text` (`None`: the file does
/// not exist), section by section. Refusals of the strict reader are
/// errors, never drift.
fn drift_of(
    spec: &IniSpec,
    path: &str,
    existing: Option<&str>,
) -> std::result::Result<(Vec<Drift>, BTreeMap<String, bool>), String> {
    let text = existing.unwrap_or("");
    let mut drift = Vec::new();
    // Whether each managed section exists.
    let mut exists = BTreeMap::new();
    for section in spec.sections() {
        let managed: Vec<&str> = spec.in_section(section).map(|s| s.key.as_str()).collect();
        let sec = read_section(path, text, section, &managed)?;
        exists.insert(section.to_string(), sec.is_some());
        for s in spec.in_section(section) {
            let found = sec.as_ref().and_then(|x| x.get(&s.key));
            let observed = match (existing, &sec, found) {
                (None, _, _) => "(the file does not exist)".to_string(),
                (Some(_), None, _) => "(the section does not exist)".to_string(),
                (Some(_), Some(_), None) => NOT_SET.to_string(),
                (Some(_), Some(_), Some(k)) => k.text().replace('\n', " "),
            };
            match (&s.value, found) {
                (None, None) => {}
                (None, Some(_)) => drift.push((dimension(s), observed, ABSENT.to_string())),
                (Some(v), Some(k)) if k.text() == *v => {}
                (Some(v), _) => drift.push((dimension(s), observed, v.clone())),
            }
        }
    }
    Ok((drift, exists))
}

/// The read-only comparison for audit: drift per managed key. Nothing is
/// decided about a change, so `create` and `create_sections` do not apply
/// (a missing file or section is drift for each present key); a file that
/// cannot be read with certainty is still a refusal.
pub fn audit(
    spec: &IniSpec,
    path: &str,
    existing: Option<&str>,
) -> std::result::Result<Decision, String> {
    let (drift, _) = drift_of(spec, path, existing)?;
    Ok(Decision {
        drift,
        new_content: None,
        credentials: spec.manages_credential_key()
            || existing.is_some_and(inifile::has_credentials),
    })
}

/// Decide from the file alone (`None`: it does not exist) what the
/// declaration requires. A refusal is text that names rules, line numbers,
/// the path and the section and key names only.
pub fn decide(
    spec: &IniSpec,
    path: &str,
    existing: Option<&str>,
) -> std::result::Result<Decision, String> {
    let (drift, exists) = drift_of(spec, path, existing)?;
    let mut d = Decision {
        drift,
        new_content: None,
        credentials: spec.manages_credential_key()
            || existing.is_some_and(inifile::has_credentials),
    };
    if d.drift.is_empty() {
        return Ok(d);
    }
    if existing.is_none() && !spec.create {
        return Err(format!(
            "{} does not exist and create is false; set create: true to let ini_file create \
             it, or create the file first",
            path
        ));
    }
    let mut text = existing.unwrap_or("").to_string();
    for section in spec.sections() {
        let present: Vec<(String, Vec<String>)> = spec
            .in_section(section)
            .filter_map(|s| s.value.as_ref().map(|v| (s.key.clone(), vec![v.clone()])))
            .collect();
        if !exists[section] {
            if present.is_empty() {
                continue;
            }
            if existing.is_some() && !spec.create_sections {
                return Err(format!(
                    "section [{}] does not exist in {} and create_sections is false; set \
                     create_sections: true to add it at the end of the file",
                    section, path
                ));
            }
            let doc = Doc::parse(&text).map_err(|e| format!("{}: {}", path, e.0))?;
            text = doc.append_section(section, &present);
            continue;
        }
        let managed: Vec<&str> = spec.in_section(section).map(|s| s.key.as_str()).collect();
        let doc = Doc::parse(&text).map_err(|e| format!("{}: {}", path, e.0))?;
        let sec = read_section(path, &text, section, &managed)?.ok_or_else(|| {
            format!(
                "section [{}] of {} disappeared while it was edited",
                section, path
            )
        })?;
        let sets: Vec<(String, Vec<String>)> = present
            .into_iter()
            .filter(|(k, v)| sec.get(k).map(|x| x.text()) != Some(v[0].clone()))
            .collect();
        let removes: Vec<String> = spec
            .in_section(section)
            .filter(|s| s.value.is_none() && sec.get(&s.key).is_some())
            .map(|s| s.key.clone())
            .collect();
        if sets.is_empty() && removes.is_empty() {
            continue;
        }
        text = doc.edit_section(&sec, &sets, &removes, true);
    }
    // The final state is validated before anything is written: the new text
    // must read back strictly with every managed key as declared.
    let (after, _) = drift_of(spec, path, Some(&text))
        .map_err(|why| format!("internal error: the edited text is refused ({})", why))?;
    if !after.is_empty() {
        return Err(format!(
            "internal error: the edited text of {} does not read back as declared",
            path
        ));
    }
    d.credentials = d.credentials || inifile::has_credentials(&text);
    if existing != Some(text.as_str()) {
        d.new_content = Some(text);
    }
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: &str = "/etc/app/app.ini";

    fn s(v: &str) -> Value {
        Value::Str(v.to_string())
    }

    fn entry(section: &str, key: &str, value: Option<&str>) -> Value {
        let mut m = BTreeMap::new();
        m.insert("section".to_string(), s(section));
        m.insert("key".to_string(), s(key));
        match value {
            Some(v) => {
                m.insert("value".to_string(), s(v));
            }
            None => {
                m.insert("state".to_string(), s("absent"));
            }
        }
        Value::Map(m)
    }

    fn with(entries: Vec<Value>, extra: &[(&str, Value)]) -> BTreeMap<String, Value> {
        let mut m = BTreeMap::new();
        m.insert("path".to_string(), s(P));
        m.insert("settings".to_string(), Value::List(entries));
        for (k, v) in extra {
            m.insert(k.to_string(), v.clone());
        }
        m
    }

    fn spec(entries: Vec<Value>, extra: &[(&str, Value)]) -> IniSpec {
        IniSpec::check(&with(entries, extra), "r", false)
            .unwrap()
            .unwrap()
    }

    fn err(w: BTreeMap<String, Value>) -> String {
        IniSpec::check(&w, "r", true).unwrap_err().message
    }

    fn go(sp: &IniSpec, text: Option<&str>) -> Decision {
        decide(sp, P, text).unwrap_or_else(|e| panic!("refused: {e}"))
    }

    const APP: &str = "; app configuration\n[main]\nworkers = 2\n# the log level\nlevel=info\nlegacy=1\n  continued\n\n[other]\nworkers=8\n";

    #[test]
    fn names_and_values() {
        for ok in ["main", "mysqld", "Service", "My Share", "a.b:c@d+e-f_g"] {
            assert!(valid_section(ok), "{ok}");
        }
        for no in [
            "",
            " main",
            "main ",
            "a]b",
            "a[b",
            "a=b",
            "a\tb",
            &"a".repeat(65),
        ] {
            assert!(!valid_section(no), "{no:?}");
        }
        assert!(valid_key("max_connections") && valid_key("a.b-c"));
        assert!(!valid_key("a b") && !valid_key("") && !valid_key("é"));
        assert_eq!(value_problem(""), None);
        assert_eq!(value_problem("a = b; # c"), None);
        for no in [
            "two\nlines",
            "tab\there",
            " lead",
            "trail ",
            "x\u{2028}y",
            "x\u{202E}y",
        ] {
            assert!(value_problem(no).is_some(), "{no:?}");
        }
        assert!(value_problem(&"a".repeat(4097)).is_some());
        assert!(
            credential_key("db_password") && credential_key("API_KEY") && credential_key("user")
        );
        assert!(!credential_key("workers") && !credential_key("keyfile_dir"));
    }

    #[test]
    fn field_rules() {
        let cases: Vec<(BTreeMap<String, Value>, &str)> = vec![
            (with(vec![], &[]), "must not be empty"),
            (
                {
                    let mut m = with(vec![], &[]);
                    m.remove("settings");
                    m
                },
                "requires settings",
            ),
            (
                with(vec![entry("main", "a", Some("1"))], &[("bogus", s("x"))]),
                "unknown field bogus",
            ),
            (with(vec![s("main")], &[]), "must be a map"),
            (
                with(vec![entry("", "a", Some("1"))], &[]),
                "section must be",
            ),
            (
                with(vec![entry("main", "a b", Some("1"))], &[]),
                "key must be",
            ),
            (
                with(vec![entry("main", "a", Some("x\ny"))], &[]),
                "one line",
            ),
            (
                with(
                    vec![entry("main", "a", Some("1")), entry("main", "a", None)],
                    &[],
                ),
                "more than once",
            ),
            (
                with(vec![entry("main", "a", Some("1"))], &[("create", s("yes"))]),
                "literal boolean",
            ),
            (
                with(vec![entry("{{ vars.s }}", "a", Some("1"))], &[]),
                "must be literal",
            ),
        ];
        for (w, want) in cases {
            let e = err(w);
            assert!(e.contains(want), "{want}: {e}");
        }
        // Missing value for present; a value for absent; a non-string value.
        let mut m = BTreeMap::new();
        m.insert("section".to_string(), s("main"));
        m.insert("key".to_string(), s("a"));
        assert!(err(with(vec![Value::Map(m.clone())], &[])).contains("requires value"));
        m.insert("value".to_string(), Value::Int(1));
        assert!(err(with(vec![Value::Map(m.clone())], &[])).contains("quote a number"));
        m.insert("state".to_string(), s("absent"));
        assert!(err(with(vec![Value::Map(m.clone())], &[])).contains("takes no value"));
        m.insert("state".to_string(), s("gone"));
        assert!(err(with(vec![Value::Map(m)], &[])).contains("present or absent"));
        // An interpolated value is deferred; once evaluated it is checked.
        let w = with(vec![entry("main", "a", Some("{{ vars.v }}"))], &[]);
        assert_eq!(IniSpec::check(&w, "r", true).unwrap(), None);
        assert!(IniSpec::check(&w, "r", false).unwrap().is_some());
        let refused = with(vec![entry("main", "a", Some("SYNTHETIC-SECRET\nx"))], &[]);
        let e = IniSpec::check(&refused, "r", false).unwrap_err().message;
        assert!(!e.contains("SYNTHETIC-SECRET"), "{e}");
    }

    #[test]
    fn protected_paths() {
        for p in [
            "/etc/yum.repos.d/x.repo",
            "/etc/dnf/dnf.conf",
            "/etc/yum.conf",
            "/etc/pki/rpm-gpg/k",
            "/etc/NetworkManager/system-connections/a.nmconnection",
            "/etc/NetworkManager/NetworkManager.conf",
        ] {
            assert!(protected_path_problem(p).is_some(), "{p}");
        }
        for p in [
            "/etc/app/app.ini",
            "/etc/my.cnf",
            "/etc/samba/smb.conf",
            "/etc/dnfx/a",
        ] {
            assert!(protected_path_problem(p).is_none(), "{p}");
        }
    }

    #[test]
    fn set_and_remove_keep_every_unmanaged_byte_and_converge() {
        let sp = spec(
            vec![
                entry("main", "workers", Some("4")),
                entry("main", "legacy", None),
                entry("main", "timeout", Some("30")),
                entry("main", "level", Some("info")),
                entry("main", "never_there", None),
            ],
            &[],
        );
        let d = go(&sp, Some(APP));
        assert_eq!(
            d.new_content.as_deref(),
            Some("; app configuration\n[main]\nworkers = 4\n# the log level\nlevel=info\ntimeout = 30\n\n[other]\nworkers=8\n")
        );
        assert_eq!(
            d.drift,
            vec![
                (
                    "[main] workers".to_string(),
                    "2".to_string(),
                    "4".to_string()
                ),
                (
                    "[main] legacy".to_string(),
                    "1 continued".to_string(),
                    "(absent)".to_string()
                ),
                (
                    "[main] timeout".to_string(),
                    "(not set)".to_string(),
                    "30".to_string()
                ),
            ]
        );
        // The second run with the same input changes nothing, and audit agrees.
        let after = d.new_content.unwrap();
        let again = go(&sp, Some(&after));
        assert!(again.drift.is_empty() && again.new_content.is_none());
        assert!(audit(&sp, P, Some(&after)).unwrap().drift.is_empty());
        assert_eq!(audit(&sp, P, Some(APP)).unwrap().drift, d.drift);
    }

    #[test]
    fn several_sections_are_edited_and_missing_ones_need_create_sections() {
        let entries = vec![
            entry("other", "workers", Some("9")),
            entry("new", "a", Some("1")),
            entry("new", "b", Some("")),
            entry("gone", "x", None),
        ];
        let e = decide(&spec(entries.clone(), &[]), P, Some(APP)).unwrap_err();
        assert!(
            e.contains("section [new] does not exist") && e.contains("create_sections"),
            "{e}"
        );
        let d = go(
            &spec(entries, &[("create_sections", Value::Bool(true))]),
            Some(APP),
        );
        assert_eq!(
            d.new_content.as_deref(),
            Some("; app configuration\n[main]\nworkers = 2\n# the log level\nlevel=info\nlegacy=1\n  continued\n\n[other]\nworkers=9\n\n[new]\na=1\nb=\n")
        );
        // Only absent keys of a missing section: nothing to do.
        let d = go(&spec(vec![entry("gone", "x", None)], &[]), Some(APP));
        assert!(d.drift.is_empty() && d.new_content.is_none());
    }

    #[test]
    fn a_missing_file_is_created_only_with_create() {
        let sp = spec(
            vec![entry("main", "a", Some("1")), entry("x", "b", Some("2"))],
            &[],
        );
        let e = decide(&sp, P, None).unwrap_err();
        assert!(e.contains("does not exist and create is false"), "{e}");
        let sp = spec(
            vec![entry("main", "a", Some("1")), entry("x", "b", Some("2"))],
            &[("create", Value::Bool(true))],
        );
        let d = go(&sp, None);
        assert_eq!(d.new_content.as_deref(), Some("[main]\na=1\n\n[x]\nb=2\n"));
        assert_eq!(d.drift[0].1, "(the file does not exist)");
        // Only absent keys and no file: compliant, nothing created.
        let sp = spec(vec![entry("main", "a", None)], &[]);
        let d = go(&sp, None);
        assert!(d.drift.is_empty() && d.new_content.is_none());
        // An existing empty file with create_sections.
        let sp = spec(
            vec![entry("main", "a", Some("1"))],
            &[("create_sections", Value::Bool(true))],
        );
        assert_eq!(
            go(&sp, Some("")).new_content.as_deref(),
            Some("[main]\na=1\n")
        );
    }

    #[test]
    fn an_ambiguous_managed_section_is_refused_without_quoting_content() {
        let secret = "SYNTHETIC-CANARY-VALUE";
        let sp = spec(vec![entry("main", "workers", Some("4"))], &[]);
        for (text, want) in [
            (
                format!("[main]\nworkers=1\nworkers={secret}\n"),
                "more than once",
            ),
            (format!("[main]\n{secret}\n"), "not a key=value line"),
            (
                format!("[main]\n  workers = {secret}\n"),
                "does not directly follow",
            ),
            (format!("[main]\nWorkers={secret}\n"), "only in letter case"),
            (
                format!("[main]\nx=1\n[main]\ny={secret}\n"),
                "more than once",
            ),
            (format!("[broken\n{secret}\n"), "not a section header"),
        ] {
            for r in [decide(&sp, P, Some(&text)), audit(&sp, P, Some(&text))] {
                let e = r.unwrap_err();
                assert!(e.contains(want), "{text:?}: {e}");
                assert!(!e.contains(secret), "{e}");
            }
        }
        // An unmanaged section may hold what the strict reader refuses.
        let text = "[other]\nnot a key line\ndup=1\ndup=2\n[main]\nworkers=4\n";
        assert!(go(&sp, Some(text)).drift.is_empty());
    }

    #[test]
    fn credentials_make_the_decision_sensitive() {
        let sp = spec(vec![entry("main", "workers", Some("4"))], &[]);
        assert!(!go(&sp, Some(APP)).credentials);
        assert!(go(&sp, Some("[main]\nworkers=1\n[db]\npassword=synthetic\n")).credentials);
        let sp = spec(vec![entry("db", "db_password", Some("synthetic"))], &[]);
        assert!(go(&sp, Some("[db]\n")).credentials);
        assert!(audit(&sp, P, Some("[db]\n")).unwrap().credentials);
    }
}
