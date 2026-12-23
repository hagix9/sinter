//! The content rule `package-trust` (v1.22.0, `safe-system-config-edit`
//! §3): a change that would weaken package trust in DNF/YUM, RPM or APT
//! configuration needs the allowance `package-trust` (DESIGN §1.6).
//!
//! Pure: no target access. Every writer of a whole or partial file (`file`,
//! `template`, `file_merge`, `ini_file`, `dnf_repository`) hands the content
//! before and after its change to [`new_findings`]; a finding the
//! after-content has and the before-content does not (same file, same
//! section, entry or key) is what the rule refuses. Existing weak settings
//! the change does not touch never block it.
//!
//! The formats (§3.1) are told apart by the path alone ([`format_of`]). DNF
//! INI files are read with the parser `ini_file` and `dnf_repository` edit
//! with ([`crate::inifile`]), so the check and the edit interpret a file
//! identically. RPM macro files, APT one-line and deb822 source lists and
//! apt.conf have small parsers here; a part of an APT or RPM file that these
//! cannot read with certainty and that names a trust key is a finding
//! ("cannot tell" is never "no finding").
//!
//! Nothing here quotes file content: a [`Finding`] names a section, an
//! entry by its position, or a key, and what the setting does.

use std::collections::BTreeMap;

use crate::inifile::Doc;

/// The configuration formats the rule reads (§3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// DNF/YUM INI: `dnf.conf`, `yum.conf`, libdnf5 drop-ins, `.repo` files.
    DnfIni,
    /// RPM macro files: `/etc/rpm/macros`, `/etc/rpm/macros.*`.
    RpmMacros,
    /// APT one-line source lists: `sources.list`, `sources.list.d/*.list`.
    AptOneLine,
    /// APT deb822 source lists: `sources.list.d/*.sources`.
    AptDeb822,
    /// apt.conf: `/etc/apt/apt.conf`, `/etc/apt/apt.conf.d/*`.
    AptConf,
}

/// `dir/*suffix`, `*` being exactly one non-empty path component.
fn one_component(path: &str, dir: &str, suffix: &str) -> bool {
    let Some(rest) = path.strip_prefix(dir).and_then(|r| r.strip_prefix('/')) else {
        return false;
    };
    !rest.contains('/') && rest.ends_with(suffix) && rest.len() > suffix.len()
}

/// The format of a trust configuration file at `path` (absolute, as the
/// resource declares it), `None` for any other path.
pub fn format_of(path: &str) -> Option<Format> {
    match path {
        "/etc/dnf/dnf.conf" | "/etc/yum.conf" => return Some(Format::DnfIni),
        "/etc/rpm/macros" => return Some(Format::RpmMacros),
        "/etc/apt/sources.list" => return Some(Format::AptOneLine),
        "/etc/apt/apt.conf" => return Some(Format::AptConf),
        _ => {}
    }
    if one_component(path, "/etc/dnf/libdnf5.conf.d", ".conf")
        || one_component(path, "/etc/yum.repos.d", ".repo")
        || one_component(path, "/etc/distro.repos.d", ".repo")
        || one_component(path, "/etc/dnf/repos.override.d", ".repo")
    {
        return Some(Format::DnfIni);
    }
    if let Some(name) = path.strip_prefix("/etc/rpm/") {
        if !name.contains('/') && name.starts_with("macros.") && name.len() > "macros.".len() {
            return Some(Format::RpmMacros);
        }
    }
    if one_component(path, "/etc/apt/sources.list.d", ".list") {
        return Some(Format::AptOneLine);
    }
    if one_component(path, "/etc/apt/sources.list.d", ".sources") {
        return Some(Format::AptDeb822);
    }
    if one_component(path, "/etc/apt/apt.conf.d", "") {
        return Some(Format::AptConf);
    }
    None
}

/// Whether `dir` is a directory whose files the package-trust rule reads
/// (§3.1 of safe-system-config-edit). Used only to word a refusal: a path a
/// symbolic link there resolves to is outside the rule, so a message must not
/// point at it (Phase 2-B-R1, OD-R1-2).
pub fn is_trust_dir(dir: &str) -> bool {
    matches!(
        dir,
        "/etc/dnf"
            | "/etc/dnf/libdnf5.conf.d"
            | "/etc/dnf/repos.override.d"
            | "/etc/yum.repos.d"
            | "/etc/distro.repos.d"
            | "/etc/rpm"
            | "/etc/apt"
            | "/etc/apt/sources.list.d"
            | "/etc/apt/apt.conf.d"
    )
}

/// One weak trust setting (or a part that cannot be read and names one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// What identifies the setting across the before- and after-content
    /// (section and key, source entry and option, key path). Internal only:
    /// it may hold a source URI and is never shown.
    id: String,
    /// Where, as shown: a section and key, `line N` or `stanza N` with an
    /// option name, or a key path. Never a value.
    pub location: String,
    /// What the setting does, as shown.
    pub what: String,
}

/// The findings of the after-content that the before-content does not have
/// (§3.3). `before` is `None` for a file that does not exist (or whose
/// content could not be read: then every finding of the after-content is
/// new). A removed DNF trust key that was true is a finding of its own.
pub fn new_findings(format: Format, before: Option<&[u8]>, after: &[u8]) -> Vec<Finding> {
    let after_text = text_of(after);
    let before_text = before.map(text_of);
    let after_f = findings(format, &after_text);
    let before_f = before_text
        .as_deref()
        .map(|t| findings(format, t))
        .unwrap_or_default();
    let mut out: Vec<Finding> = after_f
        .into_iter()
        .filter(|f| !before_f.iter().any(|b| b.id == f.id))
        .collect();
    if format == Format::DnfIni {
        if let Some(b) = before_text.as_deref() {
            out.extend(dnf_removed_true_keys(b, &after_text));
        }
    }
    out
}

/// The text of a file for the parsers: invalid UTF-8 is replaced, so a
/// trust key around it is still seen (and the part is then unparsable
/// rather than silently skipped).
fn text_of(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn findings(format: Format, text: &str) -> Vec<Finding> {
    match format {
        Format::DnfIni => dnf_findings(text),
        Format::RpmMacros => rpm_findings(text),
        Format::AptOneLine => apt_one_line_findings(text),
        Format::AptDeb822 => deb822_findings(text),
        Format::AptConf => apt_conf_findings(text),
    }
}

fn unparsable(id: &str, location: String) -> Finding {
    Finding {
        id: format!("unparsable:{}", id),
        location,
        what: "cannot be read with certainty and names a package trust setting".to_string(),
    }
}

// ---------------------------------------------------------------------------
// DNF / YUM INI
// ---------------------------------------------------------------------------

/// The DNF keys that switch a check on (§3.2).
const DNF_KEYS: [&str; 5] = [
    "gpgcheck",
    "pkg_gpgcheck",
    "localpkg_gpgcheck",
    "repo_gpgcheck",
    "sslverify",
];

fn dnf_off_words(key: &str) -> &'static str {
    match key {
        "repo_gpgcheck" => "repository metadata signature checking",
        "sslverify" => "TLS certificate verification",
        "localpkg_gpgcheck" => "signature checking of local packages",
        _ => "package signature checking",
    }
}

/// DNF's boolean words (case-insensitive, surrounding blanks ignored).
fn dnf_bool(v: &str) -> Option<bool> {
    match v.trim_matches([' ', '\t']).to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn mentions_dnf_key(text: &str) -> bool {
    let l = text.to_ascii_lowercase();
    DNF_KEYS.iter().any(|k| l.contains(k))
}

/// The section ids of a DNF INI file, the lines before the first header
/// and, per section, its text.
fn dnf_sections(text: &str) -> (String, Vec<(String, String)>) {
    let mut preamble = String::new();
    let mut sections: Vec<(String, String)> = Vec::new();
    for line in text.split_inclusive('\n') {
        let body = line.strip_suffix('\n').unwrap_or(line);
        if let Some(rest) = body.strip_prefix('[') {
            if let Some(close) = rest.find(']') {
                sections.push((rest[..close].to_string(), String::new()));
                continue;
            }
        }
        match sections.last_mut() {
            Some((_, t)) => t.push_str(line),
            None => preamble.push_str(line),
        }
    }
    (preamble, sections)
}

fn dnf_findings(text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let (preamble, sections) = dnf_sections(text);
    // A key before the first header belongs to no section: DNF does not
    // read it as a setting, and Sinter cannot tell what a reader makes of it.
    if preamble.lines().any(|l| {
        let t = l.trim_start();
        !t.starts_with('#') && !t.starts_with(';') && mentions_dnf_key(t)
    }) {
        out.push(unparsable(
            "preamble",
            "the lines before the first section".to_string(),
        ));
    }
    let doc = match Doc::parse(text) {
        Ok(d) => d,
        Err(_) => {
            if mentions_dnf_key(text) {
                out.push(unparsable("file", "the file".to_string()));
            }
            return out;
        }
    };
    let mut seen: Vec<&str> = Vec::new();
    for (id, body) in &sections {
        if seen.contains(&id.as_str()) {
            continue;
        }
        seen.push(id);
        match doc.section(id) {
            Ok(Some(sec)) => {
                for k in &sec.keys {
                    let name = k.name.to_ascii_lowercase();
                    if !DNF_KEYS.contains(&name.as_str()) {
                        continue;
                    }
                    let what = match dnf_bool(&k.text()) {
                        Some(true) => continue,
                        Some(false) => format!("would switch {} off", dnf_off_words(&name)),
                        None => format!(
                            "would set {} to a value Sinter cannot read as on or off",
                            dnf_off_words(&name)
                        ),
                    };
                    out.push(Finding {
                        id: format!("dnf:[{}]:{}", id, name),
                        location: format!("[{}] {}", id, k.name),
                        what,
                    });
                }
            }
            Ok(None) => {}
            Err(_) => {
                if mentions_dnf_key(body) {
                    out.push(unparsable(
                        &format!("dnf:[{}]", id),
                        format!("section [{}]", id),
                    ));
                }
            }
        }
    }
    out
}

/// The DNF trust keys that are true in a section of `before` and gone from
/// the same section of `after` (§3.3: upstream defaults are not all true). Removing a whole repository
/// section removes the repository and is not a weakening of it; removing
/// `[main]` is: its keys are the defaults of every repository, so its true
/// trust keys count as removed (Phase 2-B-R1, P2B-F01).
fn dnf_removed_true_keys(before: &str, after: &str) -> Vec<Finding> {
    let (Ok(b), Ok(a)) = (Doc::parse(before), Doc::parse(after)) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let (_, sections) = dnf_sections(before);
    let mut seen: Vec<&str> = Vec::new();
    for (id, _) in &sections {
        if seen.contains(&id.as_str()) {
            continue;
        }
        seen.push(id);
        let Ok(Some(bs)) = b.section(id) else {
            continue;
        };
        let as_ = match a.section(id) {
            Ok(Some(s)) => Some(s),
            Ok(None) if id == "main" => None,
            _ => continue,
        };
        for k in &bs.keys {
            let name = k.name.to_ascii_lowercase();
            if !DNF_KEYS.contains(&name.as_str()) || dnf_bool(&k.text()) != Some(true) {
                continue;
            }
            if as_
                .as_ref()
                .is_some_and(|s| s.keys.iter().any(|x| x.name.eq_ignore_ascii_case(&k.name)))
            {
                continue;
            }
            out.push(Finding {
                id: format!("dnf-removed:[{}]:{}", id, name),
                location: format!("[{}] {}", id, k.name),
                what: format!(
                    "would be removed although it switches {} on (the default may be off)",
                    dnf_off_words(&name)
                ),
            });
        }
    }
    out
}

// ---------------------------------------------------------------------------
// RPM macros
// ---------------------------------------------------------------------------

const RPM_MACRO: &str = "_pkgverify_level";

fn rpm_findings(text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    // Logical lines: a trailing backslash continues the definition.
    let mut logical: Vec<String> = Vec::new();
    let mut cur = String::new();
    for line in text.lines() {
        if let Some(stripped) = line.strip_suffix('\\') {
            cur.push_str(stripped);
            cur.push(' ');
            continue;
        }
        cur.push_str(line);
        logical.push(std::mem::take(&mut cur));
    }
    if !cur.is_empty() {
        logical.push(cur);
    }
    for l in logical {
        let t = l.trim();
        if t.is_empty() || t.starts_with('#') || !t.contains(RPM_MACRO) {
            continue;
        }
        let def = t.strip_prefix('%').and_then(|r| match r.strip_prefix('{') {
            Some(inner) => inner.split_once('}'),
            None => r.find([' ', '\t']).map(|i| (&r[..i], &r[i..])),
        });
        let what = match def {
            Some((name, value)) if name == RPM_MACRO => {
                match value.trim().to_ascii_lowercase().as_str() {
                    "all" | "signature" => continue,
                    "none" => "would switch RPM package verification off",
                    "digest" => {
                        "would lower RPM package verification to digests only (no signature)"
                    }
                    _ => "would set RPM package verification to a level Sinter cannot read",
                }
            }
            // `%define _pkgverify_level ...`, `%global ...` or anything else
            // that names the macro: not a plain definition Sinter reads.
            _ => {
                out.push(unparsable("rpm", format!("%{}", RPM_MACRO)));
                continue;
            }
        };
        out.push(Finding {
            id: format!("rpm:{}", RPM_MACRO),
            location: format!("%{}", RPM_MACRO),
            what: what.to_string(),
        });
    }
    out
}

// ---------------------------------------------------------------------------
// APT
// ---------------------------------------------------------------------------

/// APT's boolean words (`StringToBool`), case-insensitive.
fn apt_bool(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" | "with" | "on" | "enable" | "1" => Some(true),
        "no" | "false" | "without" | "off" | "disable" | "0" => Some(false),
        _ => None,
    }
}

/// The source options that weaken trust when true (§3.2), lower case, with
/// what they do.
const APT_SOURCE_OPTIONS: [(&str, &str); 4] = [
    (
        "trusted",
        "would mark a source as trusted without checking its signature",
    ),
    (
        "allow-insecure",
        "would allow an unsigned or insecure repository",
    ),
    ("allow-weak", "would allow weak repository signatures"),
    (
        "allow-downgrade-to-insecure",
        "would allow a repository to downgrade to insecure",
    ),
];

fn apt_option_what(name: &str) -> Option<&'static str> {
    APT_SOURCE_OPTIONS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, w)| *w)
}

fn mentions_apt_option(text: &str) -> bool {
    let l = text.to_ascii_lowercase();
    APT_SOURCE_OPTIONS.iter().any(|(n, _)| l.contains(n))
}

fn apt_one_line_findings(text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let no = i + 1;
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let mut words = t.splitn(2, [' ', '\t']);
        let kind = words.next().unwrap_or("");
        let rest = words.next().unwrap_or("").trim_start();
        if kind != "deb" && kind != "deb-src" {
            if mentions_apt_option(t) {
                out.push(unparsable(&format!("line:{}", t), format!("line {}", no)));
            }
            continue;
        }
        let (opts, tail) = match rest.strip_prefix('[') {
            Some(r) => match r.find(']') {
                Some(close) => (Some(&r[..close]), r[close + 1..].trim_start()),
                None => {
                    if mentions_apt_option(t) {
                        out.push(unparsable(&format!("line:{}", t), format!("line {}", no)));
                    }
                    continue;
                }
            },
            None => (None, rest),
        };
        let Some(opts) = opts else {
            continue;
        };
        // The entry: type, URI and suite (stable across reordering).
        let entry: Vec<&str> = tail.split_whitespace().take(2).collect();
        let entry_id = format!("{} {}", kind, entry.join(" "));
        for opt in opts.split_whitespace() {
            let Some((name, value)) = opt.split_once('=') else {
                if mentions_apt_option(opt) {
                    out.push(unparsable(
                        &format!("entry:{}:{}", entry_id, opt.to_ascii_lowercase()),
                        format!("line {}", no),
                    ));
                }
                continue;
            };
            let name = name.trim_end_matches(['+', '-']).to_ascii_lowercase();
            let Some(what) = apt_option_what(&name) else {
                continue;
            };
            let what = match apt_bool(value) {
                Some(false) => continue,
                Some(true) => what.to_string(),
                None => format!("{} (a value Sinter cannot read as yes or no)", what),
            };
            out.push(Finding {
                id: format!("entry:{}:{}", entry_id, name),
                location: format!("line {} {}", no, name),
                what,
            });
        }
    }
    out
}

fn deb822_findings(text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    // Stanzas: separated by lines that are empty or blank.
    let mut stanzas: Vec<Vec<(usize, &str)>> = vec![Vec::new()];
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            if !stanzas.last().is_some_and(|s| s.is_empty()) {
                stanzas.push(Vec::new());
            }
            continue;
        }
        stanzas.last_mut().expect("one stanza").push((i + 1, line));
    }
    let mut number = 0;
    for st in stanzas.into_iter().filter(|s| !s.is_empty()) {
        number += 1;
        let mut fields: BTreeMap<String, String> = BTreeMap::new();
        let mut current: Option<String> = None;
        let mut broken = false;
        for (_, line) in &st {
            if line.starts_with('#') {
                continue;
            }
            if line.starts_with([' ', '\t']) {
                match &current {
                    Some(f) => {
                        let v = fields.get_mut(f).expect("current field");
                        v.push(' ');
                        v.push_str(line.trim());
                    }
                    None => broken = true,
                }
                continue;
            }
            let Some((name, value)) = line.split_once(':') else {
                broken = true;
                continue;
            };
            let name = name.trim().to_ascii_lowercase();
            if name.is_empty() || name.contains([' ', '\t']) || fields.contains_key(&name) {
                broken = true;
                continue;
            }
            fields.insert(name.clone(), value.trim().to_string());
            current = Some(name);
        }
        let stanza_text: String = st.iter().map(|(_, l)| *l).collect::<Vec<_>>().join("\n");
        let entry_id = format!(
            "{}|{}|{}",
            fields.get("types").map(String::as_str).unwrap_or(""),
            fields.get("uris").map(String::as_str).unwrap_or(""),
            fields.get("suites").map(String::as_str).unwrap_or("")
        );
        if broken && mentions_apt_option(&stanza_text) {
            out.push(unparsable(
                &format!("stanza:{}", entry_id),
                format!("stanza {}", number),
            ));
            continue;
        }
        for (name, value) in &fields {
            let Some(what) = apt_option_what(name) else {
                continue;
            };
            let what = match apt_bool(value) {
                Some(false) => continue,
                Some(true) => what.to_string(),
                None => format!("{} (a value Sinter cannot read as yes or no)", what),
            };
            out.push(Finding {
                id: format!("stanza:{}:{}", entry_id, name),
                location: format!("stanza {} {}", number, deb822_name(name)),
                what,
            });
        }
    }
    out
}

/// A deb822 field name as documented (`Allow-Insecure`).
fn deb822_name(lower: &str) -> String {
    lower
        .split('-')
        .map(|p| {
            let mut c = p.chars();
            match c.next() {
                Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

/// The apt.conf options that weaken trust when true (§3.2), lower case.
const APT_CONF_TRUE: [(&str, &str); 4] = [
    (
        "acquire::allowinsecurerepositories",
        "would allow unsigned or insecure repositories",
    ),
    (
        "acquire::allowdowngradetoinsecurerepositories",
        "would allow repositories to downgrade to insecure",
    ),
    (
        "acquire::allowweakrepositories",
        "would allow weak repository signatures",
    ),
    (
        "apt::get::allowunauthenticated",
        "would allow installing unauthenticated packages",
    ),
];

/// The words that name an apt.conf trust option, for the "cannot tell"
/// rule (lower case).
const APT_CONF_WORDS: [&str; 6] = [
    "allowinsecurerepositories",
    "allowdowngradetoinsecurerepositories",
    "allowweakrepositories",
    "allowunauthenticated",
    "verify-peer",
    "verify-host",
];

fn mentions_apt_conf_option(text: &str) -> bool {
    let l = text.to_ascii_lowercase();
    APT_CONF_WORDS.iter().any(|w| l.contains(w))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Word(String),
    Str(String),
    Open,
    Close,
    Semi,
}

/// The tokens of an apt.conf file, `None` when it cannot be split with
/// certainty (an unterminated string or comment, a directive Sinter does
/// not follow).
fn apt_conf_tokens(text: &str) -> Option<Vec<Tok>> {
    let mut out = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    let mut line_start = true;
    while i < chars.len() {
        let c = chars[i];
        if c == '\n' {
            line_start = true;
            i += 1;
            continue;
        }
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '#' && line_start {
            let end = chars[i..]
                .iter()
                .position(|&x| x == '\n')
                .map(|p| i + p)
                .unwrap_or(chars.len());
            let directive: String = chars[i..end].iter().collect();
            // `#include` reads another file Sinter does not read here.
            if directive.trim_start_matches('#').starts_with("include") {
                return None;
            }
            i = end;
            continue;
        }
        line_start = false;
        if c == '/' && chars.get(i + 1) == Some(&'/') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'*') {
            let mut j = i + 2;
            loop {
                if j + 1 >= chars.len() {
                    return None;
                }
                if chars[j] == '*' && chars[j + 1] == '/' {
                    break;
                }
                j += 1;
            }
            i = j + 2;
            continue;
        }
        match c {
            '{' => {
                out.push(Tok::Open);
                i += 1;
            }
            '}' => {
                out.push(Tok::Close);
                i += 1;
            }
            ';' => {
                out.push(Tok::Semi);
                i += 1;
            }
            '"' => {
                let mut j = i + 1;
                let mut s = String::new();
                loop {
                    match chars.get(j) {
                        None | Some('\n') => return None,
                        Some('"') => break,
                        Some(&x) => s.push(x),
                    }
                    j += 1;
                }
                out.push(Tok::Str(s));
                i = j + 1;
            }
            _ => {
                let mut j = i;
                let mut s = String::new();
                while j < chars.len() {
                    let x = chars[j];
                    if x.is_whitespace() || matches!(x, '{' | '}' | ';' | '"') {
                        break;
                    }
                    s.push(x);
                    j += 1;
                }
                out.push(Tok::Word(s));
                i = j;
            }
        }
    }
    Some(out)
}

/// The `(key path, value)` assignments of an apt.conf file (nested blocks
/// flattened with `::`), `None` when the structure cannot be read with
/// certainty (unbalanced braces, an unexpected token).
fn apt_conf_assignments(tokens: &[Tok]) -> Option<Vec<(String, Option<String>)>> {
    let mut out = Vec::new();
    let mut scope: Vec<String> = Vec::new();
    let mut i = 0;
    let join = |scope: &[String], name: &str| -> String {
        let mut parts: Vec<&str> = scope.iter().map(String::as_str).collect();
        if !name.is_empty() {
            parts.push(name);
        }
        parts.join("::")
    };
    while i < tokens.len() {
        match &tokens[i] {
            Tok::Close => {
                scope.pop()?;
                i += 1;
                if tokens.get(i) == Some(&Tok::Semi) {
                    i += 1;
                }
            }
            Tok::Semi => i += 1,
            // A list item inside a block: `"value";`.
            Tok::Str(v) => {
                if scope.is_empty() {
                    return None;
                }
                out.push((join(&scope, ""), Some(v.clone())));
                i += 1;
            }
            Tok::Open => return None,
            Tok::Word(name) => {
                let name = name.trim_end_matches("::").to_string();
                i += 1;
                match tokens.get(i) {
                    Some(Tok::Str(v)) | Some(Tok::Word(v)) => {
                        let v = v.clone();
                        i += 1;
                        match tokens.get(i) {
                            Some(Tok::Semi) => {
                                out.push((join(&scope, &name), Some(v)));
                                i += 1;
                            }
                            // `Name "value" { ... };` is not a form Sinter reads.
                            _ => return None,
                        }
                    }
                    Some(Tok::Open) => {
                        scope.push(name);
                        i += 1;
                    }
                    Some(Tok::Semi) => {
                        out.push((join(&scope, &name), None));
                        i += 1;
                    }
                    _ => return None,
                }
            }
        }
    }
    if !scope.is_empty() {
        return None;
    }
    Some(out)
}

fn apt_conf_findings(text: &str) -> Vec<Finding> {
    let parsed = apt_conf_tokens(text).and_then(|t| apt_conf_assignments(&t));
    let Some(assignments) = parsed else {
        return if mentions_apt_conf_option(text) {
            vec![unparsable("apt.conf", "the file".to_string())]
        } else {
            Vec::new()
        };
    };
    let mut out = Vec::new();
    for (path, value) in assignments {
        let lower = path.to_ascii_lowercase();
        let parts: Vec<&str> = lower.split("::").collect();
        // Acquire::https::Verify-Peer and Acquire::https::<host>::Verify-Peer.
        let tls = matches!(parts.as_slice(), ["acquire", "https", .., last]
            if *last == "verify-peer" || *last == "verify-host")
            && (parts.len() == 3 || parts.len() == 4);
        let (weak_when, what, location) = if tls {
            let last = *parts.last().expect("non-empty");
            let shown = if parts.len() == 4 {
                format!("Acquire::https::<host>::{}", deb822_name(last))
            } else {
                format!("Acquire::https::{}", deb822_name(last))
            };
            (
                false,
                "would switch TLS certificate verification off",
                shown,
            )
        } else if let Some((_, what)) = APT_CONF_TRUE.iter().find(|(k, _)| *k == lower) {
            (true, *what, path.clone())
        } else {
            if APT_CONF_WORDS.iter().any(|w| lower.contains(w)) {
                // A trust word in a key Sinter does not know the place of.
                out.push(unparsable(&format!("apt.conf:{}", lower), path.clone()));
            }
            continue;
        };
        let what = match value.as_deref().map(apt_bool) {
            Some(Some(b)) if b != weak_when => continue,
            Some(Some(_)) => what.to_string(),
            _ => format!("{} (a value Sinter cannot read as true or false)", what),
        };
        out.push(Finding {
            id: format!("apt.conf:{}", lower),
            location,
            what,
        });
    }
    out
}

/// The text of a refusal or an allowance reason: the file, then the first
/// finding, and how many more there are. Never a value.
pub fn describe(findings: &[Finding], file: Option<&str>) -> String {
    let first = &findings[0];
    let more = if findings.len() > 1 {
        format!(" (and {} more trust setting(s))", findings.len() - 1)
    } else {
        String::new()
    };
    match file {
        Some(f) => format!("{}: {} {}{}", f, first.location, first.what, more),
        None => format!("{} {}{}", first.location, first.what, more),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new(format: Format, before: Option<&str>, after: &str) -> Vec<Finding> {
        new_findings(format, before.map(str::as_bytes), after.as_bytes())
    }

    #[test]
    fn paths_select_the_format_with_one_component_wildcards() {
        for (p, f) in [
            ("/etc/dnf/dnf.conf", Some(Format::DnfIni)),
            ("/etc/yum.conf", Some(Format::DnfIni)),
            ("/etc/dnf/libdnf5.conf.d/20-x.conf", Some(Format::DnfIni)),
            ("/etc/yum.repos.d/a.repo", Some(Format::DnfIni)),
            ("/etc/distro.repos.d/a.repo", Some(Format::DnfIni)),
            ("/etc/dnf/repos.override.d/a.repo", Some(Format::DnfIni)),
            ("/etc/rpm/macros", Some(Format::RpmMacros)),
            ("/etc/rpm/macros.verify", Some(Format::RpmMacros)),
            ("/etc/apt/sources.list", Some(Format::AptOneLine)),
            ("/etc/apt/sources.list.d/x.list", Some(Format::AptOneLine)),
            ("/etc/apt/sources.list.d/x.sources", Some(Format::AptDeb822)),
            ("/etc/apt/apt.conf", Some(Format::AptConf)),
            ("/etc/apt/apt.conf.d/99local", Some(Format::AptConf)),
            ("/etc/yum.repos.d/sub/a.repo", None),
            ("/etc/yum.repos.d/.repo", None),
            ("/etc/yum.repos.d/a.repo.bak", None),
            ("/etc/rpm/macros.", None),
            ("/etc/rpm/sub/macros.x", None),
            ("/etc/apt/apt.conf.d/sub/x", None),
            ("/etc/dnf/automatic.conf", None),
            ("/etc/dnf/plugins/x.conf", None),
            ("/etc/apt/sources.list.d/x.list.save", None),
            // Phase 2-B-R1: the path is compared as written (validate_path
            // has refused `//`, `.`, `..` and a trailing slash at load); the
            // package managers read these names case-sensitively.
            ("/etc/yum.repos.d/A.REPO", None),
            ("/etc/Yum.repos.d/a.repo", None),
            ("/etc/DNF/dnf.conf", None),
            ("/etc/apt/sources.list.d/x.LIST", None),
            ("/etc/apt/sources.list.d/x.Sources", None),
            ("/etc/apt/sources.list.d/sub/x.list", None),
            ("/etc/dnf/libdnf5.conf.d/x.repo", None),
            ("/etc/yum.repos.d/a.conf", None),
            ("/etc/hosts", None),
        ] {
            assert_eq!(format_of(p), f, "{p}");
        }
    }

    #[test]
    fn dnf_false_values_are_findings_and_true_ones_are_not() {
        for key in DNF_KEYS {
            for v in ["0", "false", "No", " OFF ", "no"] {
                let f = new(Format::DnfIni, None, &format!("[main]\n{key}={v}\n"));
                assert_eq!(f.len(), 1, "{key}={v}: {f:?}");
                assert_eq!(f[0].location, format!("[main] {key}"));
                assert!(f[0].what.starts_with("would switch"), "{:?}", f[0]);
            }
            for v in ["1", "true", "Yes", "on"] {
                assert!(new(Format::DnfIni, None, &format!("[main]\n{key}={v}\n")).is_empty());
            }
            // A value that is neither: conservative.
            let f = new(Format::DnfIni, None, &format!("[r]\n{key}=maybe\n"));
            assert!(f[0].what.contains("cannot read"), "{f:?}");
        }
    }

    #[test]
    fn dnf_only_new_findings_count() {
        // Ordinary keys: nothing.
        assert!(new(
            Format::DnfIni,
            Some("[main]\ngpgcheck=1\n"),
            "[main]\ngpgcheck=1\ninstall_weak_deps=False\n"
        )
        .is_empty());
        // An existing weak key the change does not touch: nothing.
        assert!(new(
            Format::DnfIni,
            Some("[r]\ngpgcheck=0\n"),
            "[r]\ngpgcheck=0\nenabled=1\n"
        )
        .is_empty());
        // Strengthening: nothing.
        assert!(new(
            Format::DnfIni,
            Some("[r]\ngpgcheck=0\n"),
            "[r]\ngpgcheck=1\n"
        )
        .is_empty());
        // The same weak key in another section is new.
        let f = new(
            Format::DnfIni,
            Some("[a]\ngpgcheck=0\n"),
            "[a]\ngpgcheck=0\n[b]\ngpgcheck=0\n",
        );
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].location, "[b] gpgcheck");
        // Switching off.
        let f = new(
            Format::DnfIni,
            Some("[main]\ngpgcheck=1\n"),
            "[main]\ngpgcheck=0\n",
        );
        assert_eq!(f[0].location, "[main] gpgcheck");
        // Removing a true key while the section stays.
        let f = new(
            Format::DnfIni,
            Some("[main]\ngpgcheck=1\nx=1\n"),
            "[main]\nx=1\n",
        );
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].what.contains("removed"), "{f:?}");
        // Removing the whole section: not a weakening of it.
        assert!(new(
            Format::DnfIni,
            Some("[r]\ngpgcheck=1\n[s]\nx=1\n"),
            "[s]\nx=1\n"
        )
        .is_empty());
        // Removing [main] is (Phase 2-B-R1): its keys are every
        // repository's defaults. An emptied file as well.
        for after in ["[r]\nx=1\n", "", "# nothing\n"] {
            let f = new(
                Format::DnfIni,
                Some("[main]\ngpgcheck=1\nsslverify=0\n[r]\nx=1\n"),
                after,
            );
            assert_eq!(f.len(), 1, "{after:?}: {f:?}");
            assert_eq!(f[0].location, "[main] gpgcheck");
            assert!(f[0].what.contains("removed"), "{f:?}");
        }
        // [main] without a true trust key may go.
        assert!(new(Format::DnfIni, Some("[main]\ngpgcheck=0\nx=1\n"), "").is_empty());
    }

    #[test]
    fn dnf_unreadable_parts_naming_a_trust_key_are_findings() {
        // A duplicate key in a section: the strict reader refuses it.
        let f = new(Format::DnfIni, None, "[r]\ngpgcheck=1\ngpgcheck=0\n");
        assert_eq!(f.len(), 1);
        assert!(f[0].what.contains("cannot be read"), "{f:?}");
        assert_eq!(f[0].location, "section [r]");
        // Without a trust key, an unreadable section is not this rule's.
        assert!(new(Format::DnfIni, None, "[r]\nx=1\nx=2\n").is_empty());
        // A key before the first section.
        let f = new(Format::DnfIni, None, "gpgcheck=0\n[main]\n");
        assert!(f[0].location.contains("before the first section"), "{f:?}");
        // A malformed header anywhere.
        let f = new(Format::DnfIni, None, "[main\ngpgcheck=0\n");
        assert!(f.iter().any(|x| x.location == "the file"), "{f:?}");
    }

    #[test]
    fn rpm_levels() {
        for (v, finding) in [
            ("none", true),
            ("digest", true),
            ("DIGEST", true),
            ("signature", false),
            ("all", false),
            ("%{?x}", true),
        ] {
            let f = new(Format::RpmMacros, None, &format!("%_pkgverify_level {v}\n"));
            assert_eq!(!f.is_empty(), finding, "{v}: {f:?}");
        }
        assert!(!new(Format::RpmMacros, None, "%{_pkgverify_level} none\n").is_empty());
        // Other forms that name the macro cannot be read: a finding.
        let f = new(Format::RpmMacros, None, "%define _pkgverify_level none\n");
        assert!(f[0].what.contains("cannot be read"), "{f:?}");
        // Comments and other macros: nothing.
        assert!(new(
            Format::RpmMacros,
            None,
            "# %_pkgverify_level none\n%_foo 1\n"
        )
        .is_empty());
        // Unchanged weak level: nothing new.
        assert!(new(
            Format::RpmMacros,
            Some("%_pkgverify_level none\n"),
            "%_foo 1\n%_pkgverify_level none\n"
        )
        .is_empty());
    }

    #[test]
    fn apt_one_line_options() {
        for opt in [
            "trusted",
            "allow-insecure",
            "allow-weak",
            "allow-downgrade-to-insecure",
        ] {
            let line =
                format!("deb [{opt}=yes arch=amd64] http://mirror.invalid/ubuntu noble main\n");
            let f = new(Format::AptOneLine, None, &line);
            assert_eq!(f.len(), 1, "{opt}");
            assert_eq!(f[0].location, format!("line 1 {opt}"));
            assert!(!f[0].location.contains("mirror"), "{f:?}");
            assert!(new(Format::AptOneLine, None, &line.replace("=yes", "=no")).is_empty());
        }
        assert!(new(
            Format::AptOneLine,
            None,
            "deb http://mirror.invalid/ubuntu noble main\n# deb [trusted=yes] x y\n"
        )
        .is_empty());
        // The same entry, moved: not new.
        let before = "deb [trusted=yes] http://a.invalid/ x main\n";
        let after = format!("deb http://b.invalid/ y main\n{before}");
        assert!(new(Format::AptOneLine, Some(before), &after).is_empty());
        // Unbalanced brackets naming a trust option.
        let f = new(
            Format::AptOneLine,
            None,
            "deb [trusted=yes http://a.invalid/ x main\n",
        );
        assert!(f[0].what.contains("cannot be read"), "{f:?}");
    }

    #[test]
    fn apt_deb822_fields() {
        for field in [
            "Trusted",
            "Allow-Insecure",
            "Allow-Weak",
            "Allow-Downgrade-To-Insecure",
        ] {
            let text = format!(
                "Types: deb\nURIs: http://mirror.invalid/\nSuites: noble\nComponents: main\n{field}: yes\n"
            );
            let f = new(Format::AptDeb822, None, &text);
            assert_eq!(f.len(), 1, "{field}");
            assert_eq!(f[0].location, format!("stanza 1 {field}"));
            assert!(new(Format::AptDeb822, None, &text.replace(": yes", ": no")).is_empty());
            // Field names are case-insensitive.
            assert_eq!(new(Format::AptDeb822, None, &text.to_lowercase()).len(), 1);
        }
        let f = new(
            Format::AptDeb822,
            None,
            "Types: deb\nURIs: http://a.invalid/\nSuites: x\n\nTypes: deb\nURIs: http://b.invalid/\nSuites: y\nTrusted: yes\n",
        );
        assert_eq!(f[0].location, "stanza 2 Trusted");
        let f = new(
            Format::AptDeb822,
            None,
            "Types: deb\nthis is not a field trusted\n",
        );
        assert!(f[0].what.contains("cannot be read"), "{f:?}");
    }

    #[test]
    fn apt_conf_flat_nested_and_unparsable() {
        for (text, loc) in [
            (
                "Acquire::AllowInsecureRepositories \"true\";\n",
                "Acquire::AllowInsecureRepositories",
            ),
            (
                "Acquire::AllowDowngradeToInsecureRepositories \"1\";\n",
                "Acquire::AllowDowngradeToInsecureRepositories",
            ),
            (
                "Acquire::AllowWeakRepositories \"yes\";\n",
                "Acquire::AllowWeakRepositories",
            ),
            (
                "APT::Get::AllowUnauthenticated true;\n",
                "APT::Get::AllowUnauthenticated",
            ),
            (
                "Acquire::https::Verify-Peer \"false\";\n",
                "Acquire::https::Verify-Peer",
            ),
            (
                "Acquire::https::Verify-Host \"false\";\n",
                "Acquire::https::Verify-Host",
            ),
            (
                "Acquire::https::mirror.invalid::Verify-Peer \"false\";\n",
                "Acquire::https::<host>::Verify-Peer",
            ),
            (
                "Acquire { AllowInsecureRepositories \"true\"; };\n",
                "Acquire::AllowInsecureRepositories",
            ),
            (
                "Acquire { https { Verify-Peer \"false\"; }; };\n",
                "Acquire::https::Verify-Peer",
            ),
            (
                "// c\n/* c */ APT { Get { AllowUnauthenticated \"true\"; }; };\n",
                "APT::Get::AllowUnauthenticated",
            ),
        ] {
            let f = new(Format::AptConf, None, text);
            assert_eq!(f.len(), 1, "{text}: {f:?}");
            assert_eq!(f[0].location, loc, "{text}");
            assert!(!f[0].location.contains("mirror"));
        }
        for text in [
            "Acquire::AllowInsecureRepositories \"false\";\n",
            "Acquire::https::Verify-Peer \"true\";\n",
            "APT::Install-Recommends \"false\";\n",
            "Acquire::Retries \"3\";\n",
            "# Acquire::AllowInsecureRepositories \"true\";\n",
            "Acquire { Retries \"3\"; };\nDPkg::Pre-Invoke { \"echo a\"; \"echo b\"; };\n",
        ] {
            assert!(new(Format::AptConf, None, text).is_empty(), "{text}");
        }
        for text in [
            "Acquire { AllowInsecureRepositories \"true\";\n",
            "Acquire::AllowInsecureRepositories \"true;\n",
            "/* Acquire::https::Verify-Peer \"false\";\n",
            "#include \"/etc/apt/other\";\nAcquire::https::Verify-Peer \"true\";\n",
        ] {
            let f = new(Format::AptConf, None, text);
            assert_eq!(f.len(), 1, "{text}: {f:?}");
            assert!(f[0].what.contains("cannot be read"), "{text}: {f:?}");
        }
        // Unparsable without a trust word: not this rule's.
        assert!(new(Format::AptConf, None, "APT { Install-Recommends \"0\";\n").is_empty());
        // An unknown value of a trust key: conservative.
        let f = new(
            Format::AptConf,
            None,
            "Acquire::AllowWeakRepositories \"perhaps\";\n",
        );
        assert!(f[0].what.contains("cannot read"), "{f:?}");
    }

    #[test]
    fn describe_names_no_value() {
        let f = new(Format::DnfIni, None, "[main]\ngpgcheck=0\nsslverify=off\n");
        let d = describe(&f, Some("ini_file /etc/dnf/dnf.conf"));
        assert_eq!(
            d,
            "ini_file /etc/dnf/dnf.conf: [main] gpgcheck would switch package signature checking \
             off (and 1 more trust setting(s))"
        );
        assert!(!d.contains("=0") && !d.contains("off\n"));
    }
}
