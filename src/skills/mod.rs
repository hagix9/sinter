//! Skills served through the MCP Skills extension (`io.modelcontextprotocol/skills`).
//!
//! A Skill is reference information: a `SKILL.md` with YAML frontmatter plus
//! supporting files. Serving a Skill grants no permission, selects no target,
//! approves nothing and enables no tool (ADR 0004 §3.2).
//!
//! Sources:
//! - `sinter` namespace: built-in Skills embedded in the binary at build time;
//! - administrator namespaces: immutable snapshots in the local registry
//!   (`registry.rs`), imported from a local directory or a pinned git commit.
//!
//! Every file is identified by `skill://<namespace>/<skill>/<path>`; the
//! manifest digest (`sha256:<hex>`) and size are computed from the exact bytes
//! that `resources/read` returns.

pub mod git;
pub mod registry;
pub mod screen;

use serde_json::{json, Map, Value as Json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;

/// Extension limits (SEP-2640): at most 512 files and 16 MiB per skill.
pub const MAX_FILES_PER_SKILL: usize = 512;
pub const MAX_BYTES_PER_SKILL: u64 = 16 * 1024 * 1024;
/// Sinter's own per-file limit for imported skills.
pub const MAX_BYTES_PER_FILE: u64 = 256 * 1024;
/// Maximum path depth inside a skill.
pub const MAX_DEPTH: usize = 8;
/// Maximum length of one path component (the registry reader's name rule).
pub const MAX_NAME_BYTES: usize = 128;
/// Maximum number of skills per namespace.
pub const MAX_SKILLS_PER_NAMESPACE: usize = 200;

/// Namespace reserved for the built-in Skills.
pub const BUILTIN_NAMESPACE: &str = "sinter";

/// Error raised while validating or serving Skills. Messages name files and
/// rule classes only, never file contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillError(pub String);

impl fmt::Display for SkillError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SkillError {}

pub fn err(msg: impl Into<String>) -> SkillError {
    SkillError(msg.into())
}

/// Publication scope set by the administrator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    /// Not served.
    None,
    /// Served to local stdio clients only.
    Local,
    /// Served to local clients and through the tunnel.
    Tunnel,
}

impl Scope {
    pub fn parse(s: &str) -> Result<Scope, SkillError> {
        match s {
            "none" => Ok(Scope::None),
            "local" => Ok(Scope::Local),
            "tunnel" => Ok(Scope::Tunnel),
            _ => Err(err(format!("unknown scope {s:?} (none, local, tunnel)"))),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::None => "none",
            Scope::Local => "local",
            Scope::Tunnel => "tunnel",
        }
    }
    /// Whether a skill with publication scope `self` is visible to a server
    /// started for `audience` (`Local` or `Tunnel`).
    pub fn visible_to(self, audience: Scope) -> bool {
        match audience {
            Scope::None => false,
            Scope::Local => matches!(self, Scope::Local | Scope::Tunnel),
            Scope::Tunnel => self == Scope::Tunnel,
        }
    }
}

/// One file of a skill, relative to the skill root (`/`-separated).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillFile {
    pub rel: String,
    pub bytes: Vec<u8>,
}

impl SkillFile {
    pub fn digest(&self) -> String {
        format!("sha256:{}", sha256_hex(&self.bytes))
    }
}

/// A validated skill ready to be served.
#[derive(Debug, Clone)]
pub struct Skill {
    pub namespace: String,
    pub name: String,
    /// Frontmatter as JSON (same content as the YAML in SKILL.md).
    pub frontmatter: Json,
    /// Sorted by `rel`; contains `SKILL.md`.
    pub files: Vec<SkillFile>,
    pub scope: Scope,
    /// Human-readable origin, e.g. "sinter built-in 1.17.0" or
    /// "https://github.com/... @ <sha>".
    pub origin: String,
    /// Files withheld from publication (e.g. bundled scripts), by path.
    pub withheld: Vec<String>,
}

impl Skill {
    pub fn base_uri(&self) -> String {
        format!("skill://{}/{}", self.namespace, self.name)
    }
    pub fn skill_md_uri(&self) -> String {
        format!("{}/SKILL.md", self.base_uri())
    }
    pub fn file_uri(&self, rel: &str) -> String {
        format!("{}/{}", self.base_uri(), rel)
    }
    /// The `Skill` entry of `skills/list` / `skills/get`.
    pub fn entry(&self) -> Json {
        let resources: Vec<Json> = self
            .files
            .iter()
            .map(|f| json!({ "uri": self.file_uri(&f.rel), "digest": f.digest(), "size": f.bytes.len() }))
            .collect();
        json!({
            "uri": self.skill_md_uri(),
            "frontmatter": self.frontmatter,
            "resources": resources,
            "_meta": { "sinter.dev/origin": self.origin },
        })
    }
    pub fn file(&self, rel: &str) -> Option<&SkillFile> {
        self.files.iter().find(|f| f.rel == rel)
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let d = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in d {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Agent Skills name rule: 1-64 chars of `a-z 0-9 -`, no leading, trailing
/// or doubled hyphen.
pub fn valid_skill_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
        && !name.contains("--")
}

/// Namespace rule: a URI authority Sinter controls: lowercase letters,
/// digits, `-` and `.` (e.g. `site`, `ext.aws`), 1-64 chars, no leading or
/// trailing dot or hyphen, no empty label. `sinter` is reserved.
pub fn valid_namespace(ns: &str) -> bool {
    !ns.is_empty()
        && ns.len() <= 64
        && ns
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        && ns
            .split('.')
            .all(|l| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-'))
}

/// Validate one relative path inside a skill: `/`-separated, UTF-8, no empty,
/// `.` or `..` component, no absolute path, no control or confusable
/// characters, depth limit.
pub fn validate_rel_path(rel: &str) -> Result<(), SkillError> {
    if rel.is_empty() || rel.starts_with('/') || rel.ends_with('/') {
        return Err(err(format!("invalid path {:?}", screen::printable(rel))));
    }
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.len() > MAX_DEPTH {
        return Err(err(format!("path too deep: {:?}", screen::printable(rel))));
    }
    for p in &parts {
        if p.is_empty() || *p == "." || *p == ".." {
            return Err(err(format!(
                "invalid path component in {:?}",
                screen::printable(rel)
            )));
        }
        if p.chars()
            .any(|c| c.is_control() || screen::is_invisible(c) || c == '\\')
        {
            return Err(err(format!(
                "disallowed character in path {:?}",
                screen::printable(rel)
            )));
        }
        if !p.is_ascii() {
            // Non-ASCII names can be visually confusable; refuse them.
            return Err(err(format!("non-ASCII path {:?}", screen::printable(rel))));
        }
        // The registry reader opens each component by descriptor with the
        // plugin loader's name rule (`plugin::protect::name_ok`): refuse
        // here, at import and update, what it would refuse after promotion.
        if p.len() > MAX_NAME_BYTES
            || !p
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        {
            return Err(err(format!(
                "file name not allowed in {:?}: each path component must be 1-{MAX_NAME_BYTES} \
                 bytes of A-Z a-z 0-9 . _ -",
                screen::printable(rel)
            )));
        }
    }
    Ok(())
}

/// Split `SKILL.md` into frontmatter (YAML text) and body.
pub fn split_frontmatter(md: &str) -> Result<&str, SkillError> {
    let rest = md
        .strip_prefix("---\n")
        .ok_or_else(|| err("SKILL.md must start with a '---' frontmatter line"))?;
    let end = rest
        .find("\n---\n")
        .or_else(|| rest.strip_suffix("\n---").map(|r| r.len()))
        .ok_or_else(|| err("SKILL.md frontmatter is not closed by '---'"))?;
    Ok(&rest[..end])
}

/// Parse and check SKILL.md frontmatter; returns it as JSON.
pub fn parse_frontmatter(md: &[u8], expected_name: &str) -> Result<Json, SkillError> {
    let text = std::str::from_utf8(md).map_err(|_| err("SKILL.md is not UTF-8"))?;
    let yaml = split_frontmatter(text)?;
    let value =
        crate::yaml::parse_yaml(yaml).map_err(|_| err("SKILL.md frontmatter is not valid YAML"))?;
    let json = value_to_json(&value)?;
    let obj = json
        .as_object()
        .ok_or_else(|| err("SKILL.md frontmatter must be a mapping"))?;
    let name = obj
        .get("name")
        .and_then(Json::as_str)
        .ok_or_else(|| err("SKILL.md frontmatter has no string 'name'"))?;
    if !valid_skill_name(name) {
        return Err(err(format!(
            "invalid skill name {:?}",
            screen::printable(name)
        )));
    }
    if name != expected_name {
        return Err(err(format!(
            "frontmatter name {:?} differs from directory name {:?}",
            screen::printable(name),
            screen::printable(expected_name)
        )));
    }
    let desc = obj
        .get("description")
        .and_then(Json::as_str)
        .ok_or_else(|| err("SKILL.md frontmatter has no string 'description'"))?;
    if desc.is_empty() || desc.chars().count() > 1024 {
        return Err(err("description must be 1-1024 characters"));
    }
    Ok(json)
}

fn value_to_json(v: &crate::value::Value) -> Result<Json, SkillError> {
    use crate::value::Value as V;
    Ok(match v {
        V::Null => Json::Null,
        V::Bool(b) => Json::Bool(*b),
        V::Int(i) => Json::from(*i),
        V::Float(f) => serde_json::Number::from_f64(*f)
            .map(Json::Number)
            .ok_or_else(|| err("non-finite number in frontmatter"))?,
        V::Str(s) => Json::String(s.clone()),
        V::List(l) => Json::Array(l.iter().map(value_to_json).collect::<Result<_, _>>()?),
        V::Map(m) => {
            let mut o = Map::new();
            for (k, val) in m {
                o.insert(k.clone(), value_to_json(val)?);
            }
            Json::Object(o)
        }
    })
}

/// Policy for bundled executable content of imported skills.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptsPolicy {
    /// Stored, never served (default).
    Withhold,
    /// Served as plain text (explicit administrator choice). Never executed.
    PublishAsText,
}

impl ScriptsPolicy {
    pub fn parse(s: &str) -> Result<Self, SkillError> {
        match s {
            "withhold" => Ok(ScriptsPolicy::Withhold),
            "publish-as-text" => Ok(ScriptsPolicy::PublishAsText),
            _ => Err(err(format!("unknown scripts policy {s:?}"))),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            ScriptsPolicy::Withhold => "withhold",
            ScriptsPolicy::PublishAsText => "publish-as-text",
        }
    }
}

/// Whether a file counts as bundled executable content: anything under a
/// `scripts/` or `hooks/` directory, or with the executable bit.
pub fn is_script_path(rel: &str, executable: bool) -> bool {
    executable
        || rel.split('/').any(|p| p == "scripts" || p == "hooks")
        || rel.ends_with(".mcp.json")
}

/// A candidate file before validation.
#[derive(Debug, Clone)]
pub struct RawFile {
    pub rel: String,
    pub bytes: Vec<u8>,
    pub executable: bool,
}

/// Group a flat file set (paths relative to the import root) into skills:
/// every directory that contains a `SKILL.md` is one skill whose name is the
/// directory name. Files outside any skill (e.g. LICENSE, README) are
/// returned separately. A nested skill's files belong only to the nested one.
pub fn group_skills(files: Vec<RawFile>) -> (BTreeMap<String, Vec<RawFile>>, Vec<RawFile>) {
    let mut roots: Vec<String> = files
        .iter()
        .filter_map(|f| {
            if f.rel == "SKILL.md" {
                Some(String::new())
            } else {
                f.rel.strip_suffix("/SKILL.md").map(str::to_string)
            }
        })
        .collect();
    // Longest root first so nested skills win.
    roots.sort_by_key(|r| std::cmp::Reverse(r.len()));
    let mut skills: BTreeMap<String, Vec<RawFile>> = BTreeMap::new();
    let mut rest = Vec::new();
    for f in files {
        let owner = roots
            .iter()
            .find(|r| r.is_empty() || f.rel.starts_with(&format!("{r}/")));
        match owner {
            Some(r) => {
                let rel = if r.is_empty() {
                    f.rel.clone()
                } else {
                    f.rel[r.len() + 1..].to_string()
                };
                skills
                    .entry(r.clone())
                    .or_default()
                    .push(RawFile { rel, ..f });
            }
            None => rest.push(f),
        }
    }
    (skills, rest)
}

/// Validate one skill's files and build the served [`Skill`].
///
/// `root` is the skill directory path relative to the import root (its last
/// component is the skill name). Applies the path rules, limits, frontmatter
/// rules and secret screening; withholds scripts per policy. Fails closed on
/// the first violation.
pub fn build_skill(
    namespace: &str,
    root: &str,
    files: Vec<RawFile>,
    scope: Scope,
    origin: &str,
    scripts: ScriptsPolicy,
    per_file_limit: u64,
) -> Result<Skill, SkillError> {
    let name = root.rsplit('/').next().unwrap_or(root);
    if !valid_skill_name(name) {
        return Err(err(format!(
            "invalid skill directory name {:?}",
            screen::printable(name)
        )));
    }
    if files.len() > MAX_FILES_PER_SKILL {
        return Err(err(format!(
            "skill {name}: more than {MAX_FILES_PER_SKILL} files"
        )));
    }
    let mut total: u64 = 0;
    let mut served = Vec::new();
    let mut withheld = Vec::new();
    let mut frontmatter = None;
    for f in files {
        validate_rel_path(&f.rel).map_err(|e| err(format!("skill {name}: {e}")))?;
        let len = f.bytes.len() as u64;
        if len > per_file_limit {
            return Err(err(format!(
                "skill {name}: file {} exceeds {per_file_limit} bytes",
                f.rel
            )));
        }
        total += len;
        if total > MAX_BYTES_PER_SKILL {
            return Err(err(format!(
                "skill {name}: exceeds {MAX_BYTES_PER_SKILL} bytes"
            )));
        }
        screen::screen_file(&f.rel, &f.bytes).map_err(|e| err(format!("skill {name}: {e}")))?;
        if f.rel == "SKILL.md" {
            frontmatter = Some(
                parse_frontmatter(&f.bytes, name).map_err(|e| err(format!("skill {name}: {e}")))?,
            );
        }
        if is_script_path(&f.rel, f.executable) && scripts == ScriptsPolicy::Withhold {
            withheld.push(f.rel);
            continue;
        }
        served.push(SkillFile {
            rel: f.rel,
            bytes: f.bytes,
        });
    }
    let frontmatter = frontmatter.ok_or_else(|| err(format!("skill {name}: no SKILL.md")))?;
    served.sort_by(|a, b| a.rel.cmp(&b.rel));
    withheld.sort();
    Ok(Skill {
        namespace: namespace.to_string(),
        name: name.to_string(),
        frontmatter,
        files: served,
        scope,
        origin: origin.to_string(),
        withheld,
    })
}

// ---------------------------------------------------------------------------
// Built-in skills (embedded by build.rs from skills/builtin/).

mod builtin_data {
    include!(concat!(env!("OUT_DIR"), "/builtin_skills.rs"));
}

/// The built-in Skills, validated with the same rules as imported ones.
/// Built-in skills are published to local and tunnel clients.
pub fn builtin_skills() -> Result<Vec<Skill>, SkillError> {
    let files: Vec<RawFile> = builtin_data::FILES
        .iter()
        .map(|(rel, bytes)| RawFile {
            rel: rel.to_string(),
            bytes: bytes.to_vec(),
            executable: false,
        })
        .collect();
    let (groups, rest) = group_skills(files);
    if let Some(f) = rest.first() {
        return Err(err(format!("built-in file outside a skill: {}", f.rel)));
    }
    let origin = format!("sinter built-in {}", env!("CARGO_PKG_VERSION"));
    groups
        .into_iter()
        .map(|(root, files)| {
            build_skill(
                BUILTIN_NAMESPACE,
                &root,
                files,
                Scope::Tunnel,
                &origin,
                ScriptsPolicy::Withhold,
                1024 * 1024,
            )
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Catalog: what one MCP server serves.

/// The set of skills one `sinter mcp` process serves, already filtered by
/// audience and enablement.
#[derive(Debug, Clone, Default)]
pub struct Catalog {
    skills: Vec<Skill>,
}

/// One entry of a directory listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub uri: String,
    pub name: String,
    pub is_dir: bool,
}

impl Catalog {
    pub fn new(mut skills: Vec<Skill>) -> Result<Catalog, SkillError> {
        skills.sort_by(|a, b| {
            (a.namespace.as_str(), a.name.as_str()).cmp(&(b.namespace.as_str(), b.name.as_str()))
        });
        for w in skills.windows(2) {
            if w[0].namespace == w[1].namespace && w[0].name == w[1].name {
                return Err(err(format!(
                    "duplicate skill {}/{}",
                    w[0].namespace, w[0].name
                )));
            }
        }
        Ok(Catalog { skills })
    }
    pub fn skills(&self) -> &[Skill] {
        &self.skills
    }
    pub fn is_empty(&self) -> bool {
        self.skills.is_empty()
    }

    /// Split a `skill://` URI into (skill, path-in-skill); `None` when no
    /// served skill owns it.
    fn locate(&self, uri: &str) -> Option<(&Skill, String)> {
        let rest = uri.strip_prefix("skill://")?;
        let mut it = rest.splitn(3, '/');
        let ns = it.next()?;
        let name = it.next()?;
        let path = it.next().unwrap_or("").to_string();
        let skill = self
            .skills
            .iter()
            .find(|s| s.namespace == ns && s.name == name)?;
        Some((skill, path))
    }

    pub fn get(&self, skill_md_uri: &str) -> Option<&Skill> {
        match self.locate(skill_md_uri) {
            Some((s, p)) if p == "SKILL.md" => Some(s),
            _ => None,
        }
    }

    pub fn read(&self, uri: &str) -> Option<&SkillFile> {
        let (s, p) = self.locate(uri)?;
        s.file(&p)
    }

    /// Direct children of a directory URI (no trailing slash). `None` when
    /// the URI is not a directory of a served skill.
    pub fn read_dir(&self, uri: &str) -> Option<Vec<DirEntry>> {
        if uri.ends_with('/') {
            return None;
        }
        let (s, p) = self.locate(uri)?;
        let prefix = if p.is_empty() {
            String::new()
        } else {
            format!("{p}/")
        };
        if !p.is_empty() && !s.files.iter().any(|f| f.rel.starts_with(&prefix)) {
            return None;
        }
        let mut seen: BTreeMap<String, bool> = BTreeMap::new();
        for f in &s.files {
            if let Some(rest) = f.rel.strip_prefix(&prefix) {
                match rest.split_once('/') {
                    Some((dir, _)) => {
                        seen.insert(dir.to_string(), true);
                    }
                    None => {
                        seen.entry(rest.to_string()).or_insert(false);
                    }
                }
            }
        }
        Some(
            seen.into_iter()
                .map(|(name, is_dir)| DirEntry {
                    uri: s.file_uri(&format!("{prefix}{name}")),
                    name,
                    is_dir,
                })
                .collect(),
        )
    }
}

/// MIME type for a served file.
pub fn mime_type(rel: &str) -> &'static str {
    let lower = rel.to_ascii_lowercase();
    if lower.ends_with(".md") {
        "text/markdown"
    } else if lower.ends_with(".json") {
        "application/json"
    } else if lower.ends_with(".yaml") || lower.ends_with(".yml") {
        "application/yaml"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".gif") {
        "image/gif"
    } else {
        "text/plain"
    }
}

/// Standard base64 (RFC 4648) for binary resource contents.
pub fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests;
