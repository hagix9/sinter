//! Declarative probes (design `vars-facts-when-register-template.md` §10 F3,
//! §11 F4 for their freshness).
//!
//! * A recipe declares probes under the top-level key `probes:`; an
//!   expression reads one as `probes.<name>.<field>`. The probe types are a
//!   closed Core enum ([`ProbeType`]); every one is observed with the fixed
//!   read-only observations Sinter already makes for its resources (`stat`
//!   without following, `rpm -q` / `dpkg-query`, `systemctl show`) or with a
//!   fixed argv of its own (`stat -f`, `head -c` of `/proc/self/mountinfo`,
//!   `find -print -quit`, `dd iflag=nofollow`). No recipe value is ever a
//!   program, an option or shell text: a path or name is an operand after a
//!   fixed argv. There is no probe type that runs a command or a shell.
//! * Limits: at most [`MAX_PROBES`] probes per recipe; a content read at most
//!   [`MAX_READ_BYTES`] bytes (a longer file is unavailable, never truncated);
//!   a digest read at most [`MAX_DIGEST_BYTES`]; each probe command at most
//!   [`COMMAND_TIMEOUT_SECS`] seconds; no probe of the phase G collection
//!   starts after [`COLLECTION_BUDGET_SECS`] seconds, and no re-read
//!   (`refresh: on_use`) starts after [`REFRESH_BUDGET_SECS`] seconds of
//!   re-reading or after [`MAX_REFRESHES`] re-reads in a run (budgets checked
//!   before each probe: a probe already started finishes its commands, each
//!   within the command timeout); probes are taken one after the other (no
//!   parallelism of their own).
//! * Three outcomes are kept apart: a value (`ok`), a target that is not
//!   there (`kind: absent`, `installed: false`, `exists: false`,
//!   `is_mountpoint: false`, or the cause `absent` of a free
//!   space probe), and a probe that could not be taken
//!   ([`ProbeStatus::Unavailable`] with a closed cause code). An expression
//!   that reads an unavailable probe is Unknown (`probe_unavailable`), never
//!   false; one that reads a probe a change made stale is Unknown
//!   (`probe_stale`).
//! * `content` and `sha256` are sensitive: their values are never printed, in
//!   no JSON document, no MCP output and no approval record, and they may be
//!   read only in a `when` (the load refuses them anywhere a value is bound).
//! * Probes are taken when the run connects (phase G, with the facts) and kept
//!   in [`crate::facts::Facts::probes`]. A change of a resource makes the
//!   probes it may affect stale ([`ProbeSet::invalidate`]); a probe with
//!   `refresh: on_use` is read again right before each resource that
//!   references it, in apply only.
//! * Approval paths (design §11.7, Owner instruction 2026-12-06 #2 §4.3, option
//!   B): probe values are not bound to an approval in this version, so a
//!   recipe that declares probes is refused with
//!   `refused_until_approved_plan_binding` on every approval path, before any
//!   contact ([`approval_refusal`]) and again inside the engine before any
//!   change.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Result, SinterError};
use crate::expressions::{EvalVal, ExprError, UnknownReason};
use crate::facts::CollectedAt;
use crate::value::Value;

/// Most probes one recipe may declare (design §10.4).
pub const MAX_PROBES: usize = 64;
/// Most bytes a `read` may return (design §10.4: `max_bytes` ≤ 64 KiB).
pub const MAX_READ_BYTES: usize = 64 * 1024;
/// Most bytes a `digest` reads (the capture limit of one target command
/// less one byte, so a longer file is recognised and never truncated).
pub const MAX_DIGEST_BYTES: usize = crate::executor::MAX_CAPTURE - 1;
/// Most bytes of `/proc/self/mountinfo` a mount probe reads.
pub const MOUNTINFO_MAX_BYTES: usize = 256 * 1024;
/// Timeout of each probe command, seconds.
pub const COMMAND_TIMEOUT_SECS: u64 = 30;
/// Time budget of the phase G probe collection of one run, seconds, checked
/// before each probe: a probe not started by then is unavailable
/// (`budget_exhausted`); one already started finishes (its commands each
/// within [`COMMAND_TIMEOUT_SECS`]).
pub const COLLECTION_BUDGET_SECS: u64 = 120;
/// Most re-reads of `refresh: on_use` probes in one run.
pub const MAX_REFRESHES: usize = 256;
/// Time budget of the `refresh: on_use` re-reads of one run, seconds (the
/// time spent re-reading, summed), checked before each re-read like
/// [`COLLECTION_BUDGET_SECS`].
pub const REFRESH_BUDGET_SECS: u64 = 120;
/// Longest probe name.
pub const MAX_NAME_LEN: usize = 64;

/// Why a probe (or one field of it) is unavailable: a closed set of codes,
/// never a value and never target text.
pub mod cause {
    /// Nothing collected this probe (a report built by hand).
    pub const NOT_COLLECTED: &str = "not_collected";
    /// The target refused the observation (`Permission denied`).
    pub const PERMISSION_DENIED: &str = "permission_denied";
    /// A parent directory is not one the trust walk (DESIGN §23) accepts.
    pub const UNTRUSTED_PARENT: &str = "untrusted_parent";
    /// A command did not complete (timeout, lost connection, signal).
    pub const INCOMPLETE: &str = "incomplete";
    /// Any other failed observation.
    pub const OBSERVATION_FAILED: &str = "observation_failed";
    /// More bytes than the probe may read.
    pub const TOO_LARGE: &str = "too_large";
    /// Content that is not UTF-8.
    pub const NOT_UTF8: &str = "not_utf8";
    /// An answer of the wrong form.
    pub const MALFORMED: &str = "malformed";
    /// The object changed while it was observed.
    pub const CHANGED: &str = "changed_during_observation";
    /// The time budget of the collection, or the re-read budget, is spent.
    pub const BUDGET: &str = "budget_exhausted";
    /// The target has no package backend Sinter supports.
    pub const UNSUPPORTED_PLATFORM: &str = "unsupported_platform";
    /// The path of a free space probe does not exist.
    pub const ABSENT: &str = "absent";
    /// The path of a free space probe is a symbolic link (never followed).
    pub const SYMLINK: &str = "symlink";
    /// The `owner` or `group` of a `postgresql_data_dir` probe cannot be
    /// resolved on the target (v1.18.0 PG1a).
    pub const OWNER_LOOKUP: &str = "owner_lookup_failed";
}

/// The probe types (closed set, design §10.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProbeType {
    Path,
    File,
    Directory,
    Symlink,
    Package,
    Service,
    Mount,
    FreeSpace,
    /// v1.18.0 PG1a (design §15.3, §15.5): the state of a PostgreSQL data
    /// directory.
    PostgresqlDataDir,
}

impl ProbeType {
    pub const ALL: [ProbeType; 9] = [
        ProbeType::Path,
        ProbeType::File,
        ProbeType::Directory,
        ProbeType::Symlink,
        ProbeType::Package,
        ProbeType::Service,
        ProbeType::Mount,
        ProbeType::FreeSpace,
        ProbeType::PostgresqlDataDir,
    ];

    pub fn name(self) -> &'static str {
        match self {
            ProbeType::Path => "path",
            ProbeType::File => "file",
            ProbeType::Directory => "directory",
            ProbeType::Symlink => "symlink",
            ProbeType::Package => "package",
            ProbeType::Service => "service",
            ProbeType::Mount => "mount",
            ProbeType::FreeSpace => "free_space",
            ProbeType::PostgresqlDataDir => "postgresql_data_dir",
        }
    }

    pub fn from_name(s: &str) -> Option<ProbeType> {
        ProbeType::ALL.into_iter().find(|t| t.name() == s)
    }

    /// `path`, `file`, `directory`, `symlink`: the `stat` of one path.
    pub fn is_path_kind(self) -> bool {
        matches!(
            self,
            ProbeType::Path | ProbeType::File | ProbeType::Directory | ProbeType::Symlink
        )
    }

    /// Whether the probe observes a path (and so has `path`).
    pub fn has_path(self) -> bool {
        !matches!(self, ProbeType::Package | ProbeType::Service)
    }

    /// The keys a declaration of this type may have (closed).
    fn keys(self) -> &'static [&'static str] {
        match self {
            ProbeType::Path | ProbeType::File | ProbeType::Directory | ProbeType::Symlink => {
                &["type", "path", "read", "digest", "refresh"]
            }
            ProbeType::Package | ProbeType::Service => &["type", "name", "refresh"],
            ProbeType::Mount | ProbeType::FreeSpace => &["type", "path", "refresh"],
            ProbeType::PostgresqlDataDir => {
                &["type", "path", "major_version", "owner", "group", "refresh"]
            }
        }
    }
}

/// The result fields of a path probe (without the optional ones).
const PATH_FIELDS: &[&str] = &[
    "kind", "uid", "gid", "mode", "size", "mtime", "empty", "target",
];
const PACKAGE_FIELDS: &[&str] = &["installed", "instances"];
const SERVICE_FIELDS: &[&str] = &["exists", "load_state", "active_state", "enabled"];
const MOUNT_FIELDS: &[&str] = &["is_mountpoint", "source", "fstype", "options"];
const FREE_SPACE_FIELDS: &[&str] = &["avail_bytes", "size_bytes", "fstype"];
/// v1.18.0 PG1a: the fields of a `postgresql_data_dir` probe.
const PG_FIELDS: &[&str] = &["state", "initialized", "pg_version", "uid", "gid", "mode"];
/// The values `state` may take (design §15.3; `unobservable` is never a
/// value: a probe that cannot observe is unavailable, §15.5).
pub const PG_STATES: &[&str] = &[
    "absent",
    "empty",
    "initialized",
    "version_mismatch",
    "not_empty_unrecognized",
    "bad_ownership",
    "symlink",
    "running",
];
/// Longest `PG_VERSION` read (a major version and a newline need far less).
pub const PG_VERSION_MAX_BYTES: usize = 16;
/// A field whose value is never shown and may be read only in a `when`.
pub fn field_sensitive(field: &str) -> bool {
    matches!(field, "content" | "sha256")
}

/// A field whose value changes all the time (design §11.7 3): marked in the
/// records.
pub fn field_volatile(t: ProbeType, field: &str) -> bool {
    match t {
        ProbeType::FreeSpace => matches!(field, "avail_bytes" | "size_bytes"),
        t if t.is_path_kind() => matches!(field, "mtime" | "size"),
        _ => false,
    }
}

/// One probe declaration as written (document level): the type and options
/// are checked, the `path` / `name` strings are resolved
/// when the model is frozen (variables may form them; facts and registers may
/// not, DESIGN §4.9).
#[derive(Debug, Clone)]
pub struct ProbeDecl {
    pub name: String,
    pub ptype: ProbeType,
    /// The raw `path` and `name` values, by key.
    pub strings: BTreeMap<String, Value>,
    pub read_max: Option<usize>,
    pub digest: bool,
    pub refresh_on_use: bool,
    /// `major_version` of a `postgresql_data_dir` probe.
    pub major_version: Option<i64>,
    pub origin: String,
}

/// One probe, resolved (model level).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeSpec {
    pub name: String,
    pub ptype: ProbeType,
    /// The path a path-bearing type observes.
    pub path: Option<String>,
    /// The package or unit name of a `package` / `service` probe.
    pub target: Option<String>,
    /// `read: { max_bytes }` of a path probe: the `content` field.
    pub read_max: Option<usize>,
    /// `digest: true` of a path probe: the `sha256` field.
    pub digest: bool,
    /// `refresh: on_use`.
    pub refresh_on_use: bool,
    /// `postgresql_data_dir`: the expected major version, owner and group
    /// (`postgres` by default).
    pub major_version: Option<i64>,
    pub owner: Option<String>,
    pub group: Option<String>,
}

impl ProbeSpec {
    /// The result fields this probe has (closed per type and options).
    pub fn fields(&self) -> Vec<&'static str> {
        let mut f: Vec<&'static str> = match self.ptype {
            ProbeType::Path | ProbeType::File | ProbeType::Directory | ProbeType::Symlink => {
                PATH_FIELDS.to_vec()
            }
            ProbeType::Package => PACKAGE_FIELDS.to_vec(),
            ProbeType::Service => SERVICE_FIELDS.to_vec(),
            ProbeType::Mount => MOUNT_FIELDS.to_vec(),
            ProbeType::FreeSpace => FREE_SPACE_FIELDS.to_vec(),
            ProbeType::PostgresqlDataDir => PG_FIELDS.to_vec(),
        };
        if self.read_max.is_some() {
            f.push("content");
        }
        if self.digest {
            f.push("sha256");
        }
        f
    }

    /// The record's `source`: what the probe reads (no recipe value other
    /// than the path or name it was declared with).
    pub fn source(&self) -> String {
        let p = self.path.as_deref().unwrap_or("");
        let n = self.target.as_deref().unwrap_or("");
        match self.ptype {
            ProbeType::Path | ProbeType::File | ProbeType::Directory | ProbeType::Symlink => {
                let mut s = format!("probe {} (stat {}, not followed", self.name, p);
                if self.read_max.is_some() || self.digest {
                    s.push_str("; read without following");
                }
                s.push(')');
                s
            }
            ProbeType::Package => format!("probe {} (package query {})", self.name, n),
            ProbeType::Service => format!("probe {} (systemctl show {})", self.name, n),
            ProbeType::Mount => format!("probe {} (/proc/self/mountinfo for {})", self.name, p),
            ProbeType::FreeSpace => format!("probe {} (stat -f {})", self.name, p),
            ProbeType::PostgresqlDataDir => format!(
                "probe {} (postgresql data directory {}, major {}, owner {}:{}; not followed)",
                self.name,
                p,
                self.major_version.unwrap_or(0),
                self.owner.as_deref().unwrap_or(""),
                self.group.as_deref().unwrap_or("")
            ),
        }
    }
}

fn valid_probe_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= MAX_NAME_LEN
        && n.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// An account name (`owner` / `group` of a `postgresql_data_dir` probe):
/// at most 32 bytes of `[A-Za-z0-9_.-]`, not starting with `-` (an operand
/// of `getent`, never an option).
fn valid_account_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 32
        && !n.starts_with('-')
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// A package or unit name: printable, no white space or `/`, not empty, at
/// most 256 bytes (it is an operand after `--`, never an option).
fn valid_target_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 256
        && !n.starts_with('-')
        && n.chars()
            .all(|c| !c.is_control() && !c.is_whitespace() && c != '/')
}

/// Parse the top-level `probes:` map (document level; closed keys per type).
pub fn parse_decls(v: &Value, origin: &str) -> Result<Vec<ProbeDecl>> {
    let bad = |why: String| SinterError::schema(format!("{}: probes: {}", origin, why));
    let map = v
        .as_map()
        .ok_or_else(|| bad("must be a map of probe names".into()))?;
    if map.len() > MAX_PROBES {
        return Err(bad(format!(
            "{} probes are declared; at most {} are allowed",
            map.len(),
            MAX_PROBES
        )));
    }
    let mut out = Vec::new();
    for (name, decl) in map {
        if !valid_probe_name(name) {
            return Err(bad(format!(
                "invalid probe name {:?} (letters, digits and _, starting with a letter or _, at most {} characters)",
                crate::diff::sanitize_line(name),
                MAX_NAME_LEN
            )));
        }
        let ctx = format!("{}: probe {}", origin, name);
        let bad = |why: String| SinterError::schema(format!("{}: {}", ctx, why));
        let m = decl
            .as_map()
            .ok_or_else(|| bad("must be a map with type".into()))?;
        let ptype = match m.get("type") {
            Some(Value::Str(t)) => ProbeType::from_name(t).ok_or_else(|| {
                bad(format!(
                    "unknown probe type {:?} (closed set: {}); a probe never runs a command",
                    crate::diff::sanitize_line(t),
                    ProbeType::ALL.map(|t| t.name()).join(", ")
                ))
            })?,
            Some(_) => return Err(bad("type must be a string".into())),
            None => return Err(bad("missing required field type".into())),
        };
        for k in m.keys() {
            if !ptype.keys().contains(&k.as_str()) {
                return Err(bad(format!(
                    "unknown field {:?} for a {} probe (allowed: {})",
                    crate::diff::sanitize_line(k),
                    ptype.name(),
                    ptype.keys().join(", ")
                )));
            }
        }
        let mut strings = BTreeMap::new();
        for key in ["path", "name", "owner", "group"] {
            if let Some(v) = m.get(key) {
                if !matches!(v, Value::Str(_)) {
                    return Err(bad(format!("{} must be a string", key)));
                }
                strings.insert(key.to_string(), v.clone());
            }
        }
        if ptype.has_path() && !strings.contains_key("path") {
            return Err(bad("missing required field path".into()));
        }
        if matches!(ptype, ProbeType::Package | ProbeType::Service) && !strings.contains_key("name")
        {
            return Err(bad("missing required field name".into()));
        }
        let read_max = match m.get("read") {
            None => None,
            Some(Value::Map(r)) => {
                if r.keys().any(|k| k != "max_bytes") {
                    return Err(bad("read takes only max_bytes".into()));
                }
                match r.get("max_bytes") {
                    Some(Value::Int(n)) if *n >= 1 && (*n as u64) <= MAX_READ_BYTES as u64 => {
                        Some(*n as usize)
                    }
                    Some(_) => {
                        return Err(bad(format!(
                            "read.max_bytes must be an integer from 1 to {}",
                            MAX_READ_BYTES
                        )))
                    }
                    None => return Err(bad("read needs max_bytes".into())),
                }
            }
            Some(_) => return Err(bad("read must be a map with max_bytes".into())),
        };
        let digest = match m.get("digest") {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(bad("digest must be true or false".into())),
        };
        let major_version = match (ptype, m.get("major_version")) {
            (ProbeType::PostgresqlDataDir, Some(Value::Int(n))) if (1..=9999).contains(n) => {
                Some(*n)
            }
            (ProbeType::PostgresqlDataDir, Some(_)) => {
                return Err(bad("major_version must be an integer from 1 to 9999".into()))
            }
            (ProbeType::PostgresqlDataDir, None) => {
                return Err(bad("missing required field major_version".into()))
            }
            _ => None,
        };
        let refresh_on_use = match m.get("refresh") {
            None => false,
            Some(Value::Str(s)) if s == "on_use" => true,
            Some(Value::Str(s)) if s == "snapshot" => false,
            Some(_) => return Err(bad("refresh must be on_use or snapshot".into())),
        };
        out.push(ProbeDecl {
            name: name.clone(),
            ptype,
            strings,
            read_max,
            digest,
            refresh_on_use,
            major_version,
            origin: origin.to_string(),
        });
    }
    Ok(out)
}

/// Resolve the declarations (model level). `resolve(key, raw)` turns a raw
/// string value into the static string (variables allowed, facts and
/// registers refused: the model's own static-identifier rule).
pub fn resolve(
    decls: &[ProbeDecl],
    resolve: &mut dyn FnMut(&ProbeDecl, &str, &Value) -> Result<String>,
) -> Result<Vec<ProbeSpec>> {
    let mut out = Vec::new();
    for d in decls {
        let ctx = format!("{}: probe {}", d.origin, d.name);
        let mut get = |key: &str| -> Result<Option<String>> {
            match d.strings.get(key) {
                None => Ok(None),
                Some(raw) => resolve(d, key, raw).map(Some),
            }
        };
        let path = get("path")?;
        let target = get("name")?;
        let (owner, group) = if d.ptype == ProbeType::PostgresqlDataDir {
            let o = get("owner")?.unwrap_or_else(|| "postgres".to_string());
            let g = get("group")?.unwrap_or_else(|| "postgres".to_string());
            for (k, v) in [("owner", &o), ("group", &g)] {
                if !valid_account_name(v) {
                    return Err(SinterError::schema(format!(
                        "{}: {} must be an account name (letters, digits, _, -, ., not starting with -)",
                        ctx, k
                    )));
                }
            }
            (Some(o), Some(g))
        } else {
            (None, None)
        };
        if let Some(p) = &path {
            crate::paths::validate_path(p)
                .map_err(|e| SinterError::schema(format!("{}: path: {}", ctx, e.message)))?;
        }
        if let Some(n) = &target {
            if !valid_target_name(n) {
                return Err(SinterError::schema(format!(
                    "{}: name must be a package or unit name (no white space, /, control character or leading -)",
                    ctx
                )));
            }
        }
        out.push(ProbeSpec {
            name: d.name.clone(),
            ptype: d.ptype,
            path,
            target,
            read_max: d.read_max,
            digest: d.digest,
            refresh_on_use: d.refresh_on_use,
            major_version: d.major_version,
            owner,
            group,
        });
    }
    Ok(out)
}

/// Check every `probes.<name>.<field>` a resource references against the
/// declared probes (load time). `where_` names the place for the message.
/// Sensitive fields (`content`, `sha256`) may be read only in a `when`.
pub fn check_refs(
    specs: &[ProbeSpec],
    resource: &str,
    when: &BTreeSet<String>,
    bound: &BTreeSet<String>,
) -> Result<()> {
    for (r, in_when) in when
        .iter()
        .map(|r| (r, true))
        .chain(bound.iter().map(|r| (r, false)))
    {
        let (name, field) = r.split_once('.').unwrap_or((r.as_str(), ""));
        let Some(spec) = specs.iter().find(|s| s.name == name) else {
            return Err(SinterError::schema(format!(
                "{}: probes.{} is not a declared probe (declare it under probes:)",
                resource,
                crate::diff::sanitize_line(name)
            )));
        };
        if !spec.fields().contains(&field) {
            let hint = match field {
                "content" => " (declare read: { max_bytes: N } to read the content)",
                "sha256" => " (declare digest: true to read the digest)",
                _ => "",
            };
            return Err(SinterError::schema(format!(
                "{}: probes.{}.{} is not a field of a {} probe (fields: {}){}",
                resource,
                name,
                crate::diff::sanitize_line(field),
                spec.ptype.name(),
                spec.fields().join(", "),
                hint
            )));
        }
        if field_sensitive(field) && !in_when {
            return Err(SinterError::schema(format!(
                "{}: probes.{}.{} is sensitive and may be read only in a when condition (never in with, a template body or changed_when)",
                resource, name, field
            )));
        }
    }
    Ok(())
}

/// A sensitive probe value: kept for the expressions, never printed (its
/// `Debug` says so and nothing serialises it).
#[derive(Clone, PartialEq)]
pub struct SensitiveValue(Value);

impl std::fmt::Debug for SensitiveValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[sensitive]")
    }
}

/// One field of a probe that was taken.
#[derive(Debug, Clone, PartialEq)]
pub enum FieldVal {
    Known(Value),
    Sensitive(SensitiveValue),
    Unavailable(&'static str),
}

/// What a probe saw.
#[derive(Debug, Clone, PartialEq)]
pub enum ProbeStatus {
    Ok(BTreeMap<&'static str, FieldVal>),
    Unavailable(&'static str),
}

/// The record of one probe (F4 §11.2).
#[derive(Debug, Clone)]
pub struct ProbeRecord {
    pub name: String,
    pub ptype: ProbeType,
    pub source: String,
    /// Who observed (design §10.6 `provenance.identity`): `root` or
    /// `uid <n>` of the connection.
    pub identity: String,
    pub collected_at: CollectedAt,
    /// 0: the snapshot; one more for each `refresh: on_use` re-read.
    pub generation: u32,
    pub status: ProbeStatus,
}

/// The probes of a run (inside [`crate::facts::Facts`]).
#[derive(Debug, Clone, Default)]
pub struct ProbeSet {
    pub specs: Vec<ProbeSpec>,
    pub records: BTreeMap<String, ProbeRecord>,
    /// Probes invalidated during this run, with the resource that did it.
    pub stale: BTreeMap<String, String>,
    /// Re-reads made in this run (bounded by [`MAX_REFRESHES`]).
    pub refreshes: usize,
    /// Time spent re-reading in this run (bounded by
    /// [`REFRESH_BUDGET_SECS`]).
    pub refresh_spent: std::time::Duration,
}

/// Whether one more `refresh: on_use` re-read may start: `Some(cause)` once
/// the run has made [`MAX_REFRESHES`] re-reads or spent
/// [`REFRESH_BUDGET_SECS`] re-reading (the probe is then unavailable).
pub(crate) fn refresh_refusal(
    refreshes: usize,
    spent: std::time::Duration,
) -> Option<&'static str> {
    if refreshes >= MAX_REFRESHES || spent >= std::time::Duration::from_secs(REFRESH_BUDGET_SECS) {
        Some(cause::BUDGET)
    } else {
        None
    }
}

impl ProbeSet {
    pub fn new(specs: Vec<ProbeSpec>) -> ProbeSet {
        ProbeSet {
            specs,
            ..Default::default()
        }
    }

    pub fn is_empty(&self) -> bool {
        self.specs.is_empty()
    }

    pub fn spec(&self, name: &str) -> Option<&ProbeSpec> {
        self.specs.iter().find(|s| s.name == name)
    }

    /// `probes.<name>.<field>` as an expression sees it now.
    pub fn lookup(&self, name: &str, field: &str) -> std::result::Result<EvalVal, ExprError> {
        let unavailable = |c: &str| {
            EvalVal::unknown_because(
                UnknownReason::ProbeUnavailable {
                    probe: name.to_string(),
                    cause: c.to_string(),
                },
                None,
            )
        };
        let Some(spec) = self.spec(name) else {
            return Err(ExprError(format!(
                "undeclared probe: probes.{}",
                crate::diff::sanitize_line(name)
            )));
        };
        if !spec.fields().contains(&field) {
            return Err(ExprError(format!(
                "probes.{}.{} is not a field of a {} probe",
                name,
                crate::diff::sanitize_line(field),
                spec.ptype.name()
            )));
        }
        if let Some(by) = self.stale.get(name) {
            return Ok(EvalVal::unknown_because(
                UnknownReason::ProbeStale {
                    probe: name.to_string(),
                },
                Some(by.clone()),
            ));
        }
        match self.records.get(name).map(|r| &r.status) {
            None => Ok(unavailable(cause::NOT_COLLECTED)),
            Some(ProbeStatus::Unavailable(c)) => Ok(unavailable(c)),
            Some(ProbeStatus::Ok(fields)) => match fields.get(field) {
                Some(FieldVal::Known(v)) => Ok(EvalVal::known(v.clone())),
                Some(FieldVal::Sensitive(SensitiveValue(v))) => {
                    Ok(EvalVal::known_sensitive(v.clone()))
                }
                Some(FieldVal::Unavailable(c)) => Ok(unavailable(c)),
                None => Ok(unavailable(cause::NOT_COLLECTED)),
            },
        }
    }

    /// Record what one probe saw.
    pub fn record(&mut self, rec: ProbeRecord) {
        self.stale.remove(&rec.name);
        self.records.insert(rec.name.clone(), rec);
    }

    /// F4 §11.3: a resource of type `res_type` (path `res_path`, if it has
    /// one) changed or may change: make stale every probe it may affect.
    ///
    /// Conservative rule (stricter than the design's minimum): a `file`,
    /// `directory`, `link` or `template` changes only its own path, so it
    /// invalidates the probes whose path is the same, an ancestor or a
    /// descendant (`free_space` and `mount` included); every other resource
    /// type may change anything (a package creates directories, a service
    /// writes a pid file, a command does what it does), so it invalidates
    /// every probe.
    pub fn invalidate(&mut self, res_type: &str, res_path: Option<&str>, by: &str) {
        let confined = matches!(res_type, "file" | "directory" | "link" | "template");
        for s in &self.specs {
            let hit = match (confined, res_path, s.path.as_deref()) {
                (true, Some(rp), Some(pp)) => paths_overlap(rp, pp),
                (true, _, _) => false,
                (false, _, _) => true,
            };
            if hit {
                self.stale.insert(s.name.clone(), by.to_string());
            }
        }
    }

    /// The records for a CLI document (plan, apply, audit JSON; F4 §11.2):
    /// name, type, source, identity, generation, status, the volatile fields
    /// and the values of the non-sensitive fields. Sensitive fields are left
    /// out entirely. The collection time stays in the record and is not
    /// printed (the same state gives the same document, as for facts).
    pub fn records_json(&self) -> serde_json::Value {
        use serde_json::json;
        let entries: Vec<serde_json::Value> = self
            .specs
            .iter()
            .map(|s| {
                let mut v = json!({
                    "name": s.name,
                    "type": s.ptype.name(),
                    "source": s.source(),
                    "refresh": if s.refresh_on_use { "on_use" } else { "snapshot" },
                    "volatile_fields": s.fields().into_iter().filter(|f| field_volatile(s.ptype, f)).collect::<Vec<_>>(),
                });
                let Some(r) = self.records.get(&s.name) else {
                    v["status"] = json!("unavailable");
                    v["cause"] = json!(cause::NOT_COLLECTED);
                    return v;
                };
                v["identity"] = json!(r.identity);
                v["generation"] = json!(r.generation);
                if let Some(by) = self.stale.get(&s.name) {
                    v["status"] = json!("stale");
                    v["by"] = json!(by);
                    return v;
                }
                match &r.status {
                    ProbeStatus::Unavailable(c) => {
                        v["status"] = json!("unavailable");
                        v["cause"] = json!(c);
                    }
                    ProbeStatus::Ok(fields) => {
                        v["status"] = json!("ok");
                        let mut vals = serde_json::Map::new();
                        for (k, fv) in fields {
                            match fv {
                                FieldVal::Known(x) => {
                                    vals.insert(k.to_string(), crate::varsresolve::value_json(x));
                                }
                                FieldVal::Sensitive(_) => {}
                                FieldVal::Unavailable(c) => {
                                    vals.insert(k.to_string(), json!({ "unavailable": c }));
                                }
                            }
                        }
                        v["fields"] = serde_json::Value::Object(vals);
                    }
                }
                v
            })
            .collect();
        serde_json::Value::Array(entries)
    }
}

/// Same path, or one an ancestor of the other.
pub fn paths_overlap(a: &str, b: &str) -> bool {
    fn under(child: &str, parent: &str) -> bool {
        if parent == "/" {
            return child.starts_with('/');
        }
        child
            .strip_prefix(parent)
            .is_some_and(|rest| rest.starts_with('/'))
    }
    a == b || under(a, b) || under(b, a)
}

// ---------------------------------------------------------------------------
// References (F4: which probes a resource reads, by where)
// ---------------------------------------------------------------------------

/// Add the `probes.<name>.<field>` of one bare expression.
pub fn add_expr(out: &mut BTreeSet<String>, text: &str) {
    if let Ok(e) = crate::expressions::parse_expr(text) {
        e.probe_refs(out);
    }
}

/// Add the probe references of every `{{ }}` in a value.
pub fn add_value(out: &mut BTreeSet<String>, v: &Value) {
    match v {
        Value::Str(s) => add_text(out, s),
        Value::List(l) => l.iter().for_each(|x| add_value(out, x)),
        Value::Map(m) => m.values().for_each(|x| add_value(out, x)),
        _ => {}
    }
}

/// Add the probe references of every `{{ }}` in a text.
pub fn add_text(out: &mut BTreeSet<String>, s: &str) {
    if !s.contains("{{") {
        return;
    }
    for tok in crate::model::extract_interpolation_exprs(s) {
        add_expr(out, &tok);
    }
}

// ---------------------------------------------------------------------------
// Approval paths and the MCP boundary
// ---------------------------------------------------------------------------

/// Design §11.7 / Owner instruction 2026-12-06 #2 §4.3 option B: the refusal
/// of a model that declares probes on an approval path (local request,
/// `apply --approval`, the tunnel request tool, approver and runner), or
/// `None`. A probe value read after an approval could otherwise decide a
/// change that was not approved; until probe results, provenance and freshness
/// are bound to the approval and re-checked before each change, a recipe that
/// declares probes is not used there at all.
pub fn approval_refusal(model: &crate::model::Model) -> Option<String> {
    if model.probes.is_empty() {
        return None;
    }
    let names: Vec<&str> = model.probes.iter().map(|s| s.name.as_str()).collect();
    Some(format!(
        "refused_until_approved_plan_binding: probes: this recipe declares probes ({}); probe values are not bound to an approval in this version, so a recipe with probes cannot be used on an approval path (use plan and apply without an approval)",
        names.join(", ")
    ))
}

/// The MCP boundary for probes (design §10.6, OD-F2 (a)). `probe_paths` is
/// the target profile's list of path globs a probe may read (`None`: a tool
/// without a real host, which accepts no probe). Refused: any probe on a tool
/// without a profile, every probe on a target whose `probe_paths` is empty
/// (the default allows nothing, whatever the type), `package` and `service`
/// (they have no path, so `probe_paths` cannot bound them; refused even when
/// `probe_paths` is set), `read` and `digest`, a path outside `probe_paths` or
/// one the policy always refuses (`/etc/ssh/**`, `.ssh`, sudoers, account
/// databases), and any probe reference outside a `when` (probe values never
/// reach an MCP output; the `when` result does, which `probe_paths` bounds).
pub fn mcp_refusals(model: &crate::model::Model, probe_paths: Option<&[String]>) -> Vec<String> {
    let mut out = Vec::new();
    if model.probes.is_empty() {
        return out;
    }
    let Some(globs) = probe_paths else {
        out.push(
            "probes are not available on this MCP tool (only plan_host and audit_host on a target whose profile lists probe_paths)"
                .to_string(),
        );
        return out;
    };
    if globs.is_empty() {
        out.push(
            "probes are not available on this target: its profile lists no probe_paths (the default allows no probe of any type)"
                .to_string(),
        );
        return out;
    }
    for s in &model.probes {
        if !s.ptype.has_path() {
            out.push(format!(
                "probe {}: type {} has no path, so probe_paths cannot bound it; it is refused over MCP (plain CLI only)",
                s.name,
                s.ptype.name()
            ));
        }
        if s.read_max.is_some() {
            out.push(format!(
                "probe {}: read is refused over MCP (content is CLI-only)",
                s.name
            ));
        }
        if s.digest {
            out.push(format!(
                "probe {}: digest is refused over MCP (sha256 is CLI-only)",
                s.name
            ));
        }
        if let Some(p) = &s.path {
            if crate::operate::policy::path_denied(p) {
                out.push(format!(
                    "probe {}: {} is a path that is always refused",
                    s.name, p
                ));
            } else if !globs
                .iter()
                .any(|g| crate::operate::policy::glob_match(g, p))
            {
                out.push(format!(
                    "probe {}: {} is outside the target's probe_paths",
                    s.name, p
                ));
            }
        }
    }
    for r in &model.resources {
        if let Some(p) = r.fact_refs.probes_bound.iter().next() {
            out.push(format!(
                "{}: probes.{} is used outside a when; probe values never reach an MCP output, so over MCP a probe may be read only in a when",
                r.id, p
            ));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Pure interpreters
// ---------------------------------------------------------------------------

/// The kind of one observed entry (lstat, never followed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Absent,
    File,
    Dir,
    Symlink,
    Other,
}

impl EntryKind {
    pub fn of(k: crate::targetfs::ObjKind) -> EntryKind {
        use crate::targetfs::ObjKind as K;
        match k {
            K::Absent => EntryKind::Absent,
            K::File => EntryKind::File,
            K::Dir => EntryKind::Dir,
            K::Symlink => EntryKind::Symlink,
            K::Other => EntryKind::Other,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            EntryKind::Absent => "absent",
            EntryKind::File => "file",
            EntryKind::Dir => "directory",
            EntryKind::Symlink => "symlink",
            EntryKind::Other => "other",
        }
    }
}

/// One mount of `/proc/self/mountinfo` (the mount point unescaped).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub mount_point: String,
    pub fstype: String,
    pub source: String,
    pub options: Vec<String>,
    /// Options of the file system itself; a `mount` probe does not show them.
    pub super_options: Vec<String>,
}

/// Undo the octal escapes of mountinfo (`\040` space, `\011` tab, `\012`
/// newline, `\134` backslash).
fn unescape_mount(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            let oct = b.get(i + 1..i + 4)?;
            if !oct.iter().all(|c| (b'0'..=b'7').contains(c)) {
                return None;
            }
            let v =
                (oct[0] - b'0') as u32 * 64 + (oct[1] - b'0') as u32 * 8 + (oct[2] - b'0') as u32;
            out.push(u8::try_from(v).ok()?);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Parse `/proc/self/mountinfo` (proc(5)): every line `id parent maj:min
/// root mount_point options [optional fields...] - fstype source super`.
/// Any line not of that form makes the whole answer malformed.
pub fn parse_mountinfo(text: &str) -> std::result::Result<Vec<MountEntry>, &'static str> {
    let mut out = Vec::new();
    if !text.is_empty() && !text.ends_with('\n') {
        return Err(cause::MALFORMED);
    }
    for line in text.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let sep = f.iter().position(|x| *x == "-").ok_or(cause::MALFORMED)?;
        if sep < 6 || f.len() < sep + 3 {
            return Err(cause::MALFORMED);
        }
        let mount_point = unescape_mount(f[4]).ok_or(cause::MALFORMED)?;
        if !mount_point.starts_with('/') {
            return Err(cause::MALFORMED);
        }
        out.push(MountEntry {
            mount_point,
            options: f[5].split(',').map(str::to_string).collect(),
            fstype: unescape_mount(f[sep + 1]).ok_or(cause::MALFORMED)?,
            source: unescape_mount(f[sep + 2]).ok_or(cause::MALFORMED)?,
            super_options: f
                .get(sep + 3)
                .map(|o| o.split(',').map(str::to_string).collect())
                .unwrap_or_default(),
        });
    }
    Ok(out)
}

/// The fields of a mount probe for `path`: the last (topmost) mount whose
/// mount point is `path`.
pub fn mount_fields(entries: &[MountEntry], path: &str) -> BTreeMap<&'static str, FieldVal> {
    let mut f = BTreeMap::new();
    match entries.iter().rev().find(|e| e.mount_point == path) {
        Some(e) => {
            f.insert("is_mountpoint", FieldVal::Known(Value::Bool(true)));
            f.insert("source", FieldVal::Known(Value::Str(e.source.clone())));
            f.insert("fstype", FieldVal::Known(Value::Str(e.fstype.clone())));
            f.insert(
                "options",
                FieldVal::Known(Value::List(
                    e.options.iter().map(|o| Value::Str(o.clone())).collect(),
                )),
            );
        }
        None => {
            f.insert("is_mountpoint", FieldVal::Known(Value::Bool(false)));
            f.insert("source", FieldVal::Known(Value::Null));
            f.insert("fstype", FieldVal::Known(Value::Null));
            f.insert("options", FieldVal::Known(Value::List(Vec::new())));
        }
    }
    f
}

/// The `stat -f -c` format of a free space probe: blocks available to an
/// unprivileged user, the fundamental block size, the total blocks and the
/// file system type.
pub const STATFS_FORMAT: &str = "%a|%S|%b|%T";

/// Parse one `stat -f -c %a|%S|%b|%T` record (exactly one line).
pub fn parse_statfs(
    out: &[u8],
) -> std::result::Result<BTreeMap<&'static str, FieldVal>, &'static str> {
    let text = std::str::from_utf8(out).map_err(|_| cause::MALFORMED)?;
    let line = text.strip_suffix('\n').ok_or(cause::MALFORMED)?;
    if line.contains('\n') {
        return Err(cause::MALFORMED);
    }
    let parts: Vec<&str> = line.split('|').collect();
    let [avail, bsize, blocks, fstype] = parts.as_slice() else {
        return Err(cause::MALFORMED);
    };
    let num = |s: &str| -> std::result::Result<u64, &'static str> {
        if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(cause::MALFORMED);
        }
        s.parse().map_err(|_| cause::MALFORMED)
    };
    let (a, b, n) = (num(avail)?, num(bsize)?, num(blocks)?);
    let avail_bytes = a.checked_mul(b).ok_or(cause::MALFORMED)?;
    let size_bytes = n.checked_mul(b).ok_or(cause::MALFORMED)?;
    if avail_bytes > i64::MAX as u64 || size_bytes > i64::MAX as u64 {
        return Err(cause::MALFORMED);
    }
    if fstype.is_empty() || fstype.chars().any(|c| c.is_control()) {
        return Err(cause::MALFORMED);
    }
    let mut f = BTreeMap::new();
    f.insert(
        "avail_bytes",
        FieldVal::Known(Value::Int(avail_bytes as i64)),
    );
    f.insert("size_bytes", FieldVal::Known(Value::Int(size_bytes as i64)));
    f.insert("fstype", FieldVal::Known(Value::Str(fstype.to_string())));
    Ok(f)
}

// ---------------------------------------------------------------------------
// v1.18.0 PG1a: the state of a PostgreSQL data directory (design §15.3)
// ---------------------------------------------------------------------------

/// What a `PG_VERSION` entry is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PgVersionObs {
    Absent,
    /// Not a regular file (a link, a directory, ...).
    NotRegular,
    /// A regular file: its version text (one line of digits and dots), or
    /// `None` when the content is not of that form.
    Content(Option<String>),
}

/// The observations a `postgresql_data_dir` probe classifies (all taken
/// without following; any observation that failed made the probe
/// unavailable before this point: design §15.3 `unobservable` first, §15.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgObservation {
    pub dir: EntryKind,
    /// Owner, group and mode (0700 or 0750) as expected (a directory only).
    pub ownership_ok: bool,
    /// No entry at all (a directory only).
    pub empty: bool,
    /// `postmaster.pid` is there (any kind).
    pub postmaster_pid: bool,
    pub pg_version: PgVersionObs,
    /// `global` is a directory (not a link).
    pub global_dir: bool,
    /// `global/pg_control` is a regular file.
    pub pg_control_file: bool,
}

/// The `PG_VERSION` text: one line of digits, optionally `.digits` parts,
/// with or without a final newline.
pub fn parse_pg_version(bytes: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(bytes).ok()?;
    let line = s.strip_suffix('\n').unwrap_or(s);
    let ok = !line.is_empty()
        && line
            .split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        && line.len() <= PG_VERSION_MAX_BYTES;
    ok.then(|| line.to_string())
}

/// Design §15.3: the state of a data directory, in the order of the design
/// (`unobservable` is handled by the caller): `symlink` → a kind that is not
/// a directory (`not_empty_unrecognized`) → `absent` → `bad_ownership` →
/// `running` → `empty` → `version_mismatch` → `initialized` →
/// `not_empty_unrecognized`. Returns the state and whether the directory is
/// initialised for `major` (`PG_VERSION` is `major`, `global/pg_control` a
/// regular file, ownership as expected).
pub fn classify_pg(o: &PgObservation, major: i64) -> (&'static str, bool) {
    let major_s = major.to_string();
    let initialized = o.dir == EntryKind::Dir
        && o.ownership_ok
        && matches!(&o.pg_version, PgVersionObs::Content(Some(v)) if *v == major_s)
        && o.global_dir
        && o.pg_control_file;
    let state = match o.dir {
        EntryKind::Symlink => "symlink",
        EntryKind::File | EntryKind::Other => "not_empty_unrecognized",
        EntryKind::Absent => "absent",
        EntryKind::Dir if !o.ownership_ok => "bad_ownership",
        EntryKind::Dir if o.postmaster_pid => "running",
        EntryKind::Dir if o.empty => "empty",
        EntryKind::Dir => match &o.pg_version {
            PgVersionObs::Content(Some(v)) if *v != major_s => "version_mismatch",
            _ if initialized => "initialized",
            _ => "not_empty_unrecognized",
        },
    };
    (state, initialized)
}

/// The closed cause of a failed observation (never its message text in the
/// value: the message stays in the error, which the probe drops).
pub fn cause_of(e: &SinterError) -> &'static str {
    if e.kind == crate::error::ErrorKind::Indeterminate {
        return cause::INCOMPLETE;
    }
    let m = e.message.to_ascii_lowercase();
    if m.contains("permission denied") {
        cause::PERMISSION_DENIED
    } else {
        cause::OBSERVATION_FAILED
    }
}

mod collect;

#[cfg(test)]
mod tests;
