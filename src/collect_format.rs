//! The encrypted collection artifact format `sinter-collect/1` (v1.18.0
//! MIG-E1, design `docs/design/v1.18.0/migration-collect-restore.md` §8,
//! §12).
//!
//! An artifact is **one standard binary age v1 file** (X25519 recipients
//! only). Its plaintext is the container defined here:
//!
//! ```text
//! magic   8 bytes  "SNTRCOL1"
//! record* type u8 | length u32 big-endian | payload[length]
//! ```
//!
//! | Type | Name | Payload |
//! |---|---|---|
//! | `0x01` | HEADER | JSON ≤ 64 KiB, exactly once, first |
//! | `0x02` | ENTRY | JSON ≤ 64 KiB, `index` strictly increasing from 0 |
//! | `0x03` | DATA | raw bytes, exactly once directly after a regular-file ENTRY without `hardlink_of`; `length == size` ≤ 16 MiB |
//! | `0x04` | ACCOUNT | JSON ≤ 4 KiB, one per carried user |
//! | `0x05` | HASH | ≤ 257 bytes, directly after an ACCOUNT with state `hash`, never otherwise |
//! | `0x06` | EXCLUSION | JSON ≤ 8 KiB: path or user, class, reason code, failure flag (no content) |
//! | `0x7F` | TRAILER | JSON ≤ 4 KiB, exactly once, last; end of stream follows |
//!
//! Every JSON object has a closed key set: an unknown, missing or duplicate
//! key refuses the whole artifact. A failed user is written as an EXCLUSION
//! (kind `user`) only; an ACCOUNT record always describes a carried user and
//! its `state` is one of `hash`, `unsupported_format`, `no_password`,
//! `empty`.
//!
//! The reader ([`ContainerReader`]) is strict and streaming: every rule of
//! design §8.2 and every cap of §12 is checked while the records arrive, and
//! the caller must not act on what it has read before [`Record::Trailer`]
//! was returned *and* [`ContainerReader::finish`] confirmed the end of the
//! stream (age detects truncation only at the end). Buffers that hold
//! container bytes (JSON payloads, DATA, HASH) are [`Zeroizing`]. Parsed
//! metadata (paths, names, modes) is ordinary data: it is what the restore
//! recipe writes as plaintext metadata anyway (design §11.2).
//!
//! The trailer digest is computed over every byte from the magic to the end
//! of the last record before the trailer. It lives inside the encryption and
//! only detects Sinter's own framing errors: it is not an authenticity proof
//! (age has no sender authenticity, design §8.3) and is never published.
//!
//! Errors carry fixed texts and record positions only, never content.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{Read, Write};

use serde::{Deserialize, Serialize};
use serde_json::Value as J;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Constants (design §12.1)
// ---------------------------------------------------------------------------

/// Container schema name (HEADER `schema`, sidecar `format`).
pub const FORMAT: &str = "sinter-collect/1";
/// Sidecar schema name.
pub const SIDECAR_SCHEMA: &str = "sinter-collect-meta/1";
/// The 8 magic bytes at the start of the plaintext.
pub const MAGIC: &[u8; 8] = b"SNTRCOL1";

pub const REC_HEADER: u8 = 0x01;
pub const REC_ENTRY: u8 = 0x02;
pub const REC_DATA: u8 = 0x03;
pub const REC_ACCOUNT: u8 = 0x04;
pub const REC_HASH: u8 = 0x05;
pub const REC_EXCLUSION: u8 = 0x06;
pub const REC_TRAILER: u8 = 0x7F;

/// Per regular file (collection and restore): the restore path's
/// `MAX_SECRET_BYTES`, so everything collected is restorable.
pub const MAX_FILE_BYTES: u64 = crate::secrets::MAX_SECRET_BYTES as u64;
/// Total DATA bytes per artifact.
pub const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
/// Entries (files, directories and links) per artifact.
pub const MAX_ENTRIES: usize = 10_000;
/// Depth below a root that is accepted.
pub const MAX_DEPTH: u32 = 16;
/// Depth the walk runs to, only to see excess depth (design §5.1).
pub const WALK_DEPTH: u32 = MAX_DEPTH + 1;
/// Walk records per root and in total.
pub const MAX_WALK_RECORDS: usize = 50_000;
/// Walk capture per root.
pub const MAX_WALK_CAPTURE: usize = 8 * 1024 * 1024;
/// Selected roots, exclusion patterns and users.
pub const MAX_ROOTS: usize = 128;
pub const MAX_EXCLUDES: usize = 128;
pub const MAX_USERS: usize = 64;
/// Path and component length in bytes.
pub const MAX_PATH_BYTES: usize = 4096;
pub const MAX_COMPONENT_BYTES: usize = 255;
/// Record payload caps.
pub const MAX_HEADER_JSON: usize = 64 * 1024;
pub const MAX_ENTRY_JSON: usize = 64 * 1024;
pub const MAX_ACCOUNT_JSON: usize = 4 * 1024;
pub const MAX_HASH_BYTES: usize = 257;
pub const MAX_EXCLUSION_JSON: usize = 8 * 1024;
pub const MAX_TRAILER_JSON: usize = 4 * 1024;
/// Total ENTRY, ACCOUNT and EXCLUSION payload bytes of one artifact (design
/// §12.1, P0 audit LOW-4): bounds the metadata that inspect and
/// restore-recipe hold, whatever an artifact claims. The writer refuses an
/// entry that would cross it before anything is written (`over_limit`).
pub const MAX_METADATA_TOTAL: usize = 64 * 1024 * 1024;
/// Recipients of an artifact (OD-DSC-6).
pub const MIN_RECIPIENTS: usize = 1;
pub const MAX_RECIPIENTS: usize = 16;
/// Exclusion records per artifact: every walk record, every user and every
/// root can be excluded at most once.
pub const MAX_EXCLUSIONS: usize = MAX_WALK_RECORDS + MAX_USERS + MAX_ROOTS;
/// Timeout of one secret read command, seconds.
pub const READ_TIMEOUT_SECS: u64 = 120;
/// Whole collection run, seconds (4 h).
pub const RUN_LIMIT_SECS: u64 = 4 * 3600;
/// Extra free space required at the output beyond the planned bytes + 1 %.
pub const FREE_SPACE_MARGIN: u64 = 64 * 1024 * 1024;

/// Upper bound of the whole plaintext stream, for the bounded decryption.
pub fn max_plaintext_bytes() -> u64 {
    let rec = 5u64;
    MAGIC.len() as u64
        + rec
        + MAX_HEADER_JSON as u64
        + MAX_ENTRIES as u64 * (2 * rec + MAX_ENTRY_JSON as u64)
        + MAX_TOTAL_BYTES
        + MAX_USERS as u64 * (2 * rec + MAX_ACCOUNT_JSON as u64 + MAX_HASH_BYTES as u64)
        + MAX_EXCLUSIONS as u64 * (rec + MAX_EXCLUSION_JSON as u64)
        + rec
        + MAX_TRAILER_JSON as u64
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why an artifact or a record was refused. Fixed texts only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormatError {
    /// Fixed description.
    pub what: &'static str,
    /// Position: the number of records read before the failing one.
    pub record: Option<usize>,
}

impl FormatError {
    fn at(what: &'static str, record: usize) -> Self {
        FormatError {
            what,
            record: Some(record),
        }
    }

    fn new(what: &'static str) -> Self {
        FormatError { what, record: None }
    }
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.record {
            Some(n) => write!(
                f,
                "invalid collection artifact: {} (record {})",
                self.what, n
            ),
            None => write!(f, "invalid collection artifact: {}", self.what),
        }
    }
}

impl std::error::Error for FormatError {}

// ---------------------------------------------------------------------------
// Strict JSON: duplicate keys refused, closed key sets
// ---------------------------------------------------------------------------

/// Parse JSON into a value, refusing duplicate object keys at any depth.
fn parse_json_strict(bytes: &[u8]) -> Result<J, &'static str> {
    use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};

    struct Strict;

    impl<'de> DeserializeSeed<'de> for Strict {
        type Value = J;
        fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<J, D::Error> {
            d.deserialize_any(StrictVisitor)
        }
    }

    struct StrictVisitor;

    impl<'de> Visitor<'de> for StrictVisitor {
        type Value = J;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("JSON")
        }
        fn visit_bool<E>(self, v: bool) -> Result<J, E> {
            Ok(J::Bool(v))
        }
        fn visit_i64<E>(self, v: i64) -> Result<J, E> {
            Ok(J::from(v))
        }
        fn visit_u64<E>(self, v: u64) -> Result<J, E> {
            Ok(J::from(v))
        }
        fn visit_f64<E: serde::de::Error>(self, _v: f64) -> Result<J, E> {
            Err(E::custom("floating point numbers are not allowed"))
        }
        fn visit_str<E>(self, v: &str) -> Result<J, E> {
            Ok(J::String(v.to_string()))
        }
        fn visit_string<E>(self, v: String) -> Result<J, E> {
            Ok(J::String(v))
        }
        fn visit_unit<E>(self) -> Result<J, E> {
            Ok(J::Null)
        }
        fn visit_none<E>(self) -> Result<J, E> {
            Ok(J::Null)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<J, A::Error> {
            let mut v = Vec::new();
            while let Some(x) = a.next_element_seed(Strict)? {
                v.push(x);
            }
            Ok(J::Array(v))
        }
        fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<J, A::Error> {
            let mut m = serde_json::Map::new();
            while let Some(k) = a.next_key::<String>()? {
                if m.contains_key(&k) {
                    return Err(serde::de::Error::custom("duplicate key"));
                }
                let v = a.next_value_seed(Strict)?;
                m.insert(k, v);
            }
            Ok(J::Object(m))
        }
    }

    let mut de = serde_json::Deserializer::from_slice(bytes);
    let v = Strict
        .deserialize(&mut de)
        .map_err(|_| "a JSON payload is not valid strict JSON")?;
    de.end().map_err(|_| "a JSON payload has trailing data")?;
    Ok(v)
}

/// The object `v` must have exactly the keys `keys`.
fn exact_keys(v: &J, keys: &[&str]) -> Result<(), &'static str> {
    let J::Object(m) = v else {
        return Err("a JSON payload is not an object");
    };
    if m.len() != keys.len() || !keys.iter().all(|k| m.contains_key(*k)) {
        return Err("a JSON object has unknown or missing keys");
    }
    Ok(())
}

fn exact_keys_at(v: &J, path: &[&str], keys: &[&str]) -> Result<(), &'static str> {
    let mut cur = v;
    for p in path {
        cur = cur
            .get(*p)
            .ok_or("a JSON object has unknown or missing keys")?;
    }
    if cur.is_null() {
        return Ok(());
    }
    exact_keys(cur, keys)
}

// ---------------------------------------------------------------------------
// Record types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Purpose {
    Restore,
    Deploy,
}

impl Purpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Purpose::Restore => "restore",
            Purpose::Deploy => "deploy",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub host_label: String,
    pub host_label_generic: bool,
    /// OpenSSH fingerprint form `SHA256:<base64 without padding>` of the
    /// verified host key of the connection; `None` for a local target.
    pub ssh_host_key_sha256: Option<String>,
    pub ssh_host_key_algorithm: Option<String>,
    /// The 32 lowercase hex digits of `/etc/machine-id`, or `None`.
    pub machine_id: Option<String>,
    pub os_id: Option<String>,
    pub os_version: Option<String>,
    pub arch: Option<String>,
    pub connected_as_root: bool,
    pub sudo: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permissions {
    pub private_keys: bool,
    pub host_keys: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selections {
    pub roots: Vec<String>,
    pub excludes: Vec<String>,
    pub users: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_entries: u64,
    pub max_depth: u32,
}

impl Limits {
    pub fn v1() -> Self {
        Limits {
            max_file_bytes: MAX_FILE_BYTES,
            max_total_bytes: MAX_TOTAL_BYTES,
            max_entries: MAX_ENTRIES as u64,
            max_depth: MAX_DEPTH,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub schema: String,
    pub artifact_id: String,
    pub created_at: String,
    pub sinter_version: String,
    pub source: Source,
    pub purpose: Purpose,
    pub permissions: Permissions,
    pub selections: Selections,
    pub recipients: Vec<String>,
    pub limits: Limits,
}

const HEADER_KEYS: &[&str] = &[
    "schema",
    "artifact_id",
    "created_at",
    "sinter_version",
    "source",
    "purpose",
    "permissions",
    "selections",
    "recipients",
    "limits",
];
const SOURCE_KEYS: &[&str] = &[
    "host_label",
    "host_label_generic",
    "ssh_host_key_sha256",
    "ssh_host_key_algorithm",
    "machine_id",
    "os_id",
    "os_version",
    "arch",
    "connected_as_root",
    "sudo",
];
const PERMISSION_KEYS: &[&str] = &["private_keys", "host_keys"];
const SELECTION_KEYS: &[&str] = &["roots", "excludes", "users"];
const LIMIT_KEYS: &[&str] = &[
    "max_file_bytes",
    "max_total_bytes",
    "max_entries",
    "max_depth",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    File,
    Dir,
    Symlink,
}

/// Permission class of an entry (design §6.2). Confidentiality is uniform;
/// the class only gates permissions and restore rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    Plain,
    PrivateKey,
    HostIdentity,
    PasswordHash,
}

impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Class::Plain => "plain",
            Class::PrivateKey => "private_key",
            Class::HostIdentity => "host_identity",
            Class::PasswordHash => "password_hash",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mtime {
    pub sec: i64,
    pub nsec: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub index: u64,
    pub root: u32,
    pub path: String,
    pub kind: Kind,
    /// Four octal digits, special bits included (`"0644"`, `"1777"`).
    pub mode: String,
    pub uid: u32,
    pub gid: u32,
    pub owner: Option<String>,
    pub group: Option<String>,
    /// Regular files only.
    pub size: Option<u64>,
    pub mtime: Mtime,
    /// Symbolic links only: the recorded target text, never resolved.
    pub link_target: Option<String>,
    /// Regular files only: index of the first entry of its hard-link group
    /// (that entry carries the DATA; this one carries none).
    pub hardlink_of: Option<u64>,
    pub class: Class,
    pub acl_access: Option<Vec<String>>,
    pub acl_default: Option<Vec<String>>,
    /// Attribute name → base64 value, as captured.
    pub xattrs: BTreeMap<String, String>,
    pub selinux: Option<String>,
    pub capability_present: bool,
}

const ENTRY_KEYS: &[&str] = &[
    "index",
    "root",
    "path",
    "kind",
    "mode",
    "uid",
    "gid",
    "owner",
    "group",
    "size",
    "mtime",
    "link_target",
    "hardlink_of",
    "class",
    "acl_access",
    "acl_default",
    "xattrs",
    "selinux",
    "capability_present",
];
const MTIME_KEYS: &[&str] = &["sec", "nsec"];

impl Entry {
    /// The mode as a number (validated by the reader and the writer).
    pub fn mode_bits(&self) -> u32 {
        u32::from_str_radix(&self.mode, 8).unwrap_or(0)
    }

    /// Whether DATA follows this entry.
    pub fn carries_data(&self) -> bool {
        self.kind == Kind::File && self.hardlink_of.is_none()
    }
}

/// Recorded state of a carried user (design §7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountState {
    Hash,
    UnsupportedFormat,
    NoPassword,
    Empty,
}

/// Shadow fields 3–9 as integers or null (empty field).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowAging {
    pub last_change: Option<i64>,
    pub min_days: Option<i64>,
    pub max_days: Option<i64>,
    pub warn_days: Option<i64>,
    pub inactive_days: Option<i64>,
    pub expire_date: Option<i64>,
    pub reserved: Option<i64>,
}

const AGING_KEYS: &[&str] = &[
    "last_change",
    "min_days",
    "max_days",
    "warn_days",
    "inactive_days",
    "expire_date",
    "reserved",
];

/// Largest value accepted in a shadow aging field (2^31 - 1).
pub const MAX_AGING_VALUE: i64 = i32::MAX as i64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub group: Option<String>,
    pub home: String,
    pub shell: String,
    pub state: AccountState,
    /// Format class (`yescrypt`, `sha512crypt`, `md5crypt`, ...) or null.
    pub format: Option<String>,
    pub locked: bool,
    pub shadow_aging: ShadowAging,
}

const ACCOUNT_KEYS: &[&str] = &[
    "name",
    "uid",
    "gid",
    "group",
    "home",
    "shell",
    "state",
    "format",
    "locked",
    "shadow_aging",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExclusionKind {
    Path,
    User,
}

/// Reason codes of an exclusion or a failure (closed set).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    // Failures (counted in `failed_count`).
    ChangedDuringRead,
    GrewDuringRead,
    Unreadable,
    OverLimit,
    PermissionMissing,
    ForbiddenContent,
    RecordMismatch,
    AgingUnparsable,
    // Policy exclusions (counted in `excluded_count`), or failures when the
    // `failed` flag says so (an explicitly selected object).
    ExcludedByPattern,
    ForbiddenShadow,
    ForbiddenInode,
    ForbiddenObject,
    PasswordDatabase,
    SpecialFile,
    PseudoFilesystem,
    OtherFilesystem,
    UndecodableName,
    IdentityMixed,
    HardlinkOutsideSelection,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::ChangedDuringRead => "changed_during_read",
            Reason::GrewDuringRead => "grew_during_read",
            Reason::Unreadable => "unreadable",
            Reason::OverLimit => "over_limit",
            Reason::PermissionMissing => "permission_missing",
            Reason::ForbiddenContent => "forbidden_content",
            Reason::RecordMismatch => "record_mismatch",
            Reason::AgingUnparsable => "aging_unparsable",
            Reason::ExcludedByPattern => "excluded_by_pattern",
            Reason::ForbiddenShadow => "forbidden_shadow",
            Reason::ForbiddenInode => "forbidden_inode",
            Reason::ForbiddenObject => "forbidden_object",
            Reason::PasswordDatabase => "password_database",
            Reason::SpecialFile => "special_file",
            Reason::PseudoFilesystem => "pseudo_filesystem",
            Reason::OtherFilesystem => "other_filesystem",
            Reason::UndecodableName => "undecodable_name",
            Reason::IdentityMixed => "identity_mixed",
            Reason::HardlinkOutsideSelection => "hardlink_outside_selection",
        }
    }

    /// Reasons that are always failures, whatever was selected.
    pub fn always_failure(self) -> bool {
        matches!(
            self,
            Reason::ChangedDuringRead
                | Reason::GrewDuringRead
                | Reason::Unreadable
                | Reason::RecordMismatch
                | Reason::AgingUnparsable
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exclusion {
    pub kind: ExclusionKind,
    /// Kind `path`: the path as listed (undecodable names escaped).
    pub path: Option<String>,
    /// Kind `user`: the account name.
    pub user: Option<String>,
    pub class: Option<Class>,
    pub reason: Reason,
    /// Counted in `failed_count` (true) or `excluded_count` (false).
    pub failed: bool,
}

const EXCLUSION_KEYS: &[&str] = &["kind", "path", "user", "class", "reason", "failed"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Complete,
    Partial,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counts {
    pub entries: u64,
    pub data: u64,
    pub accounts: u64,
    pub hashes: u64,
    pub exclusions: u64,
}

const COUNT_KEYS: &[&str] = &["entries", "data", "accounts", "hashes", "exclusions"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trailer {
    pub status: Status,
    pub failed_count: u64,
    pub excluded_count: u64,
    pub counts: Counts,
    pub data_bytes: u64,
    /// SHA-256 (hex) of every plaintext byte before the trailer record.
    pub sha256: String,
}

const TRAILER_KEYS: &[&str] = &[
    "status",
    "failed_count",
    "excluded_count",
    "counts",
    "data_bytes",
    "sha256",
];

// ---------------------------------------------------------------------------
// Value rules
// ---------------------------------------------------------------------------

/// A Unicode format character listed in DESIGN §46.7, or a line/paragraph
/// separator.
fn is_format_char(c: char) -> bool {
    let u = c as u32;
    matches!(u,
        0x00AD | 0x061C | 0x180E | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x206F
        | 0xFEFF | 0xFFF9..=0xFFFB | 0xE0000..=0xE007F | 0x2028 | 0x2029)
}

/// A control character (C0, DEL, C1).
fn is_control(c: char) -> bool {
    let u = c as u32;
    u < 0x20 || u == 0x7f || (0x80..=0x9f).contains(&u)
}

/// The path rule of encrypted collection (design §9.6): absolute UTF-8,
/// normalized (no `//`, `.` or `..` component, no trailing `/` except the
/// root `/` itself, which is never a collection path), no control or format
/// character, component ≤ 255 bytes, path ≤ 4096 bytes. Spaces and non-ASCII
/// (Japanese) names are allowed.
pub fn valid_path(p: &str) -> bool {
    if !p.starts_with('/') || p.len() < 2 || p.len() > MAX_PATH_BYTES || p.ends_with('/') {
        return false;
    }
    if p.chars()
        .any(|c| is_control(c) || is_format_char(c) || c == '\\')
    {
        return false;
    }
    p[1..]
        .split('/')
        .all(|c| !c.is_empty() && c != "." && c != ".." && c.len() <= MAX_COMPONENT_BYTES)
}

/// `path` equals `root` or lies below it (whole components).
pub fn is_at_or_below(path: &str, root: &str) -> bool {
    path == root
        || (path.len() > root.len()
            && path.starts_with(root)
            && path.as_bytes()[root.len()] == b'/')
}

/// The parent of a valid path (`/` for a top-level entry).
pub fn parent_of(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &path[..i],
    }
}

fn hex_ok(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_mode(m: &str) -> bool {
    m.len() == 4 && m.bytes().all(|b| (b'0'..=b'7').contains(&b))
}

fn valid_text(s: &str, max: usize) -> bool {
    s.len() <= max && !s.chars().any(|c| is_control(c) || is_format_char(c))
}

/// A local account or group name as recorded (the `user` resource's rule is
/// applied again at restore): 1–32 bytes of `[A-Za-z0-9._-]`, optionally a
/// trailing `$`, not starting with `-`.
pub fn valid_account_name(n: &str) -> bool {
    let core = n.strip_suffix('$').unwrap_or(n);
    !core.is_empty()
        && n.len() <= 32
        && !core.starts_with('-')
        && core
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn check_header(h: &Header) -> Result<(), &'static str> {
    if h.schema != FORMAT {
        return Err("unknown header schema");
    }
    if !hex_ok(&h.artifact_id, 32) {
        return Err("bad artifact id");
    }
    if !valid_text(&h.created_at, 64) || !valid_text(&h.sinter_version, 64) {
        return Err("bad header text");
    }
    let s = &h.source;
    if !valid_text(&s.host_label, 255) || s.host_label.is_empty() {
        return Err("bad source host label");
    }
    if let Some(fp) = &s.ssh_host_key_sha256 {
        let ok = fp.strip_prefix("SHA256:").is_some_and(|b| {
            b.len() == 43
                && b.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
        });
        if !ok {
            return Err("bad source host key fingerprint");
        }
    }
    if let Some(m) = &s.machine_id {
        if !hex_ok(m, 32) {
            return Err("bad source machine id");
        }
    }
    for t in [&s.ssh_host_key_algorithm, &s.os_id, &s.os_version, &s.arch]
        .into_iter()
        .flatten()
    {
        if !valid_text(t, 128) {
            return Err("bad source text");
        }
    }
    if h.permissions.host_keys && (!h.permissions.private_keys || h.purpose != Purpose::Restore) {
        return Err("host key permission without private key permission and purpose restore");
    }
    let sel = &h.selections;
    if sel.roots.len() > MAX_ROOTS
        || sel.excludes.len() > MAX_EXCLUDES
        || sel.users.len() > MAX_USERS
    {
        return Err("too many selections");
    }
    if sel.roots.is_empty() && sel.users.is_empty() {
        return Err("nothing selected");
    }
    let mut seen = BTreeSet::new();
    for r in &sel.roots {
        if !valid_path(r) || !seen.insert(r.as_str()) {
            return Err("bad or duplicate selected root");
        }
    }
    for (i, a) in sel.roots.iter().enumerate() {
        for (j, b) in sel.roots.iter().enumerate() {
            if i != j && is_at_or_below(a, b) {
                return Err("overlapping selected roots");
            }
        }
    }
    for x in &sel.excludes {
        if !valid_text(x, MAX_PATH_BYTES) || x.is_empty() {
            return Err("bad exclusion pattern");
        }
    }
    let mut users = BTreeSet::new();
    for u in &sel.users {
        if !valid_account_name(u) || !users.insert(u.as_str()) {
            return Err("bad or duplicate selected user");
        }
    }
    if h.recipients.len() < MIN_RECIPIENTS || h.recipients.len() > MAX_RECIPIENTS {
        return Err("bad recipient count");
    }
    for r in &h.recipients {
        if !r.starts_with("age1")
            || !valid_text(r, 128)
            || crate::secrets::parse_recipients(r).is_err()
        {
            return Err("bad recipient");
        }
    }
    if h.limits != Limits::v1() {
        return Err("unknown limits");
    }
    Ok(())
}

fn check_entry_shape(e: &Entry) -> Result<(), &'static str> {
    if !valid_path(&e.path) {
        return Err("bad entry path");
    }
    if !valid_mode(&e.mode) {
        return Err("bad entry mode");
    }
    if e.mtime.nsec >= 1_000_000_000 {
        return Err("bad entry mtime");
    }
    for n in [&e.owner, &e.group].into_iter().flatten() {
        if !valid_account_name(n) {
            return Err("bad entry owner or group name");
        }
    }
    match e.kind {
        Kind::File => {
            let size = e.size.ok_or("a file entry without size")?;
            if size > MAX_FILE_BYTES {
                return Err("a file entry over the size limit");
            }
            if e.link_target.is_some() {
                return Err("a file entry with a link target");
            }
        }
        Kind::Dir => {
            if e.size.is_some() || e.link_target.is_some() || e.hardlink_of.is_some() {
                return Err("a directory entry with file or link fields");
            }
        }
        Kind::Symlink => {
            let t = e
                .link_target
                .as_deref()
                .ok_or("a link entry without target")?;
            if t.is_empty() || !valid_text(t, MAX_PATH_BYTES) {
                return Err("bad link target");
            }
            if e.size.is_some() || e.hardlink_of.is_some() {
                return Err("a link entry with file fields");
            }
        }
    }
    if e.class == Class::PasswordHash {
        return Err("a file entry with the password hash class");
    }
    for list in [&e.acl_access, &e.acl_default].into_iter().flatten() {
        if list.len() > 1024 || list.iter().any(|a| !valid_text(a, 512)) {
            return Err("bad ACL entry");
        }
    }
    if e.xattrs.len() > 256 {
        return Err("too many extended attributes");
    }
    for (k, v) in &e.xattrs {
        if !valid_text(k, 255) || k.is_empty() {
            return Err("bad extended attribute name");
        }
        if v.len() > 96 * 1024
            || !v
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        {
            return Err("bad extended attribute value");
        }
    }
    if let Some(l) = &e.selinux {
        if !valid_text(l, 4096) {
            return Err("bad SELinux label");
        }
    }
    Ok(())
}

fn check_aging(a: &ShadowAging) -> Result<(), &'static str> {
    for v in [
        a.last_change,
        a.min_days,
        a.max_days,
        a.warn_days,
        a.inactive_days,
        a.expire_date,
        a.reserved,
    ]
    .into_iter()
    .flatten()
    {
        if !(0..=MAX_AGING_VALUE).contains(&v) {
            return Err("an aging field is out of range");
        }
    }
    Ok(())
}

fn check_account(a: &Account) -> Result<(), &'static str> {
    if !valid_account_name(&a.name) {
        return Err("bad account name");
    }
    if let Some(g) = &a.group {
        if !valid_account_name(g) {
            return Err("bad account group name");
        }
    }
    if !valid_path(&a.home) && a.home != "/" {
        return Err("bad account home");
    }
    if !valid_text(&a.shell, MAX_PATH_BYTES) {
        return Err("bad account shell");
    }
    if let Some(f) = &a.format {
        if !valid_text(f, 32) || f.is_empty() {
            return Err("bad hash format class");
        }
    }
    match a.state {
        AccountState::Hash => {
            if a.format.is_none() {
                return Err("a carried hash without format");
            }
        }
        AccountState::NoPassword | AccountState::Empty => {
            if a.format.is_some() {
                return Err("a format without a hash");
            }
        }
        AccountState::UnsupportedFormat => {}
    }
    if a.state == AccountState::Empty && a.locked {
        return Err("an empty password field cannot be locked");
    }
    check_aging(&a.shadow_aging)
}

/// A carried hash: one accepted `$y$`/`$6$` hash, no lock prefix, no newline.
fn check_hash(h: &[u8]) -> Result<(), &'static str> {
    if h.is_empty() || h.len() > MAX_HASH_BYTES {
        return Err("bad hash length");
    }
    if h[0] == b'!' || h.contains(&b'\n') {
        return Err("a hash with a lock prefix or a newline");
    }
    crate::passwd_hash::parse_secret(h).map_err(|_| "not an accepted hash format")?;
    Ok(())
}

fn check_exclusion(x: &Exclusion) -> Result<(), &'static str> {
    match x.kind {
        ExclusionKind::Path => {
            let p = x.path.as_deref().ok_or("a path exclusion without path")?;
            if x.user.is_some() || p.is_empty() || !valid_text(p, 4 * MAX_PATH_BYTES) {
                return Err("bad path exclusion");
            }
        }
        ExclusionKind::User => {
            let u = x.user.as_deref().ok_or("a user exclusion without user")?;
            if x.path.is_some() || !valid_account_name(u) {
                return Err("bad user exclusion");
            }
        }
    }
    if x.reason.always_failure() && !x.failed {
        return Err("a failure reason recorded as a policy exclusion");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------

/// Serialize a record payload into a zeroizing buffer of known capacity.
fn json_payload<T: Serialize>(v: &T, cap: usize) -> Result<Zeroizing<Vec<u8>>, FormatError> {
    let mut buf = Zeroizing::new(Vec::with_capacity(cap.min(16 * 1024)));
    serde_json::to_writer(&mut *buf, v)
        .map_err(|_| FormatError::new("a record cannot be encoded"))?;
    if buf.len() > cap {
        return Err(FormatError::new("a record is larger than its limit"));
    }
    Ok(buf)
}

/// A writer that passes bytes through and keeps a SHA-256 and a byte count
/// (the ciphertext digest of the sidecar).
pub struct DigestWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    bytes: u64,
}

impl<W: Write> DigestWriter<W> {
    pub fn new(inner: W) -> Self {
        DigestWriter {
            inner,
            hasher: Sha256::new(),
            bytes: 0,
        }
    }

    /// The inner writer, the hex digest and the byte count.
    pub fn finish(self) -> (W, String, u64) {
        (self.inner, hex(&self.hasher.finalize()), self.bytes)
    }
}

impl<W: Write> Write for DigestWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

/// SHA-256 (hex) of a file's bytes, streamed (the ciphertext digest).
pub fn sha256_reader<R: Read>(mut r: R) -> std::io::Result<(String, u64)> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut n_total = 0u64;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        n_total += n as u64;
    }
    Ok((hex(&h.finalize()), n_total))
}

// ---------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WState {
    /// Nothing written yet: the header comes first.
    Start,
    /// Between records.
    Body,
    /// A regular-file ENTRY was written: its DATA comes next.
    NeedData { size: u64 },
    /// An ACCOUNT with state `hash` was written: its HASH comes next.
    NeedHash,
    /// The trailer was written.
    Done,
}

/// Writes a container into `W` (normally the age [`crate::secrets::StreamEncryptor`]).
/// Enforces the order and the caps of the format, so a well-formed artifact
/// is the only thing it can produce.
pub struct ContainerWriter<W: Write> {
    out: W,
    hasher: Sha256,
    state: WState,
    counts: Counts,
    data_bytes: u64,
    failed: u64,
    excluded: u64,
    roots: Vec<String>,
    next_index: u64,
    /// path → (kind, size) of every entry written so far (metadata only).
    seen: BTreeMap<String, (Kind, Option<u64>)>,
    file_sizes: BTreeMap<u64, u64>,
    /// ENTRY, ACCOUNT and EXCLUSION payload bytes written so far.
    meta_bytes: usize,
}

impl<W: Write> fmt::Debug for ContainerWriter<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ContainerWriter({} entries)", self.counts.entries)
    }
}

impl<W: Write> ContainerWriter<W> {
    /// Start a container: the magic and the HEADER.
    pub fn new(out: W, header: &Header) -> Result<Self, FormatError> {
        check_header(header).map_err(FormatError::new)?;
        let mut w = ContainerWriter {
            out,
            hasher: Sha256::new(),
            state: WState::Start,
            counts: Counts::default(),
            data_bytes: 0,
            failed: 0,
            excluded: 0,
            roots: header.selections.roots.clone(),
            next_index: 0,
            seen: BTreeMap::new(),
            file_sizes: BTreeMap::new(),
            meta_bytes: 0,
        };
        w.raw(MAGIC)?;
        let p = json_payload(header, MAX_HEADER_JSON)?;
        w.record(REC_HEADER, &p)?;
        w.state = WState::Body;
        Ok(w)
    }

    fn raw(&mut self, b: &[u8]) -> Result<(), FormatError> {
        self.out
            .write_all(b)
            .map_err(|_| FormatError::new("the artifact could not be written"))?;
        self.hasher.update(b);
        Ok(())
    }

    fn record(&mut self, t: u8, payload: &[u8]) -> Result<(), FormatError> {
        let len =
            u32::try_from(payload.len()).map_err(|_| FormatError::new("a record is too large"))?;
        let mut head = [0u8; 5];
        head[0] = t;
        head[1..].copy_from_slice(&len.to_be_bytes());
        self.raw(&head)?;
        self.raw(payload)
    }

    fn in_body(&self) -> Result<(), FormatError> {
        if self.state != WState::Body {
            return Err(FormatError::new("records written out of order"));
        }
        Ok(())
    }

    /// The index the next entry must carry.
    pub fn next_index(&self) -> u64 {
        self.next_index
    }

    /// Paths written so far with their kind (metadata).
    pub fn written(&self) -> &BTreeMap<String, (Kind, Option<u64>)> {
        &self.seen
    }

    /// Write an ENTRY. A regular file without `hardlink_of` must be followed
    /// by [`Self::data`].
    pub fn entry(&mut self, e: &Entry) -> Result<(), FormatError> {
        self.in_body()?;
        let p = self.entry_payload(e)?;
        self.record(REC_ENTRY, &p)?;
        self.meta_bytes += p.len();
        self.seen.insert(e.path.clone(), (e.kind, e.size));
        if e.kind == Kind::File {
            self.file_sizes.insert(e.index, e.size.unwrap_or(0));
        }
        self.counts.entries += 1;
        self.next_index += 1;
        if e.carries_data() {
            self.state = WState::NeedData {
                size: e.size.unwrap_or(0),
            };
        }
        Ok(())
    }

    /// Every shape and limit check of [`Self::entry`], with nothing written
    /// (P0 audit MEDIUM-1): a refusal here is an `over_limit` exclusion; an
    /// error of [`Self::entry`] after this passed is a write failure, which
    /// the collection treats as fatal (nothing is published).
    pub fn entry_fits(&self, e: &Entry) -> Result<(), FormatError> {
        self.entry_payload(e).map(drop)
    }

    fn entry_payload(&self, e: &Entry) -> Result<Zeroizing<Vec<u8>>, FormatError> {
        check_entry_shape(e).map_err(FormatError::new)?;
        if e.index != self.next_index {
            return Err(FormatError::new("entry index out of sequence"));
        }
        if self.counts.entries as usize >= MAX_ENTRIES {
            return Err(FormatError::new("too many entries"));
        }
        check_entry_place(e, &self.roots, &self.seen, &self.file_sizes)
            .map_err(FormatError::new)?;
        let p = json_payload(e, MAX_ENTRY_JSON)?;
        self.meta_room(p.len())?;
        Ok(p)
    }

    fn meta_room(&self, n: usize) -> Result<(), FormatError> {
        if self.meta_bytes + n > MAX_METADATA_TOTAL {
            return Err(FormatError::new("metadata over the artifact limit"));
        }
        Ok(())
    }

    /// Write the DATA of the file entry just written.
    pub fn data(&mut self, bytes: &[u8]) -> Result<(), FormatError> {
        let WState::NeedData { size } = self.state else {
            return Err(FormatError::new("data without a file entry"));
        };
        if bytes.len() as u64 != size {
            return Err(FormatError::new("data length differs from the entry size"));
        }
        if self.data_bytes + size > MAX_TOTAL_BYTES {
            return Err(FormatError::new("total data over the artifact limit"));
        }
        self.record(REC_DATA, bytes)?;
        self.data_bytes += size;
        self.counts.data += 1;
        self.state = WState::Body;
        Ok(())
    }

    /// Write an ACCOUNT; with state `hash` it must be followed by [`Self::hash`].
    pub fn account(&mut self, a: &Account) -> Result<(), FormatError> {
        self.in_body()?;
        check_account(a).map_err(FormatError::new)?;
        if self.counts.accounts as usize >= MAX_USERS {
            return Err(FormatError::new("too many accounts"));
        }
        let p = json_payload(a, MAX_ACCOUNT_JSON)?;
        self.meta_room(p.len())?;
        self.record(REC_ACCOUNT, &p)?;
        self.meta_bytes += p.len();
        self.counts.accounts += 1;
        if a.state == AccountState::Hash {
            self.state = WState::NeedHash;
        }
        Ok(())
    }

    /// Write the HASH of the account just written (no lock prefix).
    pub fn hash(&mut self, h: &[u8]) -> Result<(), FormatError> {
        if self.state != WState::NeedHash {
            return Err(FormatError::new("hash without an account"));
        }
        check_hash(h).map_err(FormatError::new)?;
        self.record(REC_HASH, h)?;
        self.counts.hashes += 1;
        self.state = WState::Body;
        Ok(())
    }

    /// Write an EXCLUSION.
    pub fn exclusion(&mut self, x: &Exclusion) -> Result<(), FormatError> {
        self.in_body()?;
        check_exclusion(x).map_err(FormatError::new)?;
        if self.counts.exclusions as usize >= MAX_EXCLUSIONS {
            return Err(FormatError::new("too many exclusions"));
        }
        let p = json_payload(x, MAX_EXCLUSION_JSON)?;
        self.meta_room(p.len())?;
        self.record(REC_EXCLUSION, &p)?;
        self.meta_bytes += p.len();
        self.counts.exclusions += 1;
        if x.failed {
            self.failed += 1;
        } else {
            self.excluded += 1;
        }
        Ok(())
    }

    /// The failures written so far.
    pub fn failed_count(&self) -> u64 {
        self.failed
    }

    /// Total DATA bytes written so far.
    pub fn data_bytes(&self) -> u64 {
        self.data_bytes
    }

    /// Write the TRAILER and return the inner writer. The status is
    /// `partial` exactly when a failure was recorded.
    pub fn finish(mut self) -> Result<(W, Trailer), FormatError> {
        self.in_body()?;
        let digest = hex(&self.hasher.clone().finalize());
        let t = Trailer {
            status: if self.failed > 0 {
                Status::Partial
            } else {
                Status::Complete
            },
            failed_count: self.failed,
            excluded_count: self.excluded,
            counts: self.counts,
            data_bytes: self.data_bytes,
            sha256: digest,
        };
        let p = json_payload(&t, MAX_TRAILER_JSON)?;
        self.record(REC_TRAILER, &p)?;
        self.state = WState::Done;
        Ok((self.out, t))
    }
}

/// Placement rules shared by the writer and the reader: the path lies at or
/// below its root, is new, and (unless it is the root itself) its parent is
/// a directory entry listed before it; a hard link points to an earlier
/// file entry of the same size.
fn check_entry_place(
    e: &Entry,
    roots: &[String],
    seen: &BTreeMap<String, (Kind, Option<u64>)>,
    file_sizes: &BTreeMap<u64, u64>,
) -> Result<(), &'static str> {
    let root = roots
        .get(e.root as usize)
        .ok_or("an entry names an unknown root")?;
    if !is_at_or_below(&e.path, root) {
        return Err("an entry is not below its root");
    }
    if seen.contains_key(&e.path) {
        return Err("duplicate entry path");
    }
    if e.path != *root {
        match seen.get(parent_of(&e.path)) {
            Some((Kind::Dir, _)) => {}
            Some(_) => return Err("an entry below a non-directory entry"),
            None => return Err("an entry whose parent directory was not listed before it"),
        }
    }
    if let Some(first) = e.hardlink_of {
        if first >= e.index {
            return Err("a hard link pointing forward");
        }
        match file_sizes.get(&first) {
            Some(sz) if Some(*sz) == e.size => {}
            _ => return Err("a hard link to a missing or different file entry"),
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Reader
// ---------------------------------------------------------------------------

/// One record of a container.
pub enum Record {
    Header(Box<Header>),
    Entry(Box<Entry>),
    Data(Zeroizing<Vec<u8>>),
    Account(Box<Account>),
    Hash(Zeroizing<Vec<u8>>),
    Exclusion(Box<Exclusion>),
    Trailer(Box<Trailer>),
}

impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Record::Header(_) => f.write_str("Header(..)"),
            Record::Entry(e) => write!(f, "Entry(index {})", e.index),
            Record::Data(d) => write!(f, "Data({} bytes)", d.len()),
            Record::Account(_) => f.write_str("Account(..)"),
            Record::Hash(_) => f.write_str("Hash([redacted])"),
            Record::Exclusion(_) => f.write_str("Exclusion(..)"),
            Record::Trailer(_) => f.write_str("Trailer(..)"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RState {
    Start,
    Body,
    NeedData { size: u64 },
    NeedHash,
    Done,
    Failed,
}

/// Streaming strict reader of a container.
pub struct ContainerReader<R: Read> {
    input: R,
    hasher: Sha256,
    state: RState,
    records: usize,
    counts: Counts,
    data_bytes: u64,
    failed: u64,
    excluded: u64,
    roots: Vec<String>,
    next_index: u64,
    seen: BTreeMap<String, (Kind, Option<u64>)>,
    file_sizes: BTreeMap<u64, u64>,
    header: Option<Header>,
    trailer: Option<Trailer>,
    /// ENTRY, ACCOUNT and EXCLUSION payload bytes read so far.
    meta_bytes: usize,
}

impl<R: Read> fmt::Debug for ContainerReader<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ContainerReader({} records)", self.records)
    }
}

impl<R: Read> ContainerReader<R> {
    pub fn new(input: R) -> Self {
        ContainerReader {
            input,
            hasher: Sha256::new(),
            state: RState::Start,
            records: 0,
            counts: Counts::default(),
            data_bytes: 0,
            failed: 0,
            excluded: 0,
            roots: Vec::new(),
            next_index: 0,
            seen: BTreeMap::new(),
            file_sizes: BTreeMap::new(),
            header: None,
            trailer: None,
            meta_bytes: 0,
        }
    }

    /// The header, once read.
    pub fn header(&self) -> Option<&Header> {
        self.header.as_ref()
    }

    /// Paths, kinds and sizes of every entry read so far.
    pub fn entries_seen(&self) -> &BTreeMap<String, (Kind, Option<u64>)> {
        &self.seen
    }

    fn fail(&mut self, what: &'static str) -> FormatError {
        self.state = RState::Failed;
        FormatError::at(what, self.records)
    }

    fn read_exact_hashed(&mut self, buf: &mut [u8]) -> Result<(), FormatError> {
        if self.input.read_exact(buf).is_err() {
            return Err(self.fail("the artifact is truncated, corrupt or cannot be decrypted"));
        }
        Ok(())
    }

    /// Read the next record; `Ok(None)` never happens before the trailer:
    /// the end of the stream before the trailer is an error.
    pub fn next_record(&mut self) -> Result<Option<Record>, FormatError> {
        match self.state {
            RState::Failed => {
                return Err(FormatError::at(
                    "the artifact was already refused",
                    self.records,
                ))
            }
            RState::Done => return Ok(None),
            RState::Start => {
                let mut m = [0u8; 8];
                self.read_exact_hashed(&mut m)?;
                if &m != MAGIC {
                    return Err(self.fail("not a sinter-collect/1 container"));
                }
                self.hasher.update(m);
            }
            _ => {}
        }
        let mut head = [0u8; 5];
        self.read_exact_hashed(&mut head)?;
        let t = head[0];
        let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        let cap = match t {
            REC_HEADER => MAX_HEADER_JSON,
            REC_ENTRY => MAX_ENTRY_JSON,
            REC_DATA => MAX_FILE_BYTES as usize,
            REC_ACCOUNT => MAX_ACCOUNT_JSON,
            REC_HASH => MAX_HASH_BYTES,
            REC_EXCLUSION => MAX_EXCLUSION_JSON,
            REC_TRAILER => MAX_TRAILER_JSON,
            _ => return Err(self.fail("unknown record type")),
        };
        if len > cap {
            return Err(self.fail("a record is longer than its limit"));
        }
        // Order checks before the payload is read.
        match (self.state, t) {
            (RState::Start, REC_HEADER) => {}
            (RState::Start, _) => return Err(self.fail("the first record is not the header")),
            (RState::NeedData { size }, REC_DATA) => {
                if len as u64 != size {
                    return Err(self.fail("data length differs from the entry size"));
                }
            }
            (RState::NeedData { .. }, _) => return Err(self.fail("a file entry without its data")),
            (RState::NeedHash, REC_HASH) => {}
            (RState::NeedHash, _) => return Err(self.fail("an account without its hash")),
            (RState::Body, REC_HEADER) => return Err(self.fail("a second header")),
            (RState::Body, REC_DATA) => return Err(self.fail("data without a file entry")),
            (RState::Body, REC_HASH) => return Err(self.fail("a hash without an account")),
            (RState::Body, _) => {}
            (RState::Done | RState::Failed, _) => unreachable!("handled above"),
        }
        if t == REC_DATA && self.data_bytes + len as u64 > MAX_TOTAL_BYTES {
            return Err(self.fail("total data over the artifact limit"));
        }
        if matches!(t, REC_ENTRY | REC_ACCOUNT | REC_EXCLUSION) {
            if self.meta_bytes + len > MAX_METADATA_TOTAL {
                return Err(self.fail("metadata over the artifact limit"));
            }
            self.meta_bytes += len;
        }
        let mut payload = Zeroizing::new(vec![0u8; len]);
        self.read_exact_hashed(&mut payload)?;
        if t != REC_TRAILER {
            self.hasher.update(head);
            self.hasher.update(&payload[..]);
        }
        let rec = self.decode(t, payload)?;
        self.records += 1;
        Ok(Some(rec))
    }

    fn json(&mut self, payload: &[u8], keys: &[&str]) -> Result<J, FormatError> {
        let v = match parse_json_strict(payload) {
            Ok(v) => v,
            Err(w) => return Err(self.fail(w)),
        };
        if let Err(w) = exact_keys(&v, keys) {
            return Err(self.fail(w));
        }
        Ok(v)
    }

    fn typed<T: for<'de> Deserialize<'de>>(&mut self, v: J) -> Result<T, FormatError> {
        serde_json::from_value(v).map_err(|_| self.fail("a record has a field of the wrong type"))
    }

    fn decode(&mut self, t: u8, payload: Zeroizing<Vec<u8>>) -> Result<Record, FormatError> {
        match t {
            REC_HEADER => {
                let v = self.json(&payload, HEADER_KEYS)?;
                for (p, k) in [
                    (&["source"][..], SOURCE_KEYS),
                    (&["permissions"][..], PERMISSION_KEYS),
                    (&["selections"][..], SELECTION_KEYS),
                    (&["limits"][..], LIMIT_KEYS),
                ] {
                    if let Err(w) = exact_keys_at(&v, p, k) {
                        return Err(self.fail(w));
                    }
                }
                let h: Header = self.typed(v)?;
                if let Err(w) = check_header(&h) {
                    return Err(self.fail(w));
                }
                self.roots = h.selections.roots.clone();
                self.header = Some(h.clone());
                self.state = RState::Body;
                Ok(Record::Header(Box::new(h)))
            }
            REC_ENTRY => {
                let v = self.json(&payload, ENTRY_KEYS)?;
                if let Err(w) = exact_keys_at(&v, &["mtime"], MTIME_KEYS) {
                    return Err(self.fail(w));
                }
                let e: Entry = self.typed(v)?;
                if let Err(w) = check_entry_shape(&e) {
                    return Err(self.fail(w));
                }
                if e.index != self.next_index {
                    return Err(self.fail("entry index out of sequence"));
                }
                if self.counts.entries as usize >= MAX_ENTRIES {
                    return Err(self.fail("too many entries"));
                }
                if let Err(w) = check_entry_place(&e, &self.roots, &self.seen, &self.file_sizes) {
                    return Err(self.fail(w));
                }
                if e.class == Class::HostIdentity {
                    let p = self.header.as_ref().map(|h| h.permissions);
                    if !p.is_some_and(|p| p.host_keys && p.private_keys) {
                        return Err(self.fail("a host identity entry without its permission"));
                    }
                }
                if e.class == Class::PrivateKey
                    && !self
                        .header
                        .as_ref()
                        .is_some_and(|h| h.permissions.private_keys)
                {
                    return Err(self.fail("a private key entry without its permission"));
                }
                self.seen.insert(e.path.clone(), (e.kind, e.size));
                if e.kind == Kind::File {
                    self.file_sizes.insert(e.index, e.size.unwrap_or(0));
                }
                self.counts.entries += 1;
                self.next_index += 1;
                if e.carries_data() {
                    self.state = RState::NeedData {
                        size: e.size.unwrap_or(0),
                    };
                }
                Ok(Record::Entry(Box::new(e)))
            }
            REC_DATA => {
                self.data_bytes += payload.len() as u64;
                self.counts.data += 1;
                self.state = RState::Body;
                Ok(Record::Data(payload))
            }
            REC_ACCOUNT => {
                let v = self.json(&payload, ACCOUNT_KEYS)?;
                if let Err(w) = exact_keys_at(&v, &["shadow_aging"], AGING_KEYS) {
                    return Err(self.fail(w));
                }
                let a: Account = self.typed(v)?;
                if let Err(w) = check_account(&a) {
                    return Err(self.fail(w));
                }
                if self.counts.accounts as usize >= MAX_USERS {
                    return Err(self.fail("too many accounts"));
                }
                let selected = self
                    .header
                    .as_ref()
                    .is_some_and(|h| h.selections.users.contains(&a.name));
                if !selected {
                    return Err(self.fail("an account that was not selected"));
                }
                self.counts.accounts += 1;
                if a.state == AccountState::Hash {
                    self.state = RState::NeedHash;
                }
                Ok(Record::Account(Box::new(a)))
            }
            REC_HASH => {
                if let Err(w) = check_hash(&payload) {
                    return Err(self.fail(w));
                }
                self.counts.hashes += 1;
                self.state = RState::Body;
                Ok(Record::Hash(payload))
            }
            REC_EXCLUSION => {
                let v = self.json(&payload, EXCLUSION_KEYS)?;
                let x: Exclusion = self.typed(v)?;
                if let Err(w) = check_exclusion(&x) {
                    return Err(self.fail(w));
                }
                if self.counts.exclusions as usize >= MAX_EXCLUSIONS {
                    return Err(self.fail("too many exclusions"));
                }
                self.counts.exclusions += 1;
                if x.failed {
                    self.failed += 1;
                } else {
                    self.excluded += 1;
                }
                Ok(Record::Exclusion(Box::new(x)))
            }
            REC_TRAILER => {
                let v = self.json(&payload, TRAILER_KEYS)?;
                if let Err(w) = exact_keys_at(&v, &["counts"], COUNT_KEYS) {
                    return Err(self.fail(w));
                }
                let tr: Trailer = self.typed(v)?;
                let digest = hex(&self.hasher.clone().finalize());
                let status_ok = match tr.status {
                    Status::Partial => tr.failed_count > 0,
                    Status::Complete => tr.failed_count == 0,
                };
                if !status_ok {
                    return Err(self.fail("the trailer status does not match its failure count"));
                }
                if tr.counts != self.counts
                    || tr.failed_count != self.failed
                    || tr.excluded_count != self.excluded
                    || tr.data_bytes != self.data_bytes
                    || tr.sha256 != digest
                {
                    return Err(self.fail("the trailer does not match the records"));
                }
                self.trailer = Some(tr.clone());
                self.state = RState::Done;
                Ok(Record::Trailer(Box::new(tr)))
            }
            _ => Err(self.fail("unknown record type")),
        }
    }

    /// After the trailer: the stream must end here (no trailing bytes, and
    /// the age stream must report its authenticated end).
    pub fn finish(mut self) -> Result<Trailer, FormatError> {
        if self.state != RState::Done {
            return Err(FormatError::at(
                "the artifact ended before its trailer",
                self.records,
            ));
        }
        let mut probe = [0u8; 1];
        match self.input.read(&mut probe) {
            Ok(0) => {}
            Ok(_) => {
                return Err(FormatError::at(
                    "trailing bytes after the trailer",
                    self.records,
                ))
            }
            Err(_) => {
                return Err(FormatError::at(
                    "the artifact is truncated, corrupt or cannot be decrypted",
                    self.records,
                ))
            }
        }
        self.trailer
            .take()
            .ok_or(FormatError::new("the artifact ended before its trailer"))
    }
}

// ---------------------------------------------------------------------------
// Sidecar
// ---------------------------------------------------------------------------

/// The plaintext sidecar `<artifact>.meta.json` (design §8.1): no host
/// label, path, user name, count, size or plaintext digest. Not trusted for
/// anything security-relevant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sidecar {
    pub schema: String,
    pub artifact_id: String,
    pub format: String,
    pub sinter_version: String,
    pub created_at: String,
    pub recipients: Vec<String>,
    pub ciphertext_sha256: String,
    pub ciphertext_bytes: u64,
}

const SIDECAR_KEYS: &[&str] = &[
    "schema",
    "artifact_id",
    "format",
    "sinter_version",
    "created_at",
    "recipients",
    "ciphertext_sha256",
    "ciphertext_bytes",
];

/// Largest sidecar text accepted.
pub const MAX_SIDECAR_BYTES: usize = 16 * 1024;

impl Sidecar {
    pub fn new(header: &Header, ciphertext_sha256: String, ciphertext_bytes: u64) -> Self {
        Sidecar {
            schema: SIDECAR_SCHEMA.to_string(),
            artifact_id: header.artifact_id.clone(),
            format: FORMAT.to_string(),
            sinter_version: header.sinter_version.clone(),
            created_at: header.created_at.clone(),
            recipients: header.recipients.clone(),
            ciphertext_sha256,
            ciphertext_bytes,
        }
    }

    pub fn to_text(&self) -> String {
        let mut s = serde_json::to_string_pretty(self).expect("sidecar serializes");
        s.push('\n');
        s
    }

    /// Strict parse (closed keys, duplicates refused).
    pub fn parse(text: &[u8]) -> Result<Sidecar, FormatError> {
        if text.len() > MAX_SIDECAR_BYTES {
            return Err(FormatError::new("the sidecar is too large"));
        }
        let v = parse_json_strict(text).map_err(FormatError::new)?;
        exact_keys(&v, SIDECAR_KEYS).map_err(FormatError::new)?;
        let s: Sidecar =
            serde_json::from_value(v).map_err(|_| FormatError::new("bad sidecar field"))?;
        if s.schema != SIDECAR_SCHEMA || s.format != FORMAT {
            return Err(FormatError::new("unknown sidecar schema"));
        }
        if !hex_ok(&s.artifact_id, 32) || !hex_ok(&s.ciphertext_sha256, 64) {
            return Err(FormatError::new("bad sidecar digest or id"));
        }
        if s.recipients.is_empty() || s.recipients.len() > MAX_RECIPIENTS {
            return Err(FormatError::new("bad sidecar recipients"));
        }
        Ok(s)
    }
}

/// The sidecar path of an artifact: `<artifact>.meta.json`.
pub fn sidecar_path(artifact: &std::path::Path) -> std::path::PathBuf {
    let mut s = artifact.as_os_str().to_os_string();
    s.push(".meta.json");
    std::path::PathBuf::from(s)
}

/// A fresh 128-bit artifact id (hex) from the operating system's random
/// source.
pub fn new_artifact_id() -> std::io::Result<String> {
    let mut b = [0u8; 16];
    let mut f = std::fs::File::open("/dev/urandom")?;
    f.read_exact(&mut b)?;
    Ok(hex(&b))
}

/// OpenSSH fingerprint form (`SHA256:<base64 without padding>`) of a host
/// key SHA-256 given as hex (the executor's form).
pub fn ssh_fingerprint_from_hex(hex_digest: &str) -> Option<String> {
    if !hex_ok(hex_digest, 64) {
        return None;
    }
    let bytes: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&hex_digest[2 * i..2 * i + 2], 16).unwrap_or(0))
        .collect();
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::from("SHA256:");
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(T[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(T[n as usize & 63] as char);
        }
    }
    Some(out)
}

/// Read and validate a whole artifact from a decrypted stream, calling `f`
/// for every record (test and `inspect` helper). Nothing may be acted upon
/// unless this returns `Ok`.
pub fn read_all<R: Read>(
    input: R,
    mut f: impl FnMut(&Record),
) -> Result<(Header, Trailer), FormatError> {
    let mut r = ContainerReader::new(input);
    let mut header = None;
    while let Some(rec) = r.next_record()? {
        if let Record::Header(h) = &rec {
            header = Some((**h).clone());
        }
        f(&rec);
    }
    let t = r.finish()?;
    Ok((header.ok_or(FormatError::new("no header"))?, t))
}

#[cfg(test)]
#[path = "collect_format_tests.rs"]
mod tests;
