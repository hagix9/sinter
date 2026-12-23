//! The third-party trust store `third-party.toml` and the development store
//! `dev/dev.toml` (ADR 0011 §9; G-DESIGN-R4-DELTA §2–§3; v1.19.0 G-1 S3).
//!
//! `third-party.toml` is the only trust source of the signed tier (R4-D1):
//! it holds the publisher keys (L1, with their state), the package pins, the
//! catalog approvals (L2) and the mutate grants (L3), key rotations,
//! tombstones and the highest installed version per id. No other file
//! (`publishers`, `*.prev`, temporary names) is read to decide anything.
//!
//! * **Tuple binding (R3-G01, R4-D3).** A pin, its L2 and its L3 each carry
//!   the tuple (id, version, catalog_sha256, key). [`admit`] accepts a plugin
//!   only when the three match exactly in one snapshot; any other record for
//!   the same id and version refuses the plugin (fail closed). Each granted
//!   operation also carries `def_sha256`, the SHA-256 of the canonical form
//!   of its definition ([`def_sha256`]); [`check_against_catalog`] recomputes
//!   it from the catalog bytes the loader verified and refuses a difference.
//!   A new key, a re-signature or a changed definition therefore never
//!   inherits an approval: it is a different tuple.
//! * **Allowed signers in memory (R4-D1).** [`verify_signature`] builds the
//!   one-line `allowed_signers` content for the signing key from the store
//!   and hands it to the shared SSHSIG code, which writes it only to its
//!   private 0700 directory for `ssh-keygen -Y verify`.
//! * **One commit per command (Δ §3).** [`commit`] re-reads the store under
//!   the caller's `.lock`, refuses when it changed since the plan (digest or
//!   `generation`), saves the previous bytes as `.prev`, and replaces the
//!   store by rename (file and directory fsynced); the new `generation` is
//!   the old one plus one. [`ensure_dir`] fsyncs the parent of every
//!   directory it creates.
//! * **Fail closed.** A store that does not parse, exceeds a limit, or holds
//!   malformed or duplicate records is refused as a whole ([`parse`]).
//!
//! Not read by the loader yet (stage S4) and not written by any command yet
//! (stages S5/S6).

use super::format::{CatalogFile, OpDef};
use super::package::{self, Package};
use super::protect::{sha256_hex, DirLock, Entry, TrustedDir, WriteFailure};
use super::verify::{self, id_ok, op_id_ok, sha256_ok, version_ok};
use crate::error::{Result, SinterError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// The signed store, at the plugin root.
pub const STORE: &str = "third-party.toml";
/// The previous content of [`STORE`] (never read to decide anything).
pub const STORE_PREV: &str = "third-party.toml.prev";
/// The data directory of the signed store.
pub const DATA_DIR: &str = "third-party";
/// The development store directory and its files.
pub const DEV_DIR: &str = "dev";
pub const DEV_STORE: &str = "dev.toml";
pub const DEV_STORE_PREV: &str = "dev.toml.prev";
/// The `key` of every record of the development store.
pub const UNSIGNED: &str = "unsigned";
/// The only store format this Sinter reads.
pub const STORE_FORMAT: u32 = 1;

const MAX_ENTRIES: usize = 64;
const MAX_OPS: usize = 48;
const MAX_KEYS: usize = 32;
const MAX_ACTIVE_KEYS_PER_PUBLISHER: usize = 4;
const MAX_PROGRAM: usize = 128;
const HEADER: &str = "# Written by `sinter plugin` commands. Do not edit: an inconsistent record refuses the plugins it names.\n";

fn refuse(msg: impl Into<String>) -> SinterError {
    SinterError::schema(format!("plugin trust store: {}", msg.into()))
}

/// Which store a file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `third-party.toml` (signed packages).
    ThirdParty,
    /// `dev/dev.toml` (unsigned, development only).
    Dev,
}

impl Kind {
    pub fn file(self) -> &'static str {
        match self {
            Kind::ThirdParty => STORE,
            Kind::Dev => DEV_STORE,
        }
    }
    pub fn prev(self) -> &'static str {
        match self {
            Kind::ThirdParty => STORE_PREV,
            Kind::Dev => DEV_STORE_PREV,
        }
    }
}

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyState {
    Active,
    Retired,
    Revoked,
}

/// L1: a publisher key and its state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublisherKey {
    pub publisher: String,
    /// SHA-256 hex of the public key blob (`sshsig::fingerprint`).
    pub key: String,
    /// `<type> <base64>`: the key itself (the allowed_signers source).
    pub pubkey: String,
    pub state: KeyState,
    pub added_at: String,
    pub state_changed_at: String,
}

/// The pin of an installed `id@version`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub id: String,
    pub version: String,
    pub publisher: String,
    pub key: String,
    pub manifest_sha256: String,
    /// Absent in the development store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_sha256: Option<String>,
    pub catalog_sha256: String,
    pub plugin_sha256: String,
    pub plugin_format: u32,
    pub installed_at: String,
}

/// L2: the approval of a catalog's programs and argv, and the observe
/// attestation, for one tuple.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogApproval {
    pub id: String,
    pub version: String,
    pub catalog_sha256: String,
    pub key: String,
    #[serde(default)]
    pub attested_observe: Vec<String>,
    /// The programs shown when this was approved (recomputed at load).
    #[serde(default)]
    pub programs: Vec<String>,
    pub approved_at: String,
}

/// One allowed mutate operation and the digest of its definition.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantedOp {
    pub op: String,
    pub def_sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GrantedBy {
    Install,
    Update,
    UpdateKeep,
    Permit,
}

/// L3: the mutate operations allowed for one tuple.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutateGrant {
    pub id: String,
    pub version: String,
    pub catalog_sha256: String,
    pub key: String,
    pub ops: Vec<GrantedOp>,
    pub granted_at: String,
    pub granted_by: GrantedBy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRotation {
    pub publisher: String,
    pub from: String,
    pub to: String,
    /// The manifest digest that announced it, or `manual`.
    pub announced_in: String,
    pub confirmed_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tombstone {
    pub id: String,
    pub version: String,
    pub key: String,
    pub manifest_sha256: String,
    /// The stored signature's digest (signed store; G1-N07): an interrupted
    /// remove, run again, removes the signature file only with these bytes.
    /// Absent in the development store and in tombstones written before R6.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_sha256: Option<String>,
    pub catalog_sha256: String,
    pub plugin_sha256: String,
    pub removed_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HighWater {
    pub id: String,
    pub version: String,
}

/// A store file (both kinds have this shape; the development store has no
/// publisher keys and no rotations, and every `key` is [`UNSIGNED`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Store {
    pub format: u32,
    /// Increases by one with every commit (Δ-5).
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub publisher_key: Vec<PublisherKey>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package: Vec<Pin>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub catalog_approval: Vec<CatalogApproval>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mutate_grant: Vec<MutateGrant>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_rotation: Vec<KeyRotation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tombstone: Vec<Tombstone>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub high_water: Vec<HighWater>,
}

impl Default for Store {
    fn default() -> Self {
        Store {
            format: STORE_FORMAT,
            generation: 0,
            publisher_key: Vec::new(),
            package: Vec::new(),
            catalog_approval: Vec::new(),
            mutate_grant: Vec::new(),
            key_rotation: Vec::new(),
            tombstone: Vec::new(),
            high_water: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Parsing and validation (whole-store fail closed)
// ---------------------------------------------------------------------------

/// `YYYY-MM-DDTHH:MM:SSZ`.
pub fn timestamp_ok(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 20
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            10 => *c == b'T',
            13 | 16 => *c == b':',
            19 => *c == b'Z',
            _ => c.is_ascii_digit(),
        })
}

/// The current time in the store's form.
pub fn now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    crate::discover::rfc3339(secs)
}

fn key_ok(kind: Kind, k: &str) -> bool {
    match kind {
        Kind::ThirdParty => sha256_ok(k),
        Kind::Dev => k == UNSIGNED,
    }
}

fn publisher_ok(kind: Kind, p: &str) -> bool {
    match kind {
        Kind::ThirdParty => crate::sshsig::principal_ok(p),
        Kind::Dev => p == UNSIGNED,
    }
}

fn program_ok(p: &str) -> bool {
    p.starts_with('/') && p.len() <= MAX_PROGRAM && package::text_ok(p) && !p.contains(' ')
}

fn distinct_ops(list: &[String], what: &str) -> Result<()> {
    if list.len() > MAX_OPS {
        return Err(refuse(format!(
            "{}: more than {} operations",
            what, MAX_OPS
        )));
    }
    let mut s = BTreeSet::new();
    for op in list {
        if !op_id_ok(op) || !s.insert(op.as_str()) {
            return Err(refuse(format!(
                "{}: operation ids must be distinct [a-z][a-z0-9_]* names",
                what
            )));
        }
    }
    Ok(())
}

/// Parse and validate a store. Any problem refuses the whole store.
pub fn parse(bytes: &[u8], kind: Kind) -> Result<Store> {
    #[derive(Deserialize)]
    struct Header {
        format: u32,
    }
    let shown = kind.file();
    let text =
        std::str::from_utf8(bytes).map_err(|_| refuse(format!("{}: not valid UTF-8", shown)))?;
    let fail = |e: toml::de::Error| {
        let line = e
            .span()
            .map(|r| text[..r.start.min(text.len())].matches('\n').count() + 1)
            .unwrap_or(0);
        refuse(format!(
            "{}: invalid format (line {}): {}",
            shown,
            line,
            verify::without_values(e.message())
        ))
    };
    let h: Header = toml::from_str(text).map_err(fail)?;
    if h.format != STORE_FORMAT {
        return Err(refuse(format!(
            "{}: unsupported format {} (this Sinter reads format {})",
            shown, h.format, STORE_FORMAT
        )));
    }
    let s: Store = toml::from_str(text).map_err(fail)?;
    validate(&s, kind)?;
    Ok(s)
}

/// The structural rules of a store (see [`parse`]).
pub fn validate(s: &Store, kind: Kind) -> Result<()> {
    let f = kind.file();
    let bad = |what: &str| Err(refuse(format!("{}: {}", f, what)));
    if s.format != STORE_FORMAT {
        return bad("unsupported format");
    }
    for (n, len) in [
        ("package", s.package.len()),
        ("catalog_approval", s.catalog_approval.len()),
        ("mutate_grant", s.mutate_grant.len()),
        ("key_rotation", s.key_rotation.len()),
        ("tombstone", s.tombstone.len()),
        ("high_water", s.high_water.len()),
    ] {
        if len > MAX_ENTRIES {
            return Err(refuse(format!(
                "{}: more than {} [[{}]] entries",
                f, MAX_ENTRIES, n
            )));
        }
    }
    if kind == Kind::Dev && (!s.publisher_key.is_empty() || !s.key_rotation.is_empty()) {
        return bad("the development store has no publisher keys or key rotations");
    }
    if s.publisher_key.len() > MAX_KEYS {
        return Err(refuse(format!(
            "{}: more than {} [[publisher_key]] entries",
            f, MAX_KEYS
        )));
    }
    let mut keys = BTreeSet::new();
    let mut active: BTreeMap<&str, usize> = BTreeMap::new();
    for k in &s.publisher_key {
        if !crate::sshsig::principal_ok(&k.publisher) || !sha256_ok(&k.key) {
            return bad("[[publisher_key]]: invalid publisher or key");
        }
        let pk = package::parse_public_key(&k.pubkey).map_err(|_| {
            refuse(format!(
                "{}: [[publisher_key]] {}: invalid pubkey",
                f, k.key
            ))
        })?;
        if pk.fingerprint() != k.key {
            return Err(refuse(format!(
                "{}: [[publisher_key]] {}: pubkey does not match key",
                f, k.key
            )));
        }
        if !keys.insert(k.key.as_str()) {
            return Err(refuse(format!(
                "{}: [[publisher_key]] {} appears twice",
                f, k.key
            )));
        }
        if !timestamp_ok(&k.added_at) || !timestamp_ok(&k.state_changed_at) {
            return bad("[[publisher_key]]: invalid timestamp");
        }
        if k.state == KeyState::Active {
            let n = active.entry(k.publisher.as_str()).or_default();
            *n += 1;
            if *n > MAX_ACTIVE_KEYS_PER_PUBLISHER {
                return Err(refuse(format!(
                    "{}: publisher {} has more than {} active keys",
                    f, k.publisher, MAX_ACTIVE_KEYS_PER_PUBLISHER
                )));
            }
        }
    }
    let mut pins = BTreeSet::new();
    for p in &s.package {
        let sig_ok = match kind {
            Kind::ThirdParty => p.signature_sha256.as_deref().is_some_and(sha256_ok),
            Kind::Dev => p.signature_sha256.is_none(),
        };
        if !id_ok(&p.id)
            || !version_ok(&p.version)
            || !publisher_ok(kind, &p.publisher)
            || !key_ok(kind, &p.key)
            || !sha256_ok(&p.manifest_sha256)
            || !sig_ok
            || !sha256_ok(&p.catalog_sha256)
            || !sha256_ok(&p.plugin_sha256)
            || p.plugin_format != 1
            || !timestamp_ok(&p.installed_at)
        {
            return bad("[[package]]: invalid record");
        }
        if !pins.insert((p.id.as_str(), p.version.as_str())) {
            return Err(refuse(format!(
                "{}: [[package]] {}@{} is pinned twice",
                f, p.id, p.version
            )));
        }
    }
    for a in &s.catalog_approval {
        if !id_ok(&a.id)
            || !version_ok(&a.version)
            || !sha256_ok(&a.catalog_sha256)
            || !key_ok(kind, &a.key)
            || !timestamp_ok(&a.approved_at)
        {
            return bad("[[catalog_approval]]: invalid record");
        }
        distinct_ops(&a.attested_observe, "[[catalog_approval]] attested_observe")?;
        if a.programs.len() > MAX_OPS
            || !a.programs.iter().all(|p| program_ok(p))
            || a.programs.iter().collect::<BTreeSet<_>>().len() != a.programs.len()
        {
            return bad("[[catalog_approval]]: invalid programs");
        }
    }
    for g in &s.mutate_grant {
        if !id_ok(&g.id)
            || !version_ok(&g.version)
            || !sha256_ok(&g.catalog_sha256)
            || !key_ok(kind, &g.key)
            || !timestamp_ok(&g.granted_at)
            || g.ops.is_empty()
            || !g.ops.iter().all(|o| sha256_ok(&o.def_sha256))
        {
            return bad("[[mutate_grant]]: invalid record");
        }
        let ops: Vec<String> = g.ops.iter().map(|o| o.op.clone()).collect();
        distinct_ops(&ops, "[[mutate_grant]] ops")?;
    }
    for r in &s.key_rotation {
        if !crate::sshsig::principal_ok(&r.publisher)
            || !sha256_ok(&r.from)
            || !sha256_ok(&r.to)
            || r.from == r.to
            || !(r.announced_in == "manual" || sha256_ok(&r.announced_in))
            || !timestamp_ok(&r.confirmed_at)
        {
            return bad("[[key_rotation]]: invalid record");
        }
    }
    for t in &s.tombstone {
        let sig_ok = match kind {
            Kind::ThirdParty => t.signature_sha256.as_deref().is_none_or(sha256_ok),
            Kind::Dev => t.signature_sha256.is_none(),
        };
        if !id_ok(&t.id)
            || !version_ok(&t.version)
            || !key_ok(kind, &t.key)
            || !sig_ok
            || !sha256_ok(&t.manifest_sha256)
            || !sha256_ok(&t.catalog_sha256)
            || !sha256_ok(&t.plugin_sha256)
            || !timestamp_ok(&t.removed_at)
        {
            return bad("[[tombstone]]: invalid record");
        }
    }
    let mut hw = BTreeSet::new();
    for h in &s.high_water {
        if !id_ok(&h.id) || !version_ok(&h.version) || !hw.insert(h.id.as_str()) {
            return bad("[[high_water]]: invalid or duplicate record");
        }
    }
    Ok(())
}

fn version_key(v: &str) -> (u64, u64, u64) {
    let mut it = v.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
    (
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
    )
}

/// The store's bytes in a deterministic form (records sorted, fixed key
/// order). Validates first; refuses a store larger than the file limit.
pub fn to_bytes(s: &Store, kind: Kind) -> Result<Vec<u8>> {
    validate(s, kind)?;
    let mut s = s.clone();
    s.publisher_key
        .sort_by(|a, b| (&a.publisher, &a.key).cmp(&(&b.publisher, &b.key)));
    let tuple = |id: &str, v: &str, c: &str, k: &str| {
        (id.to_string(), version_key(v), c.to_string(), k.to_string())
    };
    s.package.sort_by_key(|p| tuple(&p.id, &p.version, "", ""));
    s.catalog_approval
        .sort_by_key(|a| tuple(&a.id, &a.version, &a.catalog_sha256, &a.key));
    s.mutate_grant
        .sort_by_key(|g| tuple(&g.id, &g.version, &g.catalog_sha256, &g.key));
    for g in &mut s.mutate_grant {
        g.ops.sort();
    }
    s.tombstone
        .sort_by_key(|t| tuple(&t.id, &t.version, &t.manifest_sha256, &t.key));
    s.high_water.sort_by(|a, b| a.id.cmp(&b.id));
    let body = toml::to_string(&s).map_err(|e| refuse(format!("cannot write: {}", e)))?;
    let mut out = HEADER.as_bytes().to_vec();
    out.extend_from_slice(body.as_bytes());
    if out.len() > verify::MAX_FILE_BYTES {
        return Err(refuse(format!(
            "{} would be larger than the {} byte limit",
            kind.file(),
            verify::MAX_FILE_BYTES
        )));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Definitions, tuples and admission
// ---------------------------------------------------------------------------

/// SHA-256 of the canonical form of an operation definition (Δ §2.2, N-4):
/// class, program, argv, slots, timeout, exit map, stdout map and role,
/// serialized as canonical JSON (sorted keys, no whitespace) after a domain
/// tag. TOML comments, key order and table style do not change it; any
/// change of meaning does. The operation id is not part of it (the grant
/// names the operation beside the digest).
pub fn def_sha256(op: &OpDef) -> String {
    let slots: serde_json::Map<String, serde_json::Value> = op
        .slots
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                serde_json::json!({"class": v.class, "max_len": v.max_len}),
            )
        })
        .collect();
    let v = serde_json::json!({
        "class": op.class,
        "program": op.program,
        "argv": op.argv,
        "slots": slots,
        "timeout_secs": op.timeout_secs,
        "exit": op.exit,
        "stdout_map": op.stdout_map,
        "role": op.role,
    });
    let canon = crate::risk::approval::canonical(&v);
    sha256_hex(format!("sinter-plugin-op-def/1\n{}", canon).as_bytes())
}

/// The programs a catalog runs (sorted, distinct).
pub fn programs_of(c: &CatalogFile) -> Vec<String> {
    c.op.iter()
        .map(|o| o.program.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// `SHA256:<base64 without padding>` of a key blob (the form `ssh-keygen -l`
/// shows; stored keys are the hex form).
pub fn openssh_fingerprint(blob: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let d = Sha256::digest(blob);
    let mut out = String::from("SHA256:");
    for ch in d.chunks(3) {
        let n = (u32::from(ch[0]) << 16)
            | (u32::from(*ch.get(1).unwrap_or(&0)) << 8)
            | u32::from(*ch.get(2).unwrap_or(&0));
        for i in 0..=ch.len() {
            out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

/// What the store says about one installed plugin, after the tuple checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admitted<'a> {
    pub pin: &'a Pin,
    pub approval: &'a CatalogApproval,
    /// Absent: no mutate operation is allowed.
    pub grant: Option<&'a MutateGrant>,
    /// The publisher key record (signed store only).
    pub key: Option<&'a PublisherKey>,
}

/// Admission of `id@version` from one snapshot of a store (Δ §2.3 steps 1-3).
/// `Ok(None)`: not installed in this store. `Err`: installed but refused —
/// unknown or revoked key, or approval/grant records that do not match the
/// pin's tuple exactly (R4-D3, fail closed). A `retired` key still admits.
pub fn admit<'a>(
    s: &'a Store,
    kind: Kind,
    id: &str,
    version: &str,
) -> Result<Option<Admitted<'a>>> {
    let at = |what: &str| refuse(format!("{}@{}: {}", id, version, what));
    let Some(pin) = s
        .package
        .iter()
        .find(|p| p.id == id && p.version == version)
    else {
        return Ok(None);
    };
    let key = match kind {
        Kind::Dev => {
            if pin.key != UNSIGNED {
                return Err(at("inconsistent records (development pin with a key)"));
            }
            None
        }
        Kind::ThirdParty => {
            let k = s
                .publisher_key
                .iter()
                .find(|k| k.key == pin.key)
                .ok_or_else(|| at("publisher key revoked or unknown"))?;
            if k.publisher != pin.publisher {
                return Err(at(
                    "inconsistent records (the pin's publisher does not own its key)",
                ));
            }
            if k.state == KeyState::Revoked {
                return Err(at("publisher key revoked or unknown"));
            }
            Some(k)
        }
    };
    let same = |cid: &str, cv: &str, csha: &str, ckey: &str| {
        cid == pin.id && cv == pin.version && csha == pin.catalog_sha256 && ckey == pin.key
    };
    let approvals: Vec<&CatalogApproval> = s
        .catalog_approval
        .iter()
        .filter(|a| a.id == id && a.version == version)
        .collect();
    let approval = match approvals.as_slice() {
        [] => return Err(at("not trusted (no catalog approval)")),
        [a] if same(&a.id, &a.version, &a.catalog_sha256, &a.key) => *a,
        [_] => {
            return Err(at(
                "inconsistent records (the catalog approval does not match the pin's catalog digest and key)",
            ))
        }
        _ => return Err(at("inconsistent records (more than one catalog approval)")),
    };
    let grants: Vec<&MutateGrant> = s
        .mutate_grant
        .iter()
        .filter(|g| g.id == id && g.version == version)
        .collect();
    let grant = match grants.as_slice() {
        [] => None,
        [g] if same(&g.id, &g.version, &g.catalog_sha256, &g.key) => Some(*g),
        [_] => {
            return Err(at(
                "inconsistent records (the mutate grant does not match the pin's catalog digest and key)",
            ))
        }
        _ => return Err(at("inconsistent records (more than one mutate grant)")),
    };
    Ok(Some(Admitted {
        pin,
        approval,
        grant,
        key,
    }))
}

/// What the loader may enable for an admitted plugin, from the catalog whose
/// bytes matched the pin: the attested observe operations and the allowed
/// mutate operations. Refused (fail closed) when a granted operation is not
/// a mutate operation of the catalog or its definition digest differs, or
/// when the approved program set differs from the catalog's.
pub fn check_against_catalog(
    adm: &Admitted<'_>,
    catalog: &CatalogFile,
) -> Result<(Vec<String>, Vec<String>)> {
    let at = |what: String| refuse(format!("{}@{}: {}", adm.pin.id, adm.pin.version, what));
    let mut approved = adm.approval.programs.clone();
    approved.sort();
    if programs_of(catalog) != approved {
        return Err(at(
            "inconsistent records (the approved programs differ from the catalog's)".to_string(),
        ));
    }
    let mut allowed = Vec::new();
    if let Some(g) = adm.grant {
        for o in &g.ops {
            let def =
                catalog.op.iter().find(|d| d.id == o.op).ok_or_else(|| {
                    at(format!("granted operation {} is not in the catalog", o.op))
                })?;
            if def.class != "mutate" {
                return Err(at(format!(
                    "granted operation {} is not a mutate operation",
                    o.op
                )));
            }
            if def_sha256(def) != o.def_sha256 {
                return Err(at(format!(
                    "inconsistent records (the definition of granted operation {} changed)",
                    o.op
                )));
            }
            allowed.push(o.op.clone());
        }
    }
    Ok((adm.approval.attested_observe.clone(), allowed))
}

/// The records of an API plugin (format 2, `transport = "https"`).
///
/// Its pin is written with `plugin_format = 1`: that number is the layout of
/// the record, which did not change. An older Sinter refuses a whole store
/// that holds any other number, and then none of its plugins could be used
/// or removed; with 1 it refuses only this plugin, when it reads the pinned
/// file. What marks the record is the catalog approval: nothing attested and
/// no program (a format-1 catalog always has a program), and no mutate grant,
/// because Stage 1 approves nothing of an API plugin.
pub fn check_api_records(adm: &Admitted<'_>) -> Result<()> {
    if adm.approval.programs.is_empty()
        && adm.approval.attested_observe.is_empty()
        && adm.grant.is_none()
    {
        return Ok(());
    }
    Err(refuse(format!(
        "{}@{}: inconsistent records (an external API plugin has no approved program, attested operation or mutate grant)",
        adm.pin.id, adm.pin.version
    )))
}

// ---------------------------------------------------------------------------
// Signatures (L1)
// ---------------------------------------------------------------------------

/// The `allowed_signers` content for one key of the store (principal = the
/// publisher, only namespace `sinter-plugin@v1`).
pub fn allowed_signers_line(k: &PublisherKey) -> String {
    let mut f = k.pubkey.split_whitespace();
    let (t, b) = (f.next().unwrap_or(""), f.next().unwrap_or(""));
    format!(
        "{} namespaces=\"{}\" {} {}\n",
        k.publisher,
        package::NAMESPACE,
        t,
        b
    )
}

/// Who signed a package, as verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBy {
    pub publisher: String,
    pub key: String,
}

/// Verify the package signature against the store: the signing key must be
/// a key of the store in state `active` (or `retired` when `allow_retired`,
/// for re-verifying an installed package), its publisher must be the
/// manifest's publisher, and `ssh-keygen -Y verify` must accept the
/// signature over the exact manifest bytes in namespace `sinter-plugin@v1`.
pub fn verify_signature(
    s: &Store,
    pkg: &Package,
    keygen: &Path,
    allow_retired: bool,
) -> Result<SignedBy> {
    let refused = |why: &str| refuse(format!("signature refused: {}", why));
    let sig = pkg
        .signature
        .as_deref()
        .ok_or_else(|| refused("the package is not signed (sinter-plugin.toml.sig is missing)"))?;
    let parsed = crate::sshsig::parse(sig, package::NAMESPACE).map_err(|e| refuse(e.message))?;
    let fp = parsed.fingerprint();
    let k = s
        .publisher_key
        .iter()
        .find(|k| k.key == fp)
        .ok_or_else(|| refused("the signing key is not a registered publisher key"))?;
    match k.state {
        KeyState::Active => {}
        KeyState::Retired if allow_retired => {}
        KeyState::Retired => return Err(refused("the signing key is retired")),
        KeyState::Revoked => return Err(refused("the signing key is revoked")),
    }
    if k.publisher != pkg.manifest.package.publisher {
        return Err(refused(&format!(
            "the key belongs to publisher {}, the manifest names {}",
            k.publisher,
            pkg.manifest.package.publisher.escape_debug()
        )));
    }
    let signers = crate::sshsig::parse_signers(allowed_signers_line(k).as_bytes())
        .map_err(|e| refuse(e.message))?;
    let signer = signers
        .principal_for(&parsed.pubkey, package::NAMESPACE)
        .map_err(|e| refuse(e.message))?;
    crate::sshsig::keygen_verify(
        keygen,
        &signers,
        &signer.principal,
        package::NAMESPACE,
        &parsed,
        &pkg.manifest_bytes,
    )
    .map_err(|e| refuse(e.message))?;
    Ok(SignedBy {
        publisher: k.publisher.clone(),
        key: k.key.clone(),
    })
}

// ---------------------------------------------------------------------------
// Reading and committing (Δ §3)
// ---------------------------------------------------------------------------

/// One read of a store: its parsed content and the exact bytes' digest
/// (`None`: the file does not exist; the store is then empty, generation 0).
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub store: Store,
    pub sha256: Option<String>,
    pub bytes: Option<Vec<u8>>,
}

/// Read the store of `kind` from `dir` (the plugin root for the signed
/// store, `dev/` for the development store) once, with the protected reader
/// (no link, one hard link, owner, mode, stable while read, 64 KiB).
pub(crate) fn read_snapshot(
    dir: &TrustedDir,
    kind: Kind,
    after_open: &mut dyn FnMut(),
) -> Result<Snapshot> {
    if dir.entry(kind.file())? == Entry::Absent {
        return Ok(Snapshot {
            store: Store::default(),
            sha256: None,
            bytes: None,
        });
    }
    let l = dir.read_file_nolink_with(kind.file(), verify::MAX_FILE_BYTES, after_open)?;
    let store = parse(&l.bytes, kind)?;
    Ok(Snapshot {
        store,
        sha256: Some(l.sha256),
        bytes: Some(l.bytes),
    })
}

/// The outcome of a commit that took effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Committed {
    pub generation: u64,
    pub sha256: String,
    /// False: the rename took effect but fsyncing the directory failed
    /// (the command reports exit 5, "in effect, durability not confirmed").
    pub durable: bool,
}

/// Test-only crash simulation (`TpFault::CrashAt`, G-TEST-DESIGN-R4-DELTA):
/// at an armed point the commit returns at once, without undo, as if the
/// process had been killed there. Not compiled into other builds.
#[cfg(test)]
pub(crate) mod fault {
    use std::cell::RefCell;
    thread_local! {
        static AT: RefCell<Option<String>> = const { RefCell::new(None) };
        static LOG: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }
    pub(crate) fn crash_at(point: &str) {
        AT.with(|a| *a.borrow_mut() = Some(point.to_string()));
    }
    pub(crate) fn clear() {
        AT.with(|a| *a.borrow_mut() = None);
        LOG.with(|l| l.borrow_mut().clear());
    }
    pub(crate) fn armed(point: &str) -> bool {
        AT.with(|a| a.borrow().as_deref() == Some(point))
    }
    pub(super) fn log(e: String) {
        LOG.with(|l| l.borrow_mut().push(e));
    }
    pub(crate) fn events() -> Vec<String> {
        LOG.with(|l| l.borrow().clone())
    }
}

/// Why a commit did not take effect.
#[derive(Debug)]
pub enum CommitError {
    /// Nothing visible changed (the store is the old one).
    NotCommitted(SinterError),
    /// Test builds only: the simulated crash at the named point.
    #[cfg(test)]
    Crashed(&'static str),
}

#[cfg(test)]
fn crash(point: &'static str) -> std::result::Result<(), CommitError> {
    if fault::armed(point) {
        return Err(CommitError::Crashed(point));
    }
    Ok(())
}

#[cfg(not(test))]
#[inline(always)]
fn crash(_point: &'static str) -> std::result::Result<(), CommitError> {
    Ok(())
}

/// Commit `next` as the new store of `kind` in `dir`, under the caller's
/// `.lock` (I-1, I-6, I-7): the store must still be byte-identical to
/// `planned` (digest and generation), the new generation is the planned one
/// plus one, the previous bytes are saved as `.prev` first, and the store is
/// replaced by rename (the single commit point). The data files it refers to
/// must already be in place (I-2).
pub(crate) fn commit(
    root: &TrustedDir,
    lock: &DirLock,
    dir: &TrustedDir,
    kind: Kind,
    planned: &Snapshot,
    mut next: Store,
) -> std::result::Result<Committed, CommitError> {
    let nc = CommitError::NotCommitted;
    // The caller must hold this root's `.lock`, and `dir` must be the root
    // (signed store) or its `dev/` (development store).
    let same_dir = match kind {
        Kind::ThirdParty => root.ident().map_err(nc)? == dir.ident().map_err(nc)?,
        Kind::Dev => root.ident_of(DEV_DIR).map_err(nc)? == Some(dir.ident().map_err(nc)?),
    };
    if !root.holds(lock, ".lock").map_err(nc)? || !same_dir {
        return Err(nc(refuse(
            "internal error: the commit does not hold this plugin root's lock; nothing was written",
        )));
    }
    next.generation = planned
        .store
        .generation
        .checked_add(1)
        .ok_or_else(|| nc(refuse("generation overflow")))?;
    let bytes = to_bytes(&next, kind).map_err(nc)?;
    let current = read_snapshot(dir, kind, &mut || {}).map_err(nc)?;
    if current.sha256 != planned.sha256 || current.store.generation != planned.store.generation {
        return Err(nc(refuse(format!(
            "{} changed since this command was planned; nothing was written (run it again)",
            kind.file()
        ))));
    }
    crash("before-prev")?;
    if let Some(old) = &planned.bytes {
        dir.replace_file(kind.prev(), old)
            .map_err(|w: WriteFailure| nc(w.error))?;
    }
    crash("after-prev")?;
    let sha256 = sha256_hex(&bytes);
    match dir.replace_file(kind.file(), &bytes) {
        Ok(()) => {
            crash("after-rename")?;
            Ok(Committed {
                generation: next.generation,
                sha256,
                durable: true,
            })
        }
        Err(w) if w.published => Ok(Committed {
            generation: next.generation,
            sha256,
            durable: false,
        }),
        Err(w) => Err(nc(w.error)),
    }
}

/// Create (or open) the directory `name` of `parent` and fsync `parent`
/// when it was created (Δ §3.4: every nested directory is made durable in
/// its parent). Returns whether it was created and the opened directory.
pub(crate) fn ensure_dir(
    parent: &TrustedDir,
    name: &str,
) -> std::result::Result<(bool, TrustedDir), WriteFailure> {
    let (created, d) = parent.make_dir(name)?;
    if created {
        parent.sync().map_err(|e| WriteFailure {
            error: e,
            published: true,
        })?;
        #[cfg(test)]
        fault::log(format!("mkdir+sync-parent:{}", name));
    }
    Ok((created, d))
}

/// The data file names of the signed store for `id@version` (relative to
/// `third-party/`): catalog, plugin and the package directory.
pub fn data_names(id: &str, version: &str) -> (String, String, String) {
    (
        format!("{}-{}.catalog.toml", id, version),
        format!("{}-{}.plugin.toml", id, version),
        format!("{}-{}", id, version),
    )
}

/// The catalog and plugin file names of a pin in its store's `catalogs/`
/// and `plugins/`. The development store adds the first 16 hex of the
/// digest, so `--replace` places new bytes under a new name and never
/// replaces a file (Δ §3.5.5).
pub fn data_file_names(kind: Kind, p: &Pin) -> (String, String) {
    match kind {
        Kind::ThirdParty => (
            format!("{}-{}.catalog.toml", p.id, p.version),
            format!("{}-{}.plugin.toml", p.id, p.version),
        ),
        Kind::Dev => (
            format!(
                "{}-{}.{}.catalog.toml",
                p.id,
                p.version,
                &p.catalog_sha256[..16]
            ),
            format!(
                "{}-{}.{}.plugin.toml",
                p.id,
                p.version,
                &p.plugin_sha256[..16]
            ),
        ),
    }
}

/// The stored signature name for a key (one per key, so a re-signature
/// never replaces another key's file, Δ §3.5.2).
pub fn signature_name(key: &str) -> String {
    format!("sinter-plugin.{}.sig", &key[..key.len().min(16)])
}
