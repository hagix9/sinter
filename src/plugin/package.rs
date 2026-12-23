//! Third-party plugin packages: reading and checking a package before
//! anything is trusted or written (ADR 0011 §9, OD-G4, OD-G6, OD-G7;
//! v1.19.0 G-1 S2).
//!
//! A package is a directory, a `.tar` or a `.tar.gz` holding exactly:
//!
//! ```text
//! [<id>-<version>/]sinter-plugin.toml                      manifest (signed)
//! [<id>-<version>/]sinter-plugin.toml.sig                  SSHSIG (absent: unsigned)
//! [<id>-<version>/]catalogs/<id>-<version>.catalog.toml    listed in the manifest
//! [<id>-<version>/]plugins/<id>-<version>.plugin.toml      listed in the manifest
//! [<id>-<version>/]README.md, LICENSE                      only when listed
//! ```
//!
//! The container is read once into memory and never extracted by path: the
//! caller gets the verified bytes and writes them under names Sinter builds.
//! The archive reader is Sinter's own small ustar reader (no `tar` crate):
//! regular files and empty directory entries of the fixed names only; links,
//! devices, FIFOs, PAX and GNU long-name records, a non-empty `prefix` field,
//! base-256 sizes, bad checksums, `..`, absolute names, backslashes, control
//! characters, duplicates, data after the end marker and truncation are all
//! refused. Gzip is one member read through `flate2`'s pure-Rust backend
//! (DEP-1 (a)) and cut off above [`MAX_UNPACKED_BYTES`]; data after the
//! member is refused. Nothing in a package is ever executed.
//!
//! The manifest pins every other file by SHA-256 and declares the package's
//! identity and permissions; the declaration must equal what Sinter computes
//! from the catalog (it is never trusted). Format 1 only, no `validator`
//! operation, the catalog id equals the plugin id and the plugin uses its own
//! catalog. Whether the package is signed by a trusted key, whether its id
//! collides with a first-party id and whether it may be installed are decided
//! by the trust store and the install commands, not here.
//!
//! Not wired to any command yet (the install commands are stage S5).

use super::format::{CatalogFile, PluginFile};
use super::protect::sha256_hex;
use super::verify::{self, id_ok, op_id_ok, sha256_ok, version_ok};
use crate::error::{Result, SinterError};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;

/// A package file (the compressed or uncompressed archive) is at most this.
pub const MAX_INPUT_BYTES: usize = 1024 * 1024;
/// A `.tar.gz` decompresses to at most this; more is refused (gzip bomb).
pub const MAX_UNPACKED_BYTES: usize = 512 * 1024;
/// File members of a package.
pub const MAX_FILE_MEMBERS: usize = 8;
/// Directory entries of an archive.
pub const MAX_DIR_MEMBERS: usize = 4;
/// Each TOML file (manifest, catalog, plugin), as for the plugin root.
pub const MAX_TOML_BYTES: usize = verify::MAX_FILE_BYTES;
/// `README.md` and `LICENSE`, each.
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
/// The armored signature (the SSHSIG parser's own cap).
pub const MAX_SIG_BYTES: usize = 16 * 1024;
/// All file members together.
pub const MAX_TOTAL_FILE_BYTES: usize = 256 * 1024;

/// The manifest member.
pub const MANIFEST: &str = "sinter-plugin.toml";
/// The signature member.
pub const SIGNATURE: &str = "sinter-plugin.toml.sig";
/// The SSHSIG namespace of plugin package signatures (OD-G2).
pub const NAMESPACE: &str = "sinter-plugin@v1";
/// The only manifest format this Sinter reads.
pub const MANIFEST_FORMAT: u32 = 1;

const README: &str = "README.md";
const LICENSE: &str = "LICENSE";
const MAX_SUMMARY_CHARS: usize = 120;
const MAX_TEXT_FIELD_CHARS: usize = 200;
const MAX_OS_ENTRIES: usize = 8;

fn refuse(msg: impl Into<String>) -> SinterError {
    SinterError::schema(format!("plugin package: {}", msg.into()))
}

/// What the package came in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Container {
    Directory,
    Tar,
    TarGz,
}

impl Container {
    pub fn as_str(self) -> &'static str {
        match self {
            Container::Directory => "directory",
            Container::Tar => "tar",
            Container::TarGz => "tar.gz",
        }
    }
}

// ---------------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------------

/// `sinter-plugin.toml`. Every table denies unknown keys.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: u32,
    pub package: PackageMeta,
    pub compat: Compat,
    #[serde(default)]
    pub file: Vec<FileEntry>,
    pub permissions: Permissions,
    #[serde(default)]
    pub rotation: Option<Rotation>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageMeta {
    pub id: String,
    pub version: String,
    /// The publisher id; must be the principal of the signing key.
    pub publisher: String,
    pub summary: Summary,
    pub license: String,
    #[serde(default)]
    pub homepage: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub en: String,
    #[serde(default)]
    pub ja: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Compat {
    /// Comparators over `MAJOR.MINOR.PATCH`, e.g. `>=1.19.0, <2.0.0`.
    pub sinter: String,
    pub plugin_format: u32,
    /// Shown only.
    #[serde(default)]
    pub os: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permissions {
    #[serde(default)]
    pub observe: Vec<String>,
    #[serde(default)]
    pub mutate: Vec<String>,
}

/// OD-G8: the successor key, announced under the current key.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rotation {
    pub next_key: String,
}

/// A public key named in a manifest (`<type> <base64> [comment]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub key_type: String,
    pub blob: Vec<u8>,
}

impl PublicKey {
    /// The key's fingerprint as stored by Sinter: SHA-256 hex of the blob.
    pub fn fingerprint(&self) -> String {
        sha256_hex(&self.blob)
    }
}

/// Parse `<type> <base64> [comment]` with an accepted key type (RSA and
/// every other type refused).
pub fn parse_public_key(line: &str) -> Result<PublicKey> {
    let bad = |why: &str| refuse(format!("public key refused: {}", why));
    if line.len() > 16 * 1024 || !text_ok(line) {
        return Err(bad("not a single line of plain text"));
    }
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 2 {
        return Err(bad("expected: key-type base64 [comment]"));
    }
    // The shared signers parser is the one authority on key types: a
    // one-line allowed_signers entry is parsed with it.
    let entry = format!(
        "k namespaces=\"{}\" {} {}\n",
        NAMESPACE, fields[0], fields[1]
    );
    let parsed = crate::sshsig::parse_signers(entry.as_bytes()).map_err(|e| {
        bad(e
            .message
            .strip_prefix("allowed_signers line 1: ")
            .unwrap_or(&e.message))
    })?;
    let s = parsed
        .lines
        .into_iter()
        .next()
        .ok_or_else(|| bad("no key"))?;
    Ok(PublicKey {
        key_type: s.key_type,
        blob: s.blob,
    })
}

/// Text shown to the user: no control characters and no bidirectional
/// formatting characters (TG-22).
pub fn text_ok(s: &str) -> bool {
    !s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{200E}' | '\u{200F}' | '\u{061C}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
    })
}

fn bounded_text(s: &str, max_chars: usize, what: &str) -> Result<()> {
    let n = s.chars().count();
    if n == 0 || n > max_chars {
        return Err(refuse(format!(
            "manifest: {} must be 1 to {} characters",
            what, max_chars
        )));
    }
    if !text_ok(s) {
        return Err(refuse(format!(
            "manifest: {} contains a control or bidirectional formatting character",
            what
        )));
    }
    Ok(())
}

/// `MAJOR.MINOR.PATCH` as numbers.
fn version_tuple(v: &str) -> Option<(u64, u64, u64)> {
    if !version_ok(v) {
        return None;
    }
    let mut it = v.split('.').map(|p| p.parse::<u64>().ok());
    Some((it.next()??, it.next()??, it.next()??))
}

/// Whether `version` satisfies the comparator list `range`
/// (`>=1.19.0, <2.0.0`; operators `>=`, `>`, `<=`, `<`, `=`; one to four
/// comparators, all of which must hold). A malformed range is an error.
pub fn compat_allows(range: &str, version: &str) -> Result<bool> {
    let bad = || {
        refuse(format!(
            "manifest: compat.sinter {:?} is not a version range of the form \">=1.19.0, <2.0.0\"",
            range.escape_debug().to_string()
        ))
    };
    let v = version_tuple(version)
        .ok_or_else(|| refuse(format!("not a version: {}", version.escape_debug())))?;
    let parts: Vec<&str> = range.split(',').map(str::trim).collect();
    if parts.is_empty() || parts.len() > 4 {
        return Err(bad());
    }
    let mut ok = true;
    for p in parts {
        let (op, rest) = if let Some(r) = p.strip_prefix(">=") {
            (">=", r)
        } else if let Some(r) = p.strip_prefix("<=") {
            ("<=", r)
        } else if let Some(r) = p.strip_prefix('>') {
            (">", r)
        } else if let Some(r) = p.strip_prefix('<') {
            ("<", r)
        } else if let Some(r) = p.strip_prefix('=') {
            ("=", r)
        } else {
            return Err(bad());
        };
        let w = version_tuple(rest).ok_or_else(bad)?;
        ok &= match op {
            ">=" => v >= w,
            "<=" => v <= w,
            ">" => v > w,
            "<" => v < w,
            _ => v == w,
        };
    }
    Ok(ok)
}

/// The catalog path a package with this id and version must list.
pub fn catalog_path(id: &str, version: &str) -> String {
    format!("catalogs/{}-{}.catalog.toml", id, version)
}

/// The plugin path a package with this id and version must list.
pub fn plugin_path(id: &str, version: &str) -> String {
    format!("plugins/{}-{}.plugin.toml", id, version)
}

/// Parse and check a manifest on its own (everything that does not need the
/// other files).
pub fn parse_manifest(bytes: &[u8]) -> Result<Manifest> {
    #[derive(Deserialize)]
    struct Header {
        format: u32,
    }
    let text = std::str::from_utf8(bytes).map_err(|_| refuse("manifest: not valid UTF-8"))?;
    let fail = |e: toml::de::Error| {
        let line = e
            .span()
            .map(|r| text[..r.start.min(text.len())].matches('\n').count() + 1)
            .unwrap_or(0);
        refuse(format!(
            "manifest: invalid format (line {}): {}",
            line,
            verify::without_values(e.message())
        ))
    };
    let header: Header = toml::from_str(text).map_err(fail)?;
    if header.format > MANIFEST_FORMAT {
        return Err(refuse(format!(
            "manifest format {} needs a newer Sinter (this Sinter reads format {})",
            header.format, MANIFEST_FORMAT
        )));
    }
    if header.format != MANIFEST_FORMAT {
        return Err(refuse(format!(
            "manifest format {} is not supported (this Sinter reads format {})",
            header.format, MANIFEST_FORMAT
        )));
    }
    let m: Manifest = toml::from_str(text).map_err(fail)?;
    let p = &m.package;
    if !id_ok(&p.id) {
        return Err(refuse(
            "manifest: package.id must be [a-z][a-z0-9_]* (at most 32 bytes)",
        ));
    }
    if !version_ok(&p.version) {
        return Err(refuse(
            "manifest: package.version must be MAJOR.MINOR.PATCH without leading zeros",
        ));
    }
    if !crate::sshsig::principal_ok(&p.publisher) {
        return Err(refuse(
            "manifest: package.publisher must be 1-64 letters, digits, '.', '_', '-' or '@', not starting with '-'",
        ));
    }
    bounded_text(&p.summary.en, MAX_SUMMARY_CHARS, "package.summary.en")?;
    if let Some(ja) = &p.summary.ja {
        bounded_text(ja, MAX_SUMMARY_CHARS, "package.summary.ja")?;
    }
    bounded_text(&p.license, MAX_TEXT_FIELD_CHARS, "package.license")?;
    if let Some(h) = &p.homepage {
        bounded_text(h, MAX_TEXT_FIELD_CHARS, "package.homepage")?;
    }
    compat_allows(&m.compat.sinter, "0.0.0")?;
    if m.compat.plugin_format != 1 && m.compat.plugin_format != super::api::FORMAT {
        return Err(refuse(format!(
            "manifest: compat.plugin_format {} is not supported: a third-party plugin is format 1 (programs on targets) or format 2 (external HTTPS API)",
            m.compat.plugin_format
        )));
    }
    if m.compat.os.len() > MAX_OS_ENTRIES
        || !m.compat.os.iter().all(|o| {
            !o.is_empty()
                && o.len() <= 32
                && o.bytes().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
                })
        })
    {
        return Err(refuse(
            "manifest: compat.os must be at most 8 short lowercase names",
        ));
    }
    let required = [
        catalog_path(&p.id, &p.version),
        plugin_path(&p.id, &p.version),
    ];
    let mut seen = BTreeSet::new();
    for f in &m.file {
        let allowed = required.contains(&f.path) || f.path == README || f.path == LICENSE;
        if !allowed {
            return Err(refuse(format!(
                "manifest: [[file]] {:?} is not a file a package may contain (catalogs/{id}-{v}.catalog.toml, plugins/{id}-{v}.plugin.toml, README.md, LICENSE)",
                f.path.escape_debug().to_string(),
                id = p.id,
                v = p.version
            )));
        }
        if !seen.insert(f.path.as_str()) {
            return Err(refuse(format!(
                "manifest: [[file]] {} is listed twice",
                f.path
            )));
        }
        if !sha256_ok(&f.sha256) {
            return Err(refuse(format!(
                "manifest: [[file]] {}: sha256 must be 64 lowercase hex digits",
                f.path
            )));
        }
    }
    for r in &required {
        if !seen.contains(r.as_str()) {
            return Err(refuse(format!("manifest: [[file]] {} is missing", r)));
        }
    }
    for (class, list) in [
        ("observe", &m.permissions.observe),
        ("mutate", &m.permissions.mutate),
    ] {
        let mut s = BTreeSet::new();
        for op in list {
            if !op_id_ok(op) || !s.insert(op.as_str()) {
                return Err(refuse(format!(
                    "manifest: permissions.{} must list distinct operation ids",
                    class
                )));
            }
        }
    }
    if let Some(r) = &m.rotation {
        parse_public_key(&r.next_key).map_err(|e| {
            refuse(format!(
                "manifest: rotation.next_key: {}",
                e.message
                    .strip_prefix("plugin package: ")
                    .unwrap_or(&e.message)
            ))
        })?;
    }
    Ok(m)
}

// ---------------------------------------------------------------------------
// The package
// ---------------------------------------------------------------------------

/// `README.md` or `LICENSE`, kept for display.
#[derive(Debug, Clone)]
pub struct Extra {
    pub name: String,
    pub bytes: Vec<u8>,
    pub sha256: String,
}

/// A package whose files are consistent with its manifest. Not yet trusted:
/// the signature is only carried, not verified.
#[derive(Debug, Clone)]
pub struct Package {
    pub container: Container,
    /// The `<id>-<version>/` directory the archive members were in, if any.
    pub prefix: Option<String>,
    pub manifest: Manifest,
    pub manifest_bytes: Vec<u8>,
    pub manifest_sha256: String,
    /// The armored signature (absent: an unsigned package).
    pub signature: Option<Vec<u8>>,
    pub signature_sha256: Option<String>,
    pub catalog: Vec<u8>,
    pub catalog_sha256: String,
    pub plugin: Vec<u8>,
    pub plugin_sha256: String,
    pub extras: Vec<Extra>,
}

impl Package {
    pub fn id(&self) -> &str {
        &self.manifest.package.id
    }
    pub fn version(&self) -> &str {
        &self.manifest.package.version
    }
    /// The successor key the manifest announces, if any.
    pub fn rotation_key(&self) -> Option<PublicKey> {
        self.manifest
            .rotation
            .as_ref()
            .and_then(|r| parse_public_key(&r.next_key).ok())
    }
}

/// Members read from a container: the name relative to the package top
/// (after the `./` and `<id>-<version>/` prefixes) and the bytes.
struct Members {
    container: Container,
    prefix: Option<String>,
    files: BTreeMap<String, Vec<u8>>,
}

/// The size limit of a member, by name (names outside the fixed set get the
/// TOML limit here and are refused later as not listed).
fn member_limit(rel: &str) -> usize {
    match rel {
        SIGNATURE => MAX_SIG_BYTES,
        README | LICENSE => MAX_TEXT_BYTES,
        _ => MAX_TOML_BYTES,
    }
}

fn assemble(m: Members) -> Result<Package> {
    let manifest_bytes = m
        .files
        .get(MANIFEST)
        .cloned()
        .ok_or_else(|| refuse(format!("{} is missing", MANIFEST)))?;
    let manifest = parse_manifest(&manifest_bytes)?;
    let id = manifest.package.id.clone();
    let version = manifest.package.version.clone();
    if let Some(p) = &m.prefix {
        let want = format!("{}-{}", id, version);
        if *p != want {
            return Err(refuse(format!(
                "the archive directory {:?} does not match the package {}@{} (expected {}/)",
                p.escape_debug().to_string(),
                id,
                version,
                want
            )));
        }
    }
    let listed: BTreeMap<&str, &str> = manifest
        .file
        .iter()
        .map(|f| (f.path.as_str(), f.sha256.as_str()))
        .collect();
    for name in m.files.keys() {
        if name != MANIFEST && name != SIGNATURE && !listed.contains_key(name.as_str()) {
            let hint = if name.rsplit('/').next().is_some_and(|b| b.starts_with("._")) {
                " (an AppleDouble file: on macOS build the archive with COPYFILE_DISABLE=1 tar --format ustar ...)"
            } else {
                ""
            };
            return Err(refuse(format!(
                "{:?} is not listed in the manifest{}",
                name.escape_debug().to_string(),
                hint
            )));
        }
    }
    let take = |path: &str| -> Result<(Vec<u8>, String)> {
        let bytes = m
            .files
            .get(path)
            .cloned()
            .ok_or_else(|| refuse(format!("{} is listed in the manifest but missing", path)))?;
        let sha = sha256_hex(&bytes);
        if listed.get(path) != Some(&sha.as_str()) {
            return Err(refuse(format!(
                "{}: SHA-256 does not match the manifest",
                path
            )));
        }
        Ok((bytes, sha))
    };
    let (catalog, catalog_sha256) = take(&catalog_path(&id, &version))?;
    let (plugin, plugin_sha256) = take(&plugin_path(&id, &version))?;
    let mut extras = Vec::new();
    for name in [README, LICENSE] {
        if listed.contains_key(name) {
            let (bytes, sha256) = take(name)?;
            if std::str::from_utf8(&bytes).is_err() {
                return Err(refuse(format!("{}: not valid UTF-8", name)));
            }
            extras.push(Extra {
                name: name.to_string(),
                bytes,
                sha256,
            });
        }
    }
    check_catalog_and_plugin(&manifest, &catalog, &plugin)?;
    let signature = m.files.get(SIGNATURE).cloned();
    let signature_sha256 = signature.as_deref().map(sha256_hex);
    Ok(Package {
        container: m.container,
        prefix: m.prefix,
        manifest_sha256: sha256_hex(&manifest_bytes),
        manifest,
        manifest_bytes,
        signature,
        signature_sha256,
        catalog,
        catalog_sha256,
        plugin,
        plugin_sha256,
        extras,
    })
}

/// The structural rules a third-party package adds to the Core rules
/// (which the loader applies as for every catalog and plugin): format 1,
/// no validator, own catalog, matching ids, declared = computed permissions.
fn check_catalog_and_plugin(m: &Manifest, catalog: &[u8], plugin: &[u8]) -> Result<()> {
    if m.compat.plugin_format == super::api::FORMAT {
        return check_api_files(m, catalog, plugin);
    }
    let id = &m.package.id;
    let version = &m.package.version;
    let cshown = catalog_path(id, version);
    let pshown = plugin_path(id, version);
    for (bytes, shown) in [(plugin, &pshown), (catalog, &cshown)] {
        if super::api::is_api_plugin(bytes) {
            return Err(refuse(format!(
                "manifest: compat.plugin_format is 1, but {} is format 2 with a transport (an external API plugin); compat.plugin_format must then be 2",
                shown
            )));
        }
    }
    let c: CatalogFile = verify::parse(catalog, &cshown)?;
    if c.id != *id || c.version != *version {
        return Err(refuse(format!(
            "{}: the catalog says {}@{}, the manifest {}@{}",
            cshown,
            c.id.escape_debug(),
            c.version.escape_debug(),
            id,
            version
        )));
    }
    let mut observe = BTreeSet::new();
    let mut mutate = BTreeSet::new();
    for op in &c.op {
        match op.class.as_str() {
            "observe" => {
                observe.insert(op.id.as_str());
            }
            "mutate" => {
                mutate.insert(op.id.as_str());
            }
            "validator" => {
                return Err(refuse(format!(
                    "{}: operation {} is a validator: third-party catalogs may not have validators",
                    cshown,
                    op.id.escape_debug()
                )))
            }
            // Any other class is refused by the Core rules at load; a
            // package with one is refused here already.
            other => {
                return Err(refuse(format!(
                    "{}: operation {} has an unknown class {:?}",
                    cshown,
                    op.id.escape_debug(),
                    other.escape_debug().to_string()
                )))
            }
        }
    }
    let declared_observe: BTreeSet<&str> =
        m.permissions.observe.iter().map(String::as_str).collect();
    let declared_mutate: BTreeSet<&str> = m.permissions.mutate.iter().map(String::as_str).collect();
    if declared_observe != observe || declared_mutate != mutate {
        return Err(refuse(format!(
            "manifest: [permissions] does not match the catalog (catalog: observe {:?}, mutate {:?})",
            observe, mutate
        )));
    }
    let format = super::v2::header_format(plugin, &pshown)?;
    if format != 1 {
        return Err(refuse(format!(
            "{}: plugin format {} is first-party only; third-party plugins are format 1",
            pshown, format
        )));
    }
    let p: PluginFile = verify::parse(plugin, &pshown)?;
    if p.id != *id || p.version != *version {
        return Err(refuse(format!(
            "{}: the plugin says {}@{}, the manifest {}@{}",
            pshown,
            p.id.escape_debug(),
            p.version.escape_debug(),
            id,
            version
        )));
    }
    if p.catalog.id != *id || p.catalog.version != *version {
        return Err(refuse(format!(
            "{}: a third-party plugin must use its own catalog {}@{}, not {}@{}",
            pshown,
            id,
            version,
            p.catalog.id.escape_debug(),
            p.catalog.version.escape_debug()
        )));
    }
    Ok(())
}

/// The same for an API plugin (Stage 1 specification §2): the structure of
/// both files, no target operating systems, declared = computed permissions.
/// The other rules are checked by describe and install (`core_check`).
fn check_api_files(m: &Manifest, catalog: &[u8], plugin: &[u8]) -> Result<()> {
    let (id, version) = (&m.package.id, &m.package.version);
    let (cshown, pshown) = (catalog_path(id, version), plugin_path(id, version));
    let (c, _) = super::api::verify::read(&super::api::ApiFiles {
        catalog,
        catalog_shown: &cshown,
        plugin,
        plugin_shown: &pshown,
        id,
        version,
    })
    .map_err(|p| refuse(p.message()))?;
    if !m.compat.os.is_empty() {
        return Err(refuse(
            "manifest: compat.os must be [] for plugin_format 2: an API plugin has no target host",
        ));
    }
    for (class, declared) in [
        ("observe", &m.permissions.observe),
        ("mutate", &m.permissions.mutate),
    ] {
        let declared: BTreeSet<&str> = declared.iter().map(String::as_str).collect();
        let computed: BTreeSet<&str> =
            c.op.iter()
                .filter(|o| o.class == class)
                .map(|o| o.id.as_str())
                .collect();
        if declared != computed {
            let show = |s: Vec<&&str>| {
                s.iter()
                    .map(|x| x.escape_debug().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let missing = show(computed.difference(&declared).collect());
            let extra = show(declared.difference(&computed).collect());
            return Err(refuse(format!(
                "manifest: [permissions] {} does not match the catalog (missing: {}; not an operation of this class: {})",
                class,
                if missing.is_empty() { "none" } else { &missing },
                if extra.is_empty() { "none" } else { &extra }
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

/// The container a path names: a directory, or a regular file whose name
/// ends in `.tar.gz`/`.tgz` or `.tar`.
pub fn container_of(path: &Path) -> Result<Container> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if std::fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false) {
        return Ok(Container::Directory);
    }
    if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        Ok(Container::TarGz)
    } else if name.ends_with(".tar") {
        Ok(Container::Tar)
    } else {
        Err(refuse(format!(
            "{}: not a package (a directory, .tar, .tar.gz or .tgz)",
            super::protect::shown(path)
        )))
    }
}

/// Read and check the package at `path` (directory, `.tar` or `.tar.gz`).
pub fn read_package(path: &Path) -> Result<Package> {
    match container_of(path)? {
        Container::Directory => read_dir(path),
        c => {
            let bytes = read_input_file(path)?;
            from_archive_bytes(c, &bytes)
        }
    }
}

/// Check an archive given as bytes (the content of a `.tar` or `.tar.gz`).
pub fn from_archive_bytes(container: Container, bytes: &[u8]) -> Result<Package> {
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(refuse(format!(
            "larger than the {} byte limit",
            MAX_INPUT_BYTES
        )));
    }
    let tar = match container {
        Container::Tar => bytes.to_vec(),
        Container::TarGz => gunzip(bytes)?,
        Container::Directory => return Err(refuse("a directory is not an archive")),
    };
    let members = read_tar(container, &tar)?;
    assemble(members)
}

/// One regular file, read once, at most [`MAX_INPUT_BYTES`].
fn read_input_file(path: &Path) -> Result<Vec<u8>> {
    let shown = super::protect::shown(path);
    // Non-blocking: a FIFO named like a package must not block the open.
    let f = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
            .map_err(|e| refuse(format!("{}: cannot open: {}", shown, e.kind())))?
    };
    let md = f
        .metadata()
        .map_err(|e| refuse(format!("{}: {}", shown, e.kind())))?;
    if !md.is_file() {
        return Err(refuse(format!("{}: not a regular file", shown)));
    }
    if md.len() > MAX_INPUT_BYTES as u64 {
        return Err(refuse(format!(
            "{}: larger than the {} byte limit",
            shown, MAX_INPUT_BYTES
        )));
    }
    let mut out = Vec::with_capacity(md.len() as usize);
    f.take(MAX_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| refuse(format!("{}: cannot read: {}", shown, e.kind())))?;
    if out.len() > MAX_INPUT_BYTES {
        return Err(refuse(format!(
            "{}: larger than the {} byte limit",
            shown, MAX_INPUT_BYTES
        )));
    }
    Ok(out)
}

/// One gzip member, decompressed to at most [`MAX_UNPACKED_BYTES`]; nothing
/// may follow it.
fn gunzip(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut d = flate2::bufread::GzDecoder::new(bytes);
    let mut out = Vec::new();
    (&mut d)
        .take(MAX_UNPACKED_BYTES as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| refuse("not a valid gzip stream (corrupt, truncated or a bad checksum)"))?;
    if out.len() > MAX_UNPACKED_BYTES {
        return Err(refuse(format!(
            "decompresses to more than {} bytes",
            MAX_UNPACKED_BYTES
        )));
    }
    if !d.into_inner().is_empty() {
        return Err(refuse(
            "data after the gzip member (a second member or trailing bytes)",
        ));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// ustar
// ---------------------------------------------------------------------------

const BLOCK: usize = 512;

/// A strict octal number field: optional leading spaces, octal digits, then
/// only NUL or space. Base-256 (high bit) and empty fields are refused.
fn octal(field: &[u8]) -> Option<u64> {
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        return None;
    }
    let s = field.iter().position(|b| *b != b' ').map(|i| &field[i..])?;
    let end = s
        .iter()
        .position(|b| *b == 0 || *b == b' ')
        .unwrap_or(s.len());
    let (digits, rest) = s.split_at(end);
    if digits.is_empty()
        || digits.len() > 11
        || !digits.iter().all(|b| (b'0'..=b'7').contains(b))
        || !rest.iter().all(|b| *b == 0 || *b == b' ')
    {
        return None;
    }
    let mut n = 0u64;
    for d in digits {
        n = n * 8 + u64::from(d - b'0');
    }
    Some(n)
}

/// A NUL-terminated name field: text up to the first NUL, only NUL after it.
fn name_field(field: &[u8]) -> Option<&str> {
    let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    if !field[end..].iter().all(|b| *b == 0) {
        return None;
    }
    std::str::from_utf8(&field[..end]).ok()
}

/// A member name: relative, `/`-separated, no empty, `.` or `..` component
/// (one leading `./` allowed), no backslash, no control character.
fn member_name_ok(name: &str) -> bool {
    if name == "./" {
        return true;
    }
    if name.is_empty() || name.starts_with('/') || name.contains('\\') || !text_ok(name) {
        return false;
    }
    let n = name.strip_prefix("./").unwrap_or(name);
    let n = n.strip_suffix('/').unwrap_or(n);
    !n.is_empty() && n.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

fn read_tar(container: Container, tar: &[u8]) -> Result<Members> {
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut dirs: Vec<String> = Vec::new();
    let mut total = 0usize;
    let mut off = 0usize;
    loop {
        let Some(h) = tar.get(off..off + BLOCK) else {
            return Err(refuse(
                "the archive is truncated (no end-of-archive marker)",
            ));
        };
        if h.iter().all(|b| *b == 0) {
            let next = tar.get(off + BLOCK..off + 2 * BLOCK);
            if next.is_none_or(|b| !b.iter().all(|x| *x == 0)) {
                return Err(refuse(
                    "the archive is truncated or malformed (one zero block instead of two)",
                ));
            }
            if !tar[off + 2 * BLOCK..].iter().all(|b| *b == 0) {
                return Err(refuse("data after the end-of-archive marker"));
            }
            break;
        }
        let stored =
            octal(&h[148..156]).ok_or_else(|| refuse("a header has an invalid checksum field"))?;
        let sum: u64 = h
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if (148..156).contains(&i) {
                    u64::from(b' ')
                } else {
                    u64::from(*b)
                }
            })
            .sum();
        if sum != stored {
            return Err(refuse("a header checksum does not match (corrupt archive)"));
        }
        let posix = &h[257..263] == b"ustar\0" && &h[263..265] == b"00";
        let gnu = &h[257..263] == b"ustar " && &h[263..265] == b" \0";
        if !posix && !gnu {
            return Err(refuse(
                "not a ustar archive (build it with tar --format ustar)",
            ));
        }
        let typeflag = h[156];
        let what = match typeflag {
            b'0' | 0 | b'5' => None,
            b'1' => Some("a hard link"),
            b'2' => Some("a symbolic link"),
            b'3' | b'4' => Some("a device file"),
            b'6' => Some("a FIFO"),
            b'7' => Some("a contiguous file"),
            b'x' | b'g' => Some("a PAX extended header (build the archive with tar --format ustar; on macOS with COPYFILE_DISABLE=1)"),
            b'L' | b'K' => Some("a GNU long-name record"),
            _ => Some("an unsupported entry type"),
        };
        if let Some(w) = what {
            return Err(refuse(format!(
                "the archive contains {}; only regular files and directories are accepted",
                w
            )));
        }
        if !h[345..500].iter().all(|b| *b == 0) {
            return Err(refuse(
                "a header uses the ustar prefix field (names longer than 100 bytes are not accepted)",
            ));
        }
        if !h[157..257].iter().all(|b| *b == 0) {
            return Err(refuse("a member has a link name"));
        }
        let name = name_field(&h[0..100])
            .ok_or_else(|| refuse("a member name is not valid UTF-8 or has data after NUL"))?;
        if !member_name_ok(name) {
            return Err(refuse(format!(
                "member name {:?} is refused (absolute, '..', empty component, backslash or control character)",
                name.escape_debug().to_string()
            )));
        }
        let size = octal(&h[124..136]).ok_or_else(|| {
            refuse("a member has an invalid size field (only plain octal is accepted)")
        })? as usize;
        off += BLOCK;
        if typeflag == b'5' {
            if size != 0 {
                return Err(refuse("a directory entry has data"));
            }
            dirs.push(name.to_string());
            if dirs.len() > MAX_DIR_MEMBERS {
                return Err(refuse(format!(
                    "more than {} directory entries",
                    MAX_DIR_MEMBERS
                )));
            }
            continue;
        }
        if name.ends_with('/') {
            return Err(refuse(format!(
                "member {:?} is a file with a directory name",
                name.escape_debug().to_string()
            )));
        }
        if files.len() == MAX_FILE_MEMBERS {
            return Err(refuse(format!("more than {} files", MAX_FILE_MEMBERS)));
        }
        let base = name.rsplit('/').next().unwrap_or(name);
        let limit = member_limit(base);
        if size > limit {
            return Err(refuse(format!(
                "member {:?} is larger than its {} byte limit",
                name.escape_debug().to_string(),
                limit
            )));
        }
        total += size;
        if total > MAX_TOTAL_FILE_BYTES {
            return Err(refuse(format!(
                "the files together are larger than {} bytes",
                MAX_TOTAL_FILE_BYTES
            )));
        }
        let data = tar
            .get(off..off + size)
            .ok_or_else(|| refuse("the archive is truncated (a member's data is cut off)"))?;
        files.push((name.to_string(), data.to_vec()));
        off += size.div_ceil(BLOCK) * BLOCK;
        if off > tar.len() {
            return Err(refuse("the archive is truncated (padding is cut off)"));
        }
    }
    normalize(container, files, dirs)
}

/// Apply the `./` and `<id>-<version>/` prefix rules and the fixed layout.
fn normalize(
    container: Container,
    files: Vec<(String, Vec<u8>)>,
    dirs: Vec<String>,
) -> Result<Members> {
    let strip = |n: &str| -> String { n.strip_prefix("./").unwrap_or(n).to_string() };
    let manifest_at: Vec<String> = files
        .iter()
        .map(|(n, _)| strip(n))
        .filter(|n| n == MANIFEST || n.ends_with(&format!("/{}", MANIFEST)))
        .collect();
    let prefix = match manifest_at.as_slice() {
        [] => return Err(refuse(format!("{} is missing", MANIFEST))),
        [one] if one == MANIFEST => None,
        [one] => {
            let p = one.strip_suffix(&format!("/{}", MANIFEST)).unwrap_or("");
            if p.contains('/') {
                return Err(refuse(format!(
                    "{} is nested more than one directory deep",
                    MANIFEST
                )));
            }
            Some(p.to_string())
        }
        _ => return Err(refuse(format!("more than one {}", MANIFEST))),
    };
    let rel = |n: &str| -> Result<String> {
        let n = strip(n);
        let r = match &prefix {
            None => n,
            Some(p) => n
                .strip_prefix(&format!("{}/", p))
                .map(str::to_string)
                .ok_or_else(|| {
                    refuse(format!(
                        "member {:?} is outside the package directory {}/",
                        n.escape_debug().to_string(),
                        p
                    ))
                })?,
        };
        Ok(r)
    };
    for d in &dirs {
        let n = strip(d);
        let n = n.strip_suffix('/').unwrap_or(&n).to_string();
        let ok = match &prefix {
            None => n.is_empty() || n == "catalogs" || n == "plugins",
            Some(p) => {
                n.is_empty()
                    || n == *p
                    || n == format!("{}/catalogs", p)
                    || n == format!("{}/plugins", p)
            }
        };
        if !ok {
            return Err(refuse(format!(
                "directory entry {:?} is not one of the package directories",
                d.escape_debug().to_string()
            )));
        }
    }
    let mut out = BTreeMap::new();
    for (n, bytes) in files {
        let r = rel(&n)?;
        let depth_ok = match r.split_once('/') {
            None => true,
            Some((top, rest)) => (top == "catalogs" || top == "plugins") && !rest.contains('/'),
        };
        if !depth_ok {
            return Err(refuse(format!(
                "member {:?} is not at a package location",
                n.escape_debug().to_string()
            )));
        }
        if out.insert(r.clone(), bytes).is_some() {
            return Err(refuse(format!(
                "member {:?} appears more than once",
                r.escape_debug().to_string()
            )));
        }
    }
    Ok(Members {
        container,
        prefix,
        files: out,
    })
}

// ---------------------------------------------------------------------------
// Directory
// ---------------------------------------------------------------------------

/// A package directory: the manifest, the signature if present and the
/// files the manifest lists, each opened without following a link and read
/// once. Other entries of the directory are not read.
fn read_dir(path: &Path) -> Result<Package> {
    let shown = super::protect::shown(path);
    let top = dirfd::open_dir(path).map_err(|e| refuse(format!("{}: {}", shown, e)))?;
    let read = |rel: &str| -> Result<Option<Vec<u8>>> {
        let limit = member_limit(rel.rsplit('/').next().unwrap_or(rel));
        dirfd::read_rel(&top, rel, limit).map_err(|e| refuse(format!("{}/{}: {}", shown, rel, e)))
    };
    let mut files = BTreeMap::new();
    let manifest = read(MANIFEST)?.ok_or_else(|| refuse(format!("{} is missing", MANIFEST)))?;
    // The listed names come from the manifest; parsing it here only picks
    // them (assemble parses and checks it again with everything else).
    let m = parse_manifest(&manifest)?;
    files.insert(MANIFEST.to_string(), manifest);
    if let Some(sig) = read(SIGNATURE)? {
        files.insert(SIGNATURE.to_string(), sig);
    }
    let mut total = 0usize;
    for f in &m.file {
        let bytes = read(&f.path)?
            .ok_or_else(|| refuse(format!("{} is listed in the manifest but missing", f.path)))?;
        total += bytes.len();
        if total > MAX_TOTAL_FILE_BYTES {
            return Err(refuse(format!(
                "the files together are larger than {} bytes",
                MAX_TOTAL_FILE_BYTES
            )));
        }
        files.insert(f.path.clone(), bytes);
    }
    assemble(Members {
        container: Container::Directory,
        prefix: None,
        files,
    })
}

mod dirfd {
    use std::ffi::CString;
    use std::fs::File;
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::path::Path;

    fn openat(dir: &OwnedFd, name: &str, flags: i32) -> std::io::Result<OwnedFd> {
        let c = CString::new(name)
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        // SAFETY: `c` is NUL-terminated and `dir` is an open descriptor.
        let fd = unsafe { libc::openat(dir.as_raw_fd(), c.as_ptr(), flags | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` was just returned by openat and is owned by nobody else.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn describe(e: std::io::Error) -> String {
        if e.raw_os_error() == Some(libc::ELOOP) || e.raw_os_error() == Some(libc::ENOTDIR) {
            "a symbolic link or not a directory".to_string()
        } else {
            format!("cannot open: {}", e.kind())
        }
    }

    pub(super) fn open_dir(path: &Path) -> std::result::Result<OwnedFd, String> {
        let f = File::open(path).map_err(|e| format!("cannot open: {}", e.kind()))?;
        let md = f.metadata().map_err(|e| e.kind().to_string())?;
        if !md.is_dir() {
            return Err("not a directory".to_string());
        }
        Ok(OwnedFd::from(f))
    }

    /// Read `rel` (`name` or `dir/name`) below `top` without following a
    /// link; `None` when it does not exist.
    pub(super) fn read_rel(
        top: &OwnedFd,
        rel: &str,
        limit: usize,
    ) -> std::result::Result<Option<Vec<u8>>, String> {
        let (dir, name) = match rel.split_once('/') {
            None => (None, rel),
            Some((d, n)) => (Some(d), n),
        };
        let sub;
        let base = match dir {
            None => top,
            Some(d) => {
                sub = match openat(
                    top,
                    d,
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                ) {
                    Ok(fd) => fd,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => return Err(describe(e)),
                };
                &sub
            }
        };
        let fd = match openat(
            base,
            name,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        ) {
            Ok(fd) => fd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err("a symbolic link".to_string())
            }
            Err(e) => return Err(describe(e)),
        };
        let f = File::from(fd);
        let md = f.metadata().map_err(|e| e.kind().to_string())?;
        if !md.is_file() {
            return Err("not a regular file".to_string());
        }
        if md.len() > limit as u64 {
            return Err(format!("larger than its {} byte limit", limit));
        }
        let mut out = Vec::with_capacity(md.len() as usize);
        f.take(limit as u64 + 1)
            .read_to_end(&mut out)
            .map_err(|e| format!("cannot read: {}", e.kind()))?;
        if out.len() > limit {
            return Err(format!("larger than its {} byte limit", limit));
        }
        Ok(Some(out))
    }
}
