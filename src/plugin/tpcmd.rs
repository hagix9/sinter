//! `sinter plugin` commands for third-party and development packages
//! (ADR 0011 §9; G-CLI-SPEC; G-DESIGN-R4-DELTA §2.4, §3; v1.19.0 G-1 S5-S6):
//! install and update from a local package, remove, permit / unpermit,
//! publisher add / list / revoke / rotate, and the store part of list and
//! verify.
//!
//! Every write follows one protocol (Δ §3): plan without writing; take the
//! root's `.lock` (never waiting); plan again under the lock and refuse when
//! anything changed; place the data files that are new (never replacing a
//! file, each created directory fsynced in its parent); commit the one store
//! file the command changes (`tpstore::commit`: `.prev`, rename, fsync,
//! generation + 1); only then remove data files the new store no longer
//! names, each after its bytes were checked. A failure before the commit
//! removes what this command placed, while it still holds the lock, and
//! only what is still provably its own (G1-M05, G1-M06); nothing is visible
//! to the loader until the commit, and nothing is undone after it. No
//! command runs a program except `ssh-keygen -Y verify`.

use super::api::{self, ApiPlugin};
use super::format::{CatalogFile, PluginFile};
use super::install::RootSpec;
use super::manage::Message;
use super::package::{self, Package};
use super::protect::{self, sha256_hex, DirLock, Entry, TrustedDir};
use super::tpstore::{self, *};
use super::verify::{self, TrustIndex};
use super::{PluginRef, FIRST_PARTY_CATALOGS};
use crate::error::{Result, SinterError};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn refuse(msg: impl Into<String>) -> SinterError {
    SinterError::schema(format!("plugin: {}", msg.into()))
}

/// The warning every confirmation shows (DESIGN §38.13, G-CLI-SPEC §2.3).
pub const SIGNATURE_IS_NOT_SAFETY: &str = "A valid signature shows who published these files. It does not show that they are safe, or that an observe operation cannot change the host (DESIGN §38.13).";

/// How an `install` argument is read (G-CLI-SPEC §2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// `ID@VERSION`: the first-party path, unchanged.
    FirstParty,
    /// A local package directory or `.tar` / `.tar.gz` / `.tgz` file.
    Package(PathBuf),
}

/// Classify an install or update argument. `github:` sources and URLs are
/// refused: this Sinter installs only local files (offline install).
pub fn classify(arg: &str) -> std::result::Result<Source, String> {
    if arg.starts_with("github:") || arg.contains("://") {
        return Err(format!(
            "{}: downloading is not supported by this Sinter: download the release asset yourself, check it, and pass the local file or directory (offline install)",
            arg.escape_debug()
        ));
    }
    if arg.contains('/')
        || arg.ends_with(".tar")
        || arg.ends_with(".tar.gz")
        || arg.ends_with(".tgz")
    {
        return Ok(Source::Package(PathBuf::from(arg)));
    }
    Ok(Source::FirstParty)
}

// ---------------------------------------------------------------------------
// Reports
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Default)]
pub struct KeyInfo {
    /// SHA-256 hex of the key blob (the stored form).
    pub sha256: String,
    /// `SHA256:<base64>` (the form `ssh-keygen -l` shows).
    pub fingerprint: String,
    #[serde(rename = "type")]
    pub key_type: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Digests {
    pub manifest: String,
    pub catalog: String,
    pub plugin: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CompatInfo {
    pub sinter: String,
    pub this: String,
    pub ok: bool,
    pub ignored: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProgramInfo {
    pub path: String,
    /// No first-party catalog of this Sinter runs it.
    pub new: bool,
}

/// The JSON document of every store command (`format` 1). Fields that do
/// not apply to a command stay empty or absent.
#[derive(Debug, Clone, Serialize)]
pub struct TpReport {
    pub format: u32,
    pub command: &'static str,
    /// `planned`, `installed`, `updated`, `removed`, `permitted`,
    /// `unpermitted`, `added`, `revoked`, `rotated`, `nothing-to-do`,
    /// `refused` (nothing changed) or `partial` (see the lists).
    pub result: &'static str,
    pub dry_run: bool,
    pub plugin_root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plugin: Option<String>,
    /// `third-party` or `unsigned-dev`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<KeyInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_valid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digests: Option<Digests>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compat: Option<CompatInfo>,
    pub programs: Vec<ProgramInfo>,
    pub attested_observe: Vec<String>,
    pub allowed_mutate: Vec<String>,
    pub mutate_not_allowed: Vec<String>,
    /// update with --keep-mutate: the operations carried (same definition).
    pub carried_mutate: Vec<String>,
    /// update: what changes against the installed version.
    pub changes: Vec<String>,
    pub directories_created: Vec<String>,
    pub files_written: Vec<String>,
    pub files_removed: Vec<String>,
    /// `third-party.toml` or `dev/dev.toml`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store: Option<&'static str>,
    /// What changed in the store (`unchanged` when nothing did).
    pub store_change: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    /// The loader's verdict afterwards (`ok` or `failed`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify: Option<&'static str>,
    /// An external API plugin (format 2): what its files declare. Absent
    /// for every other plugin.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api: Option<Box<api::ApiDescription>>,
    #[serde(skip)]
    pub messages: Vec<Message>,
    /// The plan as text (shown before confirmation).
    #[serde(skip)]
    pub plan_text: String,
}

impl TpReport {
    fn new(command: &'static str, root: Option<String>, dry: bool) -> TpReport {
        TpReport {
            format: 1,
            command,
            result: "refused",
            dry_run: dry,
            plugin_root: root,
            plugin: None,
            tier: None,
            publisher: None,
            key: None,
            signature_valid: None,
            digests: None,
            compat: None,
            programs: Vec::new(),
            attested_observe: Vec::new(),
            allowed_mutate: Vec::new(),
            mutate_not_allowed: Vec::new(),
            carried_mutate: Vec::new(),
            changes: Vec::new(),
            directories_created: Vec::new(),
            files_written: Vec::new(),
            files_removed: Vec::new(),
            store: None,
            store_change: "unchanged".into(),
            generation: None,
            verify: None,
            api: None,
            messages: Vec::new(),
            plan_text: String::new(),
        }
    }

    pub fn exit_code(&self) -> u8 {
        match self.result {
            "refused" => 2,
            "partial" => 5,
            _ => 0,
        }
    }

    /// The report of a command refused before or at planning.
    pub fn refused(
        command: &'static str,
        root: Option<String>,
        dry: bool,
        e: SinterError,
    ) -> TpReport {
        let mut r = TpReport::new(command, root, dry);
        r.messages.push(Message(e.message));
        r
    }
}

/// G-CLI-SPEC §9: signed install, update and verify need `ssh-keygen`.
fn need_keygen(keygen: &Path) -> Result<()> {
    if keygen.is_file() {
        Ok(())
    } else {
        Err(refuse(format!(
            "signed packages need {} (OpenSSH 8.1 or later); list, remove and --unsigned work without it",
            keygen.display()
        )))
    }
}

fn kind_tier(kind: Kind) -> &'static str {
    match kind {
        Kind::ThirdParty => "third-party",
        Kind::Dev => "unsigned-dev",
    }
}

fn store_name(kind: Kind) -> &'static str {
    match kind {
        Kind::ThirdParty => STORE,
        Kind::Dev => "dev/dev.toml",
    }
}

fn key_info(pubkey: &str) -> KeyInfo {
    match package::parse_public_key(pubkey) {
        Ok(pk) => KeyInfo {
            sha256: sha256_hex(&pk.blob),
            fingerprint: openssh_fingerprint(&pk.blob),
            key_type: pk.key_type.clone(),
        },
        Err(_) => KeyInfo::default(),
    }
}

// ---------------------------------------------------------------------------
// The root as it is now
// ---------------------------------------------------------------------------

/// One read of everything a plan depends on.
struct RootState {
    /// Missing directories up to the root (the root does not exist yet).
    missing_root: bool,
    trust_sha: Option<String>,
    trust: TrustIndex,
    has_dev: bool,
    signed: Snapshot,
    dev: Snapshot,
}

fn empty_snapshot() -> Snapshot {
    Snapshot {
        store: Store::default(),
        sha256: None,
        bytes: None,
    }
}

fn read_state(spec: &RootSpec) -> Result<RootState> {
    let missing = protect::create_missing_dirs_plan(&spec.path, &spec.ancestors())?;
    if !missing.is_empty() {
        return Ok(RootState {
            missing_root: true,
            trust_sha: None,
            trust: TrustIndex {
                catalogs: BTreeMap::new(),
                plugins: BTreeMap::new(),
            },
            has_dev: false,
            signed: empty_snapshot(),
            dev: empty_snapshot(),
        });
    }
    let root = spec.open()?;
    let (trust_sha, trust) = match root.entry("trust.toml")? {
        Entry::Absent => (
            None,
            TrustIndex {
                catalogs: BTreeMap::new(),
                plugins: BTreeMap::new(),
            },
        ),
        _ => {
            let l = root.read_file_with("trust.toml", verify::MAX_FILE_BYTES, &mut || {})?;
            let t = verify::verify_trust(&l.bytes, &format!("{}/trust.toml", root.shown()))?;
            (Some(l.sha256), t)
        }
    };
    let signed = read_snapshot(&root, Kind::ThirdParty, &mut || {})?;
    let (has_dev, dev) = match root.entry(DEV_DIR)? {
        Entry::Absent => (false, empty_snapshot()),
        _ => {
            let d = root.subdir(DEV_DIR)?;
            (true, read_snapshot(&d, Kind::Dev, &mut || {})?)
        }
    };
    Ok(RootState {
        missing_root: false,
        trust_sha,
        trust,
        has_dev,
        signed,
        dev,
    })
}

impl RootState {
    fn snap(&self, kind: Kind) -> &Snapshot {
        match kind {
            Kind::ThirdParty => &self.signed,
            Kind::Dev => &self.dev,
        }
    }
    fn fingerprint(&self) -> String {
        format!(
            "{:?}|{:?}|{:?}|{}|{:?}|{}",
            self.trust_sha,
            self.signed.sha256,
            self.dev.sha256,
            self.signed.store.generation,
            self.has_dev,
            self.dev.store.generation
        )
    }
}

/// R4-D4 (b): no mixing of the development store with `trust.toml` or the
/// signed store in one root, in either direction.
fn check_no_mixing(state: &RootState, kind: Kind) -> Result<()> {
    match kind {
        Kind::Dev if state.trust_sha.is_some() || state.signed.sha256.is_some() => Err(refuse(
            "--unsigned needs a plugin root of its own: this root has trust.toml or third-party.toml (R4-D4). Use --plugin-root with a dedicated development root",
        )),
        Kind::ThirdParty if state.has_dev => Err(refuse(
            "this plugin root has a development store (dev/): signed and first-party plugins go to another root (R4-D4); use --plugin-root",
        )),
        _ => Ok(()),
    }
}

/// The first-party install path refuses a root with a development store
/// (R4-D4 (b), the reverse direction). Called by `install::plan_install`.
pub(crate) fn first_party_root_ok(spec: &RootSpec) -> Result<()> {
    let missing = protect::create_missing_dirs_plan(&spec.path, &spec.ancestors())?;
    if !missing.is_empty() {
        return Ok(());
    }
    let root = spec.open()?;
    if root.entry(DEV_DIR)? != Entry::Absent {
        return Err(refuse(
            "this plugin root has a development store (dev/): first-party plugins go to another root (R4-D4); use --plugin-root",
        ));
    }
    Ok(())
}

/// Ids a store plugin may not take (OD-G1).
fn first_party_id(id: &str, trust: &TrustIndex) -> bool {
    FIRST_PARTY_CATALOGS.iter().any(|f| f.id == id)
        || super::bundle::FIRST_PARTY_BUNDLE
            .iter()
            .any(|e| e.id == id || e.catalog_id == id)
        || trust.plugins.keys().any(|(i, _)| i == id)
        || trust.catalogs.keys().any(|(i, _)| i == id)
}

fn version_key(v: &str) -> (u64, u64, u64) {
    let mut it = v.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
    (
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
    )
}

/// Programs the first-party catalogs of this Sinter run.
fn first_party_programs() -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for e in super::bundle::FIRST_PARTY_BUNDLE {
        if let Ok(c) = verify::parse::<CatalogFile>(e.catalog, "embedded") {
            out.extend(c.op.into_iter().map(|o| o.program));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Install and update
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct InstallRequest {
    pub source: PathBuf,
    /// `update` (true) or `install`.
    pub update: bool,
    pub unsigned: bool,
    pub allow_mutate: Vec<String>,
    pub allow_mutate_for: Vec<String>,
    pub keep_mutate: bool,
    pub allow_downgrade: bool,
    pub catalog_sha256: Option<String>,
    pub ignore_compat: bool,
    /// Non-interactive confirmation: then `--catalog-sha256` is required.
    pub yes: bool,
    /// The Sinter version compat is checked against (this build's).
    pub this_version: String,
    pub keygen: PathBuf,
}

impl InstallRequest {
    pub fn new(source: PathBuf, update: bool) -> InstallRequest {
        InstallRequest {
            source,
            update,
            unsigned: false,
            allow_mutate: Vec::new(),
            allow_mutate_for: Vec::new(),
            keep_mutate: false,
            allow_downgrade: false,
            catalog_sha256: None,
            ignore_compat: false,
            yes: false,
            this_version: env!("CARGO_PKG_VERSION").to_string(),
            keygen: PathBuf::from(crate::operate::SSH_KEYGEN),
        }
    }
}

/// A data file a plan writes: `(directory path below the root, name, bytes)`.
#[derive(Debug, Clone)]
struct DataFile {
    dir: Vec<String>,
    name: String,
    bytes: Vec<u8>,
    /// Already there with the same bytes (kept).
    same: bool,
}

/// A data file the new store no longer names: removed after the commit
/// when its digest still matches.
#[derive(Debug, Clone)]
struct Stale {
    dir: Vec<String>,
    name: String,
    sha256: String,
}

pub struct InstallPlan {
    kind: Kind,
    report: TpReport,
    files: Vec<DataFile>,
    stale: Vec<Stale>,
    next: Store,
    state_fp: String,
    package_fp: String,
    nothing_to_do: bool,
}

impl InstallPlan {
    pub fn text(&self) -> &str {
        &self.report.plan_text
    }
    pub fn nothing_to_do(&self) -> bool {
        self.nothing_to_do
    }
    pub fn report(&self) -> &TpReport {
        &self.report
    }
    /// The report of a plan that is not executed (dry run, or refused at
    /// the confirmation).
    pub fn report_planned(&self, dry: bool, refused: Option<String>) -> TpReport {
        let mut r = self.report.clone();
        r.dry_run = dry;
        r.result = if self.nothing_to_do {
            "nothing-to-do"
        } else if refused.is_some() {
            "refused"
        } else {
            "planned"
        };
        if let Some(m) = refused {
            r.messages.push(Message(m));
        }
        r
    }
    /// The words of the confirmation prompt.
    pub fn confirm_what(&self) -> &'static str {
        if self.report.api.is_some() {
            "store this external API plugin (nothing is attested or allowed, and no operation of it can run)"
        } else {
            "approve this catalog, attest its observe operations and install"
        }
    }
}

fn data_dir(kind: Kind) -> Vec<String> {
    match kind {
        Kind::ThirdParty => vec![DATA_DIR.to_string()],
        Kind::Dev => vec![DEV_DIR.to_string()],
    }
}

fn package_dir_name(kind: Kind, pkg: &Package) -> String {
    match kind {
        Kind::ThirdParty => format!("{}-{}", pkg.id(), pkg.version()),
        Kind::Dev => format!(
            "{}-{}.{}",
            pkg.id(),
            pkg.version(),
            &pkg.manifest_sha256[..16]
        ),
    }
}

fn pin_package_dir(kind: Kind, p: &Pin) -> String {
    match kind {
        Kind::ThirdParty => format!("{}-{}", p.id, p.version),
        Kind::Dev => format!("{}-{}.{}", p.id, p.version, &p.manifest_sha256[..16]),
    }
}

/// The mutate operations a request allows, from `--allow-mutate` and
/// `--allow-mutate-for` (as the first-party install reads them).
fn wanted_mutate(
    catalog: &CatalogFile,
    plugin: &PluginFile,
    allow: &[String],
    allow_for: &[String],
) -> Result<BTreeSet<String>> {
    let class: BTreeMap<&str, &str> = catalog
        .op
        .iter()
        .map(|o| (o.id.as_str(), o.class.as_str()))
        .collect();
    let mut wanted = BTreeSet::new();
    for op in allow {
        match class.get(op.as_str()) {
            Some(&"mutate") => {
                wanted.insert(op.clone());
            }
            Some(_) => {
                return Err(refuse(format!(
                    "--allow-mutate {}: an observe operation, not a mutate operation",
                    op
                )))
            }
            None => {
                return Err(refuse(format!(
                    "--allow-mutate {}: not an operation of catalog {}@{}",
                    op, catalog.id, catalog.version
                )))
            }
        }
    }
    for t in allow_for {
        let Some(ty) = plugin.types.iter().find(|x| &x.name == t) else {
            return Err(refuse(format!(
                "--allow-mutate-for {}: not a type of {}@{}",
                t, plugin.id, plugin.version
            )));
        };
        for f in &ty.facet {
            wanted.extend(f.ensure.values().cloned());
        }
    }
    Ok(wanted)
}

fn in_order(catalog: &CatalogFile, set: &BTreeSet<String>) -> Vec<String> {
    catalog
        .op
        .iter()
        .filter(|o| set.contains(&o.id))
        .map(|o| o.id.clone())
        .collect()
}

/// Plan an install or update of a local package (nothing is written).
pub fn plan_install(spec: &RootSpec, req: &InstallRequest) -> Result<InstallPlan> {
    let pkg = package::read_package(&req.source)?;
    plan_install_pkg(spec, req, &pkg)
}

fn plan_install_pkg(spec: &RootSpec, req: &InstallRequest, pkg: &Package) -> Result<InstallPlan> {
    let kind = if req.unsigned {
        Kind::Dev
    } else {
        Kind::ThirdParty
    };
    let command = if req.update { "update" } else { "install" };
    let state = read_state(spec)?;
    check_no_mixing(&state, kind)?;
    let snap = state.snap(kind);
    let id = pkg.id().to_string();
    let version = pkg.version().to_string();
    let mut r = TpReport::new(command, Some(spec.shown()), false);
    r.plugin = Some(format!("{}@{}", id, version));
    r.tier = Some(kind_tier(kind));
    r.store = Some(store_name(kind));

    // Who signed it (signed store only), against the store's keys.
    let (publisher, key) = match kind {
        Kind::Dev => (UNSIGNED.to_string(), UNSIGNED.to_string()),
        Kind::ThirdParty => {
            if pkg.signature.is_none() {
                return Err(refuse(format!(
                    "{}@{} is not signed (no sinter-plugin.toml.sig). Unsigned packages are for development only: install them with --unsigned into a root of their own",
                    id, version
                )));
            }
            if snap.store.publisher_key.is_empty() {
                return Err(refuse(format!(
                    "no publisher key is registered in this plugin root: register the publisher's key first (`sinter plugin publisher add {} <key.pub> --fingerprint SHA256:...`, checking the fingerprint with the publisher through another channel)",
                    pkg.manifest.package.publisher.escape_debug()
                )));
            }
            need_keygen(&req.keygen)?;
            let by = verify_signature(&snap.store, pkg, &req.keygen, false)?;
            (by.publisher, by.key)
        }
    };
    r.publisher = (kind == Kind::ThirdParty).then(|| publisher.clone());
    if kind == Kind::ThirdParty {
        let k = snap
            .store
            .publisher_key
            .iter()
            .find(|k| k.key == key)
            .expect("verified above");
        r.key = Some(key_info(&k.pubkey));
        r.signature_valid = Some(true);
    }
    r.digests = Some(Digests {
        manifest: pkg.manifest_sha256.clone(),
        catalog: pkg.catalog_sha256.clone(),
        plugin: pkg.plugin_sha256.clone(),
    });

    // Compatibility.
    let compat_ok = package::compat_allows(&pkg.manifest.compat.sinter, &req.this_version)?;
    r.compat = Some(CompatInfo {
        sinter: pkg.manifest.compat.sinter.clone(),
        this: req.this_version.clone(),
        ok: compat_ok,
        ignored: !compat_ok && req.ignore_compat,
    });
    if !compat_ok && !req.ignore_compat {
        return Err(refuse(format!(
            "{}@{} is for Sinter {}; this is {} (use --ignore-compat to install it anyway)",
            id,
            version,
            pkg.manifest.compat.sinter.escape_debug(),
            req.this_version
        )));
    }

    // Ids and versions.
    if first_party_id(&id, &state.trust) {
        return Err(refuse(format!(
            "{}: the id is a first-party id of this Sinter or of trust.toml (id-collision)",
            id
        )));
    }
    if let Some(m) = api::reserved_id(&id) {
        return Err(refuse(m));
    }
    let other = match kind {
        Kind::ThirdParty => &state.dev,
        Kind::Dev => &state.signed,
    };
    if other.store.package.iter().any(|p| p.id == id) {
        return Err(refuse(format!(
            "{}: the id is installed in the other store (id-collision)",
            id
        )));
    }
    let same_id: Vec<&Pin> = snap.store.package.iter().filter(|p| p.id == id).collect();
    let exact = same_id.iter().find(|p| p.version == version).copied();
    let highest = same_id
        .iter()
        .max_by_key(|p| version_key(&p.version))
        .copied();
    let mut replaced: Option<&Pin> = None;
    match (req.update, exact) {
        (false, Some(p)) => {
            if p.manifest_sha256 == pkg.manifest_sha256 && p.key == key {
                // Same package, same key: nothing to install (grants are
                // changed with permit / unpermit).
            } else if kind == Kind::Dev {
                replaced = Some(p); // development: --replace by reinstalling
            } else if p.manifest_sha256 == pkg.manifest_sha256 {
                return Err(refuse(format!(
                    "{}@{} is installed signed by another key: use `sinter plugin update` to re-pin it (approvals are asked again)",
                    id, version
                )));
            } else {
                return Err(refuse(format!(
                    "{}@{} is installed with other bytes; the same version is never replaced (remove it first)",
                    id, version
                )));
            }
        }
        (false, None) if !same_id.is_empty() && kind == Kind::ThirdParty => {
            return Err(refuse(format!(
                "{} is installed (version {}): use `sinter plugin update` for another version",
                id,
                highest.map(|p| p.version.as_str()).unwrap_or("?")
            )));
        }
        (true, _) if same_id.is_empty() => {
            return Err(refuse(format!("{} is not installed: use install", id)));
        }
        (true, Some(p)) => {
            if p.manifest_sha256 != pkg.manifest_sha256 {
                return Err(refuse(format!(
                    "{}@{} is installed with other bytes; the same version is never replaced",
                    id, version
                )));
            }
            if p.key == key {
                return Err(refuse(format!(
                    "{}@{} is already installed with these bytes and this key",
                    id, version
                )));
            }
            replaced = Some(p); // re-pin: same bytes, another key
        }
        _ => {}
    }
    if req.update {
        let prev = highest.expect("installed");
        if prev.publisher != publisher {
            return Err(refuse(format!(
                "{}: installed from publisher {}, this package is from {}",
                id, prev.publisher, publisher
            )));
        }
        if exact.is_none()
            && version_key(&version) < version_key(&prev.version)
            && !req.allow_downgrade
        {
            return Err(refuse(format!(
                "{}: {} is lower than the installed {} (use --allow-downgrade)",
                id, version, prev.version
            )));
        }
    }
    if let Some(hw) = snap.store.high_water.iter().find(|h| h.id == id) {
        if version_key(&version) < version_key(&hw.version)
            && !req.allow_downgrade
            && exact.is_none()
        {
            return Err(refuse(format!(
                "{}: {} is lower than {}, the highest version installed before (use --allow-downgrade)",
                id, version, hw.version
            )));
        }
    }
    if let Some(t) =
        snap.store.tombstone.iter().find(|t| {
            t.id == id && t.version == version && t.manifest_sha256 != pkg.manifest_sha256
        })
    {
        return Err(refuse(format!(
            "{}@{} was installed before with other bytes (manifest {}); a version is never reused with other bytes (remove --forget allows it)",
            id,
            version,
            &t.manifest_sha256[..16]
        )));
    }

    // What is approved and allowed. The Core rules first, so that a package
    // the loader would refuse is refused before anything is written.
    let data = match core_check(pkg)? {
        Some(p) => PluginData::Api(Box::new(p)),
        None => PluginData::Programs(
            verify::parse(&pkg.catalog, "catalog")?,
            verify::parse(&pkg.plugin, "plugin")?,
        ),
    };
    if let Some(c) = &req.catalog_sha256 {
        if c != &pkg.catalog_sha256 {
            return Err(refuse(format!(
                "--catalog-sha256 {} does not match the package's catalog ({}); nothing was changed",
                c.escape_debug(),
                pkg.catalog_sha256
            )));
        }
    } else if req.yes {
        return Err(refuse(format!(
            "--yes approves a third-party catalog only together with --catalog-sha256 {} (the digest shown in the plan); nothing was changed",
            pkg.catalog_sha256
        )));
    }
    let granted = match &data {
        PluginData::Programs(catalog, plugin) => approvals_of_programs(
            spec,
            req,
            &snap.store,
            kind,
            highest,
            &publisher,
            &key,
            catalog,
            plugin,
        )?,
        PluginData::Api(p) => {
            if !req.allow_mutate.is_empty() || !req.allow_mutate_for.is_empty() || req.keep_mutate {
                return Err(refuse(format!(
                    "{}@{} is an external API plugin: this Sinter cannot run its operations, so there is no mutate operation to allow. Install it without --allow-mutate, --allow-mutate-for and --keep-mutate; nothing was changed",
                    id, version
                )));
            }
            r.api = Some(Box::new(api::describe::describe(p)));
            Approvals::default()
        }
    };
    let allowed = granted.allowed.clone();
    r.attested_observe = granted.observe.clone();
    r.allowed_mutate = granted.allowed.clone();
    r.mutate_not_allowed = granted.not_allowed.clone();
    r.carried_mutate = granted.carried.clone();
    if req.update {
        // Against the version this one replaces in the plan: the same version
        // (re-pin) or the highest installed one.
        let old = exact.or(highest).expect("installed");
        let old_files = installed_data(spec, kind, old).map_err(|e| {
            refuse(format!(
                "the installed {}@{} cannot be read to show the changes ({}); run `sinter plugin verify`",
                old.id, old.version, e.message
            ))
        })?;
        r.changes = update_changes(old, &old_files, &version, &data);
    }
    let fp_programs = first_party_programs();
    r.programs = granted
        .programs
        .iter()
        .map(|p| ProgramInfo {
            new: !fp_programs.contains(p),
            path: p.clone(),
        })
        .collect();

    // The records.
    let now = tpstore::now();
    let pin = Pin {
        id: id.clone(),
        version: version.clone(),
        publisher: publisher.clone(),
        key: key.clone(),
        manifest_sha256: pkg.manifest_sha256.clone(),
        signature_sha256: match kind {
            Kind::ThirdParty => pkg.signature_sha256.clone(),
            Kind::Dev => None,
        },
        catalog_sha256: pkg.catalog_sha256.clone(),
        plugin_sha256: pkg.plugin_sha256.clone(),
        // The layout of the record, also for an API plugin: see
        // `tpstore::check_api_records`.
        plugin_format: 1,
        installed_at: now.clone(),
    };
    let l2 = CatalogApproval {
        id: id.clone(),
        version: version.clone(),
        catalog_sha256: pkg.catalog_sha256.clone(),
        key: key.clone(),
        attested_observe: granted.observe,
        programs: granted.programs,
        approved_at: now.clone(),
    };
    let l3 = (!allowed.is_empty()).then(|| MutateGrant {
        id: id.clone(),
        version: version.clone(),
        catalog_sha256: pkg.catalog_sha256.clone(),
        key: key.clone(),
        ops: granted.ops,
        granted_at: now.clone(),
        granted_by: if !granted.carried.is_empty() {
            GrantedBy::UpdateKeep
        } else if req.update {
            GrantedBy::Update
        } else {
            GrantedBy::Install
        },
    });

    // Nothing to do: the same pin and the same approvals.
    if let Some(p) = exact {
        if replaced.is_none() && p.manifest_sha256 == pkg.manifest_sha256 && p.key == key {
            let adm = admit(&snap.store, kind, &id, &version)?.expect("pinned");
            let have: Vec<String> = adm
                .grant
                .map(|g| g.ops.iter().map(|o| o.op.clone()).collect())
                .unwrap_or_default();
            let mut have_set: Vec<String> = have.clone();
            have_set.sort();
            let mut want_set = allowed.clone();
            want_set.sort();
            if have_set != want_set {
                return Err(refuse(format!(
                    "{}@{} is installed; it allows {}; change mutate permissions with `sinter plugin permit` or `unpermit`",
                    id,
                    version,
                    if have.is_empty() { "no mutate operation".to_string() } else { have.join(", ") }
                )));
            }
            r.plan_text = format!(
                "Plugin {}: {}@{} into {}\n  already installed with these approvals; nothing to do\n",
                command,
                id,
                version,
                spec.shown()
            );
            return Ok(InstallPlan {
                kind,
                report: r,
                files: Vec::new(),
                stale: Vec::new(),
                next: snap.store.clone(),
                state_fp: state.fingerprint(),
                package_fp: String::new(),
                nothing_to_do: true,
            });
        }
    }

    let mut next = snap.store.clone();
    let mut stale = Vec::new();
    // Approval records of this id@version that no pin names (only a store
    // edited by hand has them) are dropped, never adopted: the new pin gets
    // only the approvals of this plan (G1-N01).
    let unpinned = if replaced.is_none() && exact.is_none() {
        let before = next.catalog_approval.len() + next.mutate_grant.len();
        next.catalog_approval
            .retain(|a| !(a.id == id && a.version == version));
        next.mutate_grant
            .retain(|g| !(g.id == id && g.version == version));
        before - next.catalog_approval.len() - next.mutate_grant.len()
    } else {
        0
    };
    if let Some(old) = replaced {
        // The old tuple goes in the same commit (re-pin, or a development
        // reinstall with other bytes): its approvals are never carried.
        next.package
            .retain(|p| !(p.id == id && p.version == version));
        next.catalog_approval
            .retain(|a| !(a.id == id && a.version == version));
        next.mutate_grant
            .retain(|g| !(g.id == id && g.version == version));
        stale.extend(stale_files(kind, old, &pin));
    }
    // A reinstall with the recorded bytes ends the tombstone.
    next.tombstone
        .retain(|t| !(t.id == id && t.version == version));
    next.package.push(pin.clone());
    next.catalog_approval.push(l2);
    next.mutate_grant.extend(l3);
    match next.high_water.iter_mut().find(|h| h.id == id) {
        Some(h) if version_key(&h.version) < version_key(&version) => h.version = version.clone(),
        Some(_) => {}
        None => next.high_water.push(HighWater {
            id: id.clone(),
            version: version.clone(),
        }),
    }
    tpstore::validate(&next, kind)?;
    tpstore::to_bytes(&next, kind)?;

    // Data files.
    let root_dir = if state.missing_root {
        None
    } else {
        Some(spec.open()?)
    };
    let mut files = Vec::new();
    let (cname, pname) = data_file_names(kind, &pin);
    let base = data_dir(kind);
    let pdir_name = package_dir_name(kind, pkg);
    let mut add = |dir: Vec<String>, name: String, bytes: Vec<u8>| -> Result<()> {
        let same = match &root_dir {
            None => false,
            Some(rd) => file_state(rd, &dir, &name, &bytes)?,
        };
        files.push(DataFile {
            dir,
            name,
            bytes,
            same,
        });
        Ok(())
    };
    let sub = |x: &[&str]| -> Vec<String> {
        base.iter()
            .cloned()
            .chain(x.iter().map(|s| s.to_string()))
            .collect()
    };
    add(sub(&["catalogs"]), cname, pkg.catalog.clone())?;
    add(sub(&["plugins"]), pname, pkg.plugin.clone())?;
    add(
        sub(&["packages", &pdir_name]),
        package::MANIFEST.to_string(),
        pkg.manifest_bytes.clone(),
    )?;
    if kind == Kind::ThirdParty {
        add(
            sub(&["packages", &pdir_name]),
            signature_name(&key),
            pkg.signature.clone().expect("signed"),
        )?;
    }
    // README and LICENSE are checked and shown by `describe`; they are not
    // stored (nothing reads them from the root, and a stored file would
    // need a recorded digest to be removed again).

    // The plan text.
    let mut t = format!(
        "Plugin {}: {}@{} from {} into {}\n",
        command,
        id,
        version,
        req.source.to_string_lossy().escape_debug(),
        spec.shown()
    );
    match kind {
        Kind::ThirdParty => {
            let k = r.key.as_ref().expect("signed");
            t.push_str(
                "  Tier       THIRD-PARTY  (not reviewed or measured by the Sinter project)\n",
            );
            t.push_str(&format!(
                "  Publisher  {}  {} {}\n",
                publisher, k.key_type, k.fingerprint
            ));
            t.push_str(&format!(
                "  Signature  valid (namespace {}); the key signed this manifest\n",
                package::NAMESPACE
            ));
        }
        Kind::Dev => {
            t.push_str("  Tier       UNSIGNED-DEV  (development only; no signature, nobody vouches for these files)\n");
            t.push_str(&format!(
                "  Warning    {}\n",
                super::tier::DEV_NOT_A_SANDBOX
            ));
        }
    }
    t.push_str(&format!(
        "  Digests    manifest {}  catalog {}  plugin {}\n",
        pkg.manifest_sha256, pkg.catalog_sha256, pkg.plugin_sha256
    ));
    let c = r.compat.as_ref().expect("set");
    t.push_str(&format!(
        "  Compat     Sinter {} (this is {}{}); plugin format {}\n",
        c.sinter.escape_debug(),
        c.this,
        if c.ok {
            ""
        } else {
            "; OUT OF RANGE, --ignore-compat"
        },
        pkg.manifest.compat.plugin_format
    ));
    t.push_str(&format!(
        "  Package    summary: \"{}\"   license: {}\n",
        pkg.manifest.package.summary.en.escape_debug(),
        pkg.manifest.package.license.escape_debug()
    ));
    if let Some(h) = &pkg.manifest.package.homepage {
        t.push_str(&format!(
            "             homepage (not opened): {}\n",
            h.escape_debug()
        ));
    }
    if let Some(next_key) = pkg.rotation_key() {
        t.push_str(&format!(
            "  Rotation   the manifest announces a next key {} (not registered by install; use `sinter plugin publisher rotate`)\n",
            openssh_fingerprint(&next_key.blob)
        ));
    }
    for f in &files {
        let path = format!("{}/{}", f.dir.join("/"), f.name);
        if f.same {
            t.push_str(&format!("  keep file (same bytes): {}\n", path));
        } else {
            t.push_str(&format!("  write file (0600): {}\n", path));
        }
    }
    if unpinned > 0 {
        t.push_str(&format!(
            "  drop {} approval record(s) of {}@{} that no pin names (never carried to the new pin)\n",
            unpinned, id, version
        ));
    }
    for s in &stale {
        t.push_str(&format!(
            "  remove after the commit (if unchanged): {}/{}\n",
            s.dir.join("/"),
            s.name
        ));
    }
    let change = if replaced.is_some() {
        format!(
            "replace the [[package]] of {}@{} and its approvals; add [[package]], [[catalog_approval]]{}",
            id,
            version,
            if allowed.is_empty() { "" } else { ", [[mutate_grant]]" }
        )
    } else {
        format!(
            "add [[package]], [[catalog_approval]]{}",
            if allowed.is_empty() {
                ""
            } else {
                ", [[mutate_grant]]"
            }
        )
    };
    t.push_str(&format!(
        "  {}: {} (previous content kept in {}.prev)\n",
        store_name(kind),
        change,
        kind.file()
    ));
    r.store_change = change;
    if req.update {
        t.push_str("Changes against the installed version:\n");
        if r.changes.is_empty() {
            t.push_str("  none (same operations and types)\n");
        }
        for c in &r.changes {
            t.push_str(&format!("  {}\n", c.escape_debug()));
        }
    }
    match &data {
        PluginData::Api(_) => {
            t.push_str(&api::describe::text(r.api.as_ref().expect("set above")));
            t.push_str(
                "Nothing is attested and no mutate operation is allowed by this installation.\n",
            );
        }
        PluginData::Programs(catalog, _) => {
            t.push_str(
                "Operations of this catalog (class, program and arguments as run on targets):\n",
            );
            for o in &catalog.op {
                t.push_str(&format!(
                    "  {:<8} {}  {} {}\n",
                    o.class,
                    o.id,
                    o.program.escape_debug(),
                    o.argv.join(" ").escape_debug()
                ));
            }
            t.push_str("Programs this catalog runs on targets (as root with --sudo); NEW = no first-party catalog of this Sinter runs it:\n");
            for p in &r.programs {
                t.push_str(&format!(
                    "  {}{}\n",
                    p.path.escape_debug(),
                    if p.new { "   NEW" } else { "" }
                ));
            }
            t.push_str(
                "Observe operations you attest are read-only (plan, apply and audit run them):\n",
            );
            t.push_str(&format!("  {}\n", r.attested_observe.join(", ")));
            if allowed.is_empty() {
                t.push_str("Mutate operations allowed: none (audit only; use --allow-mutate OP or --allow-mutate-for TYPE, or later `sinter plugin permit`)\n");
            } else {
                t.push_str(&format!(
                    "Mutate operations allowed: {}\n",
                    allowed.join(", ")
                ));
            }
            if !granted.carried.is_empty() {
                t.push_str(&format!(
                    "  carried from the installed version with the same definition (--keep-mutate): {}\n",
                    r.carried_mutate.join(", ")
                ));
            }
            if !r.mutate_not_allowed.is_empty() {
                t.push_str(&format!(
                    "Mutate operations not allowed: {}\n",
                    r.mutate_not_allowed.join(", ")
                ));
            }
        }
    }
    t.push_str(SIGNATURE_IS_NOT_SAFETY);
    t.push('\n');
    if r.api.is_some() {
        t.push_str("Nothing is enabled: a recipe that names this plugin in `plugins:` is refused before any contact.\n");
    } else if kind == Kind::Dev {
        t.push_str("Nothing is enabled: recipes use it only with `plugins:` and the --dev-plugins option.\n");
    } else {
        t.push_str("Nothing is enabled: a recipe enables the plugin with `plugins:`.\n");
    }
    r.plan_text = t;
    let package_fp = format!(
        "{}|{}|{}|{:?}|{}|{}",
        pkg.manifest_sha256,
        pkg.catalog_sha256,
        pkg.plugin_sha256,
        pkg.signature_sha256,
        key,
        allowed.join(",")
    );
    Ok(InstallPlan {
        kind,
        report: r,
        files,
        stale,
        next,
        state_fp: state.fingerprint(),
        package_fp,
        nothing_to_do: false,
    })
}

/// The two data files of a store plugin, by kind.
enum PluginData {
    /// Format 1: programs on targets.
    Programs(CatalogFile, PluginFile),
    /// Format 2 with `transport = "https"`: an external API.
    Api(Box<ApiPlugin>),
}

/// What an install or update approves. Everything is empty for an API
/// plugin.
#[derive(Default)]
struct Approvals {
    observe: Vec<String>,
    allowed: Vec<String>,
    carried: Vec<String>,
    not_allowed: Vec<String>,
    programs: Vec<String>,
    /// `allowed`, each with its definition digest.
    ops: Vec<GrantedOp>,
}

#[allow(clippy::too_many_arguments)]
fn approvals_of_programs(
    spec: &RootSpec,
    req: &InstallRequest,
    store: &Store,
    kind: Kind,
    highest: Option<&Pin>,
    publisher: &str,
    key: &str,
    catalog: &CatalogFile,
    plugin: &PluginFile,
) -> Result<Approvals> {
    let observe: Vec<String> = catalog
        .op
        .iter()
        .filter(|o| o.class == "observe")
        .map(|o| o.id.clone())
        .collect();
    let mut wanted = wanted_mutate(catalog, plugin, &req.allow_mutate, &req.allow_mutate_for)?;
    let mut carried = BTreeSet::new();
    if req.keep_mutate {
        if !req.update {
            return Err(refuse("--keep-mutate is an option of update"));
        }
        let prev = highest.expect("installed");
        carried = inherited_mutate(spec, store, kind, prev, publisher, key, catalog)
            .map_err(|e| {
                refuse(format!(
                    "--keep-mutate: {}; nothing was changed. Allow the operations again with --allow-mutate (or update without --keep-mutate)",
                    e.message
                ))
            })?;
        // An operation also allowed explicitly is an explicit approval, not
        // an inherited one.
        carried.retain(|o| !wanted.contains(o));
    }
    wanted.extend(carried.iter().cloned());
    let allowed = in_order(catalog, &wanted);
    let mut used = BTreeSet::new();
    for t in &plugin.types {
        for f in &t.facet {
            used.extend(f.ensure.values().cloned());
        }
    }
    for o in &catalog.op {
        if o.class == "mutate" && o.role.is_some() {
            used.insert(o.id.clone());
        }
    }
    Ok(Approvals {
        observe,
        not_allowed: in_order(catalog, &used.difference(&wanted).cloned().collect()),
        carried: in_order(catalog, &carried),
        programs: programs_of(catalog),
        ops: catalog
            .op
            .iter()
            .filter(|o| wanted.contains(&o.id))
            .map(|o| GrantedOp {
                op: o.id.clone(),
                def_sha256: def_sha256(o),
            })
            .collect(),
        allowed,
    })
}

/// The mutate operations `update --keep-mutate` may carry from the
/// installed `prev` to the new catalog (G1-M04). Inheritance is never an
/// approval of anything new: the installed tuple must be admitted exactly
/// as the loader admits it (its key known, not revoked and owned by the
/// pin's publisher; one catalog approval and at most one grant, both naming
/// the pin's catalog digest and key), the installed catalog must match the
/// pin's digest and agree with the grant (each granted operation a mutate
/// operation whose definition digest is the recorded one), the new package
/// must come from the same publisher and key, and an operation is carried
/// only when the new catalog has it as a mutate operation with the same
/// definition digest. Any inconsistency refuses (fail closed); none is
/// turned into a new grant.
fn inherited_mutate(
    spec: &RootSpec,
    store: &Store,
    kind: Kind,
    prev: &Pin,
    publisher: &str,
    key: &str,
    catalog: &CatalogFile,
) -> Result<BTreeSet<String>> {
    if prev.key != key {
        return Err(refuse(format!(
            "{}@{} is signed by another key than the new package; a key change never carries mutate permissions (R4-D2)",
            prev.id, prev.version
        )));
    }
    if prev.publisher != publisher {
        return Err(refuse(format!(
            "{}@{} is from publisher {}, the new package from {}",
            prev.id, prev.version, prev.publisher, publisher
        )));
    }
    let adm = admit(store, kind, &prev.id, &prev.version)?
        .ok_or_else(|| refuse(format!("{}@{} is not installed", prev.id, prev.version)))?;
    let Some(grant) = adm.grant else {
        return Ok(BTreeSet::new());
    };
    let PluginData::Programs(old_catalog, _) = installed_data(spec, kind, adm.pin)? else {
        return Err(refuse(format!(
            "{}@{} is an external API plugin: it has no mutate permission",
            prev.id, prev.version
        )));
    };
    check_against_catalog(&adm, &old_catalog)?;
    let mut out = BTreeSet::new();
    for o in &grant.ops {
        let Some(d) = catalog.op.iter().find(|d| d.id == o.op) else {
            continue;
        };
        if d.class == "mutate" && def_sha256(d) == o.def_sha256 {
            out.insert(o.op.clone());
        }
    }
    Ok(out)
}

/// The data files of an installed store plugin, read from the store's data
/// and checked against the pin.
fn installed_data(spec: &RootSpec, kind: Kind, p: &Pin) -> Result<PluginData> {
    let root = spec.open()?;
    let (cn, pn) = data_file_names(kind, p);
    let base = data_dir(kind);
    let read = |sub: &str, name: &str, sha: &str| -> Result<Vec<u8>> {
        let mut dir = base.clone();
        dir.push(sub.into());
        let d =
            open_path(&root, &dir)?.ok_or_else(|| refuse(format!("{}: missing", dir.join("/"))))?;
        let l = d.read_file_nolink(name, verify::MAX_FILE_BYTES)?;
        if l.sha256 != sha {
            return Err(refuse(format!(
                "{}/{}: does not match the sha256 pinned in {}",
                dir.join("/"),
                name,
                kind.file()
            )));
        }
        Ok(l.bytes)
    };
    let c = read("catalogs", &cn, &p.catalog_sha256)?;
    let pl = read("plugins", &pn, &p.plugin_sha256)?;
    if api::is_api_plugin(&pl) {
        let checked = api::verify::check_one(&api::ApiFiles {
            catalog: &c,
            catalog_shown: &cn,
            plugin: &pl,
            plugin_shown: &pn,
            id: &p.id,
            version: &p.version,
        })?;
        return Ok(PluginData::Api(Box::new(checked)));
    }
    Ok(PluginData::Programs(
        verify::parse(&c, &cn)?,
        verify::parse(&pl, &pn)?,
    ))
}

/// One operation as an update compares it.
struct OpSummary {
    id: String,
    class: String,
    /// The program, or the method, host and path.
    what: String,
    def_sha256: String,
}

impl PluginData {
    fn ops(&self) -> Vec<OpSummary> {
        match self {
            PluginData::Programs(c, _) => {
                c.op.iter()
                    .map(|o| OpSummary {
                        id: o.id.clone(),
                        class: o.class.clone(),
                        what: o.program.clone(),
                        def_sha256: def_sha256(o),
                    })
                    .collect()
            }
            PluginData::Api(p) => p
                .catalog
                .file
                .op
                .iter()
                .map(|o| OpSummary {
                    id: o.id.clone(),
                    class: o.class.clone(),
                    what: api::describe::request_of(p, o),
                    def_sha256: api::digest::def_sha256(&p.catalog, o),
                })
                .collect(),
        }
    }
    fn types(&self) -> Vec<&str> {
        match self {
            PluginData::Programs(_, p) => p.types.iter().map(|t| t.name.as_str()).collect(),
            PluginData::Api(p) => p.plugin.types.iter().map(|t| t.name.as_str()).collect(),
        }
    }
    fn kind(&self) -> &'static str {
        match self {
            PluginData::Programs(..) => "programs on targets (format 1)",
            PluginData::Api(_) => "external HTTPS API (format 2)",
        }
    }
}

/// What an update changes against the installed version `old` (TG-08,
/// TG-06-b, TG-12-c): `+`/`-`/`~` lines for operations and types, and the
/// version direction. Shown in the plan and in the JSON `changes`.
fn update_changes(
    old_pin: &Pin,
    old: &PluginData,
    new_version: &str,
    new: &PluginData,
) -> Vec<String> {
    let mut out = Vec::new();
    if old_pin.version != new_version {
        let dir = if version_key(new_version) < version_key(&old_pin.version) {
            "DOWNGRADE"
        } else {
            "upgrade"
        };
        out.push(format!(
            "{} from {} to {}",
            dir, old_pin.version, new_version
        ));
    }
    if old.kind() != new.kind() {
        out.push(format!("~ kind: {} -> {}", old.kind(), new.kind()));
    }
    let (old_ops, new_ops) = (old.ops(), new.ops());
    for o in &new_ops {
        match old_ops.iter().find(|x| x.id == o.id) {
            None => out.push(format!("+ op {} ({}, {})", o.id, o.class, o.what)),
            Some(x) if x.class != o.class => {
                out.push(format!("~ op {} (class {} -> {})", o.id, x.class, o.class))
            }
            Some(x) if x.def_sha256 != o.def_sha256 => {
                out.push(format!("~ op {} (definition changed)", o.id))
            }
            Some(_) => {}
        }
    }
    for x in &old_ops {
        if !new_ops.iter().any(|o| o.id == x.id) {
            out.push(format!("- op {}", x.id));
        }
    }
    let (old_types, new_types) = (old.types(), new.types());
    for t in &new_types {
        if !old_types.contains(t) {
            out.push(format!("+ type {}", t));
        }
    }
    for x in &old_types {
        if !new_types.contains(x) {
            out.push(format!("- type {}", x));
        }
    }
    out
}

/// Files of `old` that the new pin does not name.
fn stale_files(kind: Kind, old: &Pin, new: &Pin) -> Vec<Stale> {
    let mut out = Vec::new();
    let base = data_dir(kind);
    let (oc, op) = data_file_names(kind, old);
    let (nc, np) = data_file_names(kind, new);
    let sub = |x: &[&str]| -> Vec<String> {
        base.iter()
            .cloned()
            .chain(x.iter().map(|s| s.to_string()))
            .collect()
    };
    if oc != nc {
        out.push(Stale {
            dir: sub(&["catalogs"]),
            name: oc,
            sha256: old.catalog_sha256.clone(),
        });
    }
    if op != np {
        out.push(Stale {
            dir: sub(&["plugins"]),
            name: op,
            sha256: old.plugin_sha256.clone(),
        });
    }
    let opd = pin_package_dir(kind, old);
    let npd = pin_package_dir(kind, new);
    if opd != npd {
        out.push(Stale {
            dir: sub(&["packages", &opd]),
            name: package::MANIFEST.to_string(),
            sha256: old.manifest_sha256.clone(),
        });
    }
    if kind == Kind::ThirdParty && old.key != new.key {
        if let Some(s) = &old.signature_sha256 {
            out.push(Stale {
                dir: sub(&["packages", &opd]),
                name: signature_name(&old.key),
                sha256: s.clone(),
            });
        }
    }
    out
}

/// Open `dir` (a path of names below the root) if every part exists.
fn open_path(root: &TrustedDir, dir: &[String]) -> Result<Option<TrustedDir>> {
    let mut cur: Option<TrustedDir> = None;
    for d in dir {
        let parent = cur.as_ref().unwrap_or(root);
        match parent.entry(d)? {
            Entry::Absent => return Ok(None),
            Entry::Dir => {}
            _ => {
                return Err(refuse(format!(
                    "{}/{}: not a directory (a symbolic link or file is refused)",
                    parent.shown(),
                    d
                )))
            }
        }
        cur = Some(parent.subdir(d)?);
    }
    Ok(cur)
}

/// `true`: the file exists with exactly these bytes; `false`: absent.
/// Other bytes are refused: a file is never replaced.
fn file_state(root: &TrustedDir, dir: &[String], name: &str, bytes: &[u8]) -> Result<bool> {
    let Some(d) = open_path(root, dir)? else {
        return Ok(false);
    };
    match d.entry(name)? {
        Entry::Absent => Ok(false),
        Entry::File => {
            let l = d.read_file_nolink(name, package::MAX_INPUT_BYTES)?;
            if l.sha256 == sha256_hex(bytes) {
                Ok(true)
            } else {
                Err(refuse(format!(
                    "{}/{}: exists with other bytes; it is never replaced (`sinter plugin verify` reports it; remove it yourself if it is a leftover)",
                    d.shown(),
                    name
                )))
            }
        }
        _ => Err(refuse(format!(
            "{}/{}: not a regular file",
            d.shown(),
            name
        ))),
    }
}

/// A file this command placed below the root (before the commit): where,
/// which inode, an open descriptor of that inode, and its bytes' digest.
struct PlacedFile {
    dir: Vec<String>,
    name: String,
    ident: Option<(u64, u64)>,
    sha256: String,
    guard: Option<std::fs::File>,
}

/// A directory this command created below the root, under the lock, with an
/// open descriptor of it so its inode cannot be reused while the undo is
/// pending.
struct MadeDir {
    /// Its parent, as names below the root (empty: the root itself).
    parent: Vec<String>,
    name: String,
    ident: Option<(u64, u64)>,
    guard: Option<TrustedDir>,
}

struct PreLockDir {
    path: PathBuf,
    ident: Option<(u64, u64)>,
    guard: Option<TrustedDir>,
}

/// What this command created, for the undo before the commit (G1-M05,
/// G1-M06). The undo is owned by the holder of the root's `.lock`: what was
/// made under the lock is taken back while the lock is still held, never
/// after it is released, and never once the store was committed. Each item
/// is taken back only when it is still the very file or directory this
/// command made: the open descriptor recorded at creation still is that
/// object with the recorded (device, inode), the name has the recorded
/// (device, inode), and for a file one hard link and the bytes this command
/// wrote. Holding the descriptors keeps the inodes allocated, so a later
/// file or directory at the same name cannot reuse their numbers while the
/// undo is pending. Anything else is left in place and reported; the result
/// is then `partial` (exit 5), never a removal of something this command
/// cannot prove it made.
#[derive(Default)]
struct Undo {
    /// Directories created before the lock was taken (the root and its
    /// missing ancestors), outermost first, with their (device, inode) and
    /// open descriptor.
    pre_lock_dirs: Vec<PreLockDir>,
    /// Directories created under the lock, outermost first.
    dirs: Vec<MadeDir>,
    /// Files placed under the lock, in order.
    files: Vec<PlacedFile>,
}

impl Undo {
    /// Take back what was made under the lock, newest first, while the
    /// caller holds the root's lock (`root` is the locked root). `true`
    /// when all of it went.
    fn run_locked(&self, root: &TrustedDir, messages: &mut Vec<Message>) -> bool {
        let mut ok = true;
        let mut fail = |what: String, messages: &mut Vec<Message>| {
            ok = false;
            messages.push(Message(format!("could not undo: {}", what)));
        };
        for f in self.files.iter().rev() {
            let shown = format!("{}/{}", f.dir.join("/"), f.name);
            let Some(ident) = f.ident else {
                fail(
                    format!(
                        "{}: its identity was not recorded; it is left in place",
                        shown
                    ),
                    messages,
                );
                continue;
            };
            let res = open_path(root, &f.dir).and_then(|d| match d {
                None => Err(refuse(format!("{}: its directory is gone", shown))),
                Some(d) => d
                    .remove_own_file(
                        &f.name,
                        ident,
                        &f.sha256,
                        package::MAX_INPUT_BYTES,
                        f.guard.as_ref(),
                    )
                    .map_err(|w| {
                        if w.published {
                            refuse(format!(
                                "{} (the file was removed, but making that durable failed)",
                                w.error.message
                            ))
                        } else {
                            w.error
                        }
                    }),
            });
            if let Err(e) = res {
                fail(e.message, messages);
            }
        }
        for d in self.dirs.iter().rev() {
            let shown = format!("{}/{}", d.parent.join("/"), d.name);
            let Some(ident) = d.ident else {
                fail(
                    format!(
                        "{}: its identity was not recorded; it is left in place",
                        shown
                    ),
                    messages,
                );
                continue;
            };
            let parent = if d.parent.is_empty() {
                Ok(None)
            } else {
                open_path(root, &d.parent).and_then(|p| {
                    p.map(Some)
                        .ok_or_else(|| refuse(format!("{}: its parent is gone", shown)))
                })
            };
            let res = parent.and_then(|p| {
                p.as_ref()
                    .unwrap_or(root)
                    .remove_own_dir(&d.name, ident, d.guard.as_ref())
            });
            if let Err(e) = res {
                fail(e.message, messages);
            }
        }
        ok
    }

    /// Take back the directories made before the lock (the root and its
    /// missing ancestors), innermost first: each only when it is still the
    /// directory made (device, inode), opened without following a link, and
    /// empty. A root that holds the lock file stays (the lock file is never
    /// removed: another process may hold or wait for it).
    fn run_pre_lock(&self, spec: &RootSpec, messages: &mut Vec<Message>) -> bool {
        let mut ok = true;
        for entry in self.pre_lock_dirs.iter().rev() {
            let dir = &entry.path;
            let res = (|| -> Result<()> {
                let (Some(parent), Some(name)) =
                    (dir.parent(), dir.file_name().and_then(|n| n.to_str()))
                else {
                    return Err(refuse(format!("{}: no parent", protect::shown(dir))));
                };
                let ident = entry.ident.ok_or_else(|| {
                    refuse(format!(
                        "{}: its identity was not recorded; it is left in place",
                        protect::shown(dir)
                    ))
                })?;
                protect::open_dir_relaxed(parent, &spec.ancestors())?.remove_own_dir(
                    name,
                    ident,
                    entry.guard.as_ref(),
                )
            })();
            if let Err(e) = res {
                ok = false;
                messages.push(Message(format!("could not undo: {}", e.message)));
            }
        }
        ok
    }
}

/// The (device, inode) and open descriptor of the directory `path` (opened
/// without following a link), for the undo of a directory created before the
/// lock. The descriptor keeps the inode allocated while the undo is pending.
fn dir_ident_guard(spec: &RootSpec, path: &Path) -> (Option<(u64, u64)>, Option<TrustedDir>) {
    match protect::open_dir_relaxed(path, &spec.ancestors()) {
        Ok(guard) => {
            let ident = guard.ident().ok();
            (ident, Some(guard))
        }
        Err(_) => (None, None),
    }
}

/// Make the directories of `dir` below `root` (each new one fsynced in its
/// parent) and return the last one.
fn make_path(
    root: &TrustedDir,
    root_path: &Path,
    dir: &[String],
    undo: &mut Undo,
    r: &mut TpReport,
) -> Result<TrustedDir> {
    let mut cur: Option<TrustedDir> = None;
    let mut path = root_path.to_path_buf();
    for (i, d) in dir.iter().enumerate() {
        path.push(d);
        let parent = cur.as_ref().unwrap_or(root);
        let made_dir = |ident, guard| MadeDir {
            parent: dir[..i].to_vec(),
            name: d.clone(),
            ident,
            guard,
        };
        let (made, next) = match ensure_dir(parent, d) {
            Ok(x) => x,
            Err(w) => {
                if w.published {
                    let guard = parent.subdir(d).ok();
                    let ident = guard
                        .as_ref()
                        .and_then(|g| g.ident().ok())
                        .or_else(|| parent.ident_of(d).ok().flatten());
                    undo.dirs.push(made_dir(ident, guard));
                    r.directories_created.push(protect::shown(&path));
                }
                return Err(w.error);
            }
        };
        if made {
            let ident = next.ident().ok();
            let guard = next.try_clone().ok();
            undo.dirs.push(made_dir(ident, guard));
            r.directories_created.push(protect::shown(&path));
        }
        cur = Some(next);
    }
    Ok(cur.expect("a data path has at least one part"))
}

/// Test-only seams (G1-M05, G1-M06 regressions), each called once on a
/// failed command: `before-undo` right before the undo of what was made
/// under the lock (still under it), `after-unlock` right after this process
/// released the root's `.lock` and before the result is decided, as if
/// another process ran at that moment.
#[cfg(test)]
pub(crate) mod seam {
    use std::cell::RefCell;
    type Hook = Box<dyn FnOnce()>;
    thread_local! {
        static HOOKS: RefCell<Vec<(&'static str, Hook)>> = const { RefCell::new(Vec::new()) };
    }
    pub(crate) fn at(point: &'static str, f: impl FnOnce() + 'static) {
        HOOKS.with(|h| h.borrow_mut().push((point, Box::new(f))));
    }
    pub(crate) fn clear() {
        HOOKS.with(|h| h.borrow_mut().clear());
    }
    pub(crate) fn fire(point: &str) {
        let f = HOOKS.with(|h| {
            let mut v = h.borrow_mut();
            v.iter()
                .position(|(p, _)| *p == point)
                .map(|i| v.remove(i).1)
        });
        if let Some(f) = f {
            f();
        }
    }
}

/// The shared execution: root, lock, re-plan, data files, commit, cleanup.
/// `replan` must return the plan's fingerprints computed again under the
/// lock.
///
/// Lock scope and undo ownership (G1-M05): everything from the re-plan to
/// the cleanup after the commit happens under the root's `.lock`. A failure
/// before the commit is undone while the lock is still held, so no other
/// process can see, keep or reuse a file this command is about to take
/// back. Nothing is undone once the store was committed (the result is
/// then `partial`), and a simulated crash undoes nothing.
#[allow(clippy::too_many_arguments)]
fn execute(
    spec: &RootSpec,
    kind: Kind,
    mut r: TpReport,
    files: &[DataFile],
    stale: &[Stale],
    next: Store,
    fingerprint: &str,
    replan: &dyn Fn() -> Result<(String, Snapshot)>,
    done: &'static str,
    verify_ref: Option<PluginRef>,
) -> TpReport {
    let mut undo = Undo::default();
    let mut committed = false;
    // `Some(clean)` once the undo under the lock ran.
    let mut undone: Option<bool> = None;
    let mut undo_messages: Vec<Message> = Vec::new();
    // Test builds: a simulated crash (`tpstore::fault`) stops here without
    // undo, as if the process had been killed at that point.
    #[allow(unused_mut)]
    let mut crashed = false;
    #[cfg(test)]
    macro_rules! crash_point {
        ($p:expr) => {
            if tpstore::fault::armed($p) {
                crashed = true;
                return Err(refuse(format!("simulated crash at {}", $p)));
            }
        };
    }
    #[cfg(not(test))]
    macro_rules! crash_point {
        ($p:expr) => {};
    }
    let outcome = (|| -> Result<()> {
        let (created, failed) = match protect::create_missing_dirs(&spec.path, &spec.ancestors()) {
            Ok(c) => (c, None),
            Err((e, c)) => (c, Some(e)),
        };
        for p in &created {
            r.directories_created.push(protect::shown(p));
            let (ident, guard) = dir_ident_guard(spec, p);
            undo.pre_lock_dirs.push(PreLockDir {
                path: p.clone(),
                ident,
                guard,
            });
        }
        if let Some(e) = failed {
            return Err(e);
        }
        crash_point!("after-dirs");
        let root = spec.open()?;
        let lock: DirLock = root.lock(".lock")?;
        let held = (|| -> Result<()> {
            let (fp, planned) = replan()?;
            if fp != fingerprint {
                return Err(refuse(
                    "the plugin root changed after the plan was shown; nothing was changed (run the command again)",
                ));
            }
            for f in files.iter().filter(|f| !f.same) {
                let d = make_path(&root, &spec.path, &f.dir, &mut undo, &mut r)?;
                let mut placed = protect::Placed::default();
                let res = d.place_new_file_at(&f.name, &f.bytes, &mut placed);
                if let Some(t) = &placed.leftover_temp {
                    r.messages.push(Message(format!(
                        "{}/{}: the temporary name of {} could not be removed (if {} was created, this is a second hard link of it, which `sinter plugin verify` and the undo refuse); it is not part of the store, no reader opens it by this name, and `sinter plugin verify` lists it as orphan-temp (remove it yourself)",
                        f.dir.join("/"),
                        t,
                        f.name,
                        f.name
                    )));
                }
                let published = match &res {
                    Ok(()) => true,
                    Err(w) => w.published,
                };
                if published {
                    undo.files.push(PlacedFile {
                        dir: f.dir.clone(),
                        name: f.name.clone(),
                        ident: placed.ident,
                        sha256: sha256_hex(&f.bytes),
                        guard: placed.guard,
                    });
                }
                res.map_err(|w| w.error)?;
                r.files_written
                    .push(format!("{}/{}", f.dir.join("/"), f.name));
                crash_point!("after-first-data");
            }
            crash_point!("before-commit");
            let store_dir = match kind {
                Kind::ThirdParty => None,
                Kind::Dev => Some(make_path(
                    &root,
                    &spec.path,
                    &[DEV_DIR.to_string()],
                    &mut undo,
                    &mut r,
                )?),
            };
            let sd = store_dir.as_ref().unwrap_or(&root);
            match commit(&root, &lock, sd, kind, &planned, next.clone()) {
                Ok(c) => {
                    committed = true;
                    r.generation = Some(c.generation);
                    if !c.durable {
                        r.messages.push(Message(format!(
                            "{} is in effect, but its directory could not be synced (durability not confirmed)",
                            store_name(kind)
                        )));
                        return Err(refuse("durability not confirmed"));
                    }
                }
                Err(CommitError::NotCommitted(e)) => return Err(e),
                #[cfg(test)]
                Err(CommitError::Crashed(p)) => {
                    committed = p == "after-rename";
                    crashed = true;
                    return Err(refuse(format!("simulated crash at {}", p)));
                }
            }
            // After the commit: remove what the new store no longer names,
            // each file only when its bytes are still the recorded ones.
            for s in stale {
                if let Some(d) = open_path(&root, &s.dir)? {
                    if d.entry(&s.name)? == Entry::File {
                        let l = d.read_file_nolink(&s.name, package::MAX_INPUT_BYTES)?;
                        if l.sha256 == s.sha256 {
                            d.remove_file_synced(&s.name).map_err(|w| w.error)?;
                            r.files_removed
                                .push(format!("{}/{}", s.dir.join("/"), s.name));
                            crash_point!("after-first-cleanup");
                        } else {
                            r.messages.push(Message(format!(
                                "{}/{}: kept (its bytes changed since they were recorded)",
                                s.dir.join("/"),
                                s.name
                            )));
                        }
                    }
                    if s.dir.len() == 3 && s.dir[1] == "packages" && d.list()?.is_empty() {
                        let parent = open_path(&root, &s.dir[..s.dir.len() - 1])?;
                        if let Some(p) = parent {
                            p.remove_dir(s.dir.last().expect("len > 1"))?;
                            p.sync()?;
                        }
                    }
                }
            }
            Ok(())
        })();
        if held.is_err() && !committed && !crashed {
            // Still under the lock: take back what this command made.
            #[cfg(test)]
            seam::fire("before-undo");
            undone = Some(undo.run_locked(&root, &mut undo_messages));
        }
        drop(lock);
        held
    })();
    #[cfg(test)]
    if outcome.is_err() {
        seam::fire("after-unlock");
    }
    match outcome {
        Ok(()) => {
            r.result = done;
            if let Some(t) = verify_ref {
                let dev = kind == Kind::Dev;
                r.verify = Some(match verify_one(spec, &t, dev) {
                    Ok(()) => "ok",
                    Err(e) => {
                        r.messages.push(Message(format!(
                            "the loader refuses {}@{} afterwards: {}",
                            t.id, t.version, e.message
                        )));
                        r.result = "partial";
                        "failed"
                    }
                });
            }
        }
        Err(e) => {
            r.messages.push(Message(e.message));
            if crashed {
                // As if killed: no undo, the result is what the disk shows.
                r.result = if committed { "partial" } else { "crashed" };
            } else if committed {
                r.result = "partial";
            } else {
                // What was made under the lock was taken back under it (or
                // nothing was, when the lock was never taken: then nothing
                // was made under it). The directories made before the lock
                // are taken back now, each only if still the one made.
                let locked_clean = undone.unwrap_or(undo.files.is_empty() && undo.dirs.is_empty());
                let pre_clean = undo.run_pre_lock(spec, &mut undo_messages);
                if locked_clean && pre_clean {
                    r.result = "refused";
                    r.directories_created.clear();
                    r.files_written.clear();
                    r.messages.push(Message("nothing was changed".into()));
                } else {
                    r.messages.extend(undo_messages);
                    r.result = "partial";
                    r.messages.push(Message(
                        "some created files or directories could not be removed again (listed); the store was not changed, so the loader does not read them (`sinter plugin verify` lists them as orphans)".into(),
                    ));
                }
            }
        }
    }
    r
}

/// The loader's verdict on one store plugin. A valid API plugin passes here
/// (its files and records were checked), although no recipe can use it.
pub(crate) fn verify_one(spec: &RootSpec, t: &PluginRef, dev: bool) -> Result<()> {
    let root = super::PluginRoot { dir: spec.open()? };
    super::load_all(
        &root,
        std::slice::from_ref(t),
        FIRST_PARTY_CATALOGS,
        &super::v2::V2Registry::release(),
        dev,
        &mut |_| {},
        true,
    )
    .map(|_| ())
}

/// Install or update as planned (after the confirmation).
pub fn execute_install(spec: &RootSpec, req: &InstallRequest, plan: &InstallPlan) -> TpReport {
    let fp = format!("{}#{}", plan.state_fp, plan.package_fp);
    let replan = || -> Result<(String, Snapshot)> {
        let again = plan_install(spec, req)?;
        let st = read_state(spec)?;
        Ok((
            format!("{}#{}", again.state_fp, again.package_fp),
            st.snap(plan.kind).clone(),
        ))
    };
    let t = PluginRef {
        id: plan
            .next
            .package
            .last()
            .map(|p| p.id.clone())
            .unwrap_or_default(),
        version: plan
            .next
            .package
            .last()
            .map(|p| p.version.clone())
            .unwrap_or_default(),
    };
    let t = plan
        .report
        .plugin
        .as_deref()
        .and_then(|s| s.split_once('@'))
        .map(|(i, v)| PluginRef {
            id: i.into(),
            version: v.into(),
        })
        .unwrap_or(t);
    let done = if req.update { "updated" } else { "installed" };
    execute(
        spec,
        plan.kind,
        plan.report.clone(),
        &plan.files,
        &plan.stale,
        plan.next.clone(),
        &fp,
        &replan,
        done,
        Some(t),
    )
}

// ---------------------------------------------------------------------------
// Remove
// ---------------------------------------------------------------------------

pub struct StorePlan {
    kind: Kind,
    report: TpReport,
    stale: Vec<Stale>,
    next: Store,
    state_fp: String,
    nothing_to_do: bool,
    what: &'static str,
}

impl StorePlan {
    pub fn text(&self) -> &str {
        &self.report.plan_text
    }
    pub fn nothing_to_do(&self) -> bool {
        self.nothing_to_do
    }
    pub fn confirm_what(&self) -> &'static str {
        self.what
    }
    pub fn report_planned(&self, dry: bool, refused: Option<String>) -> TpReport {
        let mut r = self.report.clone();
        r.dry_run = dry;
        r.result = if self.nothing_to_do {
            "nothing-to-do"
        } else if refused.is_some() {
            "refused"
        } else {
            "planned"
        };
        if let Some(m) = refused {
            r.messages.push(Message(m));
        }
        r
    }
}

/// Which store pins `t` (`None`: none does). `dev` asks for the development
/// store explicitly.
pub fn store_of(spec: &RootSpec, t: &PluginRef, dev: bool) -> Result<Option<Kind>> {
    let state = read_state(spec)?;
    let kind = if dev { Kind::Dev } else { Kind::ThirdParty };
    let s = state.snap(kind);
    let pinned = s
        .store
        .package
        .iter()
        .any(|p| p.id == t.id && p.version == t.version);
    let leftover = s
        .store
        .tombstone
        .iter()
        .any(|p| p.id == t.id && p.version == t.version);
    Ok((pinned || leftover).then_some(kind))
}

/// Plan the removal of a store plugin (`forget`: also its tombstone, so the
/// version can be installed again with other bytes).
pub fn plan_remove(spec: &RootSpec, t: &PluginRef, kind: Kind, forget: bool) -> Result<StorePlan> {
    let state = read_state(spec)?;
    let snap = state.snap(kind);
    let mut r = TpReport::new("remove", Some(spec.shown()), false);
    r.plugin = Some(format!("{}@{}", t.id, t.version));
    r.tier = Some(kind_tier(kind));
    r.store = Some(store_name(kind));
    let pin = snap
        .store
        .package
        .iter()
        .find(|p| p.id == t.id && p.version == t.version)
        .cloned();
    let mut next = snap.store.clone();
    let mut stale = Vec::new();
    let mut text = format!(
        "Plugin remove: {}@{} ({}) from {}\n",
        t.id,
        t.version,
        kind_tier(kind),
        spec.shown()
    );
    let tomb = snap
        .store
        .tombstone
        .iter()
        .find(|x| x.id == t.id && x.version == t.version)
        .cloned();
    match (&pin, &tomb) {
        (Some(p), _) => {
            next.package
                .retain(|x| !(x.id == t.id && x.version == t.version));
            next.catalog_approval
                .retain(|x| !(x.id == t.id && x.version == t.version));
            next.mutate_grant
                .retain(|x| !(x.id == t.id && x.version == t.version));
            next.tombstone
                .retain(|x| !(x.id == t.id && x.version == t.version));
            if !forget {
                next.tombstone.push(Tombstone {
                    id: p.id.clone(),
                    version: p.version.clone(),
                    key: p.key.clone(),
                    manifest_sha256: p.manifest_sha256.clone(),
                    signature_sha256: p.signature_sha256.clone(),
                    catalog_sha256: p.catalog_sha256.clone(),
                    plugin_sha256: p.plugin_sha256.clone(),
                    removed_at: tpstore::now(),
                });
            }
            stale.extend(all_files(kind, p));
            r.store_change = if forget {
                "remove [[package]] and its approvals (no tombstone: --forget)".into()
            } else {
                "remove [[package]] and its approvals; add [[tombstone]]".into()
            };
        }
        (None, Some(tb)) => {
            // Leftovers of an interrupted remove (Δ-6): the files that still
            // match the tombstone, the signature file included when the
            // tombstone recorded its digest (G1-N07).
            stale.extend(all_files(kind, &tomb_pin(tb)));
            if forget {
                next.tombstone
                    .retain(|x| !(x.id == t.id && x.version == t.version));
                r.store_change = "remove [[tombstone]] (--forget)".into();
            }
        }
        (None, None) => {
            text.push_str("  not installed; nothing to do\n");
            r.plan_text = text;
            return Ok(StorePlan {
                kind,
                report: r,
                stale,
                next,
                state_fp: state.fingerprint(),
                nothing_to_do: true,
                what: "remove this plugin",
            });
        }
    }
    if forget {
        let keep: Vec<&Pin> = next.package.iter().filter(|p| p.id == t.id).collect();
        let hw = keep
            .iter()
            .map(|p| p.version.clone())
            .max_by_key(|v| version_key(v));
        next.high_water.retain(|h| h.id != t.id);
        if let Some(v) = hw {
            next.high_water.push(HighWater {
                id: t.id.clone(),
                version: v,
            });
        }
    }
    // Only files that exist are listed.
    let root = spec.open()?;
    let mut present = Vec::new();
    for s in stale {
        if let Some(d) = open_path(&root, &s.dir)? {
            if d.entry(&s.name)? == Entry::File {
                present.push(s);
            }
        }
    }
    let nothing = pin.is_none() && present.is_empty() && !forget;
    if r.store_change != "unchanged" {
        text.push_str(&format!(
            "  {}: {} (previous content kept in {}.prev)\n",
            store_name(kind),
            r.store_change,
            kind.file()
        ));
    }
    for s in &present {
        text.push_str(&format!(
            "  remove file (if unchanged): {}/{}\n",
            s.dir.join("/"),
            s.name
        ));
    }
    // Files of the package directory that no record names (for example the
    // signature file of a key that a re-pin replaced, when the re-pin was
    // interrupted after its commit): never removed, so the directory stays
    // (`verify` reports it). Shown so that the plan says so (G1-N07).
    let tomb_files = tomb.as_ref().map(tomb_pin);
    if let Some(p) = pin.as_ref().or(tomb_files.as_ref()) {
        let pdir: Vec<String> = data_dir(kind)
            .into_iter()
            .chain(["packages".to_string(), pin_package_dir(kind, p)])
            .collect();
        if let Some(d) = open_path(&root, &pdir)? {
            let named: BTreeSet<String> = all_files(kind, p)
                .into_iter()
                .filter(|s| s.dir == pdir)
                .map(|s| s.name)
                .collect();
            for (n, _) in d.list()? {
                if !named.contains(&n) {
                    text.push_str(&format!(
                        "  keep file (no record names it; never removed): {}/{}\n",
                        pdir.join("/"),
                        n
                    ));
                }
            }
        }
    }
    if nothing {
        text.push_str("  not installed and no leftover files; nothing to do\n");
    } else {
        text.push_str("Recipes that enable this plugin are refused afterwards.\n");
    }
    r.plan_text = text;
    Ok(StorePlan {
        kind,
        report: r,
        stale: present,
        next,
        state_fp: state.fingerprint(),
        nothing_to_do: nothing,
        what: "remove this plugin",
    })
}

/// The files a tombstone names, as a pin (for [`all_files`]).
fn tomb_pin(tb: &Tombstone) -> Pin {
    Pin {
        id: tb.id.clone(),
        version: tb.version.clone(),
        publisher: String::new(),
        key: tb.key.clone(),
        manifest_sha256: tb.manifest_sha256.clone(),
        signature_sha256: tb.signature_sha256.clone(),
        catalog_sha256: tb.catalog_sha256.clone(),
        plugin_sha256: tb.plugin_sha256.clone(),
        plugin_format: 1,
        installed_at: tb.removed_at.clone(),
    }
}

fn all_files(kind: Kind, p: &Pin) -> Vec<Stale> {
    let base = data_dir(kind);
    let sub = |x: &[&str]| -> Vec<String> {
        base.iter()
            .cloned()
            .chain(x.iter().map(|s| s.to_string()))
            .collect()
    };
    let (c, pl) = data_file_names(kind, p);
    let pd = pin_package_dir(kind, p);
    let mut out = vec![
        Stale {
            dir: sub(&["catalogs"]),
            name: c,
            sha256: p.catalog_sha256.clone(),
        },
        Stale {
            dir: sub(&["plugins"]),
            name: pl,
            sha256: p.plugin_sha256.clone(),
        },
        Stale {
            dir: sub(&["packages", &pd]),
            name: package::MANIFEST.to_string(),
            sha256: p.manifest_sha256.clone(),
        },
    ];
    if let Some(s) = &p.signature_sha256 {
        out.push(Stale {
            dir: sub(&["packages", &pd]),
            name: signature_name(&p.key),
            sha256: s.clone(),
        });
    }
    out
}

/// Execute a store-only plan (remove, permit, unpermit, publisher).
pub fn execute_store(
    spec: &RootSpec,
    plan: &StorePlan,
    replan: &dyn Fn() -> Result<StorePlan>,
    done: &'static str,
) -> TpReport {
    let kind = plan.kind;
    let fp = plan.state_fp.clone();
    let wrapped = || -> Result<(String, Snapshot)> {
        let again = replan()?;
        let st = read_state(spec)?;
        Ok((again.state_fp, st.snap(kind).clone()))
    };
    execute(
        spec,
        kind,
        plan.report.clone(),
        &[],
        &plan.stale,
        plan.next.clone(),
        &fp,
        &wrapped,
        done,
        None,
    )
}

// The S6 commands (permit / unpermit / publisher) are in tpcmd_grants.rs.
#[path = "tpcmd_grants.rs"]
mod grants;
pub use grants::*;

#[path = "tpcmd_describe.rs"]
mod describe_pkg;
pub use describe_pkg::*;

/// The Core verification rules (the ones the loader applies to every
/// catalog and plugin) on a package's catalog and plugin, with every
/// operation of the catalog taken as attested and allowed: a package that
/// fails them is refused before install or update writes anything.
///
/// `Some` for an external API plugin (`compat.plugin_format = 2`), which has
/// its own rules.
pub(crate) fn core_check(pkg: &Package) -> Result<Option<ApiPlugin>> {
    use super::format::{TrustedCatalog, TrustedPlugin};
    let id = pkg.id().to_string();
    let version = pkg.version().to_string();
    if is_api(pkg) {
        return api_check(pkg).map(Some).map_err(|p| p.error());
    }
    let catalog: CatalogFile = verify::parse(&pkg.catalog, &package::catalog_path(&id, &version))?;
    let of = |class: &str| -> Vec<String> {
        catalog
            .op
            .iter()
            .filter(|o| o.class == class)
            .map(|o| o.id.clone())
            .collect()
    };
    let tc = TrustedCatalog {
        id: id.clone(),
        version: version.clone(),
        sha256: pkg.catalog_sha256.clone(),
        attested_observe: of("observe"),
        allowed_mutate: of("mutate"),
        attested_validator: Vec::new(),
    };
    let vc = verify::verify_catalog_core(
        &pkg.catalog,
        &pkg.catalog_sha256,
        &package::catalog_path(&id, &version),
        &tc,
    )?;
    let mut catalogs = BTreeMap::new();
    catalogs.insert((id.clone(), version.clone()), vc);
    let tp = TrustedPlugin {
        id: id.clone(),
        version: version.clone(),
        sha256: pkg.plugin_sha256.clone(),
    };
    verify::verify_plugin(
        &pkg.plugin,
        &pkg.plugin_sha256,
        &package::plugin_path(&id, &version),
        &tp,
        &catalogs,
    )?;
    Ok(None)
}

fn is_api(pkg: &Package) -> bool {
    pkg.manifest.compat.plugin_format == api::FORMAT
}

/// Every rule of an API package, with all problems.
fn api_check(pkg: &Package) -> std::result::Result<ApiPlugin, api::Problems> {
    let (id, version) = (pkg.id(), pkg.version());
    api::check(&api::ApiFiles {
        catalog: &pkg.catalog,
        catalog_shown: &package::catalog_path(id, version),
        plugin: &pkg.plugin,
        plugin_shown: &package::plugin_path(id, version),
        id,
        version,
    })
}

fn openssh_fingerprint_of(pubkey: &str) -> String {
    key_info(pubkey).fingerprint
}

// ---------------------------------------------------------------------------
// list / verify (store part)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct StoreRow {
    pub id: String,
    pub version: String,
    pub tier: &'static str,
    pub publisher: Option<String>,
    pub key: Option<String>,
    /// `installed`, `retired-key`, `revoked-key`, `refused`,
    /// `signature-invalid` (verify only).
    pub status: &'static str,
    pub allowed_mutate: Vec<String>,
    /// When the package was installed, its catalog approved, its mutate
    /// operations allowed, and its key last changed state (TG-21-b).
    pub installed_at: String,
    pub approved_at: Option<String>,
    pub granted_at: Option<String>,
    pub key_state: Option<KeyState>,
    pub key_state_changed_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// `api` for an external API plugin; absent for every other plugin.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<&'static str>,
    /// `not available` for an external API plugin.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution: Option<&'static str>,
    /// Something to know that is not a problem (a reserved id).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct StoresReport {
    pub third_party_generation: Option<u64>,
    pub dev_generation: Option<u64>,
    pub plugins: Vec<StoreRow>,
    /// Development plugins not shown (no --dev-plugins).
    pub development_hidden: usize,
    /// verify: files of the data directories no store names
    /// (`orphan-file`, `orphan-temp`) and a `.prev` that does not parse
    /// (`stale-prev`). Reported only; nothing is removed.
    pub findings: Vec<String>,
    #[serde(skip)]
    pub problems: usize,
}

/// The store plugins of the root, each checked by the loader; `verify` also
/// re-verifies stored signatures and looks for orphans.
pub fn stores_report(
    spec: &RootSpec,
    dev: bool,
    verify_all: bool,
    keygen: &Path,
) -> Result<StoresReport> {
    let mut out = StoresReport::default();
    let missing = protect::create_missing_dirs_plan(&spec.path, &spec.ancestors())?;
    if !missing.is_empty() {
        return Ok(out);
    }
    let state = read_state(spec)?;
    if state.signed.sha256.is_some() {
        out.third_party_generation = Some(state.signed.store.generation);
    }
    if state.dev.sha256.is_some() {
        out.dev_generation = Some(state.dev.store.generation);
    }
    for (kind, snap) in [(Kind::ThirdParty, &state.signed), (Kind::Dev, &state.dev)] {
        if kind == Kind::Dev && !dev {
            out.development_hidden = snap.store.package.len();
            continue;
        }
        for p in &snap.store.package {
            let k = snap.store.publisher_key.iter().find(|k| k.key == p.key);
            let t = PluginRef {
                id: p.id.clone(),
                version: p.version.clone(),
            };
            let mut row = StoreRow {
                id: p.id.clone(),
                version: p.version.clone(),
                tier: kind_tier(kind),
                publisher: (kind == Kind::ThirdParty).then(|| p.publisher.clone()),
                key: k.map(|k| openssh_fingerprint_of(&k.pubkey)),
                status: "installed",
                allowed_mutate: Vec::new(),
                installed_at: p.installed_at.clone(),
                approved_at: snap
                    .store
                    .catalog_approval
                    .iter()
                    .find(|a| a.id == p.id && a.version == p.version)
                    .map(|a| a.approved_at.clone()),
                granted_at: snap
                    .store
                    .mutate_grant
                    .iter()
                    .find(|g| g.id == p.id && g.version == p.version)
                    .map(|g| g.granted_at.clone()),
                key_state: k.map(|k| k.state),
                key_state_changed_at: k.map(|k| k.state_changed_at.clone()),
                reason: None,
                kind: None,
                execution: None,
                notice: api::reserved_id_notice(&p.id),
            };
            // From the pinned bytes; a file that cannot be read is reported
            // by the check below.
            if let Some(execution) = pinned_api_execution(spec, kind, p) {
                row.kind = Some("api");
                row.execution = Some(execution);
            }
            if let Ok(Some(a)) = admit(&snap.store, kind, &p.id, &p.version) {
                row.allowed_mutate = a
                    .grant
                    .map(|g| g.ops.iter().map(|o| o.op.clone()).collect())
                    .unwrap_or_default();
            }
            match verify_one(spec, &t, kind == Kind::Dev) {
                Ok(()) => {
                    if k.map(|k| k.state) == Some(KeyState::Retired) {
                        row.status = "retired-key";
                    }
                }
                Err(e) => {
                    row.status = if k.map(|k| k.state) == Some(KeyState::Revoked) {
                        "revoked-key"
                    } else if e.message.contains("inconsistent records") {
                        "inconsistent-grant"
                    } else {
                        "refused"
                    };
                    row.reason = Some(e.message);
                    out.problems += 1;
                }
            }
            if verify_all && kind == Kind::ThirdParty && row.status != "revoked-key" {
                if let Err(e) = reverify_signature(spec, &snap.store, p, keygen) {
                    row.status = "signature-invalid";
                    row.reason = Some(e.message);
                    out.problems += 1;
                }
            }
            out.plugins.push(row);
        }
    }
    if verify_all {
        out.findings = orphans(spec, &state, dev)?;
        out.problems += out
            .findings
            .iter()
            .filter(|f| !f.starts_with("stale-prev"))
            .count();
    }
    Ok(out)
}

/// For a pin whose installed plugin file is an API plugin: what this Sinter
/// can do with it. `None` when the file cannot be read.
fn pinned_api_execution(spec: &RootSpec, kind: Kind, p: &Pin) -> Option<&'static str> {
    let read = || -> Result<Option<&'static str>> {
        let root = spec.open()?;
        let mut dir = data_dir(kind);
        dir.push("plugins".into());
        let Some(d) = open_path(&root, &dir)? else {
            return Ok(None);
        };
        let l = d.read_file_nolink(&data_file_names(kind, p).1, verify::MAX_FILE_BYTES)?;
        if l.sha256 != p.plugin_sha256 {
            return Ok(None);
        }
        Ok(api::describe::execution_of_file(&l.bytes))
    };
    read().unwrap_or(None)
}

/// Verify the stored manifest and signature of a pin again.
fn reverify_signature(spec: &RootSpec, store: &Store, p: &Pin, keygen: &Path) -> Result<()> {
    need_keygen(keygen)?;
    let root = spec.open()?;
    let dir = vec![
        DATA_DIR.to_string(),
        "packages".to_string(),
        pin_package_dir(Kind::ThirdParty, p),
    ];
    let d = open_path(&root, &dir)?.ok_or_else(|| refuse(format!("{}: missing", dir.join("/"))))?;
    let m = d.read_file_nolink(package::MANIFEST, verify::MAX_FILE_BYTES)?;
    let sname = signature_name(&p.key);
    let s = d.read_file_nolink(&sname, package::MAX_SIG_BYTES)?;
    if m.sha256 != p.manifest_sha256 || Some(&s.sha256) != p.signature_sha256.as_ref() {
        return Err(refuse(
            "the stored manifest or signature does not match the pin",
        ));
    }
    let sig = crate::sshsig::parse(&s.bytes, package::NAMESPACE).map_err(|e| refuse(e.message))?;
    let k = store
        .publisher_key
        .iter()
        .find(|k| k.key == p.key)
        .ok_or_else(|| refuse("publisher key revoked or unknown"))?;
    if sig.fingerprint() != k.key {
        return Err(refuse("the stored signature is not by the pinned key"));
    }
    let signers = crate::sshsig::parse_signers(allowed_signers_line(k).as_bytes())
        .map_err(|e| refuse(e.message))?;
    let signer = signers
        .principal_for(&sig.pubkey, package::NAMESPACE)
        .map_err(|e| refuse(e.message))?;
    crate::sshsig::keygen_verify(
        keygen,
        &signers,
        &signer.principal,
        package::NAMESPACE,
        &sig,
        &m.bytes,
    )
    .map_err(|e| refuse(e.message))?;
    Ok(())
}

/// A temporary name of `TrustedDir::write_temp` (`.<name>.tmp-<pid>-<nonce>`).
fn is_temp_name(name: &str) -> bool {
    name.starts_with('.') && name.contains(".tmp-")
}

/// Files in the store data directories that no pin names, temporary names
/// (also in the package directories and beside the store files), and an
/// unreadable `.prev`.
fn orphans(spec: &RootSpec, state: &RootState, dev: bool) -> Result<Vec<String>> {
    let root = spec.open()?;
    let mut out = Vec::new();
    for (kind, snap) in [(Kind::ThirdParty, &state.signed), (Kind::Dev, &state.dev)] {
        if kind == Kind::Dev && !dev {
            continue;
        }
        let mut named: BTreeSet<String> = BTreeSet::new();
        for p in &snap.store.package {
            for s in all_files(kind, p) {
                named.insert(format!("{}/{}", s.dir.join("/"), s.name));
            }
            named.insert(format!(
                "{}/packages/{}",
                data_dir(kind).join("/"),
                pin_package_dir(kind, p)
            ));
        }
        let base = data_dir(kind);
        for sub in ["catalogs", "plugins", "packages"] {
            let mut dir = base.clone();
            dir.push(sub.into());
            let Some(d) = open_path(&root, &dir)? else {
                continue;
            };
            for (name, e) in d.list()? {
                let path = format!("{}/{}", dir.join("/"), name);
                if is_temp_name(&name) {
                    out.push(format!("orphan-temp {}", path));
                } else if sub == "packages" && e == Entry::Dir {
                    if !named.contains(&path) {
                        out.push(format!("orphan-dir {}", path));
                    } else if let Some(pd) =
                        open_path(&root, &[dir.clone(), vec![name.clone()]].concat())?
                    {
                        for (n2, _) in pd.list()? {
                            let p2 = format!("{}/{}", path, n2);
                            if is_temp_name(&n2) {
                                out.push(format!("orphan-temp {}", p2));
                            } else if !named.contains(&p2) {
                                out.push(format!("orphan-file {}", p2));
                            }
                        }
                    }
                } else if !named.contains(&path) {
                    out.push(format!("orphan-file {}", path));
                }
            }
        }
        let sdir = match kind {
            Kind::ThirdParty => Some(spec.open()?),
            Kind::Dev => open_path(&root, &[DEV_DIR.to_string()])?,
        };
        if let Some(sd) = sdir {
            // Temporary files of the store file and its `.prev` (a commit
            // whose temporary name could not be removed again, G1-N03).
            let shown_dir = match kind {
                Kind::ThirdParty => String::new(),
                Kind::Dev => format!("{}/", DEV_DIR),
            };
            for (name, _) in sd.list()? {
                if is_temp_name(&name)
                    && (name.starts_with(&format!(".{}.tmp-", kind.file()))
                        || name.starts_with(&format!(".{}.tmp-", kind.prev())))
                {
                    out.push(format!("orphan-temp {}{}", shown_dir, name));
                }
            }
            if sd.entry(kind.prev())? == Entry::File {
                let ok = sd
                    .read_file_nolink(kind.prev(), verify::MAX_FILE_BYTES)
                    .ok()
                    .map(|l| parse(&l.bytes, kind).is_ok())
                    .unwrap_or(false);
                if !ok {
                    out.push(format!("stale-prev {}", kind.prev()));
                }
            }
        }
    }
    Ok(out)
}

/// The text of the store part of `list` and `verify`.
pub fn stores_text(r: &StoresReport) -> String {
    let mut out = String::new();
    if r.plugins.is_empty() && r.development_hidden == 0 && r.findings.is_empty() {
        return out;
    }
    out.push_str("Third-party and development plugins:\n");
    out.push_str(&format!(
        "  {:<26} {:<13} {:<14} {:<20} {}\n",
        "ID@VERSION", "TIER", "PUBLISHER", "KEY", "STATUS"
    ));
    for p in &r.plugins {
        let key = p
            .key
            .as_deref()
            .map(|k| k.chars().take(19).collect::<String>())
            .unwrap_or_else(|| "-".into());
        let mutate = if p.kind == Some("api") {
            format!(
                " (external API plugin: {}, execution {})",
                if p.reason.is_none() {
                    "checked"
                } else {
                    "refused"
                },
                p.execution.unwrap_or("not available")
            )
        } else if p.allowed_mutate.is_empty() {
            " (mutate: none)".to_string()
        } else {
            format!(" (mutate: {})", p.allowed_mutate.join(", "))
        };
        out.push_str(&format!(
            "  {:<26} {:<13} {:<14} {:<20} {}{}\n",
            format!("{}@{}", p.id, p.version),
            p.tier,
            p.publisher.as_deref().unwrap_or("-"),
            key,
            p.status,
            mutate
        ));
        if let Some(why) = &p.reason {
            out.push_str(&format!("      {}\n", why));
        }
        if let Some(n) = &p.notice {
            out.push_str(&format!("      notice: {}\n", n));
        }
    }
    if r.development_hidden > 0 {
        out.push_str(&format!(
            "  {} development plugin(s) hidden; use --dev-plugins\n",
            r.development_hidden
        ));
    }
    for f in &r.findings {
        out.push_str(&format!("  {}\n", f));
    }
    out
}
