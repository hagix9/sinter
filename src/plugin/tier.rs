//! The loader's third-party and development tiers (ADR 0011 §9;
//! G-DESIGN-R4-DELTA §2.3, §3.6, §4.2; v1.19.0 G-1 S4).
//!
//! A plugin a recipe enables is looked up in exactly one store: `trust.toml`
//! (first-party, unchanged), `third-party.toml` (signed packages) or, only
//! with `--dev-plugins`, `dev/dev.toml`. A plugin pinned in more than one
//! store, or a store id that is also a first-party id, is refused. For a
//! store plugin everything the decision needs comes from one read of that
//! store (one snapshot): the pin, its catalog approval (L2) and its mutate
//! grant (L3) must carry the same (id, version, catalog_sha256, key)
//! (`tpstore::admit`); the files are read by name from the store's data
//! directory and must match the pin's digests; the plugin is format 1 and
//! names its own catalog; the catalog has no validator; the attested observe
//! and allowed mutate operations come only from L2 and L3, with each granted
//! definition digest recomputed (`tpstore::check_against_catalog`); then
//! the Core rules of every catalog and plugin apply unchanged.
//!
//! `dev/` is opened from one place only: [`Stores::open`] with `dev = true`,
//! which only `PluginContext::RootDev` (the CLI's `--dev-plugins`) reaches.

use super::format::{TrustedCatalog, TrustedPlugin};
use super::protect::{Entry, TrustedDir};
use super::tpstore::{self, Kind, Snapshot};
use super::verify::{self, StoreOrigin, TrustIndex};
use super::{v2, FirstPartyCatalog, PluginRef, PluginSet};
use crate::error::{Result, SinterError};

fn refuse(msg: impl Into<String>) -> SinterError {
    SinterError::schema(format!("plugin: {}", msg.into()))
}

/// The development store's stderr warning and the fixed "not an OS sandbox"
/// text (G-DESIGN-R4-DELTA §4.1). Help, confirmation and guide carry it.
pub const DEV_NOT_A_SANDBOX: &str = "The development store (--unsigned, --dev-plugins) is not an OS sandbox. Sinter isolates only which trust records it reads. Development plugin operations run real programs on the target over SSH (as root with --sudo), like any plugin, and can change it; without a signature nobody vouches for who wrote them. Use them with disposable targets (test VMs or containers) and a dedicated plugin root.";

/// One store, read at most once per load.
struct Store {
    kind: Kind,
    snap: std::result::Result<Snapshot, SinterError>,
}

/// The third-party (and, with `--dev-plugins`, development) stores of a root.
pub(crate) struct Stores {
    signed: Option<Store>,
    /// `<root>/dev` (the store and its data) and its store.
    dev: Option<(TrustedDir, Store)>,
}

impl Stores {
    /// Open the stores that exist. `dev` opens `<root>/dev` (refused when it
    /// is not a directory of this user); without `dev` nothing under `dev/`
    /// is opened. A store that does not parse is remembered and refuses only
    /// the plugins that need it (I-4).
    pub(crate) fn open(root: &TrustedDir, dev: bool, seam: &mut dyn FnMut(&str)) -> Result<Stores> {
        let signed = if root.entry(tpstore::STORE)? == Entry::Absent {
            None
        } else {
            let snap = tpstore::read_snapshot(root, Kind::ThirdParty, &mut || seam(tpstore::STORE));
            Some(Store {
                kind: Kind::ThirdParty,
                snap,
            })
        };
        let dev = if !dev {
            None
        } else {
            match root.entry(tpstore::DEV_DIR)? {
                Entry::Absent => None,
                _ => {
                    let d = root.subdir(tpstore::DEV_DIR)?;
                    let snap =
                        tpstore::read_snapshot(&d, Kind::Dev, &mut || seam(tpstore::DEV_STORE));
                    Some((
                        d,
                        Store {
                            kind: Kind::Dev,
                            snap,
                        },
                    ))
                }
            }
        };
        Ok(Stores { signed, dev })
    }

    pub(crate) fn any(&self) -> bool {
        self.signed.is_some() || self.dev.is_some()
    }

    /// Which store pins `id@version` (or the same id at another version):
    /// the stores that do, by kind. A store that failed to parse answers
    /// `None` for the id; its error is reported when a plugin needs it.
    fn pins(&self, id: &str, version: Option<&str>) -> Vec<Kind> {
        let mut out = Vec::new();
        for s in [self.signed.as_ref(), self.dev.as_ref().map(|d| &d.1)]
            .into_iter()
            .flatten()
        {
            if let Ok(snap) = &s.snap {
                if snap
                    .store
                    .package
                    .iter()
                    .any(|p| p.id == id && version.is_none_or(|v| p.version == v))
                {
                    out.push(s.kind);
                }
            }
        }
        out
    }

    /// The error of a store that did not parse, if any store did not.
    fn broken(&self) -> Option<&SinterError> {
        [self.signed.as_ref(), self.dev.as_ref().map(|d| &d.1)]
            .into_iter()
            .flatten()
            .find_map(|s| s.snap.as_ref().err())
    }
}

/// The ids a store plugin may not use: first-party ids of this Sinter and
/// every id `trust.toml` pins (OD-G1: no third-party id may shadow one).
fn first_party_id(id: &str, first_party: &[FirstPartyCatalog], trust: &TrustIndex) -> bool {
    first_party.iter().any(|f| f.id == id)
        || super::bundle::FIRST_PARTY_BUNDLE
            .iter()
            .any(|e| e.id == id || e.catalog_id == id)
        || trust.plugins.keys().any(|(i, _)| i == id)
        || trust.catalogs.keys().any(|(i, _)| i == id)
}

/// Where `r` is pinned: `None` = `trust.toml`, `Some(kind)` = a store.
/// Refuses a plugin pinned in two places, a store id that is a first-party
/// id, and a first-party plugin whose id a store also pins.
pub(crate) fn choose(
    r: &PluginRef,
    trust: &TrustIndex,
    stores: &Stores,
    first_party: &[FirstPartyCatalog],
) -> Result<Option<Kind>> {
    let in_trust = trust
        .plugins
        .contains_key(&(r.id.clone(), r.version.clone()));
    let exact = stores.pins(&r.id, Some(&r.version));
    let any_version = stores.pins(&r.id, None);
    if in_trust {
        if !any_version.is_empty() {
            return Err(refuse(format!(
                "plugin {}@{}: the id is pinned both in trust.toml and in a third-party or development store (id-collision); remove one of them",
                r.id, r.version
            )));
        }
        return Ok(None);
    }
    match exact.as_slice() {
        [] => {
            if let Some(e) = stores.broken() {
                return Err(SinterError::schema(format!(
                    "plugin: plugin {}@{} is not trusted: {}",
                    r.id, r.version, e.message
                )));
            }
            Err(refuse(format!(
                "plugin {}@{} is not trusted (no entry in the trust file)",
                r.id, r.version
            )))
        }
        [k] => {
            if first_party_id(&r.id, first_party, trust) {
                return Err(refuse(format!(
                    "plugin {}@{}: the id is a first-party id of this Sinter or of trust.toml (id-collision); a store plugin never shadows it",
                    r.id, r.version
                )));
            }
            if any_version.len() > 1 {
                return Err(refuse(format!(
                    "plugin {}@{}: the id is pinned in both the third-party and the development store (id-collision)",
                    r.id, r.version
                )));
            }
            Ok(Some(*k))
        }
        _ => Err(refuse(format!(
            "plugin {}@{}: pinned in both the third-party and the development store (id-collision)",
            r.id, r.version
        ))),
    }
}

/// What [`load_one`] found.
#[derive(Debug)]
#[cfg_attr(not(feature = "api"), allow(dead_code))]
pub(crate) enum Loaded {
    /// A format-1 plugin, now in the set.
    Programs,
    /// A valid API plugin (format 2, `transport = "https"`), not in the set:
    /// only `--api` uses it. With the digest of its catalog file.
    Api(Box<super::api::ApiPlugin>, String),
}

/// Read and check one installed API plugin for a run with `--api`: the same
/// stores, pins and rules as [`load_one`], and nothing else is loaded.
#[cfg(feature = "api")]
pub(crate) fn load_api(
    root: &TrustedDir,
    r: &PluginRef,
    dev: bool,
) -> Result<(super::api::ApiPlugin, String)> {
    let stores = Stores::open(root, dev, &mut |_| {})?;
    let trust = super::read_trust(root, stores.any(), &mut |_| {})?;
    let kind = choose(r, &trust, &stores, super::FIRST_PARTY_CATALOGS)?;
    let mut set = PluginSet::default();
    let loaded = match kind {
        Some(k) => load_one(root, &stores, k, r, &mut set, &mut |_| {})?,
        None => Loaded::Programs,
    };
    match loaded {
        Loaded::Api(p, sha256) => Ok((*p, sha256)),
        Loaded::Programs => Err(refuse(format!(
            "{}@{} is not an external API plugin, so --api cannot use it",
            r.id, r.version
        ))),
    }
}

/// Load one store plugin into `set` (Δ §2.3 steps 1-5).
pub(crate) fn load_one(
    root: &TrustedDir,
    stores: &Stores,
    kind: Kind,
    r: &PluginRef,
    set: &mut PluginSet,
    seam: &mut dyn FnMut(&str),
) -> Result<Loaded> {
    let signed_data;
    let (store, data) = match kind {
        Kind::ThirdParty => {
            signed_data = root.subdir(tpstore::DATA_DIR)?;
            (
                stores.signed.as_ref().expect("choose() saw the store"),
                &signed_data,
            )
        }
        Kind::Dev => {
            let (d, s) = stores.dev.as_ref().expect("choose() saw the store");
            (s, d)
        }
    };
    let snap = store.snap.as_ref().map_err(|e| e.clone())?;
    let adm = tpstore::admit(&snap.store, kind, &r.id, &r.version)?.expect("choose() saw the pin");
    let pin = adm.pin;
    let (cname, pname) = tpstore::data_file_names(kind, pin);
    let pdir = data.subdir("plugins")?;
    let p = pdir.read_file_with(&pname, verify::MAX_FILE_BYTES, &mut || seam(&pname))?;
    let pshown = format!("{}/{}", pdir.shown(), pname);
    if p.sha256 != pin.plugin_sha256 {
        return Err(refuse(format!(
            "{}: does not match the sha256 pinned in {}",
            pshown,
            kind.file()
        )));
    }
    if super::api::is_api_plugin(&p.bytes) {
        let cdir = data.subdir("catalogs")?;
        let c = cdir.read_file_with(&cname, verify::MAX_FILE_BYTES, &mut || seam(&cname))?;
        let cshown = format!("{}/{}", cdir.shown(), cname);
        if c.sha256 != pin.catalog_sha256 {
            return Err(refuse(format!(
                "{}: does not match the sha256 pinned in {}",
                cshown,
                kind.file()
            )));
        }
        tpstore::check_api_records(&adm)?;
        let api = super::api::verify::check_one(&super::api::ApiFiles {
            catalog: &c.bytes,
            catalog_shown: &cshown,
            plugin: &p.bytes,
            plugin_shown: &pshown,
            id: &pin.id,
            version: &pin.version,
        })?;
        return Ok(Loaded::Api(Box::new(api), c.sha256));
    }
    if v2::header_format(&p.bytes, &pshown)? != 1 {
        return Err(refuse(format!(
            "{}: a third-party or development plugin is format 1 only",
            pshown
        )));
    }
    let cref = super::catalog_ref_of(&p.bytes, &pshown)?;
    if cref.id != pin.id || cref.version != pin.version {
        return Err(refuse(format!(
            "{}: names catalog {}@{}; a third-party or development plugin uses only its own catalog {}@{} (OD-G7)",
            pshown, cref.id, cref.version, pin.id, pin.version
        )));
    }
    let cdir = data.subdir("catalogs")?;
    let c = cdir.read_file_with(&cname, verify::MAX_FILE_BYTES, &mut || seam(&cname))?;
    let cshown = format!("{}/{}", cdir.shown(), cname);
    if c.sha256 != pin.catalog_sha256 {
        return Err(refuse(format!(
            "{}: does not match the sha256 pinned in {}",
            cshown,
            kind.file()
        )));
    }
    let catalog: super::format::CatalogFile = verify::parse(&c.bytes, &cshown)?;
    if let Some(v) = catalog.op.iter().find(|o| o.class == "validator") {
        return Err(refuse(format!(
            "{}: operation {} is a validator; third-party and development catalogs have none (OD-G6)",
            cshown, v.id
        )));
    }
    let (observe, mutate) = tpstore::check_against_catalog(&adm, &catalog)?;
    let tc = TrustedCatalog {
        id: pin.id.clone(),
        version: pin.version.clone(),
        sha256: pin.catalog_sha256.clone(),
        attested_observe: observe,
        allowed_mutate: mutate,
        attested_validator: Vec::new(),
    };
    let origin = StoreOrigin {
        tier: match kind {
            Kind::ThirdParty => "third-party",
            Kind::Dev => "unsigned-dev",
        },
        publisher: adm.key.map(|k| k.publisher.clone()),
        key: adm.key.map(|k| k.key.clone()),
        key_fingerprint: adm.key.and_then(|k| {
            super::package::parse_public_key(&k.pubkey)
                .ok()
                .map(|pk| tpstore::openssh_fingerprint(&pk.blob))
        }),
        generation: snap.store.generation,
    };
    let vc = verify::verify_catalog_core(&c.bytes, &c.sha256, &cshown, &tc)?.with_origin(origin);
    let key = (pin.id.clone(), pin.version.clone());
    if set.catalogs.contains_key(&key) {
        return Err(refuse(format!(
            "catalog {}@{} is provided twice (id-collision)",
            pin.id, pin.version
        )));
    }
    set.catalogs.insert(key, vc);
    let tp = TrustedPlugin {
        id: pin.id.clone(),
        version: pin.version.clone(),
        sha256: pin.plugin_sha256.clone(),
    };
    let vp = verify::verify_plugin(&p.bytes, &p.sha256, &pshown, &tp, &set.catalogs)?;
    for name in vp.type_names() {
        if set.plugins.iter().any(|q| q.type_names().contains(&name)) {
            return Err(
                super::reason::ReasonCode::PluginRefused.schema_error(format!(
                    "type {} is provided by more than one enabled plugin",
                    name
                )),
            );
        }
    }
    set.plugins.push(vp);
    Ok(Loaded::Programs)
}
