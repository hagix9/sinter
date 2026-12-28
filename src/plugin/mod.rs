//! Resource Plugins (E3-H) (DESIGN §38).
//!
//! Step 1 (`format`, `protect`, `verify`, this file): read the Owner's trust
//! file, the capability catalogs and the plugin definitions from a protected
//! plugin root on the controller, verify them against the Core-fixed rules,
//! and produce a sealed model. Loading never runs a program or touches a
//! target.
//!
//! Step 2 (`exec`, `run`): recipes enable plugins explicitly (`plugins:`),
//! the engine runs plugin resource types through the two channels of
//! `TargetFs` (observe, and mutate with the mutation permit), and audit
//! observes only. A catalog is usable only when this release's first-party
//! registry lists its exact bytes. The registry lists firewalld 0.1.0 and
//! firewalld 0.2.0, whose exit codes were measured on real hosts; their
//! files are kept in the repository under `plugins/first-party/`.
//!
//! `bundle` embeds those first-party files in this Sinter and `manage` reads
//! a plugin root for `sinter plugin list` and `sinter plugin verify`
//! (DESIGN §38.15). Neither grants trust nor changes what the loader accepts.

pub mod apache;
pub mod apache_runtime;
#[cfg(all(test, unix))]
mod apache_tests;
#[cfg(unix)]
pub mod api;
pub mod bundle;
pub(crate) mod config_run;
pub mod describe;
pub mod exec;
pub mod expand;
pub mod fields;
pub mod format;
pub mod include;
#[cfg(unix)]
pub mod install;
pub mod manage;
pub mod nginx;
#[cfg(all(test, unix))]
mod nginx_tests;
pub mod osprofile;
#[cfg(unix)]
pub mod package;
#[cfg(all(test, unix))]
mod package_tests;
pub mod probe;
pub(crate) mod protect;
pub mod publish;
pub mod publish_fs;
pub mod reason;
pub(crate) mod run;
#[cfg(unix)]
pub mod tier;
#[cfg(all(test, unix))]
mod tier_tests;
#[cfg(all(test, unix))]
mod tp_sample_tests;
#[cfg(all(test, unix))]
mod tp_testkit;
#[cfg(unix)]
pub mod tpcmd;
#[cfg(all(test, unix))]
mod tpcmd_tests;
/// The third-party trust store (v1.19.0 G-1 S3): read by the loader
/// ([`tier`]) and written by the store commands ([`tpcmd`]).
#[cfg(unix)]
pub mod tpstore;
#[cfg(all(test, unix))]
mod tpstore_tests;
pub mod v2;
pub mod verify;

#[cfg(all(test, unix))]
mod c1_tests;
#[cfg(all(test, unix))]
mod firewalld_020_tests;
#[cfg(all(test, unix))]
mod install_tests;
#[cfg(all(test, unix))]
mod manage_tests;
#[cfg(all(test, target_os = "macos"))]
mod protect_acl_tests;
#[cfg(all(test, unix))]
mod publish_tests;
#[cfg(all(test, unix))]
mod run_tests;
#[cfg(all(test, unix))]
mod tests;
#[cfg(all(test, unix))]
mod third_party_tests;
#[cfg(all(test, unix))]
mod v2_tests;

pub use format::CatalogRef;
pub use run::require_allowed_mutations;
pub use verify::{
    cidr_ok, ifaddr_ok, ifname_ok, operand_ok, operand_ok_for, port_single_ok, port_spec_ok,
    ArgToken, Facet, FieldKind, OpClass, ResourceType, SlotClass, VerifiedCatalog, VerifiedOp,
    VerifiedPlugin, Want, BUILTIN_RESOURCE_TYPES,
};

use crate::error::{Result, SinterError};
use crate::value::Value;
use protect::{Ancestors, TrustedDir};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Whether this Sinter has the plugin execution channels (step 2: yes). It
/// does not mean a plugin can run: that also needs a catalog listed in the
/// release's first-party registry (see [`production_enabled`]).
pub const EXECUTION_AVAILABLE: bool = true;

/// Whether any plugin can run in this build: only when the release lists at
/// least one reviewed first-party catalog (firewalld 0.1.0 and 0.2.0).
/// It says what the build can do, not that a release is approved.
pub fn production_enabled() -> bool {
    !FIRST_PARTY_CATALOGS.is_empty()
}

/// A capability catalog reviewed by the Sinter project and shipped as part
/// of this release (DESIGN §38.4). A catalog whose exact bytes are not listed
/// here is refused, whatever the trust file says: third-party catalogs are
/// not supported.
#[derive(Debug, Clone, Copy)]
pub struct FirstPartyCatalog {
    pub id: &'static str,
    pub version: &'static str,
    pub sha256: &'static str,
}

/// The reviewed first-party catalogs of this release (DESIGN §38.4). Each
/// entry is the SHA-256 of the exact bytes of a file under
/// `plugins/first-party/catalogs/`; a test checks that they agree.
///
/// firewalld 0.1.0: the seven operations of the firewalld design, with the
/// exit codes measured directly on Rocky Linux 9.8 (firewalld 1.3.4), Rocky
/// Linux 10.2 (2.4.3) and Ubuntu 24.04 (2.1.1) on 2026-11-01.
///
/// firewalld 0.2.0: those seven operations unchanged plus 14 (service
/// removal, ports and protocols, runtime and permanent), measured directly on
/// Rocky Linux 9.8 (firewalld 1.3.4), Rocky Linux 10.2 (2.4.3) and Ubuntu
/// 24.04.5 (2.1.1) on 2026-11-09, with identical results.
///
/// Other OS and firewalld versions are not verified.
pub const FIRST_PARTY_CATALOGS: &[FirstPartyCatalog] = &[
    // apache 0.2.0 (v1.18.0 P4-R1; replaces the unreleased 0.1.0): the
    // validators `check` / `check_apache2` (-t -f on a staged tree), the
    // reload handlers `reload` / `reload_apache2` (graceful restart) and the
    // safe-start operations `start` / `start_apache2` (OD-A1); the OS
    // profile picks the variant. Exit codes measured on Rocky Linux 9 / 10,
    // AlmaLinux 9 / 10, Ubuntu 24.04 / 26.04 (x86_64) and Rocky Linux 10
    // (aarch64) with the distributions' packages.
    FirstPartyCatalog {
        id: "apache",
        version: "0.2.0",
        sha256: "c2276edc02df87b2cdcd101acfc2a3ff8a9775cc7cd7a84ebde063c92e0a5b96",
    },
    FirstPartyCatalog {
        id: "firewalld",
        version: "0.1.0",
        sha256: "27741bcc6b72dfbf69d918282fb454c324e7229b764873334a5c6c0af04707ff",
    },
    FirstPartyCatalog {
        id: "firewalld",
        version: "0.2.0",
        sha256: "d32ac3947279ec2581a7049f9fa931d29c904c91ea2484cafaa6759fe09c3641",
    },
    // Measured on Rocky Linux 9.8 and 10.2 and Ubuntu 24.04 and 26.04
    // (v1.15.0 P7-R1, 2026-11-20); the bytes are those of the candidate.
    FirstPartyCatalog {
        id: "firewalld",
        version: "0.3.0",
        sha256: "1ef3c8a18d99ef7f1bf8899f18d243095a03ab52868a43d45aa8e1d1d874989d",
    },
    // nginx 0.1.0 (v1.18.0 P3): the validator `check` (nginx -t on a staged
    // tree) and the reload handler `reload`; exit codes measured on Rocky
    // Linux 10 aarch64 with the distribution's nginx, SELinux enforcing.
    FirstPartyCatalog {
        id: "nginx",
        version: "0.1.0",
        sha256: "88be279f36b8c29a536f13a21b9fcb531606292f6725e4671be9c5095854be2b",
    },
    // nginx 0.1.1 (v1.20.0 NR-13): the operations of 0.1.0 unchanged; measured
    // on Rocky Linux 10 x86_64 as well.
    FirstPartyCatalog {
        id: "nginx",
        version: "0.1.1",
        sha256: "d617ef18021b364a1dc61b8f88cd788aa3c53f459737314a2209b74c52e8cc51",
    },
];

/// A plugin a recipe enables (`plugins: [{ id, version }]`, DESIGN §38.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginRef {
    pub id: String,
    pub version: String,
}

/// The controller-side plugin root, opened and checked (DESIGN §38.5). Its
/// location comes only from the operator's configuration, never from a
/// recipe, a plugin file or MCP input.
pub struct PluginRoot {
    dir: TrustedDir,
}

impl PluginRoot {
    pub fn open(path: &Path) -> Result<PluginRoot> {
        Ok(PluginRoot {
            dir: TrustedDir::open_root(path, &Ancestors::All)?,
        })
    }

    #[cfg(all(test, unix))]
    pub(crate) fn open_below(path: &Path, boundary: &Path) -> Result<PluginRoot> {
        Ok(PluginRoot {
            dir: TrustedDir::open_root(path, &Ancestors::Below(boundary.to_path_buf()))?,
        })
    }
}

/// Everything the enabled plugins need, verified.
#[derive(Debug, Default)]
pub struct PluginSet {
    catalogs: BTreeMap<(String, String), VerifiedCatalog>,
    plugins: Vec<VerifiedPlugin>,
}

impl PluginSet {
    pub fn is_empty(&self) -> bool {
        self.plugins.is_empty()
    }
    pub fn plugins(&self) -> &[VerifiedPlugin] {
        &self.plugins
    }
    pub fn catalog(&self, r: &CatalogRef) -> Option<&VerifiedCatalog> {
        self.catalogs.get(&(r.id.clone(), r.version.clone()))
    }
    /// The plugin and facet type that provide `name`, if an enabled plugin
    /// does.
    pub fn resource_type(&self, name: &str) -> Option<(&VerifiedPlugin, &ResourceType)> {
        self.plugins
            .iter()
            .find_map(|p| p.resource_type(name).map(|t| (p, t)))
    }
    /// The plugin and format-2 expansion type that provide `name`.
    pub fn expansion_type(&self, name: &str) -> Option<(&VerifiedPlugin, &v2::TypeInfoV2)> {
        self.plugins
            .iter()
            .find_map(|p| p.expansion_type(name).map(|t| (p, t)))
    }
    /// The plugin and format-2 config type that provide `name` (v1.18.0 P3).
    pub fn config_type(&self, name: &str) -> Option<(&VerifiedPlugin, &v2::TypeInfoV2)> {
        self.plugins
            .iter()
            .find_map(|p| p.type_info(name).filter(|t| t.is_config()).map(|t| (p, t)))
    }
    /// The plugin with this id and version.
    pub fn plugin(&self, id: &str, version: &str) -> Option<&VerifiedPlugin> {
        self.plugins
            .iter()
            .find(|p| p.id() == id && p.version() == version)
    }
    /// The OS support a resource is subject to (plugin-platform §2): the
    /// format-2 type it is (a facet type) or that it was expanded from.
    /// `None`: no OS restriction (format 1, or no profiles file).
    pub fn os_support(
        &self,
        type_: &str,
        origin: Option<&expand::PluginOrigin>,
    ) -> Option<&osprofile::OsSupport> {
        match origin {
            Some(o) => self
                .plugin(&o.plugin_id, &o.plugin_version)
                .and_then(|p| p.type_info(&o.plugin_type))
                .and_then(|t| t.os.as_ref()),
            None => self
                .plugins
                .iter()
                .find_map(|p| p.type_info(type_))
                .and_then(|t| t.os.as_ref()),
        }
    }
    /// Whether the execution channels exist (see [`EXECUTION_AVAILABLE`]).
    pub fn execution_available(&self) -> bool {
        EXECUTION_AVAILABLE
    }
    /// Provenance of every enabled plugin, for results (DESIGN §38.11).
    pub fn provenance(&self) -> Vec<Provenance> {
        self.plugins
            .iter()
            .map(|p| {
                let c = p.catalog().and_then(|r| self.catalog(r));
                Provenance {
                    plugin_id: p.id().to_string(),
                    plugin_version: p.version().to_string(),
                    plugin_sha256: p.sha256().to_string(),
                    catalog_id: p.catalog().map(|r| r.id.clone()).unwrap_or_default(),
                    catalog_version: p.catalog().map(|r| r.version.clone()).unwrap_or_default(),
                    catalog_sha256: c.map(|c| c.sha256().to_string()).unwrap_or_default(),
                    catalog_registry: c.map(|c| c.registry()).unwrap_or("first-party"),
                    publisher: c.and_then(|c| c.origin()).and_then(|o| o.publisher.clone()),
                    key: c.and_then(|c| c.origin()).and_then(|o| o.key.clone()),
                    key_fingerprint: c
                        .and_then(|c| c.origin())
                        .and_then(|o| o.key_fingerprint.clone()),
                    store_generation: c.and_then(|c| c.origin()).map(|o| o.generation),
                    types: p.type_names(),
                }
            })
            .collect()
    }
}

/// Where a plugin came from, as results report it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Provenance {
    pub plugin_id: String,
    pub plugin_version: String,
    pub plugin_sha256: String,
    pub catalog_id: String,
    pub catalog_version: String,
    pub catalog_sha256: String,
    /// Which registry or store admitted the catalog: `first-party` (the
    /// release's registry, through `trust.toml`), `third-party` (a signed
    /// package in `third-party.toml`) or `unsigned-dev` (the development
    /// store, only with `--dev-plugins`), ADR 0011 §9 C-6.
    pub catalog_registry: &'static str,
    /// Store tiers only: the publisher, the signing key (SHA-256 hex of the
    /// key blob and the `SHA256:` form) and the store's generation. Absent
    /// for first-party plugins (their JSON is unchanged).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store_generation: Option<u64>,
    pub types: Vec<String>,
}

/// `$XDG_CONFIG_HOME/sinter` when that variable is an absolute path, else
/// `$HOME/.config/sinter`.
pub fn user_config_dir() -> Option<PathBuf> {
    let abs = |name: &str| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute() && p != Path::new("/"))
    };
    abs("XDG_CONFIG_HOME")
        .map(|x| x.join("sinter"))
        .or_else(|| abs("HOME").map(|h| h.join(".config/sinter")))
}

/// Where plugins may come from for one load (DESIGN §38.7). Only the CLI
/// builds [`PluginContext::Root`], from `--plugin-root` or the user's
/// configuration directory; every other caller (MCP, `secrets list`, library
/// users) gets [`PluginContext::Disabled`], and a recipe that enables plugins
/// is then refused. Nothing in a recipe, a variables file, a plugin file or
/// MCP input can choose the root.
#[derive(Debug, Clone)]
pub enum PluginContext {
    Disabled(&'static str),
    Root(PathBuf),
    /// The CLI's root with `--dev-plugins` (validate, explain, plan, apply,
    /// audit only): the development store `dev/dev.toml` is read too. No
    /// other caller builds it (serve, runner, MCP, Tunnel and operate have
    /// no such option).
    RootDev(PathBuf),
    /// Tests: a root checked only below `boundary`, and a test registry of
    /// first-party catalogs in place of the release's.
    #[cfg(all(test, unix))]
    Test {
        root: PathBuf,
        boundary: PathBuf,
        registry: Vec<FirstPartyCatalog>,
    },
    /// Tests: as `Test`, with a test format-2 registry (plugins and data).
    #[cfg(all(test, unix))]
    TestV2 {
        root: PathBuf,
        boundary: PathBuf,
        registry: Vec<FirstPartyCatalog>,
        v2: v2::V2Registry,
    },
}

impl Default for PluginContext {
    fn default() -> Self {
        PluginContext::Disabled("Resource Plugins are not available here")
    }
}

impl PluginContext {
    /// The CLI's plugin root: `explicit` (`--plugin-root`) when given, else
    /// `$XDG_CONFIG_HOME/sinter/plugins` when that variable is an absolute
    /// path, else `$HOME/.config/sinter/plugins`. Nothing is opened here; the
    /// root is opened only when a recipe enables a plugin.
    pub fn controller(explicit: Option<&Path>) -> PluginContext {
        if let Some(p) = explicit {
            return PluginContext::Root(p.to_path_buf());
        }
        match user_config_dir() {
            Some(d) => PluginContext::Root(d.join("plugins")),
            None => PluginContext::Disabled("no plugin root: pass --plugin-root (HOME is not set)"),
        }
    }

    /// The one external API plugin of a run with `--api`, and the digest of
    /// its catalog file.
    #[cfg(all(feature = "api", unix))]
    pub(crate) fn load_api(&self, r: &PluginRef) -> Result<(api::ApiPlugin, String)> {
        match self {
            PluginContext::Disabled(why) => Err(refuse(*why)),
            PluginContext::Root(p) => tier::load_api(&PluginRoot::open(p)?.dir, r, false),
            PluginContext::RootDev(p) => tier::load_api(&PluginRoot::open(p)?.dir, r, true),
            #[cfg(test)]
            PluginContext::Test { root, boundary, .. }
            | PluginContext::TestV2 { root, boundary, .. } => {
                tier::load_api(&PluginRoot::open_below(root, boundary)?.dir, r, true)
            }
        }
    }

    /// Load the plugins a recipe enables (never called when it enables none).
    pub(crate) fn load(&self, enabled: &[PluginRef]) -> Result<PluginSet> {
        match self {
            PluginContext::Disabled(why) => Err(refuse(format!(
                "this recipe enables plugins, which are not available: {}",
                why
            ))),
            PluginContext::Root(p) => load(&PluginRoot::open(p)?, enabled),
            PluginContext::RootDev(p) => load_tiers(
                &PluginRoot::open(p)?,
                enabled,
                FIRST_PARTY_CATALOGS,
                &v2::V2Registry::release(),
                true,
                &mut |_| {},
            ),
            #[cfg(all(test, unix))]
            PluginContext::Test {
                root,
                boundary,
                registry,
            } => load_with(
                &PluginRoot::open_below(root, boundary)?,
                enabled,
                registry,
                &mut |_| {},
            ),
            #[cfg(all(test, unix))]
            PluginContext::TestV2 {
                root,
                boundary,
                registry,
                v2,
            } => load_with_v2(
                &PluginRoot::open_below(root, boundary)?,
                enabled,
                registry,
                v2,
                &mut |_| {},
            ),
        }
    }
}

/// Static check of one plugin resource declaration while a recipe is loaded
/// (DESIGN §38.9): the type must come from an enabled plugin, the fields must
/// be exactly the type's, and every literal value must be a valid operand.
/// A value with `{{ }}` is checked when it is evaluated. Without enabled
/// plugins the error is the one every unknown type gets.
/// A `plugin` handler (DESIGN §44.2): the plugin is enabled by the recipe
/// and its catalog has the operation as a handler operation. Whether the
/// trust file allows it is the C1 gate's question (before contact).
pub(crate) fn check_handler(
    set: Option<&PluginSet>,
    plugin: &str,
    op: &str,
    id: &str,
) -> Result<()> {
    let set = set.ok_or_else(|| {
        SinterError::schema(format!(
            "handler {}: a plugin handler needs the recipe to enable plugin {} (plugins:)",
            id, plugin
        ))
    })?;
    let p = set
        .plugins()
        .iter()
        .find(|p| p.id() == plugin)
        .ok_or_else(|| {
            SinterError::schema(format!(
                "handler {}: plugin {} is not enabled by the recipe",
                id, plugin
            ))
        })?;
    let catalog = p.catalog().and_then(|r| set.catalog(r)).ok_or_else(|| {
        SinterError::schema(format!(
            "handler {}: the catalog of plugin {} is not loaded",
            id, plugin
        ))
    })?;
    match catalog.op(op) {
        Some(o) if o.is_handler() => Ok(()),
        _ => Err(SinterError::schema(format!(
            "handler {}: catalog {}@{} has no handler operation {}",
            id,
            catalog.id(),
            catalog.version(),
            op
        ))),
    }
}

/// The plugin, catalog and operation of a `plugin` handler.
pub(crate) fn resolve_handler<'a>(
    set: &'a PluginSet,
    plugin: &str,
    op: &str,
) -> Option<(&'a VerifiedPlugin, &'a VerifiedCatalog, &'a VerifiedOp)> {
    let p = set.plugins().iter().find(|p| p.id() == plugin)?;
    let c = set.catalog(p.catalog()?)?;
    let o = c.op(op).filter(|o| o.is_handler())?;
    Some((p, c, o))
}

pub(crate) fn check_declaration(
    set: Option<&PluginSet>,
    type_: &str,
    with: &BTreeMap<String, Value>,
    ctx: &str,
) -> Result<()> {
    let Some(set) = set else {
        return Err(SinterError::schema(format!(
            "{}: unknown resource type {}",
            ctx, type_
        )));
    };
    if let Some((_, t)) = set.config_type(type_) {
        // A format-2 config type (v1.18.0 P3): literal values only, checked
        // here and again when the resource runs.
        t.check_values(with, ctx)?;
        return Ok(());
    }
    if let Some((_, t)) = set.expansion_type(type_) {
        // A format-2 expansion type (plugin-platform §6.1.1): the values are
        // literals, checked here and again when the type is expanded.
        t.check_values(with, ctx)?;
        return Ok(());
    }
    let Some((_, t)) = set.resource_type(type_) else {
        return Err(SinterError::schema(format!(
            "{}: unknown resource type {} (no enabled plugin provides it)",
            ctx, type_
        )));
    };
    t.check_field_names(with.keys().map(String::as_str), ctx)?;
    let mut literals = BTreeMap::new();
    let mut all_literal = true;
    for (k, v) in with {
        match v {
            Value::Str(s) if crate::expressions::has_interpolation(s) => all_literal = false,
            Value::Str(s) => {
                t.check_field(k, s, ctx)?;
                literals.insert(k.clone(), s.clone());
            }
            _ => {
                return Err(SinterError::schema(format!(
                    "{}: with.{} must be a string",
                    ctx, k
                )))
            }
        }
    }
    // A refused combination is caught here when every value is a literal,
    // and otherwise when the values are evaluated, before anything runs.
    if all_literal {
        t.check_deny(&literals, ctx)?;
    }
    Ok(())
}

fn refuse(msg: impl Into<String>) -> SinterError {
    SinterError::schema(format!("plugin: {}", msg.into()))
}

/// Load and verify the enabled plugins. With nothing enabled this reads
/// nothing and returns an empty set.
pub fn load(root: &PluginRoot, enabled: &[PluginRef]) -> Result<PluginSet> {
    load_with(root, enabled, FIRST_PARTY_CATALOGS, &mut |_| {})
}

/// [`load`] with an explicit first-party registry and a test seam that runs
/// after each file is opened and checked, before it is read.
pub(crate) fn load_with(
    root: &PluginRoot,
    enabled: &[PluginRef],
    first_party: &[FirstPartyCatalog],
    after_open: &mut dyn FnMut(&str),
) -> Result<PluginSet> {
    load_with_v2(
        root,
        enabled,
        first_party,
        &v2::V2Registry::release(),
        after_open,
    )
}

/// [`load_with`] with an explicit format-2 registry.
pub(crate) fn load_with_v2(
    root: &PluginRoot,
    enabled: &[PluginRef],
    first_party: &[FirstPartyCatalog],
    v2_registry: &v2::V2Registry,
    after_open: &mut dyn FnMut(&str),
) -> Result<PluginSet> {
    load_tiers(root, enabled, first_party, v2_registry, false, after_open)
}

/// The loader (v1.19.0 G-1 S4): `trust.toml` exactly as before, plus the
/// third-party store `third-party.toml` and, with `dev` (`--dev-plugins`
/// only), the development store `dev/dev.toml` (see [`tier`]).
pub(crate) fn load_tiers(
    root: &PluginRoot,
    enabled: &[PluginRef],
    first_party: &[FirstPartyCatalog],
    v2_registry: &v2::V2Registry,
    dev: bool,
    after_open: &mut dyn FnMut(&str),
) -> Result<PluginSet> {
    load_all(
        root,
        enabled,
        first_party,
        v2_registry,
        dev,
        after_open,
        false,
    )
}

/// `trust.toml`. A root with only a third-party or development store
/// (`any_store`) has none; every other root must have it.
fn read_trust(
    dir: &TrustedDir,
    any_store: bool,
    seam: &mut dyn FnMut(&str),
) -> Result<verify::TrustIndex> {
    #[cfg(unix)]
    let absent_ok = any_store && dir.entry("trust.toml")? == protect::Entry::Absent;
    #[cfg(not(unix))]
    let absent_ok = any_store;
    if absent_ok {
        return Ok(verify::TrustIndex {
            catalogs: BTreeMap::new(),
            plugins: BTreeMap::new(),
        });
    }
    let trust_file = dir.read_file_with("trust.toml", verify::MAX_FILE_BYTES, &mut || {
        seam("trust.toml")
    })?;
    let trust_shown = format!("{}/trust.toml", dir.shown());
    verify::verify_trust(&trust_file.bytes, &trust_shown)
}

/// [`load_tiers`]; with `verify_only` (list and verify, never a recipe) an
/// API plugin whose files are valid is no error. It is never in the result.
pub(crate) fn load_all(
    root: &PluginRoot,
    enabled: &[PluginRef],
    first_party: &[FirstPartyCatalog],
    v2_registry: &v2::V2Registry,
    dev: bool,
    after_open: &mut dyn FnMut(&str),
    verify_only: bool,
) -> Result<PluginSet> {
    if enabled.is_empty() {
        return Ok(PluginSet::default());
    }
    let mut ids = BTreeSet::new();
    for r in enabled {
        if !verify::id_ok(&r.id) || !verify::version_ok(&r.version) {
            return Err(refuse(
                "an enabled plugin needs a valid id and MAJOR.MINOR.PATCH version",
            ));
        }
        if !ids.insert(r.id.clone()) {
            return Err(refuse(format!("plugin {} is enabled more than once", r.id)));
        }
    }
    let mut seam = |name: &str| after_open(name);
    #[cfg(unix)]
    let stores = tier::Stores::open(&root.dir, dev, &mut seam)?;
    #[cfg(not(unix))]
    let _ = (dev, verify_only);
    #[cfg(unix)]
    let any_store = stores.any();
    #[cfg(not(unix))]
    let any_store = false;
    let trust = read_trust(&root.dir, any_store, &mut seam)?;

    // Opened when the first trust.toml plugin needs it (a root with only a
    // store has no plugins/), in the same order as before for such roots.
    let mut plugins_dir_opt: Option<TrustedDir> = None;
    let mut catalogs_dir: Option<TrustedDir> = None;
    let mut set = PluginSet::default();
    for r in enabled {
        #[cfg(unix)]
        if let Some(kind) = tier::choose(r, &trust, &stores, first_party)? {
            match tier::load_one(&root.dir, &stores, kind, r, &mut set, &mut seam)? {
                tier::Loaded::Api(..) if !verify_only => {
                    return Err(api::not_executable(&r.id, &r.version))
                }
                tier::Loaded::Api(..) | tier::Loaded::Programs => continue,
            }
        }
        let trusted = trust
            .plugins
            .get(&(r.id.clone(), r.version.clone()))
            .ok_or_else(|| {
                refuse(format!(
                    "plugin {}@{} is not trusted (no entry in the trust file)",
                    r.id, r.version
                ))
            })?;
        if plugins_dir_opt.is_none() {
            plugins_dir_opt = Some(root.dir.subdir("plugins")?);
        }
        let plugins_dir = plugins_dir_opt.as_ref().expect("opened above");
        let name = format!("{}-{}.plugin.toml", r.id, r.version);
        let loaded =
            plugins_dir.read_file_with(&name, verify::MAX_FILE_BYTES, &mut || seam(&name))?;
        let shown = format!("{}/{}", plugins_dir.shown(), name);
        // The catalog reference is read from the pinned bytes only after the
        // digest matched (verify_plugin checks the digest before parsing).
        if loaded.sha256 != trusted.sha256 {
            return Err(refuse(format!(
                "{}: does not match the sha256 pinned in the trust file",
                shown
            )));
        }
        #[cfg(unix)]
        if api::is_api_plugin(&loaded.bytes) {
            return Err(refuse(format!(
                "{}: an external API plugin (format 2, transport https) is never used through trust.toml; it is installed as a package with `sinter plugin install`, and this Sinter cannot run it",
                shown
            )));
        }
        // Only a file whose header reads `format = 2` takes the format-2
        // path. Every other file (format 1, an unsupported format, invalid
        // TOML) takes the format-1 path unchanged, so its refusal keeps the
        // format-1 message (an unsupported format is refused by
        // `verify::parse`).
        let is_v2 = matches!(v2::header_format(&loaded.bytes, &shown), Ok(v2::FORMAT_V2));
        let cref = if is_v2 {
            v2::catalog_ref_of_v2(&loaded.bytes, &shown)?
        } else {
            Some(catalog_ref_of(&loaded.bytes, &shown)?)
        };
        if let Some(cref) = &cref {
            let key = (cref.id.clone(), cref.version.clone());
            if let Some(c) = set.catalogs.get(&key) {
                // A trust.toml plugin never uses a catalog a store admitted.
                if c.registry() != "first-party" {
                    return Err(refuse(format!(
                        "{}: catalog {}@{} is a {} catalog; a trust.toml plugin uses only first-party catalogs",
                        shown,
                        cref.id,
                        cref.version,
                        c.registry()
                    )));
                }
            }
            if let std::collections::btree_map::Entry::Vacant(slot) =
                set.catalogs.entry(key.clone())
            {
                let tc = trust.catalogs.get(&key).ok_or_else(|| {
                    refuse(format!(
                        "{}: catalog {}@{} is not trusted",
                        shown, cref.id, cref.version
                    ))
                })?;
                if catalogs_dir.is_none() {
                    catalogs_dir = Some(root.dir.subdir("catalogs")?);
                }
                let cdir = catalogs_dir.as_ref().expect("opened above");
                let cname = format!("{}-{}.catalog.toml", cref.id, cref.version);
                let c =
                    cdir.read_file_with(&cname, verify::MAX_FILE_BYTES, &mut || seam(&cname))?;
                let cshown = format!("{}/{}", cdir.shown(), cname);
                slot.insert(verify::verify_catalog(
                    &c.bytes,
                    &c.sha256,
                    &cshown,
                    tc,
                    first_party,
                )?);
            }
        }
        let vp = if is_v2 {
            v2::verify_plugin_v2(
                &loaded.bytes,
                &loaded.sha256,
                &shown,
                trusted,
                &set.catalogs,
                v2_registry,
            )?
        } else {
            verify::verify_plugin(
                &loaded.bytes,
                &loaded.sha256,
                &shown,
                trusted,
                &set.catalogs,
            )?
        };
        // No type is provided twice (a type name starts with its plugin's
        // id and ids are distinct, so this is defence in depth).
        for name in vp.type_names() {
            if set.plugins.iter().any(|p| p.type_names().contains(&name)) {
                return Err(reason::ReasonCode::PluginRefused.schema_error(format!(
                    "type {} is provided by more than one enabled plugin",
                    name
                )));
            }
        }
        set.plugins.push(vp);
    }
    Ok(set)
}

/// The catalog a pinned plugin file names (its full verification follows).
pub(crate) fn catalog_ref_of(bytes: &[u8], shown: &str) -> Result<CatalogRef> {
    #[derive(serde::Deserialize)]
    struct OnlyCatalog {
        catalog: CatalogRef,
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| refuse(format!("{}: not valid UTF-8", shown)))?;
    let c: OnlyCatalog = toml::from_str(text).map_err(|_| {
        refuse(format!(
            "{}: invalid format: missing or invalid catalog reference",
            shown
        ))
    })?;
    if !verify::id_ok(&c.catalog.id) || !verify::version_ok(&c.catalog.version) {
        return Err(refuse(format!("{}: invalid catalog reference", shown)));
    }
    Ok(c.catalog)
}
