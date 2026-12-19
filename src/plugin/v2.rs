//! Plugin file format 2 (v1.18.0 P1; plugin-platform §2, §3, ADR 0008).
//!
//! A format-2 plugin is data, like format 1: it names no program, argv,
//! environment, working directory, standard input or file path. It adds:
//!
//! - `requires_core`: the Core capabilities it needs (`name@N`). A name this
//!   Sinter does not know, or a newer version, refuses the plugin before
//!   anything is contacted (exit 2). Future names (for example
//!   `discover.collect@1`) parse and are refused cleanly (discover-enroll
//!   E-1).
//! - `registry`: first-party registry data files by file name and SHA-256
//!   (P1: OS profiles). They are resolved only against the data registry
//!   compiled into this Sinter; there is no other trust path (E-5).
//! - documented types (`doc = { en, ja }` on the plugin, every type and
//!   every field), new field kinds (`fields.rs`), optional fields with
//!   defaults, validated examples, and per-type OS support (`os`).
//! - two kinds of type: a **facet type** (format-1 facets over a first-party
//!   catalog, verified by the format-1 rules) or an **expansion type**
//!   (`[[type.expand]]`), which Core expands at load into built-in resources
//!   that carry a Core-set origin record (plugin-platform §6.1.1;
//!   `expand.rs`).
//!
//! Every table denies unknown keys (E-1). A format-2 plugin file is used only
//! when its exact bytes are listed in this Sinter's first-party format-2
//! registry (Owner decisions OD-P1, OD-P3: embedded first-party plugins
//! only; no third-party format-2 plugins in v1.18.0) **and** the Owner's trust
//! file pins them, as for every plugin.

use super::fields::{check, FieldError, Kind, NoRoots, RootLookup, Scalar, INT_MAX, INT_MIN};
use super::format::{CatalogRef, FacetDef, FieldDef, PrecheckDef, TrustedPlugin, TypeDef};
use super::osprofile::{OsProfiles, OsSupport};
use super::reason::ReasonCode;
use super::verify::{ResourceType, VerifiedCatalog, VerifiedPlugin, BUILTIN_RESOURCE_TYPES};
use crate::error::{Result, SinterError};
use crate::value::Value;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub const FORMAT_V2: u32 = 2;

/// The Core capabilities this Sinter provides to format-2 plugins, with the
/// highest version of each (plugin-platform §2 "Compatibility with Core").
pub const CORE_CAPABILITIES: &[(&str, u32)] = &[
    // `doc`, `[[type.example]]` and `sinter plugin describe` (every format-2
    // plugin declares it).
    ("describe", 1),
    // `[[type.expand]]`: expansion into built-in `package` and `service`
    // resources with an origin record. Version 2 (v1.18.0 P3) adds the
    // OS-profile references `{os.packages.<key>}` and `{os.units.<key>}` in
    // part values, resolved per target from the selected profile.
    ("expand", 2),
    // Format-1 facets over a first-party catalog.
    ("facet", 1),
    // The field kinds of `fields.rs` (every format-2 plugin declares it).
    ("fields", 1),
    // `kind = "os_profiles"` registry data and per-type `os`.
    ("os_profile", 1),
    // v1.18.0 P3: `[type.config]`, Sinter-owned configuration files through
    // the managed-publication pipeline (validator on a staged tree, atomic
    // publication, label check, reload handler with an effect probe).
    ("publish", 1),
    // v1.18.0 P3: the Core renderer `nginx.server` (`nginx.rs`).
    ("render.nginx", 1),
    // v1.18.0 P3: the `worker_generation` effect probe (`probe.rs`).
    ("probe.worker_generation", 1),
    // v1.18.0 P4: the Core renderer `apache.vhost` (`apache.rs`).
    ("render.apache", 1),
    // v1.18.0 P4: the `child_generation` effect probe (`probe.rs`).
    ("probe.child_generation", 1),
];

/// Built-in types an expansion part may be, and the `with` keys a part may
/// set (P1). Everything else (files, commands, units of other types) is the
/// publication pipeline's (P2) or refused.
pub const EXPAND_PART_TYPES: &[(&str, &[&str])] = &[
    ("package", &["name", "state"]),
    ("service", &["name", "state", "enabled"]),
];

/// The key of the origin record. No user schema has it; a recipe that
/// names it is refused at load (plugin-platform §6.1.1).
pub const ORIGIN_KEY: &str = "plugin_origin";

const MAX_TYPES: usize = 16;
const MAX_FIELDS: usize = 16;
const MAX_REQUIRES: usize = 16;
const MAX_REGISTRY: usize = 8;
const MAX_PARTS: usize = 8;
const MAX_EXAMPLES: usize = 8;
const MAX_DOC: usize = 512;
const MAX_ENUM_VALUES: usize = 32;

// ---------------------------------------------------------------------------
// Registries compiled into this Sinter
// ---------------------------------------------------------------------------

/// First-party format-2 plugins of this release: `(id, version, sha256 of
/// the plugin file)`. A product plugin is registered only after its
/// real-host measurement (plugin-platform §11 P3+). nginx 0.1.0 (v1.18.0
/// P3): measured on Rocky Linux 10 aarch64, SELinux enforcing; its profile
/// lists only that combination (OD-P10). nginx 0.1.1 (v1.20.0 NR-13): the same
/// plugin, its profile with Rocky Linux 10 x86_64 as well.
/// apache 0.2.0 (v1.18.0 P4-R1; replaces the unreleased 0.1.0 of P4, which
/// was measured on Rocky Linux 10 aarch64 only): its profile lists only the
/// (OS, version, architecture) rows measured on real hosts (EL 9 and EL 10
/// x86_64, Rocky Linux 10 aarch64, Ubuntu 24.04 and 26.04 x86_64; RHEL is
/// listed under the acceptance exception and NOT VERIFIED without a run; see
/// the profile file and `docs/design/v1.18.0/apache-p4r1.md`).
pub const FIRST_PARTY_PLUGINS_V2: &[(&str, &str, &str)] = &[
    (
        "apache",
        "0.2.0",
        "661a1c7fa81bd50010b570c86bbc81f3d2ba830240bb45e15a170a52ee27c2b9",
    ),
    (
        "nginx",
        "0.1.0",
        "6e7ad077b42f2e364fa183dd8ea4608501d1fc8116d82e98d9ab0897294190ee",
    ),
    (
        "nginx",
        "0.1.1",
        "c41f4d3d63aa8d3d1c038daa92bb13888556a7404f79363097c95edb7e2fa429",
    ),
];

/// First-party registry data files of this release: `(file, sha256, bytes)`.
/// The bytes are compiled in; a plugin root never supplies them.
pub const FIRST_PARTY_DATA: &[(&str, &str, &[u8])] = &[
    (
        "profiles/apache-0.2.0.profile.toml",
        "42d45eb5034ddf630626d62075e29eddccb342cf288c4ab1a80c46594ffe4199",
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/plugins/first-party/profiles/apache-0.2.0.profile.toml"
        )),
    ),
    (
        "profiles/nginx-0.1.0.profile.toml",
        "706f5dc61102d95a330a6056a85319b7d5f8cf67d3289c6caa55ac210e8e60ca",
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/plugins/first-party/profiles/nginx-0.1.0.profile.toml"
        )),
    ),
    (
        "profiles/nginx-0.1.1.profile.toml",
        "6caeeccf3a21097854765e64747b9245e842321be9631de5954f05ad8aca23e5",
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/plugins/first-party/profiles/nginx-0.1.1.profile.toml"
        )),
    ),
];

/// The format-2 registries one load uses: the release's, or a test's.
#[derive(Debug, Clone, Default)]
pub struct V2Registry {
    pub plugins: Vec<(String, String, String)>,
    pub data: Vec<(String, String, Vec<u8>)>,
}

impl V2Registry {
    pub fn release() -> V2Registry {
        V2Registry {
            plugins: FIRST_PARTY_PLUGINS_V2
                .iter()
                .map(|(i, v, s)| (i.to_string(), v.to_string(), s.to_string()))
                .collect(),
            data: FIRST_PARTY_DATA
                .iter()
                .map(|(f, s, b)| (f.to_string(), s.to_string(), b.to_vec()))
                .collect(),
        }
    }

    fn lists_plugin(&self, id: &str, version: &str, sha256: &str) -> bool {
        self.plugins
            .iter()
            .any(|(i, v, s)| i == id && v == version && s == sha256)
    }

    fn data(&self, file: &str, sha256: &str) -> Option<&[u8]> {
        self.data
            .iter()
            .find(|(f, s, _)| f == file && s == sha256)
            .map(|(_, _, b)| b.as_slice())
    }
}

// ---------------------------------------------------------------------------
// On-disk format
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginFileV2 {
    pub format: u32,
    pub id: String,
    pub version: String,
    pub requires_core: Vec<String>,
    #[serde(default)]
    pub registry: Vec<RegistryRef>,
    #[serde(default)]
    pub catalog: Option<CatalogRef>,
    pub doc: Doc,
    #[serde(rename = "type")]
    pub types: Vec<TypeDefV2>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryRef {
    pub file: String,
    pub sha256: String,
}

/// English and Japanese text for users (both required).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Doc {
    pub en: String,
    pub ja: String,
}

impl Doc {
    pub fn get(&self, lang: Lang) -> &str {
        match lang {
            Lang::En => &self.en,
            Lang::Ja => &self.ja,
        }
    }
}

/// The language of user-facing plugin text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    Ja,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeDefV2 {
    pub name: String,
    pub doc: Doc,
    pub fields: BTreeMap<String, FieldDefV2>,
    /// Supported OS profiles (names from the plugin's profiles file); empty:
    /// every profile of that file.
    #[serde(default)]
    pub os: Vec<String>,
    #[serde(default)]
    pub precheck: Vec<PrecheckDef>,
    #[serde(default)]
    pub facet: Vec<FacetDef>,
    #[serde(default)]
    pub deny: Vec<BTreeMap<String, String>>,
    #[serde(default)]
    pub expand: Vec<ExpandDef>,
    #[serde(default)]
    pub example: Vec<ExampleDef>,
    /// v1.18.0 P3: one Sinter-owned configuration file per resource.
    #[serde(default)]
    pub config: Option<ConfigDef>,
}

/// `[type.config]` (v1.18.0 P3, `publish@1`): how a resource of the type
/// becomes one Sinter-owned file. Every path is an OS-profile `paths` key;
/// every operation is a catalog operation the trust file must attest or
/// allow. No key holds a program, argv, path text or template language.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigDef {
    /// The Core renderer (`nginx.server`, `apache.vhost`).
    pub render: String,
    /// The file name: `sinter-{name}<suffix>` (`{name}`: the `name` field).
    pub file: String,
    /// Profile paths keys: the managed include directory, the product's
    /// configuration root (where the staged tree is made) and its main file.
    pub dir: String,
    pub conf_root: String,
    pub main: String,
    /// Profile paths keys of package-owned include roots the validator reads
    /// in place (TP-14). A key a profile does not define is skipped.
    #[serde(default)]
    pub live_read: Vec<String>,
    /// Octal mode of the file (`"0644"`); owner and group are root.
    pub mode: String,
    /// Catalog operation of class `validator` (`-t -q -c {staged_root_conf}`).
    pub validator: String,
    /// Catalog operation with `role = "handler"`: the reload a resource of
    /// the type must notify (through a `plugin` handler of the recipe).
    pub handler: String,
    /// Effect probe kind of the handler (`worker_generation`).
    pub probe: String,
    /// Profile paths keys of the probe's pidfile and error log.
    pub pidfile: String,
    #[serde(default)]
    pub error_log: Option<String>,
    pub deadline_secs: u64,
    pub drain_secs: u64,
    /// v1.18.0 P4: profile paths key of the product's `ServerRoot` (the
    /// compiled-in default; relative includes resolve against it). Required
    /// by the `apache.vhost` renderer, refused by the others.
    #[serde(default)]
    pub server_root: Option<String>,
    /// v1.18.0 P4: the master's command name (`ps -o comm=`). Required by
    /// the `child_generation` probe (httpd leaves a stale pidfile behind
    /// when the parent exits), refused by `worker_generation`.
    #[serde(default)]
    pub process: Option<String>,
    /// v1.18.0 P4-R1 (OD-A1): a catalog `mutate` operation without slots
    /// that is not a recipe handler: the one start a restore may make when
    /// every safe-start condition holds. Optional; without it, or when the
    /// trust file does not allow it, a stopped service stays `needs_start`.
    #[serde(default)]
    pub start: Option<String>,
    /// v1.18.0 P4-R1: profile paths key of the directory whose files the
    /// managed directory may link to (Ubuntu `sites-available`): an
    /// unmanaged entry that is a link `../<that dir>/<one name>` is mirrored
    /// into the staged tree as a copy of its regular target.
    #[serde(default)]
    pub link_source: Option<String>,
    /// v1.18.0 P4-R1: profile `units` key of the service (the runtime check
    /// and the safe start read it with `systemctl show`). Required when a
    /// supported profile has a `service` table.
    #[serde(default)]
    pub unit: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldDefV2 {
    pub kind: String,
    #[serde(default)]
    pub values: Vec<String>,
    pub max_len: Option<usize>,
    pub min: Option<i64>,
    pub max: Option<i64>,
    pub of: Option<String>,
    pub max_items: Option<usize>,
    pub root: Option<String>,
    #[serde(default)]
    pub optional: bool,
    pub default: Option<toml::Value>,
    pub doc: Doc,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpandDef {
    pub part: String,
    #[serde(rename = "type")]
    pub type_: String,
    pub with: BTreeMap<String, toml::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExampleDef {
    pub title: String,
    pub with: BTreeMap<String, toml::Value>,
}

// ---------------------------------------------------------------------------
// Verified model
// ---------------------------------------------------------------------------

/// One verified format-2 field.
#[derive(Debug, Clone, PartialEq)]
pub struct FieldSpec {
    pub kind: Kind,
    pub optional: bool,
    pub default: Option<Value>,
    pub doc: Doc,
}

/// The value of one `with` key of an expansion part.
#[derive(Debug, Clone, PartialEq)]
pub enum PartValue {
    Literal(Value),
    /// The whole value of this field of the plugin resource.
    Field(String),
    /// `expand@2`: an entry of the selected OS profile's `packages` or
    /// `units` table (`{os.packages.<key>}`, `{os.units.<key>}`), resolved
    /// for each target from its facts. Every supported profile has the key
    /// (checked when the plugin is verified).
    Os(OsTable, String),
}

/// The OS-profile tables a part value may reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OsTable {
    Packages,
    Units,
}

impl OsTable {
    pub fn name(self) -> &'static str {
        match self {
            OsTable::Packages => "packages",
            OsTable::Units => "units",
        }
    }

    /// The entry of this table in a profile.
    pub fn get(self, p: &super::osprofile::OsProfile, key: &str) -> Option<String> {
        match self {
            OsTable::Packages => p.packages.get(key).cloned(),
            OsTable::Units => p.units.get(key).cloned(),
        }
    }
}

/// `{os.packages.<key>}` / `{os.units.<key>}` → (table, key).
fn os_reference(s: &str) -> Option<(OsTable, &str)> {
    let inner = s.strip_prefix("{os.")?.strip_suffix('}')?;
    let (table, key) = inner.split_once('.')?;
    let table = match table {
        "packages" => OsTable::Packages,
        "units" => OsTable::Units,
        _ => return None,
    };
    lower_ident(key, 32).then_some((table, key))
}

#[derive(Debug, Clone, PartialEq)]
pub struct ExpandPart {
    pub part: String,
    pub type_: String,
    pub with: BTreeMap<String, PartValue>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Example {
    pub title: String,
    pub with: BTreeMap<String, Value>,
}

/// What a format-2 type declares beyond a format-1 type.
#[derive(Debug, Clone, PartialEq)]
pub struct TypeInfoV2 {
    pub name: String,
    pub doc: Doc,
    pub fields: BTreeMap<String, FieldSpec>,
    /// `None`: no OS restriction (the plugin has no profiles file).
    pub os: Option<OsSupport>,
    /// Non-empty exactly for an expansion type.
    pub expand: Vec<ExpandPart>,
    /// `Some` exactly for a config type (v1.18.0 P3).
    pub config: Option<ConfigSpec>,
    pub examples: Vec<Example>,
}

impl TypeInfoV2 {
    pub fn is_config(&self) -> bool {
        self.config.is_some()
    }

    pub fn is_expansion(&self) -> bool {
        !self.expand.is_empty()
    }

    fn roots(&self) -> &dyn RootLookup {
        match &self.os {
            Some(o) => o,
            None => &NoRoots,
        }
    }

    /// Check a declaration's `with` against this type and return the values
    /// with defaults applied. Every value must be a literal (v1.18.0 P1: an
    /// expansion is computed at load, before any value is evaluated). Errors
    /// start with `schema_refused`, name the field and never the value.
    pub fn check_values(
        &self,
        with: &BTreeMap<String, Value>,
        ctx: &str,
    ) -> Result<BTreeMap<String, Value>> {
        let refuse = |m: String| ReasonCode::SchemaRefused.schema_error(format!("{}: {}", ctx, m));
        for k in with.keys() {
            if !self.fields.contains_key(k) {
                return Err(refuse(format!(
                    "unknown field {} for type {}",
                    printable(k),
                    self.name
                )));
            }
        }
        let mut out = BTreeMap::new();
        for (name, spec) in &self.fields {
            match with.get(name) {
                Some(v) => {
                    if value_has_interpolation(v) {
                        return Err(refuse(format!(
                            "field {} must be a literal value for type {} ({{{{ }}}} is not accepted by format-2 types in this Sinter)",
                            name, self.name
                        )));
                    }
                    check(&spec.kind, v, self.roots()).map_err(|e| {
                        refuse(format!(
                            "field {}: {} (the value is not shown)",
                            name,
                            e.as_str()
                        ))
                    })?;
                    out.insert(name.clone(), v.clone());
                }
                None if spec.optional => {
                    if let Some(d) = &spec.default {
                        out.insert(name.clone(), d.clone());
                    }
                }
                None => return Err(refuse(format!("missing field {}", name))),
            }
        }
        Ok(out)
    }
}

impl TypeInfoV2 {
    /// v1.18.0 P3 per-host `path_under` (fields.rs [`RootLookup`]): every
    /// `path_under` value (defaults applied) must be strictly below the root
    /// of the profile selected for the target. The error starts with
    /// `path_refused`, names the field, the root and the profile, never the
    /// value.
    pub fn check_host_paths(
        &self,
        values: &BTreeMap<String, Value>,
        profile: &super::osprofile::OsProfile,
    ) -> std::result::Result<(), String> {
        for (name, spec) in &self.fields {
            let Some(root) = super::fields::path_under_root(&spec.kind) else {
                continue;
            };
            let Some(v) = values.get(name) else {
                continue;
            };
            let root_path = profile.paths.get(root).map(String::as_str);
            if super::fields::check_host_path(&spec.kind, v, root_path).is_err() {
                return Err(ReasonCode::PathRefused.msg(format!(
                    "field {} is not below {} ({}) of OS profile {}, which this target uses (the value is not shown)",
                    name,
                    root,
                    root_path.unwrap_or("not defined"),
                    profile.name
                )));
            }
        }
        Ok(())
    }

    /// Whether the type has a `path_under` field.
    pub fn has_path_fields(&self) -> bool {
        self.fields
            .values()
            .any(|f| super::fields::path_under_root(&f.kind).is_some())
    }
}

fn value_has_interpolation(v: &Value) -> bool {
    match v {
        Value::Str(s) => s.contains("{{") || s.contains("}}"),
        Value::List(l) => l.iter().any(value_has_interpolation),
        Value::Map(m) => m.values().any(value_has_interpolation),
        _ => false,
    }
}

fn printable(s: &str) -> String {
    crate::diff::sanitize_line(s)
}

/// The format-2 part of a verified plugin.
#[derive(Debug, Clone, PartialEq)]
pub struct V2Info {
    pub requires_core: Vec<String>,
    pub registry: Vec<RegistryRef>,
    pub os_profiles: Option<Arc<OsProfiles>>,
    pub doc: Doc,
    pub types: BTreeMap<String, TypeInfoV2>,
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

fn refuse(m: impl AsRef<str>) -> SinterError {
    ReasonCode::PluginRefused.schema_error(m)
}

fn lower_ident(s: &str, max: usize) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= max
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

fn sha_ok(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn doc_ok(d: &Doc) -> bool {
    [&d.en, &d.ja].iter().all(|t| {
        !t.trim().is_empty() && t.chars().count() <= MAX_DOC && !t.chars().any(char::is_control)
    })
}

/// A `requires_core` entry: `name@N`, name `[a-z][a-z0-9_]*(.[a-z][a-z0-9_]*)*`
/// (at most 64 bytes), N a decimal 1..=9999 without leading zero.
pub fn parse_capability(s: &str) -> Option<(&str, u32)> {
    let (name, ver) = s.split_once('@')?;
    let name_ok = name.len() <= 64 && name.split('.').all(|p| lower_ident(p, 64));
    let ver_ok = !ver.is_empty()
        && ver.len() <= 4
        && ver.bytes().all(|c| c.is_ascii_digit())
        && !ver.starts_with('0');
    if !name_ok || !ver_ok {
        return None;
    }
    Some((name, ver.parse().ok()?))
}

/// Whether this Sinter provides `name` at `version` or later.
pub fn core_provides(name: &str, version: u32) -> bool {
    CORE_CAPABILITIES
        .iter()
        .any(|(n, v)| *n == name && version <= *v)
}

/// `describe@1, expand@1, ...`.
pub fn core_capability_list() -> String {
    CORE_CAPABILITIES
        .iter()
        .map(|(n, v)| format!("{}@{}", n, v))
        .collect::<Vec<_>>()
        .join(", ")
}

fn registry_file_ok(f: &str) -> bool {
    let parts: Vec<&str> = f.split('/').collect();
    f.len() <= 128
        && (1..=2).contains(&parts.len())
        && parts.iter().all(|p| {
            let b = p.as_bytes();
            !b.is_empty()
                && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
                && b.iter().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
                })
                && !p.contains("..")
        })
}

fn toml_to_value(v: &toml::Value) -> Option<Value> {
    Some(match v {
        toml::Value::String(s) => Value::Str(s.clone()),
        toml::Value::Integer(i) => Value::Int(*i),
        toml::Value::Boolean(b) => Value::Bool(*b),
        toml::Value::Array(a) => Value::List(a.iter().map(toml_to_value).collect::<Option<_>>()?),
        toml::Value::Table(t) => Value::Map(
            t.iter()
                .map(|(k, v)| toml_to_value(v).map(|v| (k.clone(), v)))
                .collect::<Option<_>>()?,
        ),
        toml::Value::Float(_) | toml::Value::Datetime(_) => return None,
    })
}

fn scalar_kind(d: &FieldDefV2, kind: &str, ctx: &str) -> Result<Scalar> {
    let bad = |m: &str| refuse(format!("{}: {}", ctx, m));
    let no_params = |allowed: &[&str]| -> Result<()> {
        let given = [
            ("values", !d.values.is_empty()),
            ("max_len", d.max_len.is_some()),
            ("min", d.min.is_some()),
            ("max", d.max.is_some()),
            ("root", d.root.is_some()),
        ];
        for (k, present) in given {
            if present && !allowed.contains(&k) {
                return Err(bad(&format!("key {} does not apply to kind {}", k, kind)));
            }
        }
        Ok(())
    };
    Ok(match kind {
        "ident" => {
            no_params(&["max_len"])?;
            let m = d.max_len.unwrap_or(64);
            if !(1..=64).contains(&m) {
                return Err(bad("max_len of ident is 1..=64"));
            }
            Scalar::Ident { max_len: m }
        }
        "name" => {
            no_params(&["max_len"])?;
            let m = d.max_len.unwrap_or(super::fields::MAX_NAME);
            if !(1..=super::fields::MAX_NAME).contains(&m) {
                return Err(bad("max_len of name is 1..=64"));
            }
            Scalar::Name { max_len: m }
        }
        "port_spec" => {
            no_params(&[])?;
            Scalar::PortSpec
        }
        "port_single" => {
            no_params(&[])?;
            Scalar::PortSingle
        }
        "ifname" => {
            no_params(&[])?;
            Scalar::Ifname
        }
        "cidr" => {
            no_params(&[])?;
            Scalar::Cidr
        }
        "ifaddr" => {
            no_params(&[])?;
            Scalar::Ifaddr
        }
        "bool" => {
            no_params(&[])?;
            Scalar::Bool
        }
        "size" => {
            no_params(&[])?;
            Scalar::Size
        }
        "int" => {
            no_params(&["min", "max"])?;
            let (min, max) = match (d.min, d.max) {
                (Some(a), Some(b)) if a <= b && a >= INT_MIN && b <= INT_MAX => (a, b),
                _ => return Err(bad("int needs min <= max within +-2^40")),
            };
            Scalar::Int { min, max }
        }
        "enum" => {
            no_params(&["values"])?;
            let set: BTreeSet<&String> = d.values.iter().collect();
            if d.values.is_empty()
                || d.values.len() > MAX_ENUM_VALUES
                || set.len() != d.values.len()
                || !d.values.iter().all(|v| lower_ident(v, 32))
            {
                return Err(bad("enum values are 1..=32 distinct names"));
            }
            Scalar::Enum(d.values.clone())
        }
        // v1.18.0 P4-R1: record kinds, list items only (see field_kind).
        "redirect" => {
            no_params(&[])?;
            Scalar::Redirect
        }
        "proxy" => {
            no_params(&[])?;
            Scalar::Proxy
        }
        "path_under" => {
            no_params(&["root"])?;
            match &d.root {
                Some(r) if lower_ident(r, 32) => Scalar::PathUnder { root: r.clone() },
                _ => return Err(bad("path_under needs root = <OS-profile paths key>")),
            }
        }
        _ => return Err(bad(&format!("unknown field kind {}", printable(kind)))),
    })
}

fn field_kind(d: &FieldDefV2, ctx: &str) -> Result<Kind> {
    let bad = |m: &str| refuse(format!("{}: {}", ctx, m));
    match d.kind.as_str() {
        "list" => {
            let of =
                d.of.as_deref()
                    .ok_or_else(|| bad("list needs of = <scalar kind>"))?;
            if matches!(of, "list" | "secret") {
                return Err(bad("list items are scalars"));
            }
            let max_items = d.max_items.unwrap_or(super::fields::MAX_LIST_ITEMS);
            if !(1..=super::fields::MAX_LIST_ITEMS).contains(&max_items) {
                return Err(bad("max_items is 1..=64"));
            }
            Ok(Kind::List {
                of: scalar_kind(d, of, ctx)?,
                max_items,
            })
        }
        "secret" => {
            if !d.values.is_empty()
                || d.max_len.is_some()
                || d.min.is_some()
                || d.max.is_some()
                || d.root.is_some()
                || d.default.is_some()
            {
                return Err(bad("a secret field has no parameters and no default"));
            }
            Ok(Kind::Secret)
        }
        k => {
            if d.of.is_some() || d.max_items.is_some() {
                return Err(bad("of and max_items apply to kind list only"));
            }
            if matches!(k, "redirect" | "proxy") {
                return Err(bad(
                    "redirect and proxy are list item kinds (kind = \"list\", of = ...)",
                ));
            }
            Ok(Kind::Scalar(scalar_kind(d, k, ctx)?))
        }
    }
}

/// The format-1 field kind of a format-2 field, for facet types: only the
/// format-1 kinds, without any format-2 parameter.
fn format1_field(d: &FieldDefV2) -> Option<FieldDef> {
    let simple = d.max_len.is_none()
        && d.min.is_none()
        && d.max.is_none()
        && d.of.is_none()
        && d.max_items.is_none()
        && d.root.is_none()
        && !d.optional
        && d.default.is_none();
    let known = matches!(
        d.kind.as_str(),
        "ident" | "port_spec" | "port_single" | "ifname" | "cidr" | "ifaddr" | "enum"
    );
    (simple && known).then(|| FieldDef {
        kind: d.kind.clone(),
        values: d.values.clone(),
    })
}

/// The `requires_core` capabilities a feature of the plugin needs.
fn require(declared: &BTreeSet<&str>, cap: &str, what: &str, shown: &str) -> Result<()> {
    if declared.contains(cap) {
        Ok(())
    } else {
        Err(refuse(format!(
            "{}: {} needs requires_core to list {}@1",
            shown, what, cap
        )))
    }
}

/// Verify a format-2 plugin file whose bytes matched the trust pin.
pub(crate) fn verify_plugin_v2(
    bytes: &[u8],
    sha256: &str,
    shown: &str,
    trusted: &TrustedPlugin,
    catalogs: &BTreeMap<(String, String), VerifiedCatalog>,
    registry: &V2Registry,
) -> Result<VerifiedPlugin> {
    if sha256 != trusted.sha256 {
        return Err(refuse(format!(
            "{}: does not match the sha256 pinned in the trust file",
            shown
        )));
    }
    if !registry.lists_plugin(&trusted.id, &trusted.version, sha256) {
        return Err(refuse(format!(
            "{}: not a first-party format-2 plugin of this Sinter (only embedded first-party plugins may use format 2 in v1.18.0)",
            shown
        )));
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| refuse(format!("{}: not valid UTF-8", shown)))?;
    let p: PluginFileV2 = toml::from_str(text).map_err(|e| {
        refuse(format!(
            "{}: invalid format: {}",
            shown,
            e.message().lines().next().unwrap_or("")
        ))
    })?;
    if p.format != FORMAT_V2 {
        return Err(refuse(format!("{}: not a format-2 plugin", shown)));
    }
    if p.id != trusted.id || p.version != trusted.version {
        return Err(refuse(format!(
            "{}: the file names a different plugin id or version",
            shown
        )));
    }
    if !doc_ok(&p.doc) {
        return Err(refuse(format!(
            "{}: doc needs en and ja (1..={} characters, no control characters)",
            shown, MAX_DOC
        )));
    }
    // requires_core (E-1): every name parses; an unknown name or a newer
    // version refuses the plugin before anything is contacted.
    if p.requires_core.is_empty() || p.requires_core.len() > MAX_REQUIRES {
        return Err(refuse(format!(
            "{}: requires_core lists 1..={} capabilities",
            shown, MAX_REQUIRES
        )));
    }
    let mut declared: BTreeSet<&str> = BTreeSet::new();
    let mut declared_version: BTreeMap<&str, u32> = BTreeMap::new();
    for c in &p.requires_core {
        let (name, ver) = parse_capability(c).ok_or_else(|| {
            refuse(format!(
                "{}: requires_core entry {} is not name@N",
                shown,
                printable(c)
            ))
        })?;
        if !declared.insert(name) {
            return Err(refuse(format!(
                "{}: requires_core lists {} twice",
                shown, name
            )));
        }
        declared_version.insert(name, ver);
        if !core_provides(name, ver) {
            return Err(refuse(format!(
                "{}: requires Core capability {}@{}, which this Sinter does not provide (it provides {})",
                shown,
                name,
                ver,
                core_capability_list()
            )));
        }
    }
    // Every format-2 plugin carries doc text (describe@1) and every type
    // declares fields (fields@1), so both are always declared: a Sinter
    // without them refuses the plugin by its declaration (E-1), not by an
    // unknown key or field kind.
    require(
        &declared,
        "describe",
        "the doc text of a format-2 plugin",
        shown,
    )?;
    require(&declared, "fields", "the fields of a format-2 type", shown)?;
    // Registry data (E-5): resolved only against this Sinter's data registry.
    if p.registry.len() > MAX_REGISTRY {
        return Err(refuse(format!(
            "{}: at most {} registry entries",
            shown, MAX_REGISTRY
        )));
    }
    let mut os_profiles: Option<Arc<OsProfiles>> = None;
    let mut seen_files = BTreeSet::new();
    for r in &p.registry {
        if !registry_file_ok(&r.file) || !sha_ok(&r.sha256) {
            return Err(refuse(format!(
                "{}: a registry entry needs a relative file name and a lowercase hex sha256",
                shown
            )));
        }
        if !seen_files.insert(r.file.clone()) {
            return Err(refuse(format!(
                "{}: registry file {} is listed twice",
                shown, r.file
            )));
        }
        let data = registry.data(&r.file, &r.sha256).ok_or_else(|| {
            refuse(format!(
                "{}: registry file {} with this sha256 is not first-party registry data of this Sinter",
                shown, r.file
            ))
        })?;
        let rshown = format!("registry data {}", r.file);
        #[derive(Deserialize)]
        struct KindOnly {
            kind: String,
        }
        let kind = std::str::from_utf8(data)
            .ok()
            .and_then(|t| toml::from_str::<KindOnly>(t).ok())
            .map(|k| k.kind)
            .unwrap_or_default();
        match kind.as_str() {
            "os_profiles" => {
                if os_profiles.is_some() {
                    return Err(refuse(format!(
                        "{}: at most one os_profiles registry file",
                        shown
                    )));
                }
                require(
                    &declared,
                    "os_profile",
                    "an os_profiles registry file",
                    shown,
                )?;
                os_profiles = Some(Arc::new(super::osprofile::verify(
                    data, &r.file, &r.sha256, &rshown,
                )?));
            }
            _ => {
                return Err(refuse(format!(
                    "{}: registry file {} has a kind this Sinter does not know",
                    shown, r.file
                )))
            }
        }
    }
    let catalog = match &p.catalog {
        None => None,
        Some(c) => {
            if !declared.contains("facet") && !declared.contains("publish") {
                return Err(refuse(format!(
                    "{}: a catalog needs requires_core to list facet@1 or publish@1",
                    shown
                )));
            }
            Some(
                catalogs
                    .get(&(c.id.clone(), c.version.clone()))
                    .ok_or_else(|| refuse(format!("{}: its catalog is not trusted", shown)))?,
            )
        }
    };
    if p.types.is_empty() || p.types.len() > MAX_TYPES {
        return Err(refuse(format!(
            "{}: a plugin defines 1..={} types",
            shown, MAX_TYPES
        )));
    }
    let mut facet_types: BTreeMap<String, ResourceType> = BTreeMap::new();
    let mut infos: BTreeMap<String, TypeInfoV2> = BTreeMap::new();
    for t in p.types {
        let ctx = format!("{}: type {}", shown, printable(&t.name));
        let suffix = t.name.strip_prefix(&format!("{}.", p.id)).unwrap_or("");
        if !lower_ident(suffix, 32) || BUILTIN_RESOURCE_TYPES.contains(&t.name.as_str()) {
            return Err(refuse(format!(
                "{}: a type name must be `{}.<name>`",
                ctx, p.id
            )));
        }
        if infos.contains_key(&t.name) {
            return Err(refuse(format!("{}: defined twice", ctx)));
        }
        if !doc_ok(&t.doc) {
            return Err(refuse(format!("{}: doc needs en and ja", ctx)));
        }
        // OS support.
        let os = match &os_profiles {
            None => {
                if !t.os.is_empty() {
                    return Err(refuse(format!(
                        "{}: os names profiles, but the plugin has no os_profiles registry file",
                        ctx
                    )));
                }
                None
            }
            Some(pf) => {
                let names: Vec<String> = if t.os.is_empty() {
                    pf.profiles.keys().cloned().collect()
                } else {
                    let set: BTreeSet<&String> = t.os.iter().collect();
                    if set.len() != t.os.len() {
                        return Err(refuse(format!("{}: os lists a profile twice", ctx)));
                    }
                    for n in &t.os {
                        if !pf.profiles.contains_key(n) {
                            return Err(refuse(format!(
                                "{}: os names profile {}, which the profiles file does not define",
                                ctx,
                                printable(n)
                            )));
                        }
                    }
                    t.os.clone()
                };
                Some(OsSupport {
                    profiles: pf.clone(),
                    names,
                })
            }
        };
        // Fields.
        if t.fields.is_empty() || t.fields.len() > MAX_FIELDS {
            return Err(refuse(format!("{}: 1..={} fields", ctx, MAX_FIELDS)));
        }
        let mut fields = BTreeMap::new();
        for (name, d) in &t.fields {
            let fctx = format!("{} field {}", ctx, printable(name));
            if !lower_ident(name, 32) || name == ORIGIN_KEY {
                return Err(refuse(format!("{}: invalid field name", fctx)));
            }
            if !doc_ok(&d.doc) {
                return Err(refuse(format!("{}: doc needs en and ja", fctx)));
            }
            let kind = field_kind(d, &fctx)?;
            if let Kind::Scalar(Scalar::PathUnder { root })
            | Kind::List {
                of: Scalar::PathUnder { root },
                ..
            } = &kind
            {
                let ok = os.as_ref().is_some_and(|o| !o.roots(root).is_empty());
                if !ok {
                    return Err(refuse(format!(
                        "{}: root {} must be a paths entry of every OS profile the type supports",
                        fctx, root
                    )));
                }
            }
            let default = match &d.default {
                None => None,
                Some(_) if !d.optional => {
                    return Err(refuse(format!("{}: a default needs optional = true", fctx)))
                }
                Some(v) => {
                    let v = toml_to_value(v).ok_or_else(|| {
                        refuse(format!("{}: default has an unsupported type", fctx))
                    })?;
                    let roots: &dyn RootLookup = match &os {
                        Some(o) => o,
                        None => &NoRoots,
                    };
                    check(&kind, &v, roots).map_err(|e: FieldError| {
                        refuse(format!("{}: default: {}", fctx, e.as_str()))
                    })?;
                    Some(v)
                }
            };
            fields.insert(
                name.clone(),
                FieldSpec {
                    kind,
                    optional: d.optional,
                    default,
                    doc: d.doc.clone(),
                },
            );
        }
        let has_facets = !t.facet.is_empty();
        let has_expand = !t.expand.is_empty();
        let has_config = t.config.is_some();
        if usize::from(has_facets) + usize::from(has_expand) + usize::from(has_config) != 1 {
            return Err(refuse(format!(
                "{}: a type has either facets or expansion parts or a config table, exactly one of them",
                ctx
            )));
        }
        let mut expand = Vec::new();
        let mut config = None;
        if let Some(cd) = &t.config {
            if !t.precheck.is_empty() || !t.deny.is_empty() {
                return Err(refuse(format!(
                    "{}: precheck and deny apply to facet types only",
                    ctx
                )));
            }
            config = Some(verify_config(
                cd,
                &fields,
                os.as_ref(),
                catalog,
                &declared,
                &ctx,
            )?);
        } else if has_facets {
            let catalog = catalog.ok_or_else(|| {
                refuse(format!("{}: facets need the plugin to name a catalog", ctx))
            })?;
            let mut f1 = BTreeMap::new();
            for (name, d) in &t.fields {
                f1.insert(
                    name.clone(),
                    format1_field(d).ok_or_else(|| {
                        refuse(format!(
                            "{}: field {}: a facet type uses format-1 field kinds only (ident, port_spec, port_single, ifname, cidr, ifaddr, enum) without parameters",
                            ctx, name
                        ))
                    })?,
                );
            }
            let rt = super::verify::verify_type(
                TypeDef {
                    name: t.name.clone(),
                    fields: f1,
                    precheck: t.precheck,
                    facet: t.facet,
                    deny: t.deny,
                },
                &p.id,
                shown,
                catalog,
            )
            .map_err(|e| refuse(e.message.trim_start_matches("plugin: ")))?;
            facet_types.insert(t.name.clone(), rt);
        } else {
            require(&declared, "expand", "an expansion type", shown)?;
            // An expansion type always has OS support: its parts act on
            // the host directly, and "no profiles" must not mean "every OS".
            if os.is_none() {
                return Err(refuse(format!(
                    "{}: an expansion type needs an os_profiles registry file (its parts run only on the operating systems it supports)",
                    ctx
                )));
            }
            if !t.precheck.is_empty() || !t.deny.is_empty() {
                return Err(refuse(format!(
                    "{}: precheck and deny apply to facet types only",
                    ctx
                )));
            }
            if t.expand.len() > MAX_PARTS {
                return Err(refuse(format!("{}: at most {} parts", ctx, MAX_PARTS)));
            }
            let mut part_names = BTreeSet::new();
            for e in &t.expand {
                let pctx = format!("{} part {}", ctx, printable(&e.part));
                if !lower_ident(&e.part, 32) || !part_names.insert(e.part.clone()) {
                    return Err(refuse(format!("{}: part names are distinct names", pctx)));
                }
                let keys = EXPAND_PART_TYPES
                    .iter()
                    .find(|(ty, _)| *ty == e.type_)
                    .map(|(_, k)| *k)
                    .ok_or_else(|| {
                        refuse(format!(
                            "{}: a part may be a built-in package or service resource only (not {})",
                            pctx,
                            printable(&e.type_)
                        ))
                    })?;
                if !e.with.contains_key("name") {
                    return Err(refuse(format!("{}: a part needs with.name", pctx)));
                }
                let mut with = BTreeMap::new();
                for (k, v) in &e.with {
                    if !keys.contains(&k.as_str()) {
                        return Err(refuse(format!(
                            "{}: key {} is not allowed for a {} part (allowed: {})",
                            pctx,
                            printable(k),
                            e.type_,
                            keys.join(", ")
                        )));
                    }
                    let pv = match v {
                        toml::Value::String(s) if s.starts_with("{os.") => {
                            // expand@2: an OS-profile reference.
                            if declared_version.get("expand").copied().unwrap_or(0) < 2 {
                                return Err(refuse(format!(
                                    "{}: {} names an OS-profile reference, which needs requires_core to list expand@2",
                                    pctx, k
                                )));
                            }
                            let (table, key) = os_reference(s).ok_or_else(|| {
                                refuse(format!(
                                    "{}: {} must be {{os.packages.<key>}} or {{os.units.<key>}}",
                                    pctx, k
                                ))
                            })?;
                            let sink_ok = matches!(
                                (e.type_.as_str(), k.as_str(), table),
                                ("package", "name", OsTable::Packages)
                                    | ("service", "name", OsTable::Units)
                            );
                            if !sink_ok {
                                return Err(refuse(format!(
                                    "{}: {{os.{}.*}} cannot fill {} of a {} part (packages fill a package name, units a service name)",
                                    pctx,
                                    table.name(),
                                    k,
                                    e.type_
                                )));
                            }
                            let support = os.as_ref().expect("checked above");
                            let missing: Vec<&str> = support
                                .supported()
                                .filter(|pr| table.get(pr, key).is_none())
                                .map(|pr| pr.name.as_str())
                                .collect();
                            if !missing.is_empty() {
                                return Err(refuse(format!(
                                    "{}: {} names {{os.{}.{}}}, which OS profile(s) {} of the type do not define",
                                    pctx,
                                    k,
                                    table.name(),
                                    key,
                                    missing.join(", ")
                                )));
                            }
                            PartValue::Os(table, key.to_string())
                        }
                        toml::Value::String(s) => {
                            match s.strip_prefix('{').and_then(|r| r.strip_suffix('}')) {
                                Some(field) if !field.contains(['{', '}']) => {
                                    let spec = fields.get(field).ok_or_else(|| {
                                        refuse(format!(
                                            "{}: {} names {{{}}}, which is not a field of the type",
                                            pctx,
                                            k,
                                            printable(field)
                                        ))
                                    })?;
                                    let sink_ok = match (k.as_str(), &spec.kind) {
                                        ("enabled", Kind::Scalar(Scalar::Bool)) => true,
                                        ("enabled", _) => false,
                                        (_, Kind::Scalar(Scalar::Name { .. }))
                                        | (_, Kind::Scalar(Scalar::Ident { .. }))
                                        | (_, Kind::Scalar(Scalar::Enum(_))) => true,
                                        _ => false,
                                    };
                                    if !sink_ok {
                                        return Err(refuse(format!(
                                            "{}: field {} ({}) cannot fill {}",
                                            pctx,
                                            field,
                                            spec.kind.label(),
                                            k
                                        )));
                                    }
                                    PartValue::Field(field.to_string())
                                }
                                _ => {
                                    if s.contains(['{', '}']) || s.is_empty() || s.len() > 128 {
                                        return Err(refuse(format!(
                                        "{}: {} must be a literal without braces or exactly {{field}}",
                                        pctx, k
                                    )));
                                    }
                                    PartValue::Literal(Value::Str(s.clone()))
                                }
                            }
                        }
                        toml::Value::Boolean(b) if k == "enabled" => {
                            PartValue::Literal(Value::Bool(*b))
                        }
                        _ => {
                            return Err(refuse(format!(
                                "{}: {} has an unsupported value type",
                                pctx, k
                            )))
                        }
                    };
                    with.insert(k.clone(), pv);
                }
                expand.push(ExpandPart {
                    part: e.part.clone(),
                    type_: e.type_.clone(),
                    with,
                });
            }
        }
        let mut info = TypeInfoV2 {
            name: t.name.clone(),
            doc: t.doc.clone(),
            fields,
            os,
            expand,
            config,
            examples: Vec::new(),
        };
        // Examples are data and must validate (plugin-platform §2
        // "Description / examples").
        if t.example.len() > MAX_EXAMPLES {
            return Err(refuse(format!(
                "{}: at most {} examples",
                ctx, MAX_EXAMPLES
            )));
        }
        for ex in &t.example {
            if ex.title.trim().is_empty()
                || ex.title.chars().count() > 128
                || ex.title.chars().any(char::is_control)
            {
                return Err(refuse(format!("{}: an example needs a title", ctx)));
            }
            let mut with = BTreeMap::new();
            for (k, v) in &ex.with {
                with.insert(
                    k.clone(),
                    toml_to_value(v).ok_or_else(|| {
                        refuse(format!("{}: example has an unsupported value type", ctx))
                    })?,
                );
            }
            if let Some(rt) = facet_types.get(&t.name) {
                let mut lits = BTreeMap::new();
                for (k, v) in &with {
                    match v {
                        Value::Str(s) => {
                            lits.insert(k.clone(), s.clone());
                        }
                        _ => {
                            return Err(refuse(format!(
                                "{}: example {}: values of a facet type are strings",
                                ctx, ex.title
                            )))
                        }
                    }
                }
                rt.check_values(&lits).map_err(|e| {
                    refuse(format!(
                        "{}: example {} does not validate: {}",
                        ctx,
                        ex.title,
                        e.message.trim_start_matches("plugin: ")
                    ))
                })?;
            } else {
                info.check_values(&with, &format!("{} example {}", ctx, ex.title))
                    .map_err(|e| refuse(format!("example does not validate: {}", e.message)))?;
            }
            info.examples.push(Example {
                title: ex.title.clone(),
                with,
            });
        }
        infos.insert(t.name.clone(), info);
    }
    Ok(VerifiedPlugin::new_v2(
        p.id,
        p.version,
        sha256.to_string(),
        p.catalog,
        facet_types,
        V2Info {
            requires_core: p.requires_core,
            registry: p.registry,
            os_profiles,
            doc: p.doc,
            types: infos,
        },
    ))
}

/// A verified `[type.config]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigSpec {
    pub render: String,
    /// `sinter-` + name + suffix.
    pub file_suffix: String,
    pub dir: String,
    pub conf_root: String,
    pub main: String,
    pub live_read: Vec<String>,
    pub mode: u32,
    pub validator: String,
    pub handler: String,
    pub probe: super::probe::ProbeKind,
    pub pidfile: String,
    pub error_log: Option<String>,
    pub deadline_secs: u64,
    pub drain_secs: u64,
    /// Paths key of the `ServerRoot` (`apache.vhost` only).
    pub server_root: Option<String>,
    /// The master's command name (`child_generation` only); a profile's
    /// `names.process` replaces it on that OS.
    pub process: Option<String>,
    /// The logical start operation (OD-A1), if any.
    pub start: Option<String>,
    /// Paths key of the link source directory (Ubuntu `sites-available`).
    pub link_source: Option<String>,
    /// Units key of the service.
    pub unit: Option<String>,
}

/// The paths of a config type on one target (from its selected profile).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigPaths {
    pub dir: String,
    pub conf_root: String,
    pub main: String,
    pub live_read: Vec<String>,
    pub pidfile: String,
    pub error_log: Option<String>,
    pub server_root: Option<String>,
    /// v1.18.0 P4-R1: the link source directory, if the type names one.
    pub link_source: Option<String>,
    /// v1.18.0 P4-R1: the master's command name on this OS.
    pub process: Option<String>,
    /// v1.18.0 P4-R1: the profile's product variables (`Define` lines of the
    /// staged main file; `${NAME}` in `PidFile`).
    pub defines: std::collections::BTreeMap<String, String>,
    /// v1.18.0 P4-R1: path aliases `(link, target)` the profile declares;
    /// each is checked with `readlink` before a value using it is trusted.
    pub aliases: Vec<(String, String)>,
    /// v1.18.0 P4-R1: the service unit on this OS.
    pub unit: Option<String>,
}

impl ConfigSpec {
    /// The file name for a `name` value.
    pub fn file_name(&self, name: &str) -> String {
        format!("sinter-{}{}", name, self.file_suffix)
    }

    /// The paths of this config on a target whose selected profile is `p`.
    /// Verification guarantees every required key in every supported
    /// profile; a missing one is an error all the same (fail closed).
    pub fn paths(
        &self,
        p: &super::osprofile::OsProfile,
    ) -> std::result::Result<ConfigPaths, String> {
        let get = |k: &str| {
            p.paths.get(k).cloned().ok_or_else(|| {
                ReasonCode::PathRefused
                    .msg(format!("OS profile {} has no paths entry {}", p.name, k))
            })
        };
        Ok(ConfigPaths {
            dir: get(&self.dir)?,
            conf_root: get(&self.conf_root)?,
            main: get(&self.main)?,
            live_read: self
                .live_read
                .iter()
                .filter_map(|k| p.paths.get(k).cloned())
                .collect(),
            pidfile: get(&self.pidfile)?,
            error_log: match &self.error_log {
                Some(k) => Some(get(k)?),
                None => None,
            },
            server_root: match &self.server_root {
                Some(k) => Some(get(k)?),
                None => None,
            },
            link_source: self
                .link_source
                .as_ref()
                .and_then(|k| p.paths.get(k).cloned()),
            process: p
                .names
                .get("process")
                .cloned()
                .or_else(|| self.process.clone()),
            defines: p.defines.clone(),
            aliases: p
                .service
                .as_ref()
                .map(|s| s.aliases.clone())
                .unwrap_or_default(),
            unit: match &self.unit {
                Some(k) => Some(p.units.get(k).cloned().ok_or_else(|| {
                    ReasonCode::PathRefused
                        .msg(format!("OS profile {} has no units entry {}", p.name, k))
                })?),
                None => None,
            },
        })
    }

    /// The catalog operation ids this type uses on the OS of profile `p`:
    /// (validator, handler, start).
    pub fn ops_for<'a>(
        &'a self,
        p: &'a super::osprofile::OsProfile,
    ) -> (&'a str, &'a str, Option<&'a str>) {
        (
            p.op(&self.validator),
            p.op(&self.handler),
            self.start.as_deref().map(|s| p.op(s)),
        )
    }
}

fn verify_config(
    cd: &ConfigDef,
    fields: &BTreeMap<String, FieldSpec>,
    os: Option<&OsSupport>,
    catalog: Option<&VerifiedCatalog>,
    declared: &BTreeSet<&str>,
    ctx: &str,
) -> Result<ConfigSpec> {
    let bad = |m: String| refuse(format!("{}: config: {}", ctx, m));
    require(declared, "publish", "a config table", ctx)?;
    require(declared, "os_profile", "a config table", ctx)?;
    // The renderer and its fields.
    let render_fields = match cd.render.as_str() {
        super::nginx::RENDER_SERVER => {
            require(declared, "render.nginx", "the nginx.server renderer", ctx)?;
            if cd.server_root.is_some() {
                return Err(bad(
                    "server_root is a key of the apache.vhost renderer only".to_string(),
                ));
            }
            super::nginx::SERVER_FIELDS
        }
        super::apache::RENDER_VHOST => {
            require(declared, "render.apache", "the apache.vhost renderer", ctx)?;
            if cd.server_root.is_none() {
                return Err(bad(
                    "the apache.vhost renderer needs server_root (relative includes resolve against it)"
                        .to_string(),
                ));
            }
            super::apache::VHOST_FIELDS
        }
        other => {
            return Err(bad(format!(
                "unknown renderer {} (this Sinter renders nginx.server and apache.vhost)",
                printable(other)
            )))
        }
    };
    for (name, spec) in fields {
        let rf = render_fields
            .iter()
            .find(|f| f.name == name)
            .ok_or_else(|| {
                bad(format!(
                    "field {} is not a field of renderer {} (its fields: {})",
                    name,
                    cd.render,
                    render_fields
                        .iter()
                        .map(|f| f.name)
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
            })?;
        if !rf.shape.matches(&spec.kind) {
            return Err(bad(format!(
                "field {} must be {} for renderer {}",
                name,
                rf.shape.label(),
                cd.render
            )));
        }
        if rf.required && spec.optional {
            return Err(bad(format!("field {} is required by the renderer", name)));
        }
    }
    for rf in render_fields.iter().filter(|f| f.required) {
        if !fields.contains_key(rf.name) {
            return Err(bad(format!(
                "renderer {} needs field {}",
                cd.render, rf.name
            )));
        }
    }
    // The file name.
    let suffix = cd
        .file
        .strip_prefix("sinter-{name}")
        .ok_or_else(|| bad("file must be sinter-{name}<suffix>".to_string()))?;
    let sb = suffix.as_bytes();
    if !(2..=9).contains(&sb.len())
        || sb[0] != b'.'
        || !sb[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    {
        return Err(bad(
            "the file suffix is a dot and 1..=8 lowercase letters or digits".to_string(),
        ));
    }
    // Mode: octal, no special bits, never world-writable.
    let mode = (cd.mode.len() == 4 && cd.mode.starts_with('0'))
        .then(|| u32::from_str_radix(&cd.mode, 8).ok())
        .flatten()
        .filter(|m| *m <= 0o777 && m & 0o002 == 0)
        .ok_or_else(|| {
            bad("mode is a 4-digit octal string without special bits, not world-writable".into())
        })?;
    // Operations.
    let catalog = catalog
        .ok_or_else(|| bad("a config type needs the plugin to name a catalog".to_string()))?;
    match catalog.op(&cd.validator) {
        Some(o) if o.class() == super::verify::OpClass::Validator => {}
        _ => {
            return Err(bad(format!(
                "validator {} is not a validator operation of catalog {}@{}",
                printable(&cd.validator),
                catalog.id(),
                catalog.version()
            )))
        }
    }
    match catalog.op(&cd.handler) {
        Some(o) if o.is_handler() => {}
        _ => {
            return Err(bad(format!(
                "handler {} is not a handler operation of catalog {}@{}",
                printable(&cd.handler),
                catalog.id(),
                catalog.version()
            )))
        }
    }
    let probe = super::probe::ProbeKind::from_id(&cd.probe)
        .ok_or_else(|| bad(format!("unknown probe {}", printable(&cd.probe))))?;
    match probe {
        super::probe::ProbeKind::WorkerGeneration => {
            require(
                declared,
                "probe.worker_generation",
                "the worker_generation probe",
                ctx,
            )?;
            if cd.process.is_some() {
                return Err(bad(
                    "process is a key of the child_generation probe only".to_string()
                ));
            }
        }
        super::probe::ProbeKind::ChildGeneration => {
            require(
                declared,
                "probe.child_generation",
                "the child_generation probe",
                ctx,
            )?;
            match cd.process.as_deref() {
                Some(p) if super::probe::process_name_ok(p) => {}
                _ => {
                    return Err(bad(
                        "the child_generation probe needs process, a command name of 1..=15 lowercase letters, digits, '.', '_' or '-'"
                            .to_string(),
                    ))
                }
            }
        }
    }
    if !(1..=super::probe::MAX_DEADLINE_SECS).contains(&cd.deadline_secs)
        || cd.drain_secs > super::probe::MAX_DRAIN_SECS
    {
        return Err(bad(format!(
            "deadline_secs is 1..={} and drain_secs at most {}",
            super::probe::MAX_DEADLINE_SECS,
            super::probe::MAX_DRAIN_SECS
        )));
    }
    // Paths in every supported profile.
    let os = os.ok_or_else(|| bad("a config type needs OS profiles".to_string()))?;
    let mut keys: Vec<&str> = vec![&cd.dir, &cd.conf_root, &cd.main, &cd.pidfile];
    if let Some(l) = &cd.error_log {
        keys.push(l);
    }
    if let Some(r) = &cd.server_root {
        keys.push(r);
    }
    if cd
        .link_source
        .as_deref()
        .is_some_and(|k| !lower_ident(k, 32))
    {
        return Err(bad("link_source is a paths key".to_string()));
    }
    if cd.live_read.len() > 8 || cd.live_read.iter().any(|k| !lower_ident(k, 32)) {
        return Err(bad("live_read lists at most 8 paths keys".to_string()));
    }
    for k in &keys {
        if !lower_ident(k, 32) {
            return Err(bad(format!("{} is not a paths key", printable(k))));
        }
    }
    for p in os.supported() {
        for k in &keys {
            if !p.paths.contains_key(*k) {
                return Err(bad(format!(
                    "OS profile {} has no paths entry {}",
                    p.name, k
                )));
            }
        }
        let root = &p.paths[&cd.conf_root];
        let main = &p.paths[&cd.main];
        let dir = &p.paths[&cd.dir];
        // v1.18.0 P4: below the root, not only directly in it (EL httpd:
        // `conf/httpd.conf` below `/etc/httpd`); the staged tree mirrors the
        // same relative path.
        let main_rel = main
            .strip_prefix(&format!("{}/", root))
            .filter(|r| crate::fsvtree::relpath_ok(r));
        if main_rel.is_none() {
            return Err(bad(format!(
                "OS profile {}: the main file must be below the configuration root",
                p.name
            )));
        }
        if let Some(k) = &cd.server_root {
            let sr = &p.paths[k];
            if !super::fields::path_syntax_ok(sr) {
                return Err(bad(format!(
                    "OS profile {}: server_root must be a normal absolute path",
                    p.name
                )));
            }
        }
        let rel = dir
            .strip_prefix(&format!("{}/", root))
            .filter(|r| crate::fsvtree::relpath_ok(r));
        if rel.is_none() {
            return Err(bad(format!(
                "OS profile {}: the managed directory must be below the configuration root",
                p.name
            )));
        }
        // v1.18.0 P4-R1: the link source is a sibling of the managed
        // directory (the only link text mirrored is `../<its name>/<name>`).
        // Optional per profile (only the Ubuntu layout links its sites).
        if let Some(ls) = cd.link_source.as_ref().and_then(|k| p.paths.get(k)) {
            let sib = ls.rsplit_once('/').map(|(d, _)| d) == dir.rsplit_once('/').map(|(d, _)| d);
            if !sib || ls == dir {
                return Err(bad(format!(
                    "OS profile {}: link_source must be a sibling directory of the managed directory",
                    p.name
                )));
            }
        }
        // v1.18.0 P4-R1: the operations this OS uses, with the class and
        // role of the logical ones.
        let (v, h, st) = (
            p.op(&cd.validator),
            p.op(&cd.handler),
            cd.start.as_deref().map(|s| p.op(s)),
        );
        if !catalog
            .op(v)
            .is_some_and(|o| o.class() == super::verify::OpClass::Validator)
        {
            return Err(bad(format!(
                "OS profile {}: validator {} is not a validator operation of the catalog",
                p.name,
                printable(v)
            )));
        }
        if !catalog.op(h).is_some_and(|o| o.is_handler()) {
            return Err(bad(format!(
                "OS profile {}: handler {} is not a handler operation of the catalog",
                p.name,
                printable(h)
            )));
        }
        if let Some(st) = st {
            if !catalog.op(st).is_some_and(start_op_ok) {
                return Err(bad(format!(
                    "OS profile {}: start {} is not a mutate operation without slots that is not a handler",
                    p.name,
                    printable(st)
                )));
            }
        }
        match &cd.unit {
            Some(k) if !p.units.contains_key(k) => {
                return Err(bad(format!(
                    "OS profile {} has no units entry {}",
                    p.name, k
                )))
            }
            None if p.service.is_some() => {
                return Err(bad(format!(
                    "OS profile {} describes the service, so the config needs unit = <units key>",
                    p.name
                )))
            }
            _ => {}
        }
        if probe == super::probe::ProbeKind::ChildGeneration {
            if let Some(n) = p.names.get("process") {
                if !super::probe::process_name_ok(n) {
                    return Err(bad(format!(
                        "OS profile {}: names.process is not a command name",
                        p.name
                    )));
                }
            }
        }
    }
    Ok(ConfigSpec {
        render: cd.render.clone(),
        file_suffix: suffix.to_string(),
        dir: cd.dir.clone(),
        conf_root: cd.conf_root.clone(),
        main: cd.main.clone(),
        live_read: cd.live_read.clone(),
        mode,
        validator: cd.validator.clone(),
        handler: cd.handler.clone(),
        probe,
        pidfile: cd.pidfile.clone(),
        error_log: cd.error_log.clone(),
        deadline_secs: cd.deadline_secs,
        drain_secs: cd.drain_secs,
        server_root: cd.server_root.clone(),
        process: cd.process.clone(),
        start: cd.start.clone(),
        link_source: cd.link_source.clone(),
        unit: cd.unit.clone(),
    })
}

/// A start operation (OD-A1): a mutate operation without slots that is not
/// a recipe handler.
fn start_op_ok(o: &super::VerifiedOp) -> bool {
    o.class() == super::verify::OpClass::Mutate && !o.is_handler() && o.slots().next().is_none()
}

/// The `format` of a plugin file, read before anything else.
pub(crate) fn header_format(bytes: &[u8], shown: &str) -> Result<u32> {
    #[derive(Deserialize)]
    struct Header {
        format: u32,
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| SinterError::schema(format!("plugin: {}: not valid UTF-8", shown)))?;
    let h: Header = toml::from_str(text).map_err(|_| {
        SinterError::schema(format!("plugin: {}: invalid format: missing format", shown))
    })?;
    Ok(h.format)
}

/// The optional catalog of a pinned format-2 plugin file.
pub(crate) fn catalog_ref_of_v2(bytes: &[u8], shown: &str) -> Result<Option<CatalogRef>> {
    #[derive(Deserialize)]
    struct OnlyCatalog {
        #[serde(default)]
        catalog: Option<CatalogRef>,
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| refuse(format!("{}: not valid UTF-8", shown)))?;
    let c: OnlyCatalog = toml::from_str(text)
        .map_err(|_| refuse(format!("{}: invalid catalog reference", shown)))?;
    if let Some(r) = &c.catalog {
        if !super::verify::id_ok(&r.id) || !super::verify::version_ok(&r.version) {
            return Err(refuse(format!("{}: invalid catalog reference", shown)));
        }
    }
    Ok(c.catalog)
}
