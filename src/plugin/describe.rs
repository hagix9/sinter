//! `sinter plugin describe ID@VERSION [TYPE]` (plugin-platform §3.4): what a
//! first-party plugin of this Sinter provides — types, fields with their
//! documentation, OS profiles, facets or expansion parts, operations,
//! examples, and the MCP and tunnel position.
//!
//! Read-only: it reads only the plugin and catalog bytes embedded in this
//! Sinter (`bundle.rs`, `v2::FIRST_PARTY_*`), after checking them against
//! the release registries. It opens no plugin root, reads no recipe,
//! contacts nothing, and grants or attests nothing: the attestation used to
//! verify a format-2 facet type here exists only inside this report.

use super::format::{CatalogFile, PluginFile, TrustedCatalog, TrustedPlugin};
use super::protect::sha256_hex;
use super::reason::ReasonCode;
use super::v2::{self, Doc, Lang, PartValue, V2Registry};
use super::FirstPartyCatalog;
use crate::error::{Result, SinterError};
use serde::Serialize;
use std::collections::BTreeMap;

/// Format number of the JSON report.
pub const REPORT_FORMAT: u32 = 1;

#[derive(Debug, Serialize)]
pub struct Report {
    pub format: u32,
    pub command: &'static str,
    pub plugin: PluginDesc,
}

#[derive(Debug, Serialize)]
pub struct PluginDesc {
    pub id: String,
    pub version: String,
    pub format: u32,
    pub sha256: String,
    pub first_party: bool,
    pub doc: Option<Doc>,
    pub requires_core: Vec<String>,
    /// Whether this Sinter provides every capability of `requires_core`.
    pub requires_core_satisfied: bool,
    pub catalog: Option<CatalogDesc>,
    pub os_profiles: Vec<OsProfileDesc>,
    pub types: Vec<TypeDesc>,
    /// Plugin types and `plugin` handlers are refused by `sinter mcp` and
    /// the tunnel in v1.18.0 (Owner decision OD-P8): always `refused`.
    pub mcp: &'static str,
    pub tunnel: &'static str,
    /// The stable reason codes (plugin-platform §2.1) and whether this
    /// Sinter emits them.
    pub reason_codes: Vec<ReasonDesc>,
}

#[derive(Debug, Serialize)]
pub struct CatalogDesc {
    pub id: String,
    pub version: String,
    pub sha256: String,
    pub operations: Vec<OpDesc>,
}

#[derive(Debug, Serialize)]
pub struct OpDesc {
    pub id: String,
    pub class: String,
    pub handler: bool,
    pub program: String,
    pub argv: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct OsProfileDesc {
    pub name: String,
    pub family: String,
    /// The os-release `ID` values the profile is for.
    pub os_id: Vec<String>,
    pub version_major: [u32; 2],
    pub arch: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct TypeDesc {
    pub name: String,
    /// `facet` or `expansion`.
    pub kind: &'static str,
    pub doc: Option<Doc>,
    /// Supported OS profiles; empty: no OS restriction.
    pub os: Vec<String>,
    pub fields: Vec<FieldDesc>,
    pub prechecks: Vec<String>,
    pub facets: Vec<FacetDesc>,
    pub expands_to: Vec<PartDesc>,
    pub examples: Vec<ExampleDesc>,
}

#[derive(Debug, Serialize)]
pub struct FieldDesc {
    pub name: String,
    pub kind: String,
    pub values: Vec<String>,
    pub optional: bool,
    pub default: Option<serde_json::Value>,
    pub doc: Option<Doc>,
}

#[derive(Debug, Serialize)]
pub struct FacetDesc {
    pub name: String,
    pub observe: String,
    pub want: String,
    pub ensure: BTreeMap<String, String>,
}

#[derive(Debug, Serialize)]
pub struct PartDesc {
    pub id_suffix: String,
    #[serde(rename = "type")]
    pub type_: String,
    pub with: BTreeMap<String, String>,
}

#[derive(Debug, Serialize)]
pub struct ExampleDesc {
    pub title: String,
    pub with: serde_json::Value,
}

#[derive(Debug, Serialize)]
pub struct ReasonDesc {
    pub code: &'static str,
    pub emitted: bool,
}

/// Where describe takes its bytes from: the release's embedded files, or a
/// test's.
pub struct Sources<'a> {
    pub bundle: &'a [super::bundle::EmbeddedPlugin],
    pub catalogs: &'a [FirstPartyCatalog],
    pub v2: V2Registry,
    /// Embedded format-2 plugin files: `(id, version, bytes)`.
    pub v2_files: Vec<(String, String, Vec<u8>)>,
    /// Embedded catalogs a format-2 plugin may name: `(id, version, bytes)`.
    pub v2_catalogs: Vec<(String, String, Vec<u8>)>,
}

impl Sources<'static> {
    pub fn release() -> Sources<'static> {
        Sources {
            bundle: super::bundle::FIRST_PARTY_BUNDLE,
            catalogs: super::FIRST_PARTY_CATALOGS,
            v2: V2Registry::release(),
            // Format-2 plugins of the release are in the bundle (above).
            v2_files: Vec::new(),
            v2_catalogs: super::bundle::FIRST_PARTY_BUNDLE
                .iter()
                .map(|e| {
                    (
                        e.catalog_id.to_string(),
                        e.catalog_version.to_string(),
                        e.catalog.to_vec(),
                    )
                })
                .collect(),
        }
    }
}

fn refuse(m: impl AsRef<str>) -> SinterError {
    ReasonCode::PluginRefused.schema_error(m)
}

fn reason_codes() -> Vec<ReasonDesc> {
    ReasonCode::ALL
        .iter()
        .map(|c| ReasonDesc {
            code: c.as_str(),
            emitted: c.emitted(),
        })
        .collect()
}

fn ops_of(c: &CatalogFile) -> Vec<OpDesc> {
    c.op.iter()
        .map(|o| OpDesc {
            id: o.id.clone(),
            class: o.class.clone(),
            handler: o.role.as_deref() == Some("handler"),
            program: o.program.clone(),
            argv: o.argv.clone(),
        })
        .collect()
}

/// JSON of a plugin value (maps sorted). Plugin values are strings,
/// integers, booleans, lists and maps (no floats).
fn value_json(v: &crate::value::Value) -> serde_json::Value {
    use crate::value::Value;
    use serde_json::Value as J;
    match v {
        Value::Null => J::Null,
        Value::Bool(b) => J::Bool(*b),
        Value::Int(i) => J::from(*i),
        Value::Float(f) => J::String(format!("{}", f)),
        Value::Str(s) => J::String(s.clone()),
        Value::List(l) => J::Array(l.iter().map(value_json).collect()),
        Value::Map(m) => J::Object(m.iter().map(|(k, v)| (k.clone(), value_json(v))).collect()),
    }
}

/// Describe one first-party plugin of this Sinter (optionally one type).
pub fn describe(
    src: &Sources<'_>,
    id: &str,
    version: &str,
    type_filter: Option<&str>,
) -> Result<Report> {
    let mut desc = if let Some(e) = src
        .bundle
        .iter()
        .find(|e| e.id == id && e.version == version)
    {
        // The bundle carries format-2 plugins too (nginx 0.1.0, v1.18.0 P3).
        if v2::header_format(e.plugin, "embedded plugin")? == v2::FORMAT_V2 {
            describe_v2(src, id, version, e.plugin)?
        } else {
            describe_v1(e, src.catalogs)?
        }
    } else if let Some((_, _, bytes)) = src
        .v2_files
        .iter()
        .find(|(i, v, _)| i == id && v == version)
    {
        describe_v2(src, id, version, bytes)?
    } else {
        return Err(refuse(format!(
            "{}@{} is not a first-party plugin of this Sinter (see sinter plugin list)",
            id, version
        )));
    };
    if let Some(t) = type_filter {
        desc.types.retain(|d| d.name == t);
        if desc.types.is_empty() {
            return Err(ReasonCode::SchemaRefused.schema_error(format!(
                "plugin {}@{} has no type {}",
                id,
                version,
                crate::diff::sanitize_line(t)
            )));
        }
    }
    Ok(Report {
        format: REPORT_FORMAT,
        command: "describe",
        plugin: desc,
    })
}

fn describe_v1(
    e: &super::bundle::EmbeddedPlugin,
    catalogs: &[FirstPartyCatalog],
) -> Result<PluginDesc> {
    // The embedded bytes must be the registered ones.
    if sha256_hex(e.plugin) != e.plugin_sha256
        || sha256_hex(e.catalog) != e.catalog_sha256
        || !catalogs.iter().any(|c| {
            c.id == e.catalog_id && c.version == e.catalog_version && c.sha256 == e.catalog_sha256
        })
    {
        return Err(refuse(format!(
            "{}@{}: the embedded files do not match this Sinter's registry",
            e.id, e.version
        )));
    }
    let p: PluginFile = super::verify::parse(e.plugin, "embedded plugin")?;
    let c: CatalogFile = super::verify::parse(e.catalog, "embedded catalog")?;
    let types = p
        .types
        .iter()
        .map(|t| TypeDesc {
            name: t.name.clone(),
            kind: "facet",
            doc: None,
            os: Vec::new(),
            fields: t
                .fields
                .iter()
                .map(|(n, f)| FieldDesc {
                    name: n.clone(),
                    kind: f.kind.clone(),
                    values: f.values.clone(),
                    optional: false,
                    default: None,
                    doc: None,
                })
                .collect(),
            prechecks: t
                .precheck
                .iter()
                .map(|pc| format!("{} expects {}", pc.op, pc.expect))
                .collect(),
            facets: t
                .facet
                .iter()
                .map(|f| FacetDesc {
                    name: f.name.clone(),
                    observe: f.observe.clone(),
                    want: f.want.clone(),
                    ensure: f.ensure.clone(),
                })
                .collect(),
            expands_to: Vec::new(),
            examples: Vec::new(),
        })
        .collect();
    Ok(PluginDesc {
        id: e.id.to_string(),
        version: e.version.to_string(),
        format: p.format,
        sha256: e.plugin_sha256.to_string(),
        first_party: true,
        doc: None,
        requires_core: Vec::new(),
        requires_core_satisfied: true,
        catalog: Some(CatalogDesc {
            id: c.id.clone(),
            version: c.version.clone(),
            sha256: e.catalog_sha256.to_string(),
            operations: ops_of(&c),
        }),
        os_profiles: Vec::new(),
        types,
        mcp: "refused",
        tunnel: "refused",
        reason_codes: reason_codes(),
    })
}

fn describe_v2(src: &Sources<'_>, id: &str, version: &str, bytes: &[u8]) -> Result<PluginDesc> {
    let sha = sha256_hex(bytes);
    // Verified exactly as the loader verifies it; the trust entries below
    // exist only for this report and grant nothing.
    let trusted = TrustedPlugin {
        id: id.to_string(),
        version: version.to_string(),
        sha256: sha.clone(),
    };
    let cref = v2::catalog_ref_of_v2(bytes, "embedded plugin")?;
    let mut catalogs = BTreeMap::new();
    let mut catalog_desc = None;
    if let Some(r) = &cref {
        let (_, _, cbytes) = src
            .v2_catalogs
            .iter()
            .find(|(i, v, _)| *i == r.id && *v == r.version)
            .ok_or_else(|| refuse(format!("{}@{}: its catalog is not embedded", id, version)))?;
        let csha = sha256_hex(cbytes);
        let cf: CatalogFile = super::verify::parse(cbytes, "embedded catalog")?;
        let tc = TrustedCatalog {
            id: r.id.clone(),
            version: r.version.clone(),
            sha256: csha.clone(),
            attested_observe: cf
                .op
                .iter()
                .filter(|o| o.class == "observe")
                .map(|o| o.id.clone())
                .collect(),
            allowed_mutate: Vec::new(),
            attested_validator: Vec::new(),
        };
        let vc =
            super::verify::verify_catalog(cbytes, &csha, "embedded catalog", &tc, src.catalogs)?;
        catalogs.insert((r.id.clone(), r.version.clone()), vc);
        catalog_desc = Some(CatalogDesc {
            id: r.id.clone(),
            version: r.version.clone(),
            sha256: csha,
            operations: ops_of(&cf),
        });
    }
    let vp = v2::verify_plugin_v2(bytes, &sha, "embedded plugin", &trusted, &catalogs, &src.v2)?;
    let info = vp.v2().expect("format 2");
    let raw: v2::PluginFileV2 = toml::from_str(std::str::from_utf8(bytes).unwrap_or(""))
        .map_err(|_| refuse("embedded plugin: invalid format"))?;
    let os_profiles = info
        .os_profiles
        .as_ref()
        .map(|p| {
            p.profiles
                .values()
                .map(|p| OsProfileDesc {
                    name: p.name.clone(),
                    family: p.family.clone(),
                    os_id: p.os_ids.clone(),
                    version_major: [p.major_min, p.major_max],
                    arch: p.arch.clone(),
                })
                .collect()
        })
        .unwrap_or_default();
    let mut types = Vec::new();
    for t in info.types.values() {
        let rawt = raw.types.iter().find(|r| r.name == t.name);
        types.push(TypeDesc {
            name: t.name.clone(),
            kind: if t.is_expansion() {
                "expansion"
            } else {
                "facet"
            },
            doc: Some(t.doc.clone()),
            os: t.os.as_ref().map(|o| o.names.clone()).unwrap_or_default(),
            fields: t
                .fields
                .iter()
                .map(|(n, f)| FieldDesc {
                    name: n.clone(),
                    kind: f.kind.label(),
                    values: match &f.kind {
                        super::fields::Kind::Scalar(super::fields::Scalar::Enum(v))
                        | super::fields::Kind::List {
                            of: super::fields::Scalar::Enum(v),
                            ..
                        } => v.clone(),
                        _ => Vec::new(),
                    },
                    optional: f.optional,
                    default: f.default.as_ref().map(value_json),
                    doc: Some(f.doc.clone()),
                })
                .collect(),
            prechecks: rawt
                .map(|r| {
                    r.precheck
                        .iter()
                        .map(|pc| format!("{} expects {}", pc.op, pc.expect))
                        .collect()
                })
                .unwrap_or_default(),
            facets: rawt
                .map(|r| {
                    r.facet
                        .iter()
                        .map(|f| FacetDesc {
                            name: f.name.clone(),
                            observe: f.observe.clone(),
                            want: f.want.clone(),
                            ensure: f.ensure.clone(),
                        })
                        .collect()
                })
                .unwrap_or_default(),
            expands_to: t
                .expand
                .iter()
                .map(|p| PartDesc {
                    id_suffix: format!("/{}", p.part),
                    type_: p.type_.clone(),
                    with: p
                        .with
                        .iter()
                        .map(|(k, v)| {
                            (
                                k.clone(),
                                match v {
                                    PartValue::Field(f) => format!("{{{}}}", f),
                                    PartValue::Os(t, k) => format!("{{os.{}.{}}}", t.name(), k),
                                    PartValue::Literal(l) => match l {
                                        crate::value::Value::Str(s) => s.clone(),
                                        other => value_json(other).to_string(),
                                    },
                                },
                            )
                        })
                        .collect(),
                })
                .collect(),
            examples: t
                .examples
                .iter()
                .map(|e| ExampleDesc {
                    title: e.title.clone(),
                    with: value_json(&crate::value::Value::Map(e.with.clone())),
                })
                .collect(),
        });
    }
    let satisfied = info
        .requires_core
        .iter()
        .all(|c| v2::parse_capability(c).is_some_and(|(n, v)| v2::core_provides(n, v)));
    Ok(PluginDesc {
        id: id.to_string(),
        version: version.to_string(),
        format: v2::FORMAT_V2,
        sha256: sha,
        first_party: true,
        doc: Some(info.doc.clone()),
        requires_core: info.requires_core.clone(),
        requires_core_satisfied: satisfied,
        catalog: catalog_desc,
        os_profiles,
        types,
        mcp: "refused",
        tunnel: "refused",
        reason_codes: reason_codes(),
    })
}

/// The text form. Labels are English, like every Sinter message; the
/// plugin's own documentation is shown in `lang` (format 2 carries both).
pub fn render_text(r: &Report, lang: Lang) -> String {
    let p = &r.plugin;
    let mut out = String::new();
    let doc = |d: &Option<Doc>| d.as_ref().map(|d| d.get(lang).to_string());
    out.push_str(&format!(
        "plugin {}@{} (format {}, first-party, sha256 {})\n",
        p.id, p.version, p.format, p.sha256
    ));
    if let Some(d) = doc(&p.doc) {
        out.push_str(&format!("  {}\n", d));
    }
    if !p.requires_core.is_empty() {
        out.push_str(&format!(
            "  requires_core: {} ({})\n",
            p.requires_core.join(", "),
            if p.requires_core_satisfied {
                "provided by this Sinter"
            } else {
                "NOT provided by this Sinter"
            }
        ));
    }
    if let Some(c) = &p.catalog {
        out.push_str(&format!("  catalog: {}@{}\n", c.id, c.version));
    }
    for o in &p.os_profiles {
        out.push_str(&format!(
            "  os profile {}: {} {} {}..{} ({})\n",
            o.name,
            o.family,
            o.os_id.join("/"),
            o.version_major[0],
            o.version_major[1],
            o.arch.join(", ")
        ));
    }
    for t in &p.types {
        out.push_str(&format!("\ntype {} ({})\n", t.name, t.kind));
        if let Some(d) = doc(&t.doc) {
            out.push_str(&format!("  {}\n", d));
        }
        if !t.os.is_empty() {
            out.push_str(&format!("  os: {}\n", t.os.join(", ")));
        }
        for f in &t.fields {
            let mut line = format!("  field {}: {}", f.name, f.kind);
            if !f.values.is_empty() {
                line.push_str(&format!(" [{}]", f.values.join(", ")));
            }
            if f.optional {
                line.push_str(" (optional");
                if let Some(d) = &f.default {
                    line.push_str(&format!(", default {}", d));
                }
                line.push(')');
            }
            if let Some(d) = doc(&f.doc) {
                line.push_str(&format!(" — {}", d));
            }
            out.push_str(&line);
            out.push('\n');
        }
        for pc in &t.prechecks {
            out.push_str(&format!("  precheck: {}\n", pc));
        }
        for f in &t.facets {
            let ensure: Vec<String> = f
                .ensure
                .iter()
                .map(|(k, v)| format!("{} -> {}", k, v))
                .collect();
            out.push_str(&format!(
                "  facet {}: observe {}, want {}, ensure {}\n",
                f.name,
                f.observe,
                f.want,
                ensure.join(", ")
            ));
        }
        for part in &t.expands_to {
            let with: Vec<String> = part
                .with
                .iter()
                .map(|(k, v)| format!("{}={}", k, v))
                .collect();
            out.push_str(&format!(
                "  expands to <id>{} [{}] {}\n",
                part.id_suffix,
                part.type_,
                with.join(" ")
            ));
        }
        for e in &t.examples {
            out.push_str(&format!("  example \"{}\": {}\n", e.title, e.with));
        }
    }
    if let Some(c) = &p.catalog {
        out.push_str(&format!(
            "\noperations of catalog {}@{}:\n",
            c.id, c.version
        ));
        for o in &c.operations {
            out.push_str(&format!(
                "  {} [{}{}]: {} {}\n",
                o.id,
                o.class,
                if o.handler { ", handler" } else { "" },
                o.program,
                o.argv.join(" ")
            ));
        }
    }
    out.push_str(
        "\nMCP and tunnel: plugin types are refused by sinter mcp and the tunnel in this Sinter; use the CLI.\n",
    );
    out
}
