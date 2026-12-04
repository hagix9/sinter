//! Expansion of format-2 plugin resources into built-in resources, and the
//! origin record they carry (plugin-platform §6.1, §6.1.1; ADR 0008 §3.11,
//! audit condition C-3).
//!
//! A resource of a format-2 expansion type is replaced, while the recipe is
//! loaded, by the built-in resources its type lists (`[[type.expand]]`), so
//! that the built-ins' own rules apply unchanged. Each of them gets the id
//! `<plugin resource id>/<part>`, inherits the plugin resource's `when`,
//! `depends_on`, `notify` and `sensitive`, depends on the part before it,
//! and carries a [`PluginOrigin`] that only this module sets. No recipe key
//! maps to it: a recipe that names `plugin_origin` is refused at load.
//!
//! Every boundary decides on the origin as well as on the model's
//! `plugins`: the operate policy refuses such a resource through the tunnel
//! and classifies it `high`, MCP refuses it, the approval digest includes it,
//! and every result names the plugin resource.

use super::osprofile::HostFacts;
use super::reason::ReasonCode;
use super::v2::{OsTable, PartValue};
use super::PluginSet;
use crate::error::{Result, SinterError};
use crate::value::Value;
use std::collections::BTreeMap;

/// One `expand@2` OS-profile reference of a part: the `with` key it fills
/// and the profile table entry it names. `values` lists the entry of every
/// profile the type supports (sorted, distinct), so that load-time checks
/// that compare what a part manages consider every target it can run on.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct OsRef {
    pub with_key: String,
    pub table: OsTable,
    pub entry: String,
    pub values: Vec<String>,
}

/// Where an expanded resource came from. Set by Core only.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PluginOrigin {
    pub plugin_resource_id: String,
    pub plugin_id: String,
    pub plugin_version: String,
    pub plugin_sha256: String,
    pub plugin_type: String,
    /// `expand@2` references of this part (empty for literal and field
    /// values). Until the target is known, `with` holds the first supported
    /// profile's entry; [`resolve_host`] replaces it with the selected
    /// profile's entry right after the target's facts are gathered.
    pub os_refs: Vec<OsRef>,
}

impl PluginOrigin {
    /// The canonical JSON of the record (approval digest, JSON output).
    pub fn to_json(&self) -> serde_json::Value {
        let mut j = serde_json::json!({
            "plugin_resource_id": self.plugin_resource_id,
            "plugin_id": self.plugin_id,
            "plugin_version": self.plugin_version,
            "plugin_sha256": self.plugin_sha256,
            "plugin_type": self.plugin_type,
        });
        // Present only for expand@2 parts, so the record of every other
        // part (and its approval digest) is unchanged.
        if !self.os_refs.is_empty() {
            j["os_refs"] = serde_json::Value::Array(
                self.os_refs
                    .iter()
                    .map(|r| {
                        serde_json::json!({
                            "with_key": r.with_key,
                            "table": r.table.name(),
                            "entry": r.entry,
                            "values": r.values,
                        })
                    })
                    .collect(),
            );
        }
        j
    }

    /// Every value a `with` key of this part can take on a supported target:
    /// the profile entries for an OS reference, `None` otherwise.
    pub fn alternatives(&self, with_key: &str) -> Option<&[String]> {
        self.os_refs
            .iter()
            .find(|r| r.with_key == with_key)
            .map(|r| r.values.as_slice())
    }

    /// The provenance note every result of the resource carries (DESIGN
    /// §38.11 style, one line).
    pub fn provenance_note(&self) -> String {
        format!(
            "provenance: expanded_from={} plugin={}@{} plugin_sha256={} plugin_type={} registry=first-party",
            self.plugin_resource_id,
            self.plugin_id,
            self.plugin_version,
            self.plugin_sha256,
            self.plugin_type
        )
    }

    /// The reason the tunnel and MCP give.
    pub fn refusal(&self, id: &str) -> String {
        format!(
            "{}: expanded from Resource Plugin resource {} ({}@{}, type {}); resources expanded from a plugin are refused through the tunnel and MCP in v1.18.0 (ADR 0005 §11 M-8, plugin-platform §6.1.1)",
            id,
            self.plugin_resource_id,
            self.plugin_id,
            self.plugin_version,
            self.plugin_type
        )
    }
}

/// One built-in resource a plugin resource expands into.
#[derive(Debug, Clone, PartialEq)]
pub struct Part {
    /// `<plugin resource id>/<part>`.
    pub id: String,
    pub type_: String,
    pub with: BTreeMap<String, Value>,
    pub origin: PluginOrigin,
}

/// The parts of one plugin resource, or `None` when `type_` is not a
/// format-2 expansion type of an enabled plugin. The values are checked
/// against the type first (literals only, defaults applied).
pub fn expand(
    set: &PluginSet,
    resource_id: &str,
    type_: &str,
    with: &BTreeMap<String, Value>,
    ctx: &str,
) -> Result<Option<Vec<Part>>> {
    let Some((plugin, info)) = set.expansion_type(type_) else {
        return Ok(None);
    };
    let values = info.check_values(with, ctx)?;
    let origin = PluginOrigin {
        plugin_resource_id: resource_id.to_string(),
        plugin_id: plugin.id().to_string(),
        plugin_version: plugin.version().to_string(),
        plugin_sha256: plugin.sha256().to_string(),
        plugin_type: type_.to_string(),
        os_refs: Vec::new(),
    };
    let mut parts = Vec::with_capacity(info.expand.len());
    for p in &info.expand {
        let mut out = BTreeMap::new();
        let mut os_refs = Vec::new();
        for (k, v) in &p.with {
            match v {
                PartValue::Literal(l) => {
                    out.insert(k.clone(), l.clone());
                }
                PartValue::Os(table, entry) => {
                    let support = info.os.as_ref().ok_or_else(|| {
                        ReasonCode::SchemaRefused.schema_error(format!(
                            "{}: part {} of type {} names an OS-profile entry, but the type has no OS profiles",
                            ctx, p.part, type_
                        ))
                    })?;
                    let mut values: Vec<String> = Vec::new();
                    for pr in support.supported() {
                        let v = table.get(pr, entry).ok_or_else(|| {
                            ReasonCode::SchemaRefused.schema_error(format!(
                                "{}: OS profile {} has no {} entry {}",
                                ctx,
                                pr.name,
                                table.name(),
                                entry
                            ))
                        })?;
                        values.push(v);
                    }
                    // Placeholder until the target is known: the first
                    // supported profile's entry (deterministic).
                    let first = values.first().cloned().ok_or_else(|| {
                        ReasonCode::SchemaRefused
                            .schema_error(format!("{}: type {} supports no OS profile", ctx, type_))
                    })?;
                    values.sort();
                    values.dedup();
                    out.insert(k.clone(), Value::Str(first));
                    os_refs.push(OsRef {
                        with_key: k.clone(),
                        table: *table,
                        entry: entry.clone(),
                        values,
                    });
                }
                // An optional field without value and default leaves the
                // key out, so the built-in's own default applies.
                PartValue::Field(f) => {
                    if let Some(val) = values.get(f) {
                        out.insert(k.clone(), val.clone());
                    }
                }
            }
        }
        if !out.contains_key("name") {
            return Err(ReasonCode::SchemaRefused.schema_error(format!(
                "{}: part {} of type {} has no name (its field is optional and not given)",
                ctx, p.part, type_
            )));
        }
        let mut part_origin = origin.clone();
        part_origin.os_refs = os_refs;
        parts.push(Part {
            id: format!("{}/{}", resource_id, p.part),
            type_: p.type_.clone(),
            with: out,
            origin: part_origin,
        });
    }
    Ok(Some(parts))
}

/// Resolve the `expand@2` references of every resource for one target
/// (v1.18.0 P3): replace the placeholder in `with` (and the static package
/// or unit name derived from it) by the entry of the OS profile selected
/// from the target's facts. Runs once, right after the facts are gathered
/// and before anything is observed. A resource no profile matches is left
/// unchanged: it is refused with `os_unsupported` before it runs
/// (`Engine::plugin_os_refusal`), so the placeholder is never used. A
/// selected profile without the entry cannot pass verification; it is
/// refused here all the same (fail closed).
pub fn resolve_host(
    set: Option<&PluginSet>,
    resources: &mut [crate::model::FrozenResource],
    facts: HostFacts<'_>,
) -> Result<()> {
    for r in resources.iter_mut() {
        let Some(origin) = r.plugin_origin.clone() else {
            continue;
        };
        if origin.os_refs.is_empty() {
            continue;
        }
        let Some(support) = set.and_then(|s| s.os_support(&r.type_, Some(&origin))) else {
            continue;
        };
        let Ok(profile) = support.select(facts) else {
            continue;
        };
        for o in &origin.os_refs {
            let v = o.table.get(profile, &o.entry).ok_or_else(|| {
                SinterError::schema(ReasonCode::OsUnsupported.msg(format!(
                    "{}: OS profile {} has no {} entry {}",
                    r.id,
                    profile.name,
                    o.table.name(),
                    o.entry
                )))
            })?;
            r.with.insert(o.with_key.clone(), Value::Str(v.clone()));
            if o.with_key == "name" {
                match r.type_.as_str() {
                    "package" => r.package_name = Some(v),
                    "service" => r.service_name = Some(v),
                    _ => {}
                }
            }
        }
    }
    Ok(())
}
