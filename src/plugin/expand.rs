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

use super::reason::ReasonCode;
use super::v2::PartValue;
use super::PluginSet;
use crate::error::Result;
use crate::value::Value;
use std::collections::BTreeMap;

/// Where an expanded resource came from. Set by Core only.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PluginOrigin {
    pub plugin_resource_id: String,
    pub plugin_id: String,
    pub plugin_version: String,
    pub plugin_sha256: String,
    pub plugin_type: String,
}

impl PluginOrigin {
    /// The canonical JSON of the record (approval digest, JSON output).
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "plugin_resource_id": self.plugin_resource_id,
            "plugin_id": self.plugin_id,
            "plugin_version": self.plugin_version,
            "plugin_sha256": self.plugin_sha256,
            "plugin_type": self.plugin_type,
        })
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
    };
    let mut parts = Vec::with_capacity(info.expand.len());
    for p in &info.expand {
        let mut out = BTreeMap::new();
        for (k, v) in &p.with {
            match v {
                PartValue::Literal(l) => {
                    out.insert(k.clone(), l.clone());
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
        parts.push(Part {
            id: format!("{}/{}", resource_id, p.part),
            type_: p.type_.clone(),
            with: out,
            origin: origin.clone(),
        });
    }
    Ok(Some(parts))
}
