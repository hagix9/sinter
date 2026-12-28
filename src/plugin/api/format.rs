//! On-disk form of plugin format 2 for external HTTPS APIs
//! (docs/design/v1.22.0/external-api-stage1-spec.md §4, §5).
//!
//! Every struct denies unknown keys. These types carry only what the files
//! say; every rule about what a value may be is checked in `verify.rs`, so
//! that a refusal can name the item, the key and what is allowed.

use crate::plugin::format::{CatalogRef, PrecheckDef};
use serde::Deserialize;
use std::collections::BTreeMap;

/// `catalogs/<id>-<version>.catalog.toml` with `transport = "https"`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiCatalogFile {
    pub format: u32,
    pub transport: String,
    pub id: String,
    pub version: String,
    pub api: ApiSection,
    #[serde(default)]
    pub op: Vec<ApiOpDef>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiSection {
    pub auth: String,
    #[serde(default)]
    pub bind: BTreeMap<String, SlotDef>,
    #[serde(default)]
    pub host: Vec<HostDef>,
    #[serde(default)]
    pub identity: Vec<IdentityDef>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDef {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub signing_name: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityDef {
    pub op: String,
    pub pointer: String,
    pub equals: String,
}

/// A slot or a binding: a class and that class's own keys.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotDef {
    pub class: String,
    #[serde(default)]
    pub max_len: Option<i64>,
    #[serde(default)]
    pub min: Option<i64>,
    #[serde(default)]
    pub max: Option<i64>,
    #[serde(default)]
    pub values: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiOpDef {
    pub id: String,
    pub class: String,
    pub host: String,
    pub method: String,
    pub path: Vec<String>,
    #[serde(default)]
    pub query: BTreeMap<String, String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<BodyDef>,
    #[serde(default)]
    pub body_digest: Option<String>,
    pub timeout_secs: i64,
    #[serde(default)]
    pub slots: BTreeMap<String, SlotDef>,
    pub status: BTreeMap<String, String>,
    #[serde(default)]
    pub success: Option<SuccessDef>,
    #[serde(default)]
    pub error_code: Option<ErrorCodeDef>,
    #[serde(default)]
    pub error_map: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub rejected: Option<Vec<String>>,
    #[serde(default)]
    pub extract: Option<ExtractDef>,
    #[serde(default)]
    pub read: Option<ReadDef>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BodyDef {
    #[serde(default)]
    pub json: Option<toml::Table>,
    #[serde(default)]
    pub xml: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuccessDef {
    #[serde(default)]
    pub empty: Option<bool>,
    #[serde(default)]
    pub json_equals: Option<JsonEqualsDef>,
    #[serde(default)]
    pub json_object: Option<JsonObjectDef>,
    #[serde(default)]
    pub xml_root: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JsonEqualsDef {
    pub pointer: String,
    pub value: toml::Value,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JsonObjectDef {
    #[serde(default)]
    pub has: Vec<String>,
    #[serde(default)]
    pub without: Vec<String>,
    #[serde(default)]
    pub empty_ok: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorCodeDef {
    #[serde(default)]
    pub json: Option<String>,
    #[serde(default)]
    pub xml: Option<String>,
    #[serde(default)]
    pub after: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtractDef {
    #[serde(default)]
    pub pointer: Option<String>,
    #[serde(default)]
    pub xml: Option<String>,
    #[serde(rename = "as")]
    pub as_: String,
    #[serde(default)]
    pub value_map: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub absent_if_missing: bool,
    /// v1.25.0: the value is in the one element of a list.
    #[serde(default)]
    pub list: Option<ListDef>,
}

/// Where the list of an answer is, how it proves that it is complete, and
/// what each element must be (v1.25.0, capability `api.list@1`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListDef {
    pub at: String,
    /// The number of all matches; must equal the length of the list.
    #[serde(default)]
    pub total: Option<String>,
    /// The number of pages; more than one is an incomplete answer.
    #[serde(default)]
    pub pages: Option<String>,
    /// Pointer inside an element = the text it must have.
    pub same: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadDef {
    pub effect: String,
    #[serde(default)]
    pub effect_note: Option<String>,
    pub reference: String,
    #[serde(default)]
    pub action: Option<String>,
}

/// `plugins/<id>-<version>.plugin.toml` with `transport = "https"`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiPluginFile {
    pub format: u32,
    pub transport: String,
    pub id: String,
    pub version: String,
    pub requires_core: Vec<String>,
    pub catalog: CatalogRef,
    #[serde(rename = "type", default)]
    pub types: Vec<ApiTypeDef>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiTypeDef {
    pub name: String,
    #[serde(default)]
    pub fields: BTreeMap<String, FieldDef>,
    #[serde(default)]
    pub precheck: Vec<PrecheckDef>,
    #[serde(default)]
    pub facet: Vec<ApiFacetDef>,
    #[serde(default)]
    pub deny: Vec<BTreeMap<String, toml::Value>>,
    /// v1.25.0: compared only; no facet has an `ensure` (capability
    /// `api.read_only@1`).
    #[serde(default)]
    pub read_only: bool,
    /// v1.25.0: field = binding; the field's name must be the bound name or
    /// below it (capability `api.within@1`).
    #[serde(default)]
    pub within: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldDef {
    pub kind: String,
    #[serde(default)]
    pub max_len: Option<i64>,
    #[serde(default)]
    pub min: Option<i64>,
    #[serde(default)]
    pub max: Option<i64>,
    #[serde(default)]
    pub values: Option<Vec<String>>,
}

impl FieldDef {
    /// The same keys as a slot, with `kind` in place of `class`.
    pub fn as_slot(&self) -> SlotDef {
        SlotDef {
            class: self.kind.clone(),
            max_len: self.max_len,
            min: self.min,
            max: self.max,
            values: self.values.clone(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiFacetDef {
    pub name: String,
    pub observe: String,
    pub want: String,
    #[serde(default)]
    pub ensure: BTreeMap<String, String>,
}
