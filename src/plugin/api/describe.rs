//! What `plugin describe`, `install` and `update` show of an API plugin.
//! Everything is a statement of the files; nothing here was tried.

use super::format::{ApiOpDef, BodyDef};
use super::value::Class;
use super::{digest, ApiPlugin, CAPABILITIES, TRANSPORT};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// The one line every view of an API plugin carries.
pub const NOT_EXECUTABLE: &str = "No operation of this plugin can run in this Sinter: it has no HTTPS operations. The files were read and checked; no host was contacted and no credential was read.";

/// The same line of a Sinter with the feature `api` for a plugin it can read
/// with.
pub const READABLE: &str = "This Sinter can read with this plugin: `sinter validate`, `plan` and `audit` with --api PROFILE send its GET operations. It cannot send any other operation. Here the files were only read and checked; no host was contacted and no credential was read.";

/// The same for a plugin with `aws-sigv4`.
#[cfg(feature = "api-emulator-write")]
pub const READABLE_EMULATOR: &str = "This Sinter can use this plugin only with an AWS Emulator on this machine (S3 only), never with AWS: `sinter validate`, `plan` and `audit` with --api PROFILE send its GET operations, and `sinter apply` with a profile that admits it can make, change and delete a bucket there. It cannot send any other operation. Here the files were only read and checked; no host was contacted and no credential was read.";
#[cfg(not(feature = "api-emulator-write"))]
pub const READABLE_EMULATOR: &str = "This Sinter can read with this plugin only from an AWS Emulator on this machine (S3 only), never from AWS: `sinter validate`, `plan` and `audit` with --api PROFILE send its GET operations. It cannot send any other operation. Here the files were only read and checked; no host was contacted and no credential was read.";

/// `read only` when this build has every capability the plugin needs, else
/// `not available`.
pub fn execution(requires_core: &[String]) -> &'static str {
    let have = |c: &String| {
        CAPABILITIES
            .iter()
            .any(|k| k.execution && format!("{}@{}", k.name, k.version) == *c)
    };
    if requires_core.iter().all(have) {
        "read only"
    } else {
        "not available"
    }
}

/// The same for the bytes of an installed plugin file that names the API
/// transport; `None` for every other file.
pub fn execution_of_file(bytes: &[u8]) -> Option<&'static str> {
    if !super::is_api_plugin(bytes) {
        return None;
    }
    let t: toml::Table = toml::from_str(std::str::from_utf8(bytes).ok()?).ok()?;
    let needs = t.get("requires_core").and_then(toml::Value::as_array);
    let needs: Option<Vec<String>> = needs.map(|l| {
        l.iter()
            .map(|v| v.as_str().unwrap_or_default().to_string())
            .collect()
    });
    Some(needs.map_or("not available", |n| execution(&n)))
}

#[derive(Debug, Clone, Serialize)]
pub struct CapabilityRow {
    /// `name@N`.
    pub name: String,
    pub schema: bool,
    pub execution: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostRow {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NamedClass {
    pub name: String,
    /// The class with its limits, for example `hex, at most 32`.
    pub class: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct IdentityRow {
    pub op: String,
    pub pointer: String,
    pub equals: String,
}

/// The author's statement that an operation only reads. Never `verified`.
#[derive(Debug, Clone, Serialize)]
pub struct ReadRow {
    pub read_only: &'static str,
    /// `method` (GET, HEAD) or `action` (POST).
    pub basis: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    pub effect: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effect_note: Option<String>,
    /// Shown, never opened.
    pub reference: String,
}

/// The body template, with its placeholders.
#[derive(Debug, Clone, Serialize)]
pub struct BodyRow {
    /// `json` or `xml`.
    pub kind: &'static str,
    /// The JSON template as a value, or the XML template as a text.
    pub template: serde_json::Value,
}

/// `status` and the other answer rules; a rule the catalog does not have is
/// absent.
#[derive(Debug, Clone, Serialize)]
pub struct AnswerRow {
    pub status: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub success: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub error_map: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rejected: Vec<String>,
    /// With its `value_map`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extract: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApiOpRow {
    pub id: String,
    pub class: String,
    pub method: String,
    pub host: String,
    pub path: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub query: Vec<String>,
    /// Literal headers of the catalog (`name: value`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<BodyRow>,
    /// A header Sinter would compute from the body (`content-md5`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_digest: Option<String>,
    /// How an answer is read, as the catalog declares it.
    pub answer: AnswerRow,
    pub slots: Vec<NamedClass>,
    pub timeout_secs: i64,
    pub def_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read: Option<ReadRow>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApiTypeRow {
    pub name: String,
    pub fields: Vec<NamedClass>,
    pub observe: Vec<String>,
    pub mutate: Vec<String>,
}

/// The `api` part of the describe, install and update documents.
#[derive(Debug, Clone, Serialize)]
pub struct ApiDescription {
    pub plugin_format: u32,
    pub transport: &'static str,
    /// See [`execution`].
    pub execution: &'static str,
    pub auth: String,
    pub capabilities: Vec<CapabilityRow>,
    pub hosts: Vec<HostRow>,
    /// Values an administrator's API profile would have to supply.
    pub bind: Vec<NamedClass>,
    /// `core` (Sinter's own check of the account), `catalog` (the entries
    /// below) or `none` (no mutate operation, nothing declared).
    pub identity_by: &'static str,
    pub identity: Vec<IdentityRow>,
    pub operations: Vec<ApiOpRow>,
    pub types: Vec<ApiTypeRow>,
    pub warnings: Vec<String>,
}

fn shown(name: &str, c: Option<&Class>) -> NamedClass {
    NamedClass {
        name: name.to_string(),
        class: c.map(Class::shown).unwrap_or_default(),
    }
}

fn body_row(b: &BodyDef) -> BodyRow {
    match &b.json {
        Some(t) => BodyRow {
            kind: "json",
            template: digest::toml_json(&toml::Value::Table(t.clone())),
        },
        None => BodyRow {
            kind: "xml",
            template: b.xml.clone().unwrap_or_default().into(),
        },
    }
}

/// A rule without the keys that say nothing (absent, or an empty map).
/// Lists and booleans stay: an empty `has` or `false` is a statement.
fn written(v: serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::Object(m) => serde_json::Value::Object(
            m.into_iter()
                .filter(|(_, x)| {
                    !x.is_null() && !x.as_object().is_some_and(serde_json::Map::is_empty)
                })
                .collect(),
        ),
        v => v,
    }
}

/// `/a/{b}`.
pub fn path_of(o: &ApiOpDef) -> String {
    format!("/{}", o.path.join("/"))
}

/// `METHOD host/path`, for the list of changes of an update.
pub fn request_of(p: &ApiPlugin, o: &ApiOpDef) -> String {
    let host = p.catalog.file.api.host.iter().find(|h| h.id == o.host);
    format!(
        "{} {}{}",
        o.method,
        host.map(|h| h.name.as_str()).unwrap_or("?"),
        path_of(o)
    )
}

pub fn describe(p: &ApiPlugin) -> ApiDescription {
    let cat = &p.catalog;
    let api = &cat.file.api;
    let op_row = |o: &ApiOpDef| ApiOpRow {
        id: o.id.clone(),
        class: o.class.clone(),
        method: o.method.clone(),
        host: api
            .host
            .iter()
            .find(|h| h.id == o.host)
            .map(|h| h.name.clone())
            .unwrap_or_default(),
        path: path_of(o),
        query: o
            .query
            .iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect(),
        headers: o
            .headers
            .iter()
            .map(|(k, v)| format!("{}: {}", k, v))
            .collect(),
        body: o.body.as_ref().map(body_row),
        body_digest: o.body_digest.clone(),
        answer: AnswerRow {
            status: o.status.clone(),
            success: o.success.as_ref().map(|x| written(digest::success(x))),
            error_code: o
                .error_code
                .as_ref()
                .map(|x| written(digest::error_code(x))),
            error_map: o.error_map.clone().unwrap_or_default(),
            rejected: o.rejected.clone().unwrap_or_default(),
            extract: o.extract.as_ref().map(|x| written(digest::extract(x))),
        },
        slots: cat
            .slots(&o.id)
            .iter()
            .map(|(k, c)| shown(k, Some(c)))
            .collect(),
        timeout_secs: o.timeout_secs,
        def_sha256: digest::def_sha256(cat, o),
        read: o.read.as_ref().map(|r| ReadRow {
            read_only: "declared",
            basis: if o.method == "POST" {
                "action"
            } else {
                "method"
            },
            action: r.action.clone(),
            effect: r.effect.clone(),
            effect_note: r.effect_note.clone(),
            reference: r.reference.clone(),
        }),
    };
    let types = p
        .plugin
        .types
        .iter()
        .map(|t| {
            let observe: BTreeSet<String> = t
                .precheck
                .iter()
                .map(|c| c.op.clone())
                .chain(t.facet.iter().map(|f| f.observe.clone()))
                .collect();
            let mutate: BTreeSet<String> = t
                .facet
                .iter()
                .flat_map(|f| f.ensure.values().cloned())
                .collect();
            ApiTypeRow {
                name: t.name.clone(),
                fields: t
                    .fields
                    .iter()
                    .map(|(k, d)| shown(k, Class::parse(&d.as_slot(), "kind").ok().as_ref()))
                    .collect(),
                observe: observe.into_iter().collect(),
                mutate: mutate.into_iter().collect(),
            }
        })
        .collect();
    ApiDescription {
        plugin_format: super::FORMAT,
        transport: TRANSPORT,
        execution: execution(&p.plugin.requires_core),
        auth: api.auth.clone(),
        capabilities: CAPABILITIES
            .iter()
            .map(|c| (format!("{}@{}", c.name, c.version), c))
            .filter(|(n, _)| p.plugin.requires_core.contains(n))
            .map(|(name, c)| CapabilityRow {
                name,
                schema: c.schema,
                execution: c.execution,
            })
            .collect(),
        hosts: api
            .host
            .iter()
            .map(|h| HostRow {
                id: h.id.clone(),
                name: h.name.clone(),
                signing_name: h.signing_name.clone(),
            })
            .collect(),
        bind: cat.binds.iter().map(|(k, c)| shown(k, Some(c))).collect(),
        identity_by: if api.auth == "aws-sigv4" {
            "core"
        } else if api.identity.is_empty() {
            "none"
        } else {
            "catalog"
        },
        identity: api
            .identity
            .iter()
            .map(|i| IdentityRow {
                op: i.op.clone(),
                pointer: i.pointer.clone(),
                equals: i.equals.clone(),
            })
            .collect(),
        operations: cat.file.op.iter().map(op_row).collect(),
        types,
        warnings: p.warnings.clone(),
    }
}

fn named(list: &[NamedClass]) -> String {
    if list.is_empty() {
        return "none".into();
    }
    list.iter()
        .map(|n| format!("{} ({})", n.name, n.class))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A template for the screen: control, bidirectional and other invisible
/// characters escaped, quotes left as they are.
fn visible(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '"' | '\'' => c.to_string(),
            c => c.escape_debug().to_string(),
        })
        .collect()
}

/// The text form. Every value of a file is escaped.
pub fn text(d: &ApiDescription) -> String {
    let e = |s: &str| s.escape_debug().to_string();
    let list = |v: &[String]| {
        if v.is_empty() {
            "none".to_string()
        } else {
            e(&v.join(", "))
        }
    };
    let mut t = format!(
        "External API plugin (format {}, transport {}). {}\n",
        d.plugin_format,
        d.transport,
        match (d.execution, d.auth.as_str()) {
            ("read only", "aws-sigv4") => READABLE_EMULATOR,
            ("read only", _) => READABLE,
            _ => NOT_EXECUTABLE,
        }
    );
    t.push_str(
        "Capabilities it needs (schema: this Sinter can check it; execution: it can read with it):\n",
    );
    for c in &d.capabilities {
        let yn = |b: bool| if b { "yes" } else { "no" };
        t.push_str(&format!(
            "  {:<24} schema {}, execution {}\n",
            c.name,
            yn(c.schema),
            yn(c.execution)
        ));
    }
    t.push_str("Hosts it names (declared, not contacted):\n");
    for h in &d.hosts {
        t.push_str(&format!("  {}  {}", e(&h.id), e(&h.name)));
        if let Some(s) = &h.signing_name {
            t.push_str(&format!("  (signing name {})", e(s)));
        }
        t.push('\n');
    }
    t.push_str(&format!("Authentication: {}\n", e(&d.auth)));
    t.push_str(&format!(
        "Values an administrator would have to supply (never a recipe): {}\n",
        e(&named(&d.bind))
    ));
    t.push_str("Whom the credential acts as: ");
    match d.identity_by {
        "core" => t.push_str("to be checked by Sinter itself against the account value\n"),
        "none" => t.push_str("not declared (the catalog has no mutate operation)\n"),
        _ => {
            t.push_str("declared comparisons\n");
            for i in &d.identity {
                t.push_str(&format!(
                    "  {}: {} equals {}\n",
                    e(&i.op),
                    e(&i.pointer),
                    e(&i.equals)
                ));
            }
        }
    }
    t.push_str("Operations (class, id, method, host and path; declared, not run):\n");
    for o in &d.operations {
        t.push_str(&format!(
            "  {:<8} {}  {} {}{}\n",
            e(&o.class),
            e(&o.id),
            e(&o.method),
            e(&o.host),
            e(&o.path)
        ));
        if !o.query.is_empty() {
            // A key has no '='; the quotes show where each value ends.
            let quoted: Vec<String> = o
                .query
                .iter()
                .map(|kv| kv.split_once('=').unwrap_or((kv, "")))
                .map(|(k, v)| format!("{}=\"{}\"", e(k), e(v)))
                .collect();
            t.push_str(&format!("           query: {}\n", quoted.join(", ")));
        }
        if !o.headers.is_empty() {
            t.push_str(&format!(
                "           headers: {}\n",
                e(&o.headers.join(", "))
            ));
        }
        if let Some(b) = &o.body {
            // The characters of the template, not a second JSON quoting, so
            // that two bodies differ on the screen where they differ.
            let shown = match &b.template {
                serde_json::Value::String(s) if b.kind == "xml" => s.clone(),
                v => v.to_string(),
            };
            t.push_str(&format!(
                "           body ({}): {}\n",
                b.kind,
                visible(&shown)
            ));
        }
        if let Some(d) = &o.body_digest {
            t.push_str(&format!("           body digest header: {}\n", visible(d)));
        }
        let a = &o.answer;
        let map = |m: &BTreeMap<String, String>| {
            m.iter()
                .map(|(k, v)| format!("{} -> {}", k, v))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut rule = |name: &str, v: Option<String>| {
            if let Some(v) = v.filter(|v| !v.is_empty()) {
                t.push_str(&format!("           {}: {}\n", name, visible(&v)));
            }
        };
        rule("status", Some(map(&a.status)));
        rule("success", a.success.as_ref().map(|v| v.to_string()));
        rule("extract", a.extract.as_ref().map(|v| v.to_string()));
        rule("error code", a.error_code.as_ref().map(|v| v.to_string()));
        rule("error map", Some(map(&a.error_map)));
        rule("nothing applied when", Some(a.rejected.join(", ")));
        if let Some(r) = &o.read {
            t.push_str(&format!(
                "           read-only: declared by the author, not verified (basis: {}{}); effect: {}{}; see {}\n",
                r.basis,
                r.action
                    .as_ref()
                    .map(|a| format!(" {}", e(a)))
                    .unwrap_or_default(),
                e(&r.effect),
                r.effect_note
                    .as_ref()
                    .map(|n| format!(" ({})", e(n)))
                    .unwrap_or_default(),
                e(&r.reference)
            ));
        }
    }
    let posts: Vec<String> = d
        .operations
        .iter()
        .filter(|o| o.read.as_ref().is_some_and(|r| r.basis == "action"))
        .map(|o| o.id.clone())
        .collect();
    t.push_str(&format!("Reads sent with POST: {}\n", list(&posts)));
    t.push_str("Resource types:\n");
    for ty in &d.types {
        t.push_str(&format!(
            "  {}  fields: {}  observe: {}  mutate: {}\n",
            e(&ty.name),
            e(&named(&ty.fields)),
            list(&ty.observe),
            list(&ty.mutate)
        ));
    }
    for w in &d.warnings {
        t.push_str(&format!("Warning: {}\n", e(w)));
    }
    t
}
