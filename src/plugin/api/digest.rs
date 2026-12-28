//! The digest of one API operation definition (Stage 1 specification §6).
//!
//! The format-1 digest (`tpstore::def_sha256`, domain
//! `sinter-plugin-op-def/1`) is a different function and is not touched.

use super::format::{ApiOpDef, BodyDef, ErrorCodeDef, ExtractDef, ReadDef, SuccessDef};
use super::verify::Checked;
use crate::plugin::protect::sha256_hex;
use serde_json::{json, Value as J};
use std::collections::BTreeSet;

/// The domain line before the canonical JSON.
pub const DOMAIN: &str = "sinter-api-op-def/1";

/// TOML to JSON. Only the value kinds the rules admit reach this (strings,
/// integers, booleans, arrays, tables); another kind becomes `null`.
pub fn toml_json(v: &toml::Value) -> J {
    match v {
        toml::Value::String(s) => json!(s),
        toml::Value::Integer(i) => json!(i),
        toml::Value::Boolean(b) => json!(b),
        toml::Value::Array(a) => J::Array(a.iter().map(toml_json).collect()),
        toml::Value::Table(t) => {
            J::Object(t.iter().map(|(k, v)| (k.clone(), toml_json(v))).collect())
        }
        toml::Value::Float(_) | toml::Value::Datetime(_) => J::Null,
    }
}

fn set(v: &[String]) -> BTreeSet<&String> {
    v.iter().collect()
}

fn body(b: &BodyDef) -> J {
    json!({
        "json": b.json.as_ref().map(|t| toml_json(&toml::Value::Table(t.clone()))),
        "xml": b.xml,
    })
}

pub(super) fn success(s: &SuccessDef) -> J {
    json!({
        "empty": s.empty.unwrap_or(false),
        "json_equals": s.json_equals.as_ref().map(|e| json!({
            "pointer": e.pointer, "value": toml_json(&e.value),
        })),
        "json_object": s.json_object.as_ref().map(|o| json!({
            "has": set(&o.has), "without": set(&o.without), "empty_ok": o.empty_ok,
        })),
        "xml_root": s.xml_root,
    })
}

pub(super) fn error_code(e: &ErrorCodeDef) -> J {
    json!({"json": e.json, "xml": e.xml, "after": e.after})
}

pub(super) fn extract(e: &ExtractDef) -> J {
    let mut out = json!({
        "pointer": e.pointer, "xml": e.xml, "as": e.as_,
        "value_map": e.value_map.clone().unwrap_or_default(),
        "absent_if_missing": e.absent_if_missing,
    });
    // Newer than the digest: written only when present, so that the digest
    // of every older definition stays what it was.
    if let Some(l) = &e.list {
        out["list"] = json!({
            "at": l.at, "total": l.total, "pages": l.pages, "same": l.same,
        });
    }
    out
}

fn read(r: &ReadDef) -> J {
    json!({
        "effect": r.effect, "effect_note": r.effect_note,
        "reference": r.reference, "action": r.action,
    })
}

/// The canonical value of an operation: every key written, absent ones as
/// `null` or empty; lists without an order (`identity`, `rejected`, `has`,
/// `without`, enum `values`) sorted. An identity entry has the whole
/// definition of the operation it asks, because that request decides whom
/// Sinter believes the credential to be. The ids of the operation, of its
/// host entry and of the identity operations are names inside the file and
/// are not part of it.
pub fn canonical(cat: &Checked, op: &ApiOpDef) -> J {
    let mut identity: Vec<J> = cat
        .file
        .api
        .identity
        .iter()
        .map(|i| {
            let asked = cat.op(&i.op).map(|o| definition(cat, o, cat.own_binds(o)));
            json!({"op": asked, "pointer": i.pointer, "equals": i.equals})
        })
        .collect();
    identity.sort_by_cached_key(crate::risk::approval::canonical);
    let mut out = definition(cat, op, cat.binds_of(op));
    out["identity"] = J::Array(identity);
    out
}

/// The definition of one operation without `identity`.
fn definition(cat: &Checked, op: &ApiOpDef, binds: BTreeSet<String>) -> J {
    let host = cat.file.api.host.iter().find(|h| h.id == op.host);
    let slots: serde_json::Map<String, J> = cat
        .slots(&op.id)
        .iter()
        .map(|(k, c)| (k.clone(), c.canonical()))
        .collect();
    let bind: serde_json::Map<String, J> = binds
        .into_iter()
        .filter_map(|b| cat.binds.get(&b).map(|c| (b, c.canonical())))
        .collect();
    json!({
        "auth": cat.file.api.auth,
        "bind": bind,
        "host": host.map(|h| json!({"name": h.name, "signing_name": h.signing_name})),
        "class": op.class,
        "method": op.method,
        "path": op.path,
        "query": op.query,
        "headers": op.headers,
        "body": op.body.as_ref().map(body),
        "body_digest": op.body_digest,
        "timeout_secs": op.timeout_secs,
        "slots": slots,
        "status": op.status,
        "success": op.success.as_ref().map(success),
        "error_code": op.error_code.as_ref().map(error_code),
        "error_map": op.error_map.clone().unwrap_or_default(),
        "rejected": set(op.rejected.as_deref().unwrap_or(&[])),
        "extract": op.extract.as_ref().map(extract),
        "read": op.read.as_ref().map(read),
    })
}

/// SHA-256 over the domain line and the canonical JSON.
pub fn def_sha256(cat: &Checked, op: &ApiOpDef) -> String {
    let c = crate::risk::approval::canonical(&canonical(cat, op));
    sha256_hex(format!("{}\n{}", DOMAIN, c).as_bytes())
}
