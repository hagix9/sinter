//! Render a read and judge its answer. Pure: nothing is sent here.

use super::format::{ApiOpDef, ErrorCodeDef, ExtractDef, ListDef, SlotDef, SuccessDef};
use super::net::Get;
use super::value::{self, Class, Part};
use super::verify::Checked;
use super::xml;
use serde_json::Value as J;
use std::collections::BTreeMap;
use std::time::Duration;

pub(crate) type Values = BTreeMap<String, String>;

/// Nesting of an answer that is still read.
const MAX_DEPTH: usize = 32;

/// The values a template can name.
pub(crate) struct Scope<'a> {
    pub binds: &'a Values,
    pub fields: &'a Values,
}

impl Scope<'_> {
    pub fn fill(&self, template: &str) -> Result<String, String> {
        let mut out = String::new();
        for p in value::parts(template)? {
            let v = match &p {
                Part::Literal(l) => l,
                Part::Slot(n) => self.fields.get(n).ok_or(format!("no value for {}", n))?,
                Part::Bind(n) => self
                    .binds
                    .get(n)
                    .ok_or(format!("no value for bind.{}", n))?,
            };
            out.push_str(v);
        }
        Ok(out)
    }
}

/// Percent-encode everything but RFC 3986 `unreserved`.
fn encode(s: &str, out: &mut String) {
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
}

/// The GET of an observe operation. Any other operation is refused: this is
/// the only way to make a request, so a write cannot be rendered.
pub(crate) fn render(cat: &Checked, op: &ApiOpDef, s: &Scope<'_>) -> Result<Get, String> {
    if op.class != "observe" || op.method != "GET" || op.body.is_some() || op.body_digest.is_some()
    {
        return Err(format!(
            "operation {} is not a GET that reads; this Sinter sends nothing else",
            op.id
        ));
    }
    for (name, class) in cat.slots(&op.id) {
        if !s.fields.get(name).is_some_and(|v| class.accepts(v)) {
            return Err(format!("the value of {} does not fit {}", name, op.id));
        }
    }
    let host = cat
        .file
        .api
        .host
        .iter()
        .find(|h| h.id == op.host)
        .ok_or("the operation names no host")?;
    let mut path = String::new();
    for seg in &op.path {
        let v = s.fill(seg)?;
        if v.is_empty() || v == "." || v == ".." {
            return Err(format!(
                "a path segment of {} would be empty or dots",
                op.id
            ));
        }
        path.push('/');
        encode(&v, &mut path);
    }
    for (i, (k, v)) in op.query.iter().enumerate() {
        path.push(if i == 0 { '?' } else { '&' });
        encode(k, &mut path);
        path.push('=');
        encode(&s.fill(v)?, &mut path);
    }
    Ok(Get {
        host: s.fill(&host.name)?,
        path,
        headers: op
            .headers
            .iter()
            .map(|(k, v)| Ok((k.clone(), s.fill(v)?)))
            .collect::<Result<_, String>>()?,
        service: host.signing_name.clone(),
        timeout: Duration::from_secs(op.timeout_secs.clamp(1, 60) as u64),
    })
}

/// What a read says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Seen {
    /// A state of `status`, `error_map` or `value_map`, or `absent`.
    State(String),
    /// An extracted value of the class `as`.
    Value(String),
}

fn json(body: &[u8]) -> Result<J, String> {
    fn depth(v: &J, left: usize) -> bool {
        left > 0
            && match v {
                J::Array(a) => a.iter().all(|x| depth(x, left - 1)),
                J::Object(m) => m.values().all(|x| depth(x, left - 1)),
                _ => true,
            }
    }
    let v: J = serde_json::from_slice(body).map_err(|_| "the answer is not JSON".to_string())?;
    if !depth(&v, MAX_DEPTH) {
        return Err("the answer is nested too deeply".into());
    }
    Ok(v)
}

pub(super) fn error_code(e: &ErrorCodeDef, body: &[u8]) -> Option<String> {
    let code = match (&e.json, &e.xml) {
        (Some(p), _) => match json(body).ok()?.pointer(p)? {
            J::String(s) => s.clone(),
            J::Number(n) => n.to_string(),
            _ => return None,
        },
        (None, Some(p)) => xml::parse(body).ok()?.text_at(p).ok()??.to_string(),
        (None, None) => return None,
    };
    let code = match e.after.as_deref() {
        Some(a) => code.rsplit(a).next()?.to_string(),
        None => code,
    };
    let ok = (1..=64).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
    ok.then_some(code)
}

pub(super) fn success(s: &SuccessDef, body: &[u8]) -> Result<bool, String> {
    if s.empty == Some(true) {
        return Ok(body.is_empty());
    }
    if let Some(e) = &s.json_equals {
        let want = super::digest::toml_json(&e.value);
        return Ok(json(body)?.pointer(&e.pointer) == Some(&want));
    }
    if let Some(o) = &s.json_object {
        let v = json(body)?;
        let Some(m) = v.as_object() else {
            return Ok(false);
        };
        return Ok((o.empty_ok || !m.is_empty())
            && o.has.iter().all(|k| m.contains_key(k))
            && !o.without.iter().any(|k| m.contains_key(k)));
    }
    if let Some(root) = &s.xml_root {
        return Ok(xml::parse(body)?.name == *root);
    }
    Err("the catalog does not say what success is".into())
}

/// Judge one answer. Everything the catalog does not declare is an error:
/// "not determined", never "different" and never "no difference".
pub(crate) fn judge(
    op: &ApiOpDef,
    s: &Scope<'_>,
    status: u16,
    body: &[u8],
) -> Result<Seen, String> {
    let code = op.error_code.as_ref().and_then(|e| error_code(e, body));
    let Some(state) = op.status.get(&status.to_string()) else {
        if let Some(c) = &code {
            let known = op.error_map.as_ref();
            if let Some(state) = known.and_then(|m| m.get(&format!("{}:{}", status, c))) {
                return Ok(Seen::State(state.clone()));
            }
        }
        let why = match status {
            300..=399 => " (a redirect, never followed)",
            401 | 403 => " (the credential was not accepted or lacks a permission)",
            429 => " (too many requests)",
            _ => "",
        };
        let code = code.map(|c| format!(", code {}", c)).unwrap_or_default();
        return Err(format!("the API answered {}{}{}", status, code, why));
    };
    if !(200..=299).contains(&status) {
        return Ok(Seen::State(state.clone()));
    }
    if let Some(rule) = &op.success {
        if !success(rule, body)? {
            return Err("the answer does not say success as the catalog declares it".into());
        }
    }
    match &op.extract {
        None => Ok(Seen::State(state.clone())),
        Some(e) => extract(e, s, body),
    }
}

/// The one element, or `None` for an empty list. Everything that does not
/// prove one single, complete match is an error.
fn one_of<'a>(l: &ListDef, s: &Scope<'_>, doc: &'a J) -> Result<Option<&'a J>, String> {
    let list = doc
        .pointer(&l.at)
        .and_then(J::as_array)
        .ok_or("the answer has no list where the catalog says")?;
    let count = |p: &Option<String>, what: &str| match p {
        None => Ok(None),
        Some(p) => doc
            .pointer(p)
            .and_then(J::as_u64)
            .map(Some)
            .ok_or(format!("the answer does not say the number of {}", what)),
    };
    let total = count(&l.total, "matches")?;
    let pages = count(&l.pages, "pages")?;
    if total.is_some_and(|n| n != list.len() as u64) || pages.is_some_and(|n| n > 1) {
        return Err("the answer is incomplete: it has more than one page".into());
    }
    for e in list {
        for (p, want) in &l.same {
            let want = s.fill(want)?;
            if e.pointer(p).and_then(J::as_str) != Some(want.as_str()) {
                return Err("the answer has an element that was not asked for".into());
            }
        }
    }
    match list.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(one)),
        many => Err(format!(
            "{} elements match, and one is needed; Sinter never chooses one",
            many.len()
        )),
    }
}

fn extract(e: &ExtractDef, s: &Scope<'_>, body: &[u8]) -> Result<Seen, String> {
    // An XML value is a text and goes through the same rules as a JSON one.
    let (doc, pointer) = match (&e.pointer, &e.xml) {
        (Some(p), _) => (json(body)?, p.as_str()),
        (None, Some(p)) => match xml::parse(body)?.text_at(p)? {
            Some(t) => (serde_json::json!({ "x": t }), "/x"),
            None => (serde_json::json!({}), "/x"),
        },
        (None, None) => return Err("the catalog does not say where the value is".into()),
    };
    let doc = &doc;
    let absent = || Seen::State("absent".into());
    let found = match &e.list {
        None => doc.pointer(pointer),
        Some(l) => match one_of(l, s, doc)? {
            None if e.absent_if_missing => return Ok(absent()),
            None => return Err("no element matches".into()),
            Some(x) => Some(x.pointer(pointer).ok_or("the element has no such value")?),
        },
    };
    let Some(v) = found else {
        return if e.absent_if_missing {
            Ok(absent())
        } else {
            Err("the answer has no value where the catalog says".into())
        };
    };
    if let Some(map) = &e.value_map {
        return v
            .as_str()
            .and_then(|t| map.get(t))
            .map(|state| Seen::State(state.clone()))
            .ok_or_else(|| "the answer has a value that the catalog does not know".into());
    }
    let text = match (e.as_.as_str(), v) {
        ("int", J::Number(n)) => n.as_i64().map(|n| n.to_string()),
        ("bool", J::Bool(b)) => Some(b.to_string()),
        ("int" | "bool", _) => None,
        (_, J::String(t)) => Some(t.clone()),
        _ => None,
    };
    text.filter(|t| widest(&e.as_).is_some_and(|c| c.accepts(t)))
        .map(Seen::Value)
        .ok_or_else(|| format!("the answer has a value that is not of the class {}", e.as_))
}

/// The class with its largest limits: an answer has no limit of its own.
fn widest(class: &str) -> Option<Class> {
    let max_len = match class {
        "int" | "bool" => None,
        "ident" => Some(128),
        "name" => Some(253),
        "label" => Some(63),
        "hex" => Some(64),
        "digits" => Some(32),
        _ => Some(2048),
    };
    let int = class == "int";
    Class::parse(
        &SlotDef {
            class: class.into(),
            max_len,
            min: int.then_some(i64::MIN),
            max: int.then_some(i64::MAX),
            values: None,
        },
        "as",
    )
    .ok()
}

/// The text at `pointer` of an identity answer.
pub(crate) fn identity_text(body: &[u8], pointer: &str) -> Result<String, String> {
    json(body)?
        .pointer(pointer)
        .and_then(J::as_str)
        .map(str::to_string)
        .ok_or_else(|| "the answer has no text where the catalog says".into())
}
