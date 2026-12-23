//! Value classes, placeholders, JSON Pointers, element paths and the XML
//! template check of plugin format 2 for external HTTPS APIs (Stage 1
//! specification §4.3, §4.7). Pure functions over text; nothing is rendered
//! or sent.

use super::format::SlotDef;
use crate::plugin::package::text_ok;
use std::collections::BTreeSet;

/// Every class name, for messages.
pub const CLASSES: &str = "ident, name, label, hex, digits, int, bool, enum or text";
const MAX_ENUM_VALUES: usize = 32;

/// A checked value class with its limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Class {
    Ident(usize),
    Name(usize),
    Label(usize),
    Hex(usize),
    Digits(usize),
    Int(i64, i64),
    Bool,
    Enum(BTreeSet<String>),
    Text(usize),
}

/// `[a-z][a-z0-9_]*`, 1..=max bytes.
pub fn lower_ident(s: &str, max: usize) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= max
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// The operand rule of format 1 (`verify::operand_ok`) with this format's
/// longer limit.
fn ident_ok(v: &str, max: usize) -> bool {
    let b = v.as_bytes();
    !b.is_empty()
        && b.len() <= max
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

/// One DNS label, `[a-z0-9-]`, no `-` at either end.
pub fn label_ok(v: &str) -> bool {
    let b = v.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// A DNS name whose labels may begin with `_`.
fn name_ok(v: &str) -> bool {
    v.split('.').all(|l| {
        let rest = l.strip_prefix('_').unwrap_or(l);
        l.len() <= 63 && label_ok(rest)
    })
}

fn enum_literal_ok(v: &str) -> bool {
    (1..=64).contains(&v.len())
        && v.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

impl Class {
    pub fn name(&self) -> &'static str {
        match self {
            Class::Ident(_) => "ident",
            Class::Name(_) => "name",
            Class::Label(_) => "label",
            Class::Hex(_) => "hex",
            Class::Digits(_) => "digits",
            Class::Int(..) => "int",
            Class::Bool => "bool",
            Class::Enum(_) => "enum",
            Class::Text(_) => "text",
        }
    }

    /// Check a definition. `key` is what the file calls the class (`class`
    /// or `kind`). The error says which key and what is allowed.
    pub fn parse(d: &SlotDef, key: &str) -> Result<Class, String> {
        let class = d.class.as_str();
        let max = match class {
            "ident" => 128,
            "name" => 253,
            "label" => 63,
            "hex" => 64,
            "digits" => 32,
            "text" => 2048,
            "int" | "bool" | "enum" => 0,
            _ => return Err(format!("{} must be {}", key, CLASSES)),
        };
        let allowed = match class {
            "int" => "min and max",
            "bool" => "no other key",
            "enum" => "values",
            _ => "max_len",
        };
        let only = |bad: bool, name: &str| -> Result<(), String> {
            if bad {
                Err(format!(
                    "{} is not a key of {} {} (allowed: {})",
                    name, key, class, allowed
                ))
            } else {
                Ok(())
            }
        };
        only(d.max_len.is_some() && max == 0, "max_len")?;
        only(d.min.is_some() && class != "int", "min")?;
        only(d.max.is_some() && class != "int", "max")?;
        only(d.values.is_some() && class != "enum", "values")?;
        let len = || -> Result<usize, String> {
            match d.max_len {
                Some(n) if n >= 1 && n <= max as i64 => Ok(n as usize),
                _ => Err(format!(
                    "{} {} needs max_len, a number from 1 to {}",
                    key, class, max
                )),
            }
        };
        Ok(match class {
            "ident" => Class::Ident(len()?),
            "name" => Class::Name(len()?),
            "label" => Class::Label(len()?),
            "hex" => Class::Hex(len()?),
            "digits" => Class::Digits(len()?),
            "text" => Class::Text(len()?),
            "bool" => Class::Bool,
            "int" => match (d.min, d.max) {
                (Some(a), Some(b)) if a <= b => Class::Int(a, b),
                _ => {
                    return Err(format!(
                        "{} int needs min and max, with min not above max",
                        key
                    ))
                }
            },
            _ => {
                let v = d.values.as_deref().unwrap_or(&[]);
                let set: BTreeSet<String> = v.iter().cloned().collect();
                if v.is_empty()
                    || v.len() > MAX_ENUM_VALUES
                    || set.len() != v.len()
                    || !v.iter().all(|x| enum_literal_ok(x))
                {
                    return Err(format!(
                        "{} enum needs values: 1 to {} different texts of 1 to 64 letters, digits, '.', '_' or '-'",
                        key, MAX_ENUM_VALUES
                    ));
                }
                Class::Enum(set)
            }
        })
    }

    /// Whether this text is a value of the class.
    pub fn accepts(&self, v: &str) -> bool {
        match self {
            Class::Ident(m) => ident_ok(v, *m),
            Class::Name(m) => v.len() <= *m && name_ok(v),
            Class::Label(m) => v.len() <= *m && label_ok(v),
            Class::Hex(m) => {
                (1..=*m).contains(&v.len())
                    && v.bytes()
                        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            }
            Class::Digits(m) => {
                (1..=*m).contains(&v.len()) && v.bytes().all(|c| c.is_ascii_digit())
            }
            Class::Int(a, b) => v
                .parse::<i64>()
                .is_ok_and(|n| n.to_string() == v && n >= *a && n <= *b),
            Class::Bool => v == "true" || v == "false",
            Class::Enum(s) => s.contains(v),
            Class::Text(m) => !v.is_empty() && v.len() <= *m && text_ok(v),
        }
    }

    /// Whether every value of `self` (a field) may fill `slot`; the error
    /// says what does not fit.
    pub fn fits(&self, slot: &Class) -> Result<(), String> {
        let len = |a: usize, b: usize| {
            if a <= b {
                Ok(())
            } else {
                Err(format!("its max_len {} is larger than the slot's {}", a, b))
            }
        };
        match (self, slot) {
            (Class::Ident(a), Class::Ident(b))
            | (Class::Name(a), Class::Name(b))
            | (Class::Label(a), Class::Label(b))
            | (Class::Hex(a), Class::Hex(b))
            | (Class::Digits(a), Class::Digits(b))
            | (Class::Text(a), Class::Text(b)) => len(*a, *b),
            (Class::Int(a, b), Class::Int(c, d)) => {
                if a >= c && b <= d {
                    Ok(())
                } else {
                    Err(format!(
                        "its range {} to {} is wider than the slot's {} to {}",
                        a, b, c, d
                    ))
                }
            }
            (Class::Bool, Class::Bool) => Ok(()),
            (Class::Enum(a), Class::Enum(b)) => match a.difference(b).next() {
                None => Ok(()),
                Some(x) => Err(format!("its value \"{}\" is not a value of the slot", x)),
            },
            (Class::Enum(a), Class::Ident(m)) => match a.iter().find(|x| !ident_ok(x, *m)) {
                None => Ok(()),
                Some(x) => Err(format!(
                    "its value \"{}\" is not an ident of at most {} bytes",
                    x, m
                )),
            },
            _ => Err(format!(
                "its kind {} does not match the slot's class {}{}",
                self.name(),
                slot.name(),
                if matches!(slot, Class::Ident(_)) {
                    " (allowed: ident or enum)"
                } else {
                    ""
                }
            )),
        }
    }

    /// The canonical form, for the operation digest.
    pub fn canonical(&self) -> serde_json::Value {
        use serde_json::json;
        match self {
            Class::Ident(m)
            | Class::Name(m)
            | Class::Label(m)
            | Class::Hex(m)
            | Class::Digits(m)
            | Class::Text(m) => json!({"class": self.name(), "max_len": m}),
            Class::Int(a, b) => json!({"class": "int", "min": a, "max": b}),
            Class::Bool => json!({"class": "bool"}),
            Class::Enum(v) => json!({"class": "enum", "values": v}),
        }
    }

    /// One line for people: `hex, at most 32`.
    pub fn shown(&self) -> String {
        match self {
            Class::Int(a, b) => format!("int {} to {}", a, b),
            Class::Bool => "bool".into(),
            Class::Enum(v) => format!(
                "enum({})",
                v.iter().map(String::as_str).collect::<Vec<_>>().join("|")
            ),
            Class::Ident(m)
            | Class::Name(m)
            | Class::Label(m)
            | Class::Hex(m)
            | Class::Digits(m)
            | Class::Text(m) => format!("{}, at most {}", self.name(), m),
        }
    }
}

// ---------------------------------------------------------------------------
// Placeholders
// ---------------------------------------------------------------------------

/// One part of a template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    Literal(String),
    /// `{name}`
    Slot(String),
    /// `{bind.name}`
    Bind(String),
}

/// Split a text into literals and placeholders. A brace that is not part of
/// a placeholder is refused (a literal brace is not possible in this
/// version).
pub fn parts(s: &str) -> Result<Vec<Part>, String> {
    const HOW: &str = "a placeholder is {slot} or {bind.name}, and a literal brace is not possible";
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find(['{', '}']) {
        if rest.as_bytes()[i] == b'}' {
            return Err(HOW.into());
        }
        let end = rest[i..].find('}').ok_or_else(|| HOW.to_string())? + i;
        if i > 0 {
            out.push(Part::Literal(rest[..i].to_string()));
        }
        let name = &rest[i + 1..end];
        out.push(match name.strip_prefix("bind.") {
            Some(b) if lower_ident(b, 32) => Part::Bind(b.to_string()),
            None if lower_ident(name, 32) => Part::Slot(name.to_string()),
            _ => return Err(HOW.into()),
        });
        rest = &rest[end + 1..];
    }
    if !rest.is_empty() {
        out.push(Part::Literal(rest.to_string()));
    }
    Ok(out)
}

/// A value that is a literal without placeholders, or one whole placeholder.
pub fn whole(s: &str) -> Result<Part, String> {
    let mut p = parts(s)?;
    match p.len() {
        0 => Ok(Part::Literal(String::new())),
        1 => Ok(p.remove(0)),
        _ => Err("a placeholder must be the whole value here".into()),
    }
}

// ---------------------------------------------------------------------------
// Places in an answer
// ---------------------------------------------------------------------------

/// A JSON Pointer (RFC 6901) to something below the root.
pub fn pointer_ok(p: &str) -> bool {
    p.starts_with('/')
        && p.len() <= 256
        && text_ok(p)
        && !p.contains(['{', '}'])
        && p.split('~')
            .skip(1)
            .all(|r| r.starts_with('0') || r.starts_with('1'))
}

/// An element name without a namespace prefix.
pub fn element_ok(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

/// `Root/Child`, at most 8 element names.
pub fn element_path_ok(p: &str) -> bool {
    p.split('/').count() <= 8 && p.split('/').all(element_ok)
}

// ---------------------------------------------------------------------------
// XML templates
// ---------------------------------------------------------------------------

/// White space of XML 1.0. Rust's `trim` would also take U+00A0 or U+3000.
const XML_SPACE: [char; 4] = [' ', '\t', '\r', '\n'];

/// Check a literal XML template and return its placeholders. Not an XML
/// parser for answers: it accepts only the small form a request body needs
/// (one root, elements, attributes with literal values, text, the five
/// predefined entities).
pub fn xml_template(t: &str) -> Result<Vec<Part>, String> {
    if t.chars()
        .any(|c| !matches!(c, '\n' | '\r' | '\t') && !text_ok(c.encode_utf8(&mut [0; 4])))
    {
        return Err("a control or bidirectional formatting character is not allowed".into());
    }
    if t.contains(['\u{fffe}', '\u{ffff}']) {
        return Err("U+FFFE and U+FFFF are not characters of XML".into());
    }
    let mut found = Vec::new();
    let mut open: Vec<&str> = Vec::new();
    let mut roots = 0usize;
    let mut rest = t;
    loop {
        let lt = rest.find('<').unwrap_or(rest.len());
        let text = &rest[..lt];
        if open.is_empty() {
            if !text.trim_matches(XML_SPACE).is_empty() {
                return Err("text outside the root element".into());
            }
        } else {
            for p in parts(text)? {
                match p {
                    Part::Literal(l) => xml_text(&l)?,
                    p => found.push(p),
                }
            }
        }
        if lt == rest.len() {
            break;
        }
        rest = &rest[lt + 1..];
        if rest.starts_with('?') {
            return Err("a processing instruction or XML declaration is not allowed".into());
        }
        if rest.starts_with('!') {
            return Err("a DTD, CDATA section or comment is not allowed".into());
        }
        if let Some(r) = rest.strip_prefix('/') {
            let end = r.find('>').ok_or("an element is not closed with '>'")?;
            let name = r[..end].trim_end_matches(XML_SPACE);
            if open.pop() != Some(name) {
                return Err("the end tags do not match the start tags".into());
            }
            rest = &r[end + 1..];
            continue;
        }
        if open.is_empty() {
            roots += 1;
            if roots > 1 {
                return Err("more than one root element".into());
            }
        }
        let (name, closed, after) = xml_start_tag(rest)?;
        if !closed {
            open.push(name);
        }
        rest = after;
    }
    if !open.is_empty() {
        return Err("an element has no end tag".into());
    }
    if roots == 0 {
        return Err("there is no root element".into());
    }
    Ok(found)
}

fn xml_text(l: &str) -> Result<(), String> {
    if l.contains("]]>") {
        return Err("\"]]>\" is not allowed in text".into());
    }
    let mut rest = l;
    while let Some(i) = rest.find('&') {
        rest = &rest[i + 1..];
        let known = ["lt;", "gt;", "amp;", "quot;", "apos;"]
            .iter()
            .find(|e| rest.starts_with(**e))
            .ok_or("only the entities &lt; &gt; &amp; &quot; &apos; are allowed")?;
        rest = &rest[known.len()..];
    }
    Ok(())
}

/// A name with an optional namespace prefix at the start of `s`.
fn xml_name(s: &str) -> Result<(&str, &str), String> {
    let end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | ':')))
        .unwrap_or(s.len());
    let (name, rest) = s.split_at(end);
    let mut p = name.split(':');
    let ok = p.by_ref().take(2).all(element_ok) && p.next().is_none();
    if !ok {
        return Err(
            "an element or attribute name is not valid (or a placeholder is outside element text)"
                .into(),
        );
    }
    Ok((name, rest))
}

/// The start tag after `<`: its name, whether it closes itself, and what
/// follows the tag.
fn xml_start_tag(s: &str) -> Result<(&str, bool, &str), String> {
    let (name, mut rest) = xml_name(s)?;
    let mut seen = BTreeSet::new();
    loop {
        let trimmed = rest.trim_start_matches(XML_SPACE);
        if let Some(r) = trimmed.strip_prefix("/>") {
            return Ok((name, true, r));
        }
        if let Some(r) = trimmed.strip_prefix('>') {
            return Ok((name, false, r));
        }
        if trimmed.len() == rest.len() || trimmed.is_empty() {
            return Err(
                "a start tag is not valid (or a placeholder is outside element text)".into(),
            );
        }
        let (attr, r) = xml_name(trimmed)?;
        if !seen.insert(attr) {
            return Err("an attribute appears twice".into());
        }
        let r = r
            .trim_start_matches(XML_SPACE)
            .strip_prefix('=')
            .ok_or("an attribute has no value")?
            .trim_start_matches(XML_SPACE);
        let quote = r
            .chars()
            .next()
            .filter(|c| matches!(c, '"' | '\''))
            .ok_or("an attribute value is not quoted")?;
        let end = r[1..]
            .find(quote)
            .ok_or("an attribute value is not closed")?
            + 1;
        let value = &r[1..end];
        if value.contains('<') || value.contains(['{', '}']) {
            return Err("an attribute value may not contain '<' or a placeholder".into());
        }
        xml_text(value)?;
        rest = &r[end + 1..];
    }
}
