//! Converter-only YAML reader for Ansible playbooks (design
//! `docs/design/v1.22.0/ansible-convert.md` §3).
//!
//! Built on the existing `saphyr-parser` event API (no new dependency). It
//! keeps what the converter needs and the recipe reader (`crate::yaml`)
//! throws away: the line of every node, the scalar style and whether a node
//! carried a tag. Scalars are kept as text; [`classify_plain`] resolves a
//! plain scalar the way YAML 1.1 (PyYAML, which Ansible uses) would, so the
//! converter can tell `yes` (a boolean to Ansible) from `"yes"` (a string).
//!
//! Refused with a fixed message (the content is never shown): several
//! documents, anchors and aliases, merge keys, duplicate or non-scalar or
//! tagged mapping keys, nesting deeper than [`MAX_DEPTH`], more than
//! [`MAX_NODES`] nodes, and a scalar longer than [`MAX_SCALAR`] bytes.

use saphyr_parser::{Event, Parser, ScalarStyle};

/// Most nested sequences and mappings accepted.
pub const MAX_DEPTH: usize = 32;
/// Most nodes (scalars, sequences, mappings) in one document.
pub const MAX_NODES: usize = 200_000;
/// Longest scalar accepted, in bytes.
pub const MAX_SCALAR: usize = 256 * 1024;

/// How a scalar was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Style {
    /// A plain scalar: its type depends on YAML 1.1 resolution.
    Plain,
    /// Single- or double-quoted: always a string.
    Quoted,
    /// A literal (`|`) or folded (`>`) block: always a string.
    Block,
}

/// One node of the document.
#[derive(Debug, Clone)]
pub enum Node {
    Scalar {
        text: String,
        style: Style,
        tagged: bool,
        line: usize,
    },
    Seq {
        items: Vec<Node>,
        tagged: bool,
        line: usize,
    },
    Map {
        entries: Vec<(String, Node)>,
        tagged: bool,
        line: usize,
    },
}

impl Node {
    pub fn line(&self) -> usize {
        match self {
            Node::Scalar { line, .. } | Node::Seq { line, .. } | Node::Map { line, .. } => *line,
        }
    }

    pub fn tagged(&self) -> bool {
        match self {
            Node::Scalar { tagged, .. } | Node::Seq { tagged, .. } | Node::Map { tagged, .. } => {
                *tagged
            }
        }
    }

    /// The entries of a mapping, or `None`.
    pub fn as_map(&self) -> Option<&[(String, Node)]> {
        match self {
            Node::Map { entries, .. } => Some(entries),
            _ => None,
        }
    }

    /// The items of a sequence, or `None`.
    pub fn as_seq(&self) -> Option<&[Node]> {
        match self {
            Node::Seq { items, .. } => Some(items),
            _ => None,
        }
    }

    /// True when this node or anything below it carries a tag.
    pub fn any_tagged(&self) -> bool {
        if self.tagged() {
            return true;
        }
        match self {
            Node::Scalar { .. } => false,
            Node::Seq { items, .. } => items.iter().any(Node::any_tagged),
            Node::Map { entries, .. } => entries.iter().any(|(_, v)| v.any_tagged()),
        }
    }

    /// True when a key or scalar at or below this node holds Jinja2 syntax.
    pub fn any_jinja(&self) -> bool {
        match self {
            Node::Scalar { text, .. } => has_jinja(text),
            Node::Seq { items, .. } => items.iter().any(Node::any_jinja),
            Node::Map { entries, .. } => entries.iter().any(|(k, v)| has_jinja(k) || v.any_jinja()),
        }
    }
}

/// `{{`, `{%` or `{#`: text Ansible would hand to Jinja2.
pub fn has_jinja(s: &str) -> bool {
    s.contains("{{") || s.contains("{%") || s.contains("{#")
}

/// What a plain scalar is under YAML 1.1 (PyYAML's resolver).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plain {
    Null,
    Bool(bool),
    /// A decimal integer written without `_` or a leading `+` (the text is
    /// the canonical decimal form).
    Decimal(i64),
    /// An octal integer written with a leading zero (`0644`).
    Octal(u64),
    /// Anything else YAML 1.1 does not read as a string: other integer forms
    /// (hex, binary, `_`, sexagesimal), floats, timestamps, merge keys.
    NotString,
    /// A string.
    Str,
}

const TRUE_11: &[&str] = &[
    "yes", "Yes", "YES", "true", "True", "TRUE", "on", "On", "ON",
];
const FALSE_11: &[&str] = &[
    "no", "No", "NO", "false", "False", "FALSE", "off", "Off", "OFF",
];

/// Resolve a plain scalar as YAML 1.1 would (conservatively: a form that
/// might not be a string is never reported as [`Plain::Str`]).
pub fn classify_plain(s: &str) -> Plain {
    if matches!(s, "" | "~" | "null" | "Null" | "NULL") {
        return Plain::Null;
    }
    if TRUE_11.contains(&s) {
        return Plain::Bool(true);
    }
    if FALSE_11.contains(&s) {
        return Plain::Bool(false);
    }
    if s == "<<" || s == "=" {
        return Plain::NotString;
    }
    let (sign, body) = match s.as_bytes()[0] {
        b'+' | b'-' => (true, &s[1..]),
        _ => (false, s),
    };
    let digits = |t: &str, ok: fn(u8) -> bool| !t.is_empty() && t.bytes().all(ok);
    // Octal (YAML 1.1: a leading zero).
    if body.len() > 1
        && body.starts_with('0')
        && digits(&body[1..], |b| matches!(b, b'0'..=b'7' | b'_'))
    {
        if !sign && !body.contains('_') {
            if let Ok(v) = u64::from_str_radix(&body[1..], 8) {
                return Plain::Octal(v);
            }
        }
        return Plain::NotString;
    }
    // Decimal.
    if body == "0"
        || (body.starts_with(|c: char| c.is_ascii_digit() && c != '0')
            && digits(body, |b| b.is_ascii_digit() || b == b'_'))
    {
        if !body.contains('_') && !s.starts_with('+') {
            if let Ok(v) = s.parse::<i64>() {
                return Plain::Decimal(v);
            }
        }
        return Plain::NotString;
    }
    // Hex, binary.
    for p in ["0x", "0b"] {
        if let Some(rest) = body.strip_prefix(p) {
            if digits(rest, |b| b.is_ascii_hexdigit() || b == b'_') {
                return Plain::NotString;
            }
        }
    }
    // Sexagesimal integers and floats (`1:30`, `1:30.5`).
    if body.contains(':')
        && body.starts_with(|c: char| c.is_ascii_digit())
        && body
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b':' | b'_' | b'.'))
    {
        return Plain::NotString;
    }
    // Floats: `1.5`, `.5`, `1.`, `1.5e+3`, `.inf`, `.nan`.
    if matches!(body, ".inf" | ".Inf" | ".INF") || matches!(s, ".nan" | ".NaN" | ".NAN") {
        return Plain::NotString;
    }
    if body.contains('.') {
        let (mant, exp) = match body.find(['e', 'E']) {
            Some(i) => (&body[..i], Some(&body[i + 1..])),
            None => (body, None),
        };
        let mant_ok = mant
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'_'))
            // Two dots or more (an address, a version) are never a number:
            // YAML 1.1 as PyYAML reads it has one dot in a float.
            && mant.bytes().filter(|b| *b == b'.').count() == 1
            && mant.bytes().any(|b| b.is_ascii_digit());
        let exp_ok = exp.is_none_or(|e| {
            e.len() > 1
                && matches!(e.as_bytes()[0], b'+' | b'-')
                && digits(&e[1..], |b| b.is_ascii_digit())
        });
        if mant_ok && exp_ok {
            return Plain::NotString;
        }
    }
    // Timestamps (`2001-12-14`, `2001-12-14t21:59:43.10-05:00`).
    let b = s.as_bytes();
    if b.len() >= 8
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5].is_ascii_digit()
    {
        return Plain::NotString;
    }
    Plain::Str
}

fn err(msg: &str) -> String {
    msg.to_string()
}

/// Parse one YAML document. The error is a fixed message (with a line
/// number where useful) that never quotes the input.
pub fn parse(input: &str) -> Result<Node, String> {
    let mut parser = Parser::new_from_str(input);
    let mut events: Vec<(Event<'_>, usize)> = Vec::new();
    let mut depth = 0usize;
    let mut nodes = 0usize;
    loop {
        match parser.next_event() {
            Some(Ok((ev, span))) => {
                let line = span.start.line();
                match &ev {
                    Event::SequenceStart(..) | Event::MappingStart(..) => {
                        depth += 1;
                        nodes += 1;
                        if depth > MAX_DEPTH {
                            return Err(format!(
                                "the YAML nesting is deeper than {} levels (line {})",
                                MAX_DEPTH, line
                            ));
                        }
                    }
                    Event::SequenceEnd | Event::MappingEnd => depth = depth.saturating_sub(1),
                    Event::Scalar(v, ..) => {
                        nodes += 1;
                        if v.len() > MAX_SCALAR {
                            return Err(format!(
                                "a YAML value is longer than {} bytes (line {})",
                                MAX_SCALAR, line
                            ));
                        }
                    }
                    Event::Alias(_) => {
                        return Err(format!(
                            "YAML aliases are not supported by the converter (line {})",
                            line
                        ))
                    }
                    _ => {}
                }
                if nodes > MAX_NODES {
                    return Err(format!(
                        "the YAML document has more than {} nodes",
                        MAX_NODES
                    ));
                }
                events.push((ev, line));
            }
            Some(Err(e)) => {
                let m = e.marker();
                return Err(format!(
                    "the YAML could not be parsed (line {}, column {})",
                    m.line(),
                    m.col() + 1
                ));
            }
            None => break,
        }
    }
    let mut r = Reader { events, pos: 0 };
    r.stream()
}

struct Reader<'a> {
    events: Vec<(Event<'a>, usize)>,
    pos: usize,
}

impl<'a> Reader<'a> {
    fn next(&mut self) -> Result<(Event<'a>, usize), String> {
        let e = self
            .events
            .get(self.pos)
            .cloned()
            .ok_or_else(|| err("the YAML stream ended unexpectedly"))?;
        self.pos += 1;
        Ok(e)
    }

    fn stream(&mut self) -> Result<Node, String> {
        match self.next()?.0 {
            Event::StreamStart => {}
            _ => return Err(err("the YAML stream does not start correctly")),
        }
        let mut docs = Vec::new();
        loop {
            match self.next()?.0 {
                Event::DocumentStart(_) => {
                    let n = self.node()?;
                    match self.next()?.0 {
                        Event::DocumentEnd => {}
                        _ => return Err(err("the YAML document does not end correctly")),
                    }
                    docs.push(n);
                }
                Event::StreamEnd => break,
                Event::Nothing => continue,
                _ => return Err(err("the YAML stream holds an unexpected event")),
            }
        }
        match docs.len() {
            0 => Err(err("the file holds no YAML document")),
            1 => Ok(docs.pop().unwrap_or_else(|| unreachable!())),
            _ => Err(err(
                "the file holds more than one YAML document; convert one playbook document at a time",
            )),
        }
    }

    fn node(&mut self) -> Result<Node, String> {
        let (ev, line) = self.next()?;
        match ev {
            Event::Scalar(v, style, anchor, tag) => {
                if anchor != 0 {
                    return Err(format!(
                        "YAML anchors are not supported by the converter (line {})",
                        line
                    ));
                }
                let style = match style {
                    ScalarStyle::Plain => Style::Plain,
                    ScalarStyle::SingleQuoted | ScalarStyle::DoubleQuoted => Style::Quoted,
                    _ => Style::Block,
                };
                Ok(Node::Scalar {
                    text: v.into_owned(),
                    style,
                    tagged: tag.is_some(),
                    line,
                })
            }
            Event::SequenceStart(anchor, tag) => {
                if anchor != 0 {
                    return Err(format!(
                        "YAML anchors are not supported by the converter (line {})",
                        line
                    ));
                }
                let mut items = Vec::new();
                loop {
                    if matches!(self.events.get(self.pos), Some((Event::SequenceEnd, _))) {
                        self.pos += 1;
                        break;
                    }
                    items.push(self.node()?);
                }
                Ok(Node::Seq {
                    items,
                    tagged: tag.is_some(),
                    line,
                })
            }
            Event::MappingStart(anchor, tag) => {
                if anchor != 0 {
                    return Err(format!(
                        "YAML anchors are not supported by the converter (line {})",
                        line
                    ));
                }
                let mut entries: Vec<(String, Node)> = Vec::new();
                loop {
                    if matches!(self.events.get(self.pos), Some((Event::MappingEnd, _))) {
                        self.pos += 1;
                        break;
                    }
                    let k = self.node()?;
                    let key = match k {
                        Node::Scalar {
                            text,
                            style,
                            tagged: false,
                            line: kl,
                        } => {
                            if style == Style::Plain && text == "<<" {
                                return Err(format!(
                                    "YAML merge keys are not supported by the converter (line {})",
                                    kl
                                ));
                            }
                            if entries.iter().any(|(e, _)| *e == text) {
                                return Err(format!(
                                    "a mapping repeats a key (line {}); Ansible would silently use the last one, the converter refuses",
                                    kl
                                ));
                            }
                            text
                        }
                        other => {
                            return Err(format!(
                                "a mapping key is not a plain or quoted string (line {})",
                                other.line()
                            ))
                        }
                    };
                    let v = self.node()?;
                    entries.push((key, v));
                }
                Ok(Node::Map {
                    entries,
                    tagged: tag.is_some(),
                    line,
                })
            }
            Event::Alias(_) => Err(format!(
                "YAML aliases are not supported by the converter (line {})",
                line
            )),
            _ => Err(format!("unexpected YAML structure (line {})", line)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml11_resolution() {
        assert_eq!(classify_plain("yes"), Plain::Bool(true));
        assert_eq!(classify_plain("Off"), Plain::Bool(false));
        assert_eq!(classify_plain("0644"), Plain::Octal(0o644));
        assert_eq!(classify_plain("644"), Plain::Decimal(644));
        assert_eq!(classify_plain("-3"), Plain::Decimal(-3));
        assert_eq!(classify_plain("+3"), Plain::NotString);
        assert_eq!(classify_plain("1_000"), Plain::NotString);
        assert_eq!(classify_plain("0x1f"), Plain::NotString);
        assert_eq!(classify_plain("1:30"), Plain::NotString);
        assert_eq!(classify_plain("1.5"), Plain::NotString);
        assert_eq!(classify_plain(".5"), Plain::NotString);
        assert_eq!(classify_plain("192.0.2.1"), Plain::Str);
        assert_eq!(classify_plain("1.2.3"), Plain::Str);
        assert_eq!(classify_plain("1.2."), Plain::Str);
        assert_eq!(classify_plain("1.5e+3"), Plain::NotString);
        assert_eq!(classify_plain(".inf"), Plain::NotString);
        assert_eq!(classify_plain("2001-12-14"), Plain::NotString);
        assert_eq!(classify_plain("~"), Plain::Null);
        assert_eq!(classify_plain("nginx"), Plain::Str);
        assert_eq!(classify_plain("389-ds-base"), Plain::Str);
        assert_eq!(classify_plain("python3.11"), Plain::Str);
        assert_eq!(classify_plain("y"), Plain::Str);
        assert_eq!(classify_plain("1e3"), Plain::Str);
        assert_eq!(classify_plain("/etc/motd"), Plain::Str);
    }

    #[test]
    fn refusals() {
        assert!(parse("a: &x 1\nb: *x\n").is_err());
        assert!(parse("a: 1\na: 2\n").is_err());
        assert!(parse("--- 1\n--- 2\n").is_err());
        assert!(parse("a: {<<: {b: 1}}\n").is_err());
        assert!(parse("? [a]\n: 1\n").is_err());
        let deep = format!("{}1{}", "[".repeat(40), "]".repeat(40));
        assert!(parse(&deep).unwrap_err().contains("deeper"));
        let n = parse("- name: x\n  copy:\n    content: !vault |\n      abc\n").unwrap();
        assert!(n.any_tagged());
        assert_eq!(n.as_seq().unwrap()[0].line(), 1);
    }
}
