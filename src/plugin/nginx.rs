//! Core renderer `render.nginx@1` (v1.18.0 P3; plugin-platform §3.2, §7.2).
//!
//! The Nginx plugin is data: it names this renderer (`render =
//! "nginx.server"`) and declares the renderer's fields with documentation;
//! this module is the only code that writes Nginx syntax. It renders one
//! `server {}` block from typed, already checked values and writes only the
//! directives listed here (`listen`, `server_name`, `root`, `index`,
//! `autoindex`). Every value is written as one unquoted token whose
//! characters cannot end a directive, open a block, start a comment, quote,
//! escape or expand a variable (checked again here, independent of the field
//! kinds). Nothing here reads a file or contacts a target.
//!
//! The include dialect of the Nginx family (for the staged tree and the
//! placement rules, `include.rs`) is also fixed here: `include`, managed
//! include in the `http` context, relative includes resolved against the
//! directory of the main file (PoC T2), a literal argument always a file.

use super::fields::{Kind, Scalar};
use super::include::{DialectSpec, Family};
use crate::value::Value;
use std::collections::BTreeMap;

/// The renderer name a plugin's `[type.config]` uses.
pub const RENDER_SERVER: &str = "nginx.server";

/// A field the renderer reads: name, kind shape, required.
#[derive(Debug, Clone, Copy)]
pub struct RenderField {
    pub name: &'static str,
    pub shape: Shape,
    pub required: bool,
}

/// The kind shapes the renderer accepts for its fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    Name,
    PortList,
    IdentList,
    PathUnder,
    Bool,
    /// v1.18.0 P4-R1: a list of `redirect` records.
    RedirectList,
    /// v1.18.0 P4-R1: a list of `proxy` records.
    ProxyList,
}

impl Shape {
    pub fn matches(self, k: &Kind) -> bool {
        match (self, k) {
            (Shape::Name, Kind::Scalar(Scalar::Name { .. })) => true,
            (
                Shape::PortList,
                Kind::List {
                    of: Scalar::Int { min, max },
                    ..
                },
            ) => *min >= 1 && *max <= 65535,
            (
                Shape::IdentList,
                Kind::List {
                    of: Scalar::Ident { .. },
                    ..
                },
            ) => true,
            (Shape::PathUnder, Kind::Scalar(Scalar::PathUnder { .. })) => true,
            (Shape::Bool, Kind::Scalar(Scalar::Bool)) => true,
            (
                Shape::RedirectList,
                Kind::List {
                    of: Scalar::Redirect,
                    max_items,
                },
            ) => *max_items <= 16,
            (
                Shape::ProxyList,
                Kind::List {
                    of: Scalar::Proxy,
                    max_items,
                },
            ) => *max_items <= 16,
            _ => false,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Shape::Name => "name",
            Shape::PortList => "list of int within 1..65535",
            Shape::IdentList => "list of ident",
            Shape::PathUnder => "path_under",
            Shape::Bool => "bool",
            Shape::RedirectList => "list of redirect (at most 16)",
            Shape::ProxyList => "list of proxy (at most 16)",
        }
    }
}

/// The fields of `nginx.server`. A type that uses the renderer declares
/// exactly these names (each with its documentation); the required ones
/// without `optional`.
pub const SERVER_FIELDS: &[RenderField] = &[
    RenderField {
        name: "name",
        shape: Shape::Name,
        required: true,
    },
    RenderField {
        name: "listen",
        shape: Shape::PortList,
        required: true,
    },
    RenderField {
        name: "root",
        shape: Shape::PathUnder,
        required: true,
    },
    RenderField {
        name: "server_name",
        shape: Shape::IdentList,
        required: false,
    },
    RenderField {
        name: "index",
        shape: Shape::IdentList,
        required: false,
    },
    RenderField {
        name: "ipv6",
        shape: Shape::Bool,
        required: false,
    },
    RenderField {
        name: "autoindex",
        shape: Shape::Bool,
        required: false,
    },
];

/// The first line of every rendered file.
pub const HEADER: &str =
    "# Managed by Sinter (Nginx plugin). Changes made here are replaced on the next apply.\n";

/// One token Nginx reads as a plain word: no whitespace, `;`, `{`, `}`,
/// `#`, quotes, `\`, `$` or control characters, not empty.
fn plain_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 1024
        && s.bytes().all(|b| {
            b.is_ascii_graphic()
                && !matches!(b, b';' | b'{' | b'}' | b'#' | b'"' | b'\'' | b'\\' | b'$')
        })
}

/// A server name: labels of letters, digits, `-` and `_` separated by
/// single dots; no leading or trailing dot or `-` (no wildcard, no regex).
pub(crate) fn server_name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// An index file name: a plain file name, no `/`.
fn index_ok(s: &str) -> bool {
    plain_token(s) && !s.contains('/') && s != "." && s != ".."
}

pub(crate) fn strs<'a>(v: Option<&'a Value>, field: &str) -> Result<Vec<&'a str>, String> {
    match v {
        None => Ok(Vec::new()),
        Some(Value::List(items)) => items
            .iter()
            .map(|i| match i {
                Value::Str(s) => Ok(s.as_str()),
                _ => Err(format!("field {} has a value of the wrong type", field)),
            })
            .collect(),
        Some(_) => Err(format!("field {} has a value of the wrong type", field)),
    }
}

pub(crate) fn flag(v: Option<&Value>, field: &str) -> Result<bool, String> {
    match v {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("field {} has a value of the wrong type", field)),
    }
}

/// Render the server file from checked values (defaults applied). The error
/// names the field, never the value.
pub fn render_server(values: &BTreeMap<String, Value>) -> Result<Vec<u8>, String> {
    let ports: Vec<i64> = match values.get("listen") {
        Some(Value::List(items)) if !items.is_empty() => items
            .iter()
            .map(|i| match i {
                Value::Int(p) if (1..=65535).contains(p) => Ok(*p),
                _ => Err("field listen needs ports 1..65535".to_string()),
            })
            .collect::<Result<_, _>>()?,
        _ => return Err("field listen needs at least one port".to_string()),
    };
    let mut seen = ports.clone();
    seen.sort_unstable();
    seen.dedup();
    if seen.len() != ports.len() {
        return Err("field listen names a port twice".to_string());
    }
    let root = match values.get("root") {
        Some(Value::Str(s)) if plain_token(s) && super::fields::path_syntax_ok(s) => s.as_str(),
        _ => return Err("field root is required and must be a normal absolute path".to_string()),
    };
    let names = strs(values.get("server_name"), "server_name")?;
    if let Some(bad) = names.iter().position(|n| !server_name_ok(n)) {
        return Err(format!(
            "field server_name item {} is not a host name (letters, digits, - and _ in dot-separated labels)",
            bad + 1
        ));
    }
    let index = strs(values.get("index"), "index")?;
    if let Some(bad) = index.iter().position(|n| !index_ok(n)) {
        return Err(format!("field index item {} is not a file name", bad + 1));
    }
    let ipv6 = flag(values.get("ipv6"), "ipv6")?;
    let autoindex = flag(values.get("autoindex"), "autoindex")?;
    let mut out = String::from(HEADER);
    out.push_str("server {\n");
    for p in &ports {
        out.push_str(&format!("    listen {};\n", p));
        if ipv6 {
            out.push_str(&format!("    listen [::]:{};\n", p));
        }
    }
    if !names.is_empty() {
        out.push_str(&format!("    server_name {};\n", names.join(" ")));
    }
    out.push_str(&format!("    root {};\n", root));
    if !index.is_empty() {
        out.push_str(&format!("    index {};\n", index.join(" ")));
    }
    if autoindex {
        out.push_str("    autoindex on;\n");
    }
    out.push_str("}\n");
    Ok(out.into_bytes())
}

/// The Nginx include dialect for a main file at `main_conf`.
pub fn dialect(main_conf: &str) -> DialectSpec {
    let base = match main_conf.rsplit_once('/') {
        Some(("", _)) | None => "/".to_string(),
        Some((d, _)) => d.to_string(),
    };
    DialectSpec {
        family: Family::Block,
        directives: vec!["include".to_string()],
        // The managed include of conf.d is inside `http` on every supported
        // distribution (EL and Debian/Ubuntu packages).
        contexts: vec![vec!["http".to_string()]],
        relative_base: base,
        literal_may_be_directory: false,
        relative_in_tree: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vals(pairs: &[(&str, Value)]) -> BTreeMap<String, Value> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect()
    }
    fn s(v: &str) -> Value {
        Value::Str(v.into())
    }
    fn l(v: &[&str]) -> Value {
        Value::List(v.iter().map(|x| s(x)).collect())
    }

    #[test]
    fn renders_a_fixed_server_block_deterministically() {
        let v = vals(&[
            ("name", s("docs")),
            (
                "listen",
                Value::List(vec![Value::Int(80), Value::Int(8080)]),
            ),
            ("server_name", l(&["docs.example.org", "www_1.example.org"])),
            ("root", s("/var/www/docs")),
            ("index", l(&["index.html"])),
            ("ipv6", Value::Bool(true)),
            ("autoindex", Value::Bool(false)),
        ]);
        let a = render_server(&v).unwrap();
        assert_eq!(a, render_server(&v).unwrap());
        assert_eq!(
            String::from_utf8(a).unwrap(),
            format!(
                "{}server {{\n    listen 80;\n    listen [::]:80;\n    listen 8080;\n    listen [::]:8080;\n    server_name docs.example.org www_1.example.org;\n    root /var/www/docs;\n    index index.html;\n}}\n",
                HEADER
            )
        );
        let min = render_server(&vals(&[
            ("listen", Value::List(vec![Value::Int(81)])),
            ("root", s("/var/www/a")),
            ("autoindex", Value::Bool(true)),
        ]))
        .unwrap();
        assert_eq!(
            String::from_utf8(min).unwrap(),
            format!(
                "{}server {{\n    listen 81;\n    root /var/www/a;\n    autoindex on;\n}}\n",
                HEADER
            )
        );
    }

    #[test]
    fn refuses_values_that_could_change_the_syntax() {
        let base = || {
            vals(&[
                ("listen", Value::List(vec![Value::Int(80)])),
                ("root", s("/var/www/a")),
            ])
        };
        let cases: Vec<(&str, Value)> = vec![
            ("listen", Value::List(vec![])),
            ("listen", Value::List(vec![Value::Int(0)])),
            ("listen", Value::List(vec![Value::Int(65536)])),
            ("listen", Value::List(vec![Value::Int(80), Value::Int(80)])),
            ("listen", s("80")),
            ("root", s("/var/www/a;b")),
            ("root", s("var/www")),
            ("root", s("/var/www/a b")),
            ("server_name", l(&["a;b"])),
            ("server_name", l(&["a b"])),
            ("server_name", l(&["*.example.org"])),
            ("server_name", l(&[".example.org"])),
            ("server_name", l(&["a..b"])),
            ("server_name", l(&["~^re$"])),
            ("server_name", l(&["a}b"])),
            ("index", l(&["a/b"])),
            ("index", l(&["$uri"])),
            ("index", l(&["a#b"])),
            ("ipv6", s("yes")),
        ];
        for (k, v) in cases {
            let mut m = base();
            m.insert(k.to_string(), v.clone());
            let e = render_server(&m).expect_err(&format!("{} {:?}", k, v));
            assert!(e.contains(k), "{}: {}", k, e);
        }
        let mut m = base();
        m.remove("root");
        assert!(render_server(&m).is_err());
    }

    #[test]
    fn the_dialect_resolves_relative_includes_against_the_main_directory() {
        let d = dialect("/etc/nginx/nginx.conf");
        assert_eq!(d.relative_base, "/etc/nginx");
        assert_eq!(d.contexts, vec![vec!["http".to_string()]]);
        assert!(!d.literal_may_be_directory);
    }
}
