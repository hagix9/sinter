//! Field kinds of format-2 plugin types (plugin-platform §2 "Input schema").
//!
//! Checking a value is a pure function over the value with a closed error
//! (discover-enroll E-3): nothing here reads a file, contacts a target or
//! shows the value. The `secret` kind accepts exactly the existing
//! `{ secret: <relative path> }` reference of `secret_source` (E-4); its
//! file is resolved where a secret is used, never here.

use super::verify::{cidr_ok, ifaddr_ok, ifname_ok, operand_ok, port_single_ok, port_spec_ok};
use crate::value::Value;

/// Longest `name` value.
pub const MAX_NAME: usize = 64;
/// Most items of a `list` field.
pub const MAX_LIST_ITEMS: usize = 64;
/// Longest `path_under` value.
pub const MAX_PATH: usize = 1024;
/// Longest `size` value (`999999999999G`).
const MAX_SIZE: usize = 13;
/// Longest `ident` value (the operand limit of format 1).
const MAX_IDENT: usize = 64;
/// Longest port, interface or address value (as in format 1).
const MAX_PORT_SPEC: usize = 16;
const MAX_IFNAME: usize = 15;
const MAX_CIDR: usize = 43;
/// Bounds of `int`.
pub const INT_MIN: i64 = -(1 << 40);
pub const INT_MAX: i64 = 1 << 40;

/// A scalar field kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scalar {
    Ident {
        max_len: usize,
    },
    PortSpec,
    PortSingle,
    Ifname,
    Cidr,
    Ifaddr,
    Enum(Vec<String>),
    /// `[a-z0-9][a-z0-9_-]*`, at most `max_len` bytes (a file stem, a share
    /// name): never a path, an option or shell syntax.
    Name {
        max_len: usize,
    },
    Int {
        min: i64,
        max: i64,
    },
    Bool,
    /// A size: decimal digits with an optional unit `k`, `m` or `g` (either
    /// case).
    Size,
    /// An absolute, normalized path strictly below the OS-profile root
    /// `root` (a key of the profile's `paths` table).
    PathUnder {
        root: String,
    },
    /// v1.18.0 P4-R1: one HTTP redirect, a table `{ path, to, status }`
    /// (`status` optional: 301, 302, 303, 307 or 308).
    Redirect,
    /// v1.18.0 P4-R1: one reverse-proxy mapping, a table `{ path, backend,
    /// reverse }` (`reverse` optional, a bool).
    Proxy,
}

/// Most bytes of a URL path or URL of a record kind.
pub const MAX_URL: usize = 256;

/// A URL path of a record kind: `/` then `[A-Za-z0-9._~/-]`, no empty,
/// `.` or `..` component except a final `/`; at most [`MAX_URL`] bytes. No
/// `%`, quote, space, `$`, `#`, `?` or `\`.
pub fn url_path_ok(p: &str) -> bool {
    if p.is_empty() || p.len() > MAX_URL || !p.starts_with('/') {
        return false;
    }
    if !p
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'/' | b'-'))
    {
        return false;
    }
    let body = p[1..].strip_suffix('/').unwrap_or(&p[1..]);
    body.is_empty()
        || body
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
}

/// A host of a record URL: a host name (dot-separated labels of
/// `[A-Za-z0-9_-]`, not starting or ending with `-`) or an IPv4 address.
pub fn url_host_ok(h: &str) -> bool {
    if h.is_empty() || h.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = h.split('.').collect();
    if labels.len() == 4
        && labels
            .iter()
            .all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()))
    {
        return labels.iter().all(|l| {
            l.len() <= 3
                && (l.len() == 1 || !l.starts_with('0'))
                && l.parse::<u16>().is_ok_and(|n| n <= 255)
        });
    }
    labels.iter().all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    }) && !labels
        .last()
        .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
}

/// An absolute URL of a record kind: one of `schemes`, `://`, a host, an
/// optional `:port` (1..65535, no leading zero) and an optional URL path
/// (required and ending in `/` when `dir_path`). No user info, query or
/// fragment.
pub fn url_ok(u: &str, schemes: &[&str], dir_path: bool) -> bool {
    if u.len() > MAX_URL {
        return false;
    }
    let Some(rest) = schemes
        .iter()
        .find_map(|s| u.strip_prefix(s).and_then(|r| r.strip_prefix("://")))
    else {
        return false;
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let host = match authority.rsplit_once(':') {
        Some((h, port)) => {
            let ok = !port.is_empty()
                && port.len() <= 5
                && !port.starts_with('0')
                && port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u32>().is_ok_and(|n| (1..=65535).contains(&n));
            if !ok {
                return false;
            }
            h
        }
        None => authority,
    };
    if !url_host_ok(host) {
        return false;
    }
    if dir_path {
        url_path_ok(path) && path.ends_with('/')
    } else {
        path.is_empty() || url_path_ok(path)
    }
}

/// The redirect statuses a `redirect` record may name.
pub const REDIRECT_STATUSES: &[i64] = &[301, 302, 303, 307, 308];

fn record_ok(k: &Scalar, v: &Value) -> Result<(), FieldError> {
    let Value::Map(m) = v else {
        return Err(FieldError::WrongType);
    };
    let s = |key: &str| match m.get(key) {
        Some(Value::Str(s)) => Ok(Some(s.as_str())),
        None => Ok(None),
        Some(_) => Err(FieldError::WrongType),
    };
    match k {
        Scalar::Redirect => {
            if m.keys()
                .any(|k| !matches!(k.as_str(), "path" | "to" | "status"))
            {
                return Err(FieldError::OutOfDomain);
            }
            let (Some(path), Some(to)) = (s("path")?, s("to")?) else {
                return Err(FieldError::OutOfDomain);
            };
            match m.get("status") {
                None => {}
                Some(Value::Int(c)) if REDIRECT_STATUSES.contains(c) => {}
                Some(Value::Int(_)) => return Err(FieldError::OutOfDomain),
                Some(_) => return Err(FieldError::WrongType),
            }
            if url_path_ok(path) && url_ok(to, &["http", "https"], false) {
                Ok(())
            } else {
                Err(FieldError::OutOfDomain)
            }
        }
        Scalar::Proxy => {
            if m.keys()
                .any(|k| !matches!(k.as_str(), "path" | "backend" | "reverse"))
            {
                return Err(FieldError::OutOfDomain);
            }
            let (Some(path), Some(backend)) = (s("path")?, s("backend")?) else {
                return Err(FieldError::OutOfDomain);
            };
            match m.get("reverse") {
                None | Some(Value::Bool(_)) => {}
                Some(_) => return Err(FieldError::WrongType),
            }
            if url_path_ok(path) && path.ends_with('/') && url_ok(backend, &["http"], true) {
                Ok(())
            } else {
                Err(FieldError::OutOfDomain)
            }
        }
        _ => Err(FieldError::WrongType),
    }
}

/// A field kind: a scalar, a bounded list of one scalar kind, or a secret
/// reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Scalar(Scalar),
    List { of: Scalar, max_items: usize },
    Secret,
}

/// Why a value was refused. Closed; never carries the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldError {
    /// The value has the wrong shape (string, integer, boolean, list, map).
    WrongType,
    /// The value is not in the kind's domain.
    OutOfDomain,
    /// Too long or too short.
    Length,
    /// A list with too many items (or none).
    Items,
    /// A `path_under` value not strictly below its root in any OS profile
    /// the type supports (at load), or below the root of the profile selected
    /// for the target (at run time, [`check_host_path`]).
    NotUnderRoot,
    /// A `secret` value that is not exactly `{ secret: <relative path> }`
    /// with a valid reference text.
    SecretReference,
}

impl FieldError {
    pub fn as_str(self) -> &'static str {
        match self {
            FieldError::WrongType => "wrong value type",
            FieldError::OutOfDomain => "not a valid value for this field",
            FieldError::Length => "value length out of range",
            FieldError::Items => "number of list items out of range",
            FieldError::NotUnderRoot => "path is not below the field's root",
            FieldError::SecretReference => "not a valid { secret: <relative path> } reference",
        }
    }
}

fn lower_name(s: &str, max: usize) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= max.min(MAX_NAME)
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

fn size_ok(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > MAX_SIZE {
        return false;
    }
    let digits = match b[b.len() - 1] {
        b'k' | b'K' | b'm' | b'M' | b'g' | b'G' => &b[..b.len() - 1],
        _ => b,
    };
    !digits.is_empty()
        && digits.len() <= 12
        && digits.iter().all(u8::is_ascii_digit)
        && (digits.len() == 1 || digits[0] != b'0')
}

/// An absolute path in normal form: `/` then components of
/// `[A-Za-z0-9._@+-]` that are not `.` or `..` and do not start with `-`;
/// no empty component, no trailing `/`, at most [`MAX_PATH`] bytes. Also used
/// for OS-profile paths.
pub fn path_syntax_ok(p: &str) -> bool {
    if p.len() < 2 || p.len() > MAX_PATH || !p.starts_with('/') || p.ends_with('/') {
        return false;
    }
    p[1..].split('/').all(|c| {
        !c.is_empty()
            && c != "."
            && c != ".."
            && !c.starts_with('-')
            && c.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'+' | b'-'))
    })
}

/// Strictly below `root` (both in normal form).
pub fn strictly_under(p: &str, root: &str) -> bool {
    let prefix = if root == "/" {
        "/".to_string()
    } else {
        format!("{}/", root)
    };
    p.len() > prefix.len() && p.starts_with(&prefix)
}

/// The roots a `path_under` value is checked against: for the field's root
/// name, the path of every OS profile the type supports (empty when one of
/// them has no such root: then no value is valid).
///
/// v1.18.0 P3 (per-host root selection): when the recipe is loaded the target
/// is not known yet, so a value must be strictly below the root of **at least
/// one** supported profile. When the target's facts are known, the value must
/// be strictly below the root of the **selected** profile
/// ([`check_host_path`]); otherwise the resource is refused with
/// `path_refused` before anything is observed or changed. P1 required the
/// value to be below every root, which made a field unusable whenever two
/// supported operating systems put the root in different places.
pub trait RootLookup {
    fn roots(&self, name: &str) -> Vec<String>;
}

/// No OS profile: no `path_under` value is valid.
pub struct NoRoots;
impl RootLookup for NoRoots {
    fn roots(&self, _name: &str) -> Vec<String> {
        Vec::new()
    }
}

/// Check one scalar value.
pub fn check_scalar(k: &Scalar, v: &Value, roots: &dyn RootLookup) -> Result<(), FieldError> {
    match k {
        Scalar::Int { min, max } => match v {
            Value::Int(i) if i >= min && i <= max => Ok(()),
            Value::Int(_) => Err(FieldError::OutOfDomain),
            _ => Err(FieldError::WrongType),
        },
        Scalar::Bool => match v {
            Value::Bool(_) => Ok(()),
            _ => Err(FieldError::WrongType),
        },
        Scalar::Redirect | Scalar::Proxy => record_ok(k, v),
        _ => {
            let Value::Str(s) = v else {
                return Err(FieldError::WrongType);
            };
            let ok = match k {
                Scalar::Ident { max_len } => {
                    if s.is_empty() || s.len() > (*max_len).min(MAX_IDENT) {
                        return Err(FieldError::Length);
                    }
                    operand_ok(s, *max_len)
                }
                Scalar::PortSpec => port_spec_ok(s, MAX_PORT_SPEC),
                Scalar::PortSingle => port_single_ok(s, MAX_PORT_SPEC),
                Scalar::Ifname => ifname_ok(s, MAX_IFNAME),
                Scalar::Cidr => cidr_ok(s, MAX_CIDR),
                Scalar::Ifaddr => ifaddr_ok(s, MAX_CIDR),
                Scalar::Enum(values) => values.iter().any(|a| a == s),
                Scalar::Name { max_len } => {
                    if s.is_empty() || s.len() > (*max_len).min(MAX_NAME) {
                        return Err(FieldError::Length);
                    }
                    lower_name(s, *max_len)
                }
                Scalar::Size => size_ok(s),
                Scalar::PathUnder { root } => {
                    if !path_syntax_ok(s) {
                        return Err(FieldError::OutOfDomain);
                    }
                    let rs = roots.roots(root);
                    if !rs.iter().any(|r| strictly_under(s, r)) {
                        return Err(FieldError::NotUnderRoot);
                    }
                    true
                }
                Scalar::Int { .. } | Scalar::Bool | Scalar::Redirect | Scalar::Proxy => {
                    unreachable!("handled above")
                }
            };
            if ok {
                Ok(())
            } else {
                Err(FieldError::OutOfDomain)
            }
        }
    }
}

/// The run-time check of a `path_under` value (or list of them) against the
/// root of the OS profile selected for the target. `root` is `None` when the
/// selected profile has no such root (never valid). Pure; the value is never
/// shown.
pub fn check_host_path(k: &Kind, v: &Value, root: Option<&str>) -> Result<(), FieldError> {
    let under = |item: &Value| match (item, root) {
        (Value::Str(s), Some(r)) if path_syntax_ok(s) && strictly_under(s, r) => Ok(()),
        (Value::Str(_), _) => Err(FieldError::NotUnderRoot),
        _ => Err(FieldError::WrongType),
    };
    match k {
        Kind::Scalar(Scalar::PathUnder { .. }) => under(v),
        Kind::List {
            of: Scalar::PathUnder { .. },
            ..
        } => match v {
            Value::List(items) => items.iter().try_for_each(under),
            _ => Err(FieldError::WrongType),
        },
        _ => Ok(()),
    }
}

/// The root name of a `path_under` field kind (scalar or list).
pub fn path_under_root(k: &Kind) -> Option<&str> {
    match k {
        Kind::Scalar(Scalar::PathUnder { root })
        | Kind::List {
            of: Scalar::PathUnder { root },
            ..
        } => Some(root),
        _ => None,
    }
}

/// Check one value of a field kind. Pure; the value is never shown.
pub fn check(k: &Kind, v: &Value, roots: &dyn RootLookup) -> Result<(), FieldError> {
    match k {
        Kind::Scalar(s) => check_scalar(s, v, roots),
        Kind::List { of, max_items } => {
            let Value::List(items) = v else {
                return Err(FieldError::WrongType);
            };
            if items.is_empty() || items.len() > (*max_items).min(MAX_LIST_ITEMS) {
                return Err(FieldError::Items);
            }
            items.iter().try_for_each(|i| check_scalar(of, i, roots))
        }
        Kind::Secret => match crate::secret_source::content_shape(v) {
            Ok(crate::secret_source::ContentShape::Secret(r))
                if crate::secret_source::check_reference_text(r).is_ok() =>
            {
                Ok(())
            }
            _ => Err(FieldError::SecretReference),
        },
    }
}

impl Kind {
    /// The kind's name as written in a plugin file.
    pub fn label(&self) -> String {
        match self {
            Kind::Scalar(s) => s.label().to_string(),
            Kind::List { of, max_items } => format!("list<{}> (at most {})", of.label(), max_items),
            Kind::Secret => "secret".to_string(),
        }
    }
}

impl Scalar {
    pub fn label(&self) -> &'static str {
        match self {
            Scalar::Ident { .. } => "ident",
            Scalar::PortSpec => "port_spec",
            Scalar::PortSingle => "port_single",
            Scalar::Ifname => "ifname",
            Scalar::Cidr => "cidr",
            Scalar::Ifaddr => "ifaddr",
            Scalar::Enum(_) => "enum",
            Scalar::Name { .. } => "name",
            Scalar::Int { .. } => "int",
            Scalar::Bool => "bool",
            Scalar::Size => "size",
            Scalar::PathUnder { .. } => "path_under",
            Scalar::Redirect => "redirect",
            Scalar::Proxy => "proxy",
        }
    }
}
