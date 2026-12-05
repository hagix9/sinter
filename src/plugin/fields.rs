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
                Scalar::Int { .. } | Scalar::Bool => unreachable!("handled above"),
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
        }
    }
}
