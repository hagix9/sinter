//! Typed variable schemas (v1.18.0 V2, design `vars-facts-when-register-template.md` §6,
//! DESIGN §4.4).
//!
//! A recipe variable may declare a `type` and constraints:
//!
//! ```yaml
//! vars:
//!   app_port: { type: int, min: 1, max: 65535, value: 8080 }
//!   log_level: { type: string, enum: [debug, info, warn], value: info }
//!   db_host: { type: string, format: fqdn, required: true }
//!   vhosts:
//!     type: list
//!     max_items: 64
//!     items:
//!       type: map
//!       fields:
//!         server_name: { type: string, format: fqdn }
//!         tls: { type: bool, optional: true }
//!     value: []
//!   extra_opts: { type: map, values: { type: string }, optional: true }
//! ```
//!
//! Rules (each one fail-closed; where design §6 is silent the stricter
//! reading was chosen and is listed in the design document's V2 decisions):
//!
//! - The set of types, constraints and formats is closed. There is no
//!   implicit conversion: an integer is never a float or a string, and the
//!   other way round.
//! - Constraints need `type`. A declaration without `type` is inferred from
//!   its `value` exactly as before (compatibility).
//! - Formats are judged by small parsers of Sinter's own; no regular
//!   expression dependency.
//! - A typed value is bounded: nesting depth [`MAX_VALUE_DEPTH`], list
//!   elements [`MAX_LIST_ITEMS`], map keys [`MAX_MAP_KEYS`], string bytes
//!   [`MAX_STRING_BYTES`], and the canonical size of the whole value
//!   [`MAX_CANONICAL_BYTES`], measured with the shared canonical form of the
//!   approval binding ([`crate::canonical::canonical_value`], LOW-3 stage 1;
//!   this module has no normaliser of its own).
//! - No message built here contains a value or a key taken from a value:
//!   only the variable name, a path whose map keys come from the schema
//!   (`fields`) and the kind of constraint. A key of an open map (`values`)
//!   is shown as `[<key>]`.

use crate::value::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Deepest nesting of lists and maps in a typed value (the outermost list or
/// map is level 1).
pub const MAX_VALUE_DEPTH: usize = 8;
/// Most elements of a list in a typed value.
pub const MAX_LIST_ITEMS: usize = 1024;
/// Most keys of a map in a typed value (and most `fields` of a schema).
pub const MAX_MAP_KEYS: usize = 1024;
/// Longest string in a typed value, in bytes.
pub const MAX_STRING_BYTES: usize = 64 * 1024;
/// Most entries of an `enum`.
pub const MAX_ENUM_ENTRIES: usize = 1024;
/// Longest name of a `fields` entry.
pub const MAX_FIELD_NAME: usize = 128;

/// Largest canonical size of one typed variable's value (design §6.3,
/// "the canonical size of one variable", 256 KiB): the length in bytes of
/// [`crate::canonical::canonical_value`], the typed canonical form that the
/// approval binding digests (LOW-3 stage 1). More is `schema_limit`; the
/// value is never truncated.
pub const MAX_CANONICAL_BYTES: usize = 256 * 1024;

/// The fields a variable declaration may carry besides its schema.
pub const DECL_FIELDS: &[&str] = &["value", "sensitive", "required", "optional"];

/// Every schema key, at any level.
const SCHEMA_KEYS: &[&str] = &[
    "type",
    "min",
    "max",
    "enum",
    "format",
    "items",
    "max_items",
    "fields",
    "values",
];

/// A declared type. Internally each maps to the type name of
/// [`Value::type_name`], so a schema type and an inferred type compare the
/// same way everywhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaType {
    String,
    Int,
    Float,
    Bool,
    List,
    Map,
}

impl SchemaType {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "string" => SchemaType::String,
            "int" => SchemaType::Int,
            "float" => SchemaType::Float,
            "bool" => SchemaType::Bool,
            "list" => SchemaType::List,
            "map" => SchemaType::Map,
            _ => return None,
        })
    }

    /// The word written in a recipe (`int`, `bool`, ...).
    pub fn keyword(self) -> &'static str {
        match self {
            SchemaType::String => "string",
            SchemaType::Int => "int",
            SchemaType::Float => "float",
            SchemaType::Bool => "bool",
            SchemaType::List => "list",
            SchemaType::Map => "map",
        }
    }

    /// The matching [`Value::type_name`] (`integer`, `boolean`, ...).
    pub fn value_type_name(self) -> &'static str {
        match self {
            SchemaType::String => "string",
            SchemaType::Int => "integer",
            SchemaType::Float => "float",
            SchemaType::Bool => "boolean",
            SchemaType::List => "list",
            SchemaType::Map => "map",
        }
    }

    fn matches(self, v: &Value) -> bool {
        matches!(
            (self, v),
            (SchemaType::String, Value::Str(_))
                | (SchemaType::Int, Value::Int(_))
                | (SchemaType::Float, Value::Float(_))
                | (SchemaType::Bool, Value::Bool(_))
                | (SchemaType::List, Value::List(_))
                | (SchemaType::Map, Value::Map(_))
        )
    }

    /// The constraint keys this type accepts besides `type`.
    fn constraints(self) -> &'static [&'static str] {
        match self {
            SchemaType::String => &["enum", "format"],
            SchemaType::Int => &["min", "max", "enum"],
            SchemaType::Float | SchemaType::Bool => &[],
            SchemaType::List => &["items", "max_items"],
            SchemaType::Map => &["fields", "values"],
        }
    }
}

/// The closed list of string formats (design §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Name,
    Fqdn,
    Ipv4,
    Ipv6,
    Ip,
    Cidr,
    AbsPath,
    Port,
    Duration,
}

impl Format {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "name" => Format::Name,
            "fqdn" => Format::Fqdn,
            "ipv4" => Format::Ipv4,
            "ipv6" => Format::Ipv6,
            "ip" => Format::Ip,
            "cidr" => Format::Cidr,
            "abs_path" => Format::AbsPath,
            "port" => Format::Port,
            "duration" => Format::Duration,
            _ => return None,
        })
    }

    pub fn keyword(self) -> &'static str {
        match self {
            Format::Name => "name",
            Format::Fqdn => "fqdn",
            Format::Ipv4 => "ipv4",
            Format::Ipv6 => "ipv6",
            Format::Ip => "ip",
            Format::Cidr => "cidr",
            Format::AbsPath => "abs_path",
            Format::Port => "port",
            Format::Duration => "duration",
        }
    }

    /// Whether `s` is in this format.
    pub fn accepts(self, s: &str) -> bool {
        match self {
            Format::Name => crate::document::valid_name(s),
            Format::Fqdn => is_fqdn(s),
            Format::Ipv4 => s.parse::<Ipv4Addr>().is_ok(),
            Format::Ipv6 => s.parse::<Ipv6Addr>().is_ok(),
            Format::Ip => s.parse::<IpAddr>().is_ok(),
            Format::Cidr => is_cidr(s),
            Format::AbsPath => crate::paths::validate_path(s).is_ok(),
            Format::Port => is_port(s),
            Format::Duration => is_duration(s),
        }
    }
}

/// Allowed values of a string or an integer (`enum`).
#[derive(Debug, Clone, PartialEq)]
pub enum Enumeration {
    Str(BTreeSet<String>),
    Int(BTreeSet<i64>),
}

impl Enumeration {
    fn contains(&self, v: &Value) -> bool {
        match (self, v) {
            (Enumeration::Str(set), Value::Str(s)) => set.contains(s),
            (Enumeration::Int(set), Value::Int(i)) => set.contains(i),
            _ => false,
        }
    }
}

/// One entry of a map's `fields`.
#[derive(Debug, Clone, PartialEq)]
pub struct Field {
    pub schema: Schema,
    /// The key may be missing (it is then Absent, never null).
    pub optional: bool,
}

/// A schema node.
#[derive(Debug, Clone, PartialEq)]
pub struct Schema {
    pub ty: SchemaType,
    pub min: Option<i64>,
    pub max: Option<i64>,
    pub enumeration: Option<Enumeration>,
    pub format: Option<Format>,
    pub items: Option<Box<Schema>>,
    pub max_items: Option<usize>,
    /// A closed set of keys: an unknown key is an error.
    pub fields: Option<BTreeMap<String, Field>>,
    /// An open set of keys whose values all follow this schema.
    pub values: Option<Box<Schema>>,
}

impl Schema {
    fn of_type(ty: SchemaType) -> Self {
        Schema {
            ty,
            min: None,
            max: None,
            enumeration: None,
            format: None,
            items: None,
            max_items: None,
            fields: None,
            values: None,
        }
    }
}

impl Schema {
    /// The schema as the local approval binds it (design §6.8 I-4, V2-D16):
    /// a JSON description with every key present (`null` when unset), so two
    /// different schemas never describe alike. It is a structural
    /// description only: the approval binding digests it with the shared
    /// canonical writer ([`crate::canonical::keyed_digest`]); values are
    /// never encoded here. Recursion is bounded by the parse (container
    /// depth 8).
    pub fn binding_json(&self) -> serde_json::Value {
        use serde_json::json;
        let enumeration = match &self.enumeration {
            None => serde_json::Value::Null,
            Some(Enumeration::Str(set)) => json!({ "str": set.iter().collect::<Vec<_>>() }),
            Some(Enumeration::Int(set)) => json!({ "int": set.iter().collect::<Vec<_>>() }),
        };
        let fields = self.fields.as_ref().map(|f| {
            f.iter()
                .map(|(k, field)| {
                    (
                        k.clone(),
                        json!({"optional": field.optional, "schema": field.schema.binding_json()}),
                    )
                })
                .collect::<serde_json::Map<String, serde_json::Value>>()
        });
        json!({
            "type": self.ty.keyword(),
            "min": self.min,
            "max": self.max,
            "enum": enumeration,
            "format": self.format.map(Format::keyword),
            "items": self.items.as_ref().map(|i| i.binding_json()),
            "max_items": self.max_items,
            "fields": fields,
            "values": self.values.as_ref().map(|v| v.binding_json()),
        })
    }
}

/// Whether a declaration map carries any schema key (so `type` is needed).
pub fn has_schema_keys(decl: &BTreeMap<String, Value>) -> bool {
    decl.keys().any(|k| SCHEMA_KEYS.contains(&k.as_str()))
}

/// Parse the schema of a variable declaration. `None` when it declares no
/// `type` (and so no constraint: a constraint without `type` is an error).
/// Keys of [`DECL_FIELDS`] are the caller's; any other key that is not a
/// schema key valid for the declared type is an error. Messages name keys
/// of the recipe, never a value.
pub fn parse_decl_schema(decl: &BTreeMap<String, Value>) -> Result<Option<Schema>, String> {
    if !decl.contains_key("type") {
        if let Some(k) = decl.keys().find(|k| SCHEMA_KEYS.contains(&k.as_str())) {
            return Err(format!(
                "{k} needs type: constraints apply only to a variable that declares its type"
            ));
        }
        return Ok(None);
    }
    parse_schema(decl, 1, DECL_FIELDS, "").map(Some)
}

/// Parse one schema node at nesting `level` (1 for a variable). `extra` are
/// keys the caller handles; `at` locates the node in messages.
fn parse_schema(
    map: &BTreeMap<String, Value>,
    level: usize,
    extra: &[&str],
    at: &str,
) -> Result<Schema, String> {
    let here = |k: &str| {
        if at.is_empty() {
            k.to_string()
        } else {
            format!("{at}: {k}")
        }
    };
    let ty = match map.get("type") {
        Some(Value::Str(s)) => SchemaType::parse(s).ok_or_else(|| {
            format!(
                "{}: unknown type (use one of string, int, float, bool, list, map)",
                here("type")
            )
        })?,
        Some(_) => return Err(format!("{} must be a string", here("type"))),
        None => return Err(format!("{} is missing", here("type"))),
    };
    for k in map.keys() {
        if k == "type" || extra.contains(&k.as_str()) {
            continue;
        }
        if SCHEMA_KEYS.contains(&k.as_str()) {
            if !ty.constraints().contains(&k.as_str()) {
                return Err(format!(
                    "{} does not apply to type {}",
                    here(k),
                    ty.keyword()
                ));
            }
        } else {
            return Err(format!("{}: unknown field", here(k)));
        }
    }
    let mut s = Schema::of_type(ty);
    let int_of = |k: &str| -> Result<Option<i64>, String> {
        match map.get(k) {
            None => Ok(None),
            Some(Value::Int(i)) => Ok(Some(*i)),
            Some(_) => Err(format!("{} must be an integer", here(k))),
        }
    };
    s.min = int_of("min")?;
    s.max = int_of("max")?;
    if let (Some(lo), Some(hi)) = (s.min, s.max) {
        if lo > hi {
            return Err(format!("{}: min is greater than max", here("min")));
        }
    }
    if let Some(e) = map.get("enum") {
        let list = e
            .as_list()
            .ok_or_else(|| format!("{} must be a list", here("enum")))?;
        if list.is_empty() || list.len() > MAX_ENUM_ENTRIES {
            return Err(format!(
                "{} must list 1 to {MAX_ENUM_ENTRIES} values",
                here("enum")
            ));
        }
        s.enumeration = Some(match ty {
            SchemaType::String => {
                let mut set = BTreeSet::new();
                for v in list {
                    let Value::Str(x) = v else {
                        return Err(format!("{}: every entry must be a string", here("enum")));
                    };
                    if x.len() > MAX_STRING_BYTES {
                        return Err(format!(
                            "{}: an entry is longer than {MAX_STRING_BYTES} bytes",
                            here("enum")
                        ));
                    }
                    if !set.insert(x.clone()) {
                        return Err(format!("{}: duplicate entry", here("enum")));
                    }
                }
                Enumeration::Str(set)
            }
            _ => {
                let mut set = BTreeSet::new();
                for v in list {
                    let Value::Int(x) = v else {
                        return Err(format!("{}: every entry must be an integer", here("enum")));
                    };
                    if !set.insert(*x) {
                        return Err(format!("{}: duplicate entry", here("enum")));
                    }
                }
                Enumeration::Int(set)
            }
        });
    }
    if let Some(f) = map.get("format") {
        let name = f
            .as_str()
            .ok_or_else(|| format!("{} must be a string", here("format")))?;
        s.format = Some(Format::parse(name).ok_or_else(|| {
            format!(
                "{}: unknown format (use one of name, fqdn, ipv4, ipv6, ip, cidr, abs_path, port, duration)",
                here("format")
            )
        })?);
    }
    if let Some(v) = map.get("max_items") {
        match v {
            Value::Int(n) if (1..=MAX_LIST_ITEMS as i64).contains(n) => {
                s.max_items = Some(*n as usize)
            }
            _ => {
                return Err(format!(
                    "{} must be an integer from 1 to {MAX_LIST_ITEMS}",
                    here("max_items")
                ))
            }
        }
    }
    // A container schema below the deepest allowed level could never be met.
    let child_level = level + 1;
    let nested = |k: &str| -> Result<&BTreeMap<String, Value>, String> {
        map.get(k)
            .and_then(Value::as_map)
            .ok_or_else(|| format!("{} must be a map with type", here(k)))
    };
    if map.contains_key("items") {
        let child = parse_child(nested("items")?, child_level, &[], &here("items"))?;
        s.items = Some(Box::new(child));
    }
    if map.contains_key("fields") && map.contains_key("values") {
        return Err(format!(
            "{}: fields and values cannot both be given (fields: a closed set of keys, values: any key)",
            here("fields")
        ));
    }
    if map.contains_key("values") {
        let child = parse_child(nested("values")?, child_level, &[], &here("values"))?;
        s.values = Some(Box::new(child));
    }
    if map.contains_key("fields") {
        let fm = nested("fields")?;
        if fm.is_empty() || fm.len() > MAX_MAP_KEYS {
            return Err(format!(
                "{} must name 1 to {MAX_MAP_KEYS} fields",
                here("fields")
            ));
        }
        let mut out = BTreeMap::new();
        for (name, decl) in fm {
            if !valid_field_name(name) {
                return Err(format!(
                    "{}: a field name must be 1-{MAX_FIELD_NAME} characters of A-Z a-z 0-9 _ - .",
                    here("fields")
                ));
            }
            let at_field = format!("{}{}", here("fields"), field_suffix(name));
            let dm = decl
                .as_map()
                .ok_or_else(|| format!("{at_field} must be a map with type"))?;
            let optional = match dm.get("optional") {
                None => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => return Err(format!("{at_field}: optional must be a boolean")),
            };
            let schema = parse_child(dm, child_level, &["optional"], &at_field)?;
            out.insert(name.clone(), Field { schema, optional });
        }
        s.fields = Some(out);
    }
    Ok(s)
}

fn parse_child(
    map: &BTreeMap<String, Value>,
    level: usize,
    extra: &[&str],
    at: &str,
) -> Result<Schema, String> {
    // Checked before descending, so a deeply nested schema never recurses
    // further: a scalar type below the last level has no child schema.
    let container = matches!(map.get("type"), Some(Value::Str(t)) if t == "list" || t == "map");
    if container && level > MAX_VALUE_DEPTH {
        return Err(format!(
            "{at}: the schema nests deeper than {MAX_VALUE_DEPTH} levels of lists and maps"
        ));
    }
    parse_schema(map, level, extra, at)
}

fn valid_field_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= MAX_FIELD_NAME
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

/// `.name` for an identifier-like field name, `["name"]` otherwise.
fn field_suffix(name: &str) -> String {
    let ident = name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if ident {
        format!(".{name}")
    } else {
        format!("[\"{name}\"]")
    }
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

/// The classes of a schema violation (design §6.4). All are exit 2 before
/// anything connects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    TypeMismatch,
    Enum,
    Range,
    Format,
    UnknownField,
    MissingField,
    Limit,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Code::TypeMismatch => "schema_type_mismatch",
            Code::Enum => "schema_enum",
            Code::Range => "schema_range",
            Code::Format => "schema_format",
            Code::UnknownField => "schema_unknown_field",
            Code::MissingField => "schema_missing_field",
            Code::Limit => "schema_limit",
        }
    }
}

/// One violation: its class, where (`[2].root` below the variable) and what
/// was expected. Neither part holds anything taken from the value except the
/// position in a list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub code: Code,
    pub path: String,
    pub expected: String,
}

impl Violation {
    /// The diagnostic for variable `name`. A sensitive variable gets its
    /// class only (design §6.5): no path, no expectation.
    pub fn message(&self, name: &str, sensitive: bool) -> String {
        if sensitive {
            format!(
                "{}: variable {name} (sensitive) does not match its schema (details withheld)",
                self.code.as_str()
            )
        } else {
            format!(
                "{}: variable {name}{}: expected {} (the value is not shown)",
                self.code.as_str(),
                self.path,
                self.expected
            )
        }
    }
}

/// Check a final value against its schema: the type, every constraint and
/// the bounds of this module. Returns the first violation in a fixed order
/// (depth first, list positions ascending, map keys in byte order), so the
/// result is deterministic. The work is linear in the size of the value.
/// The canonical size ([`MAX_CANONICAL_BYTES`]) is checked last, on a value
/// that already passed every other bound, with the shared canonical form
/// (never a second encoding).
pub fn validate(schema: &Schema, v: &Value) -> Result<(), Violation> {
    let mut path = String::new();
    check(schema, v, 1, &mut path)?;
    let too_big = || {
        violation(
            Code::Limit,
            "",
            format!("a canonical size of at most {MAX_CANONICAL_BYTES} bytes"),
        )
    };
    // The depth is already bounded far below the canonical form's limit;
    // a refusal there is a refusal here too (fail closed).
    let canonical = crate::canonical::canonical_value(v).map_err(|_| too_big())?;
    if canonical.len() > MAX_CANONICAL_BYTES {
        return Err(too_big());
    }
    Ok(())
}

fn violation(code: Code, path: &str, expected: impl Into<String>) -> Violation {
    Violation {
        code,
        path: path.to_string(),
        expected: expected.into(),
    }
}

fn check(schema: &Schema, v: &Value, level: usize, path: &mut String) -> Result<(), Violation> {
    if !schema.ty.matches(v) {
        return Err(violation(
            Code::TypeMismatch,
            path,
            format!(
                "{} {}, got {} {}",
                crate::varsresolve::article(schema.ty.value_type_name()),
                schema.ty.value_type_name(),
                crate::varsresolve::article(v.type_name()),
                v.type_name()
            ),
        ));
    }
    match v {
        Value::Str(s) => {
            if s.len() > MAX_STRING_BYTES {
                return Err(violation(
                    Code::Limit,
                    path,
                    format!("a string of at most {MAX_STRING_BYTES} bytes"),
                ));
            }
            if let Some(e) = &schema.enumeration {
                if !e.contains(v) {
                    return Err(violation(
                        Code::Enum,
                        path,
                        "one of the values the schema's enum lists",
                    ));
                }
            }
            if let Some(f) = schema.format {
                if !f.accepts(s) {
                    return Err(violation(
                        Code::Format,
                        path,
                        format!("a string in format {}", f.keyword()),
                    ));
                }
            }
        }
        Value::Int(i) => {
            if schema.min.is_some_and(|lo| *i < lo) || schema.max.is_some_and(|hi| *i > hi) {
                let range = match (schema.min, schema.max) {
                    (Some(lo), Some(hi)) => format!("an integer from {lo} to {hi}"),
                    (Some(lo), None) => format!("an integer of at least {lo}"),
                    (None, Some(hi)) => format!("an integer of at most {hi}"),
                    (None, None) => unreachable!("a range violation needs a bound"),
                };
                return Err(violation(Code::Range, path, range));
            }
            if let Some(e) = &schema.enumeration {
                if !e.contains(v) {
                    return Err(violation(
                        Code::Enum,
                        path,
                        "one of the values the schema's enum lists",
                    ));
                }
            }
        }
        Value::List(items) => {
            container_bounds(level, path)?;
            let cap = schema.max_items.unwrap_or(MAX_LIST_ITEMS);
            if items.len() > cap {
                return Err(violation(
                    Code::Limit,
                    path,
                    format!("a list of at most {cap} element(s)"),
                ));
            }
            for (i, item) in items.iter().enumerate() {
                let len = path.len();
                path.push_str(&format!("[{i}]"));
                match &schema.items {
                    Some(child) => check(child, item, level + 1, path)?,
                    None => bounds(item, level + 1, path)?,
                }
                path.truncate(len);
            }
        }
        Value::Map(m) => {
            container_bounds(level, path)?;
            if m.len() > MAX_MAP_KEYS {
                return Err(violation(
                    Code::Limit,
                    path,
                    format!("a map of at most {MAX_MAP_KEYS} key(s)"),
                ));
            }
            if let Some(fields) = &schema.fields {
                // An unknown key is reported without its name: it comes from
                // the value.
                if m.keys().any(|k| !fields.contains_key(k)) {
                    return Err(violation(
                        Code::UnknownField,
                        path,
                        "only the fields the schema lists (a key that is not one of them is given; its name is not shown)",
                    ));
                }
                for (name, field) in fields {
                    let len = path.len();
                    path.push_str(&field_suffix(name));
                    match m.get(name) {
                        Some(item) => check(&field.schema, item, level + 1, path)?,
                        None if field.optional => {}
                        None => {
                            return Err(violation(
                                Code::MissingField,
                                path,
                                "this field to be present (it is not optional)",
                            ))
                        }
                    }
                    path.truncate(len);
                }
            } else {
                for item in m.values() {
                    let len = path.len();
                    path.push_str("[<key>]");
                    match &schema.values {
                        Some(child) => check(child, item, level + 1, path)?,
                        None => bounds(item, level + 1, path)?,
                    }
                    path.truncate(len);
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Float(_) => {}
    }
    Ok(())
}

fn container_bounds(level: usize, path: &str) -> Result<(), Violation> {
    if level > MAX_VALUE_DEPTH {
        return Err(violation(
            Code::Limit,
            path,
            format!("at most {MAX_VALUE_DEPTH} levels of nested lists and maps"),
        ));
    }
    Ok(())
}

/// The bounds alone, for the part of a typed value that its schema leaves
/// open (a `list` without `items`, a `map` without `fields`/`values`).
fn bounds(v: &Value, level: usize, path: &mut String) -> Result<(), Violation> {
    match v {
        Value::Str(s) if s.len() > MAX_STRING_BYTES => Err(violation(
            Code::Limit,
            path,
            format!("a string of at most {MAX_STRING_BYTES} bytes"),
        )),
        Value::List(items) => {
            container_bounds(level, path)?;
            if items.len() > MAX_LIST_ITEMS {
                return Err(violation(
                    Code::Limit,
                    path,
                    format!("a list of at most {MAX_LIST_ITEMS} element(s)"),
                ));
            }
            for (i, item) in items.iter().enumerate() {
                let len = path.len();
                path.push_str(&format!("[{i}]"));
                bounds(item, level + 1, path)?;
                path.truncate(len);
            }
            Ok(())
        }
        Value::Map(m) => {
            container_bounds(level, path)?;
            if m.len() > MAX_MAP_KEYS {
                return Err(violation(
                    Code::Limit,
                    path,
                    format!("a map of at most {MAX_MAP_KEYS} key(s)"),
                ));
            }
            for item in m.values() {
                let len = path.len();
                path.push_str("[<key>]");
                bounds(item, level + 1, path)?;
                path.truncate(len);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// A value of `schema`'s type that satisfies no constraint in particular,
/// for the structure-only check of a recipe no host runs (a declaration that
/// has a type but no default). It is never frozen into a model that runs.
pub fn neutral(schema: &Schema) -> Value {
    match schema.ty {
        SchemaType::String => Value::Str(String::new()),
        SchemaType::Int => Value::Int(0),
        SchemaType::Float => Value::Float(0.0),
        SchemaType::Bool => Value::Bool(false),
        SchemaType::List => Value::List(Vec::new()),
        SchemaType::Map => Value::Map(BTreeMap::new()),
    }
}

// ---------------------------------------------------------------------------
// Formats
// ---------------------------------------------------------------------------

/// A fully qualified domain name: at most 253 characters, no trailing dot,
/// at least two labels of 1-63 letters, digits and hyphens that neither
/// start nor end with a hyphen, and a last label that is not all digits (so
/// an IPv4 address is never an FQDN).
fn is_fqdn(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 || s.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    labels.iter().all(|l| label_ok(l))
        && !labels
            .last()
            .is_some_and(|l| l.chars().all(|c| c.is_ascii_digit()))
}

/// Decimal digits without a sign or a leading zero ("0" itself is allowed).
fn plain_decimal(s: &str, max_len: usize) -> Option<u64> {
    if s.is_empty() || s.len() > max_len || !s.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

/// A TCP/UDP port written as a string: 1 to 65535.
fn is_port(s: &str) -> bool {
    plain_decimal(s, 5).is_some_and(|n| (1..=65535).contains(&n))
}

/// A network in CIDR notation: an IPv4 or IPv6 address, `/`, a prefix length
/// within the family, and no host bit set.
fn is_cidr(s: &str) -> bool {
    let Some((addr, prefix)) = s.split_once('/') else {
        return false;
    };
    let Some(prefix) = plain_decimal(prefix, 3) else {
        return false;
    };
    match addr.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => {
            prefix <= 32 && {
                let bits = u32::from(a);
                let host = if prefix == 32 { 0 } else { u32::MAX >> prefix };
                bits & host == 0
            }
        }
        Ok(IpAddr::V6(a)) => {
            prefix <= 128 && {
                let bits = u128::from(a);
                let host = if prefix == 128 {
                    0
                } else {
                    u128::MAX >> prefix
                };
                bits & host == 0
            }
        }
        Err(_) => false,
    }
}

/// A duration: one or more `<digits><unit>` parts with units `d`, `h`, `m`,
/// `s`, each at most once and in that order (`90s`, `1h30m`, `2d`). Digits
/// have no leading zero (except `0`) and at most 9 of them.
fn is_duration(s: &str) -> bool {
    const UNITS: [char; 4] = ['d', 'h', 'm', 's'];
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    let mut next_unit = 0;
    let mut digits = String::new();
    let mut parts = 0;
    for c in s.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        let Some(pos) = UNITS.iter().position(|u| *u == c) else {
            return false;
        };
        if pos < next_unit || plain_decimal(&digits, 9).is_none() {
            return false;
        }
        next_unit = pos + 1;
        digits.clear();
        parts += 1;
    }
    digits.is_empty() && parts > 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(x: &str) -> Value {
        Value::Str(x.to_string())
    }

    fn map(pairs: &[(&str, Value)]) -> BTreeMap<String, Value> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect()
    }

    fn schema_of(pairs: &[(&str, Value)]) -> Schema {
        parse_decl_schema(&map(pairs)).unwrap().unwrap()
    }

    fn code(schema: &Schema, v: &Value) -> Option<&'static str> {
        validate(schema, v).err().map(|e| e.code.as_str())
    }

    #[test]
    fn untyped_declarations_have_no_schema_and_constraints_need_a_type() {
        assert_eq!(
            parse_decl_schema(&map(&[("value", Value::Int(1))])),
            Ok(None)
        );
        for k in SCHEMA_KEYS.iter().filter(|k| **k != "type") {
            let e = parse_decl_schema(&map(&[("value", Value::Int(1)), (k, Value::Int(1))]))
                .unwrap_err();
            assert!(e.contains("needs type"), "{k}: {e}");
        }
    }

    #[test]
    fn types_are_a_closed_set_without_aliases() {
        for t in ["string", "int", "float", "bool", "list", "map"] {
            assert!(parse_decl_schema(&map(&[("type", s(t))])).is_ok(), "{t}");
        }
        for t in [
            "integer", "boolean", "str", "number", "any", "null", "Int", "",
        ] {
            let e = parse_decl_schema(&map(&[("type", s(t))])).unwrap_err();
            assert!(e.contains("unknown type"), "{t}: {e}");
        }
        assert!(parse_decl_schema(&map(&[("type", Value::Int(1))])).is_err());
    }

    #[test]
    fn constraints_apply_only_to_their_types() {
        let refused = [
            ("string", "min"),
            ("string", "items"),
            ("int", "format"),
            ("int", "max_items"),
            ("float", "min"),
            ("float", "enum"),
            ("bool", "enum"),
            ("list", "fields"),
            ("list", "enum"),
            ("map", "items"),
            ("map", "max_items"),
        ];
        for (t, k) in refused {
            let e = parse_decl_schema(&map(&[("type", s(t)), (k, Value::Int(1))])).unwrap_err();
            assert!(e.contains("does not apply"), "{t}/{k}: {e}");
        }
        let e =
            parse_decl_schema(&map(&[("type", s("int")), ("bogus", Value::Int(1))])).unwrap_err();
        assert!(e.contains("unknown field"), "{e}");
    }

    #[test]
    fn declaration_errors() {
        let bad: Vec<Vec<(&str, Value)>> = vec![
            vec![
                ("type", s("int")),
                ("min", Value::Int(5)),
                ("max", Value::Int(4)),
            ],
            vec![("type", s("int")), ("min", s("1"))],
            vec![("type", s("int")), ("enum", Value::List(vec![]))],
            vec![("type", s("int")), ("enum", Value::List(vec![s("1")]))],
            vec![
                ("type", s("int")),
                ("enum", Value::List(vec![Value::Int(1), Value::Int(1)])),
            ],
            vec![
                ("type", s("string")),
                ("enum", Value::List(vec![Value::Int(1)])),
            ],
            vec![("type", s("string")), ("format", s("email"))],
            vec![("type", s("string")), ("format", Value::Int(1))],
            vec![("type", s("list")), ("max_items", Value::Int(0))],
            vec![("type", s("list")), ("max_items", Value::Int(1025))],
            vec![("type", s("list")), ("items", s("int"))],
            vec![("type", s("list")), ("items", Value::Map(map(&[])))],
            vec![
                ("type", s("map")),
                (
                    "fields",
                    Value::Map(map(&[("a", Value::Map(map(&[("type", s("int"))])))])),
                ),
                ("values", Value::Map(map(&[("type", s("int"))]))),
            ],
            vec![("type", s("map")), ("fields", Value::Map(map(&[])))],
            vec![
                ("type", s("map")),
                (
                    "fields",
                    Value::Map(map(&[("a b", Value::Map(map(&[("type", s("int"))])))])),
                ),
            ],
            vec![
                ("type", s("map")),
                (
                    "fields",
                    Value::Map(map(&[(
                        "a",
                        Value::Map(map(&[("type", s("int")), ("optional", s("yes"))])),
                    )])),
                ),
            ],
            // `optional` belongs to a field, not to `items` or `values`.
            vec![
                ("type", s("list")),
                (
                    "items",
                    Value::Map(map(&[("type", s("int")), ("optional", Value::Bool(true))])),
                ),
            ],
            // Declaration keys are not schema keys below the top level.
            vec![
                ("type", s("list")),
                (
                    "items",
                    Value::Map(map(&[("type", s("int")), ("value", Value::Int(1))])),
                ),
            ],
        ];
        for b in bad {
            assert!(parse_decl_schema(&map(&b)).is_err(), "{b:?}");
        }
    }

    fn nested_list_schema(depth: usize) -> BTreeMap<String, Value> {
        let mut m = map(&[("type", s("int"))]);
        for _ in 0..depth {
            m = map(&[("type", s("list")), ("items", Value::Map(m))]);
        }
        m
    }

    fn nested_list_value(depth: usize) -> Value {
        let mut v = Value::Int(1);
        for _ in 0..depth {
            v = Value::List(vec![v]);
        }
        v
    }

    #[test]
    fn depth_bound_of_schemas_and_values() {
        // 8 nested lists: allowed; 9: refused, as a schema and as a value.
        let sch = parse_decl_schema(&nested_list_schema(8)).unwrap().unwrap();
        assert_eq!(validate(&sch, &nested_list_value(8)), Ok(()));
        let e = parse_decl_schema(&nested_list_schema(9)).unwrap_err();
        assert!(e.contains("deeper than 8"), "{e}");
        let open = schema_of(&[("type", s("list"))]);
        assert_eq!(validate(&open, &nested_list_value(8)), Ok(()));
        assert_eq!(code(&open, &nested_list_value(9)), Some("schema_limit"));
        let open_map = schema_of(&[("type", s("map"))]);
        let mut deep = Value::Int(1);
        for _ in 0..9 {
            deep = Value::Map(map(&[("k", deep)]));
        }
        assert_eq!(code(&open_map, &deep), Some("schema_limit"));
    }

    #[test]
    fn size_bounds() {
        let str_s = schema_of(&[("type", s("string"))]);
        assert_eq!(validate(&str_s, &s(&"a".repeat(MAX_STRING_BYTES))), Ok(()));
        assert_eq!(
            code(&str_s, &s(&"a".repeat(MAX_STRING_BYTES + 1))),
            Some("schema_limit")
        );
        let list_s = schema_of(&[("type", s("list"))]);
        assert_eq!(
            validate(&list_s, &Value::List(vec![Value::Int(0); MAX_LIST_ITEMS])),
            Ok(())
        );
        assert_eq!(
            code(
                &list_s,
                &Value::List(vec![Value::Int(0); MAX_LIST_ITEMS + 1])
            ),
            Some("schema_limit")
        );
        let narrowed = schema_of(&[("type", s("list")), ("max_items", Value::Int(2))]);
        assert_eq!(
            validate(&narrowed, &Value::List(vec![Value::Int(0); 2])),
            Ok(())
        );
        assert_eq!(
            code(&narrowed, &Value::List(vec![Value::Int(0); 3])),
            Some("schema_limit")
        );
        let map_s = schema_of(&[("type", s("map"))]);
        let full: BTreeMap<String, Value> = (0..MAX_MAP_KEYS)
            .map(|i| (format!("k{i}"), Value::Int(0)))
            .collect();
        assert_eq!(validate(&map_s, &Value::Map(full.clone())), Ok(()));
        let mut over = full;
        over.insert("extra".into(), Value::Int(0));
        assert_eq!(code(&map_s, &Value::Map(over)), Some("schema_limit"));
        // A long string inside an open list is bounded too.
        assert_eq!(
            code(
                &list_s,
                &Value::List(vec![s(&"a".repeat(MAX_STRING_BYTES + 1))])
            ),
            Some("schema_limit")
        );
    }

    #[test]
    fn canonical_size_bound_uses_the_shared_canonical_form() {
        // Design §6.3: 256 KiB of the canonical form (LOW-3's
        // `canonical_value`), measured on the whole value. Every element is
        // within the per-string bound; only the total is over.
        let list_s = schema_of(&[("type", s("list"))]);
        let full = "a".repeat(MAX_STRING_BYTES);
        let with_tail =
            |n: usize| Value::List(vec![s(&full), s(&full), s(&full), s(&"a".repeat(n))]);
        let base = crate::canonical::canonical_value(&with_tail(0))
            .unwrap()
            .len();
        let fits = MAX_CANONICAL_BYTES - base;
        assert!(fits <= MAX_STRING_BYTES);
        let at = with_tail(fits);
        assert_eq!(
            crate::canonical::canonical_value(&at).unwrap().len(),
            MAX_CANONICAL_BYTES
        );
        assert_eq!(validate(&list_s, &at), Ok(()));
        let over = validate(&list_s, &with_tail(fits + 1)).unwrap_err();
        assert_eq!(over.code.as_str(), "schema_limit");
        assert!(over.expected.contains("canonical size"));
        // The message names the bound, never the value.
        assert!(!over.message("big", false).contains("aaaa"));
    }

    #[test]
    fn no_implicit_conversion() {
        let int_s = schema_of(&[("type", s("int"))]);
        assert_eq!(code(&int_s, &s("8080")), Some("schema_type_mismatch"));
        assert_eq!(
            code(&int_s, &Value::Float(8080.0)),
            Some("schema_type_mismatch")
        );
        let float_s = schema_of(&[("type", s("float"))]);
        assert_eq!(code(&float_s, &Value::Int(1)), Some("schema_type_mismatch"));
        assert_eq!(validate(&float_s, &Value::Float(-0.0)), Ok(()));
        let str_s = schema_of(&[("type", s("string"))]);
        assert_eq!(code(&str_s, &Value::Int(1)), Some("schema_type_mismatch"));
        assert_eq!(
            code(&str_s, &Value::Bool(true)),
            Some("schema_type_mismatch")
        );
        let bool_s = schema_of(&[("type", s("bool"))]);
        assert_eq!(code(&bool_s, &s("true")), Some("schema_type_mismatch"));
        assert_eq!(code(&bool_s, &Value::Null), Some("schema_type_mismatch"));
        let list_of_float = schema_of(&[
            ("type", s("list")),
            ("items", Value::Map(map(&[("type", s("float"))]))),
        ]);
        // [1.5] and ["1.5"] are different types.
        assert_eq!(
            validate(&list_of_float, &Value::List(vec![Value::Float(1.5)])),
            Ok(())
        );
        assert_eq!(
            code(&list_of_float, &Value::List(vec![s("1.5")])),
            Some("schema_type_mismatch")
        );
    }

    #[test]
    fn range_and_enum() {
        let port = schema_of(&[
            ("type", s("int")),
            ("min", Value::Int(1)),
            ("max", Value::Int(65535)),
        ]);
        assert_eq!(validate(&port, &Value::Int(1)), Ok(()));
        assert_eq!(validate(&port, &Value::Int(65535)), Ok(()));
        assert_eq!(code(&port, &Value::Int(0)), Some("schema_range"));
        assert_eq!(code(&port, &Value::Int(65536)), Some("schema_range"));
        let lo = schema_of(&[("type", s("int")), ("min", Value::Int(i64::MIN))]);
        assert_eq!(validate(&lo, &Value::Int(i64::MIN)), Ok(()));
        let level = schema_of(&[
            ("type", s("string")),
            ("enum", Value::List(vec![s("debug"), s("info")])),
        ]);
        assert_eq!(validate(&level, &s("info")), Ok(()));
        assert_eq!(code(&level, &s("INFO")), Some("schema_enum"));
        let ints = schema_of(&[
            ("type", s("int")),
            ("enum", Value::List(vec![Value::Int(1), Value::Int(3)])),
        ]);
        assert_eq!(code(&ints, &Value::Int(2)), Some("schema_enum"));
    }

    #[test]
    fn fields_values_and_optional_fields() {
        let vhost = schema_of(&[
            ("type", s("map")),
            (
                "fields",
                Value::Map(map(&[
                    (
                        "server_name",
                        Value::Map(map(&[("type", s("string")), ("format", s("fqdn"))])),
                    ),
                    (
                        "tls",
                        Value::Map(map(&[("type", s("bool")), ("optional", Value::Bool(true))])),
                    ),
                ])),
            ),
        ]);
        assert_eq!(
            validate(&vhost, &Value::Map(map(&[("server_name", s("a.example"))]))),
            Ok(())
        );
        let e = validate(&vhost, &Value::Map(map(&[("tls", Value::Bool(true))]))).unwrap_err();
        assert_eq!(
            (e.code, e.path.as_str()),
            (Code::MissingField, ".server_name")
        );
        let e = validate(
            &vhost,
            &Value::Map(map(&[
                ("server_name", s("a.example")),
                ("secret-key-name", Value::Int(1)),
            ])),
        )
        .unwrap_err();
        assert_eq!(e.code, Code::UnknownField);
        assert!(!e.message("v", false).contains("secret-key-name"));
        // A field explicitly null is not Absent: it is a type mismatch.
        let e = validate(
            &vhost,
            &Value::Map(map(&[
                ("server_name", s("a.example")),
                ("tls", Value::Null),
            ])),
        )
        .unwrap_err();
        assert_eq!((e.code, e.path.as_str()), (Code::TypeMismatch, ".tls"));
        let opts = schema_of(&[
            ("type", s("map")),
            ("values", Value::Map(map(&[("type", s("string"))]))),
        ]);
        assert_eq!(
            validate(&opts, &Value::Map(map(&[("any", s("x"))]))),
            Ok(())
        );
        let e = validate(&opts, &Value::Map(map(&[("hidden-key", Value::Int(1))]))).unwrap_err();
        assert_eq!((e.code, e.path.as_str()), (Code::TypeMismatch, "[<key>]"));
    }

    #[test]
    fn paths_point_into_lists_and_fields() {
        let vhosts = schema_of(&[
            ("type", s("list")),
            (
                "items",
                Value::Map(map(&[
                    ("type", s("map")),
                    (
                        "fields",
                        Value::Map(map(&[(
                            "root",
                            Value::Map(map(&[("type", s("string")), ("format", s("abs_path"))])),
                        )])),
                    ),
                ])),
            ),
        ]);
        let ok = Value::Map(map(&[("root", s("/srv/a"))]));
        let bad = Value::Map(map(&[("root", s("relative/canary-xyzzy"))]));
        let e = validate(&vhosts, &Value::List(vec![ok.clone(), ok, bad])).unwrap_err();
        assert_eq!((e.code, e.path.as_str()), (Code::Format, "[2].root"));
        let msg = e.message("vhosts", false);
        assert!(
            msg.starts_with("schema_format: variable vhosts[2].root: "),
            "{msg}"
        );
        assert!(!msg.contains("canary-xyzzy"), "{msg}");
        let sens = e.message("vhosts", true);
        assert!(
            !sens.contains("root") && !sens.contains("abs_path"),
            "{sens}"
        );
        assert!(
            sens.starts_with("schema_format: variable vhosts (sensitive)"),
            "{sens}"
        );
    }

    #[test]
    fn formats() {
        let yes = |f: Format, v: &str| assert!(f.accepts(v), "{f:?} should accept {v:?}");
        let no = |f: Format, v: &str| assert!(!f.accepts(v), "{f:?} should refuse {v:?}");
        // port
        yes(Format::Port, "1");
        yes(Format::Port, "65535");
        for v in ["0", "65536", "080", "+80", "-1", "", "8o", " 80"] {
            no(Format::Port, v);
        }
        // fqdn: 253 and 254 characters
        let label = "a".repeat(63);
        let n253 = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(n253.len(), 253);
        yes(Format::Fqdn, &n253);
        no(Format::Fqdn, &format!("{n253}c"));
        yes(Format::Fqdn, "db.example.com");
        yes(Format::Fqdn, "xn--bcher-kva.example");
        for v in [
            "localhost",
            "example.com.",
            "-a.example",
            "a-.example",
            "a..example",
            "1.2.3.4",
            "a_b.example",
            &format!("{}.example", "a".repeat(64)),
            "",
        ] {
            no(Format::Fqdn, v);
        }
        // IPv6 abbreviations and IPv4
        for v in ["::", "::1", "fe80::1", "2001:db8::", "::ffff:192.0.2.1"] {
            yes(Format::Ipv6, v);
            yes(Format::Ip, v);
            no(Format::Ipv4, v);
        }
        for v in ["fe80::1%eth0", "2001:db8:::1", "[::1]", "1::2::3"] {
            no(Format::Ipv6, v);
        }
        yes(Format::Ipv4, "192.0.2.1");
        for v in ["192.0.2", "192.0.2.256", "192.000.2.1", " 192.0.2.1"] {
            no(Format::Ipv4, v);
        }
        // cidr
        for v in [
            "10.0.0.0/8",
            "192.0.2.1/32",
            "0.0.0.0/0",
            "2001:db8::/32",
            "::1/128",
        ] {
            yes(Format::Cidr, v);
        }
        for v in [
            "10.0.0.1/8",
            "10.0.0.0/33",
            "10.0.0.0/08",
            "10.0.0.0",
            "2001:db8::1/32",
            "::/129",
            "x/8",
        ] {
            no(Format::Cidr, v);
        }
        // abs_path (DESIGN §4.10 rules)
        yes(Format::AbsPath, "/");
        yes(Format::AbsPath, "/srv/www");
        for v in [
            "srv",
            "/srv/",
            "/srv//a",
            "/srv/../etc",
            "/a/./b",
            "",
            "/a\0b",
        ] {
            no(Format::AbsPath, v);
        }
        // name
        yes(Format::Name, "web-01.a_b");
        for v in ["-web", "", "a b", &"a".repeat(65)] {
            no(Format::Name, v);
        }
        // duration
        for v in ["0s", "90s", "1h30m", "2d", "1d2h3m4s"] {
            yes(Format::Duration, v);
        }
        for v in [
            "",
            "1",
            "s",
            "30m1h",
            "1h1h",
            "01s",
            "1x",
            "1.5h",
            "-1s",
            "1234567890s",
        ] {
            no(Format::Duration, v);
        }
    }

    #[test]
    fn neutral_values_have_the_declared_type() {
        for t in ["string", "int", "float", "bool", "list", "map"] {
            let sch = schema_of(&[("type", s(t))]);
            assert_eq!(neutral(&sch).type_name(), sch.ty.value_type_name());
        }
    }
}
