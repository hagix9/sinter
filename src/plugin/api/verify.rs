//! The rules of plugin format 2 for external HTTPS APIs (Stage 1
//! specification §2-§5). Every rule names the file, the item, the key and
//! what is allowed; independent problems are reported together.

use super::format::*;
use super::value::{self, lower_ident, Class, Part};
use super::{CAPABILITIES, FORMAT, RESERVED_CAPABILITIES, TRANSPORT};
use crate::error::{Result, SinterError};
use crate::plugin::package::text_ok;
use crate::plugin::verify::{
    id_ok, op_id_ok, version_ok, without_values, BUILTIN_RESOURCE_TYPES, MAX_FILE_BYTES,
};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

const MAX_BINDS: usize = 8;
const MAX_HOSTS: usize = 4;
const MAX_IDENTITY: usize = 8;
const MAX_OPS: usize = 48;
const MAX_PATH: usize = 16;
const MAX_QUERY: usize = 8;
const MAX_SLOTS: usize = 8;
const MAX_STATUS: usize = 16;
const MAX_CODES: usize = 32;
const MAX_BODY_BYTES: usize = 16 * 1024;
const MAX_XML_BYTES: usize = 4 * 1024;
const MAX_JSON_DEPTH: usize = 8;
const MAX_TYPES: usize = 16;
const MAX_FIELDS: usize = 8;
const MAX_PRECHECKS: usize = 8;
const MAX_FACETS: usize = 8;
const MAX_DENY: usize = 16;
const MAX_CAPABILITIES: usize = 16;
/// Problems reported in one run; more are counted.
const MAX_PROBLEMS: usize = 25;

const CONTENT_TYPES: &[&str] = &[
    "application/json",
    "application/x-amz-json-1.0",
    "application/x-amz-json-1.1",
    "application/xml",
    "text/xml",
];

/// Names that never belong to a public API.
const PRIVATE_SUFFIXES: &[&str] = &[
    "localhost",
    "local",
    "internal",
    "home.arpa",
    "lan",
    "intranet",
    "corp",
];
/// Labels of AWS services that give out or manage credentials (also with
/// `-fips`), refused anywhere below `amazonaws` or `aws`.
const CREDENTIAL_LABELS: &[&str] = &["sts", "sso", "oidc", "portal", "iam", "signin"];
/// Signing names of the same services that are not a label.
const CREDENTIAL_SIGNING_NAMES: &[&str] = &["sso-oauth", "awsssoportal", "awsssooidc"];
/// Keys of a query, or of the top level of a body, by which services choose
/// an action (compared without regard to case).
const ACTION_KEYS: &[&str] = &["action", "_method", "method", "op", "operation"];

/// Beginnings of names that change something (specification §4.5).
const CHANGING_VERBS: &[&str] = &[
    "create",
    "put",
    "set",
    "update",
    "delete",
    "remove",
    "add",
    "tag",
    "untag",
    "send",
    "receive",
    "purge",
    "start",
    "stop",
    "cancel",
    "enable",
    "disable",
    "attach",
    "detach",
    "modify",
    "register",
    "deregister",
    "assume",
    "change",
    "move",
    "terminate",
    "destroy",
    "reboot",
    "run",
    "revoke",
    "reset",
    "replace",
    "invoke",
    "publish",
    "import",
    "restore",
    "upload",
    "write",
    "insert",
    "drop",
    "reject",
    "accept",
    "approve",
    "transfer",
    "rotate",
];

/// Those that also count when a lower-case word is joined to them
/// (`deletequeue`): hardly any other name begins with them, except their own
/// forms (`updates`, `created`, `creator`).
const JOINED_VERBS: &[&str] = &[
    "create",
    "update",
    "delete",
    "remove",
    "terminate",
    "destroy",
];

/// Every problem found, at most [`MAX_PROBLEMS`] of them in full.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Problems {
    pub list: Vec<String>,
    /// Problems not listed because there were too many.
    pub more: usize,
}

impl Problems {
    fn add(&mut self, m: String) {
        if self.list.len() < MAX_PROBLEMS {
            self.list.push(m);
        } else {
            self.more += 1;
        }
    }
    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }
    fn one(m: String) -> Problems {
        Problems {
            list: vec![m],
            more: 0,
        }
    }
    /// All problems in one line, for commands that report one message.
    pub fn message(&self) -> String {
        let n = self.list.len() + self.more;
        if n == 1 {
            return self.list[0].clone();
        }
        let mut out = format!("{} problems: ", n);
        for (i, p) in self.list.iter().enumerate() {
            if i > 0 {
                out.push_str("; ");
            }
            out.push_str(&format!("({}) {}", i + 1, p));
        }
        if self.more > 0 {
            out.push_str(&format!("; and {} more", self.more));
        }
        out
    }
    pub fn error(&self) -> SinterError {
        SinterError::schema(format!("plugin: {}", self.message()))
    }
}

/// Collects the problems of one file.
struct Report<'a> {
    file: &'a str,
    problems: &'a mut Problems,
}

impl Report<'_> {
    fn at(&mut self, item: &str, what: impl AsRef<str>) {
        let m = if item.is_empty() {
            format!("{}: {}", self.file, what.as_ref())
        } else {
            format!("{}: {}: {}", self.file, item, what.as_ref())
        };
        self.problems.add(m);
    }
}

/// A text of a file, for a message: escaped and cut.
fn q(s: &str) -> String {
    let e: String = s.escape_debug().collect();
    if e.chars().count() > 64 {
        format!("\"{}…\"", e.chars().take(64).collect::<String>())
    } else {
        format!("\"{}\"", e)
    }
}

/// A message of the TOML reader: it can repeat a key of the file.
fn clean(m: &str) -> String {
    m.chars()
        .map(|c| match c {
            '"' | '\'' => c.to_string(),
            c => c.escape_debug().to_string(),
        })
        .collect()
}

/// The two data files of a package or a store, with the names shown for
/// them.
#[derive(Debug, Clone, Copy)]
pub struct ApiFiles<'a> {
    pub catalog: &'a [u8],
    pub catalog_shown: &'a str,
    pub plugin: &'a [u8],
    pub plugin_shown: &'a str,
    /// The id and version both files must name.
    pub id: &'a str,
    pub version: &'a str,
}

/// A catalog with its classes read.
#[derive(Debug, Clone)]
pub struct Checked {
    pub file: ApiCatalogFile,
    pub binds: BTreeMap<String, Class>,
    slots: BTreeMap<String, BTreeMap<String, Class>>,
}

static NO_SLOTS: BTreeMap<String, Class> = BTreeMap::new();

impl Checked {
    pub fn slots(&self, op: &str) -> &BTreeMap<String, Class> {
        self.slots.get(op).unwrap_or(&NO_SLOTS)
    }
    pub fn op(&self, id: &str) -> Option<&ApiOpDef> {
        self.file.op.iter().find(|o| o.id == id)
    }
    /// The bindings an operation depends on: [`Checked::own_binds`] and those
    /// the identity entries compare.
    pub fn binds_of(&self, op: &ApiOpDef) -> BTreeSet<String> {
        let mut out = self.own_binds(op);
        for i in &self.file.api.identity {
            out.extend(binds_in(&i.equals));
        }
        out
    }
    /// The bindings of an operation's own templates and host, and with
    /// `aws-sigv4` the account and region every signature uses.
    pub fn own_binds(&self, op: &ApiOpDef) -> BTreeSet<String> {
        let mut out = op_refs(op).binds;
        if let Some(h) = self.file.api.host.iter().find(|h| h.id == op.host) {
            out.extend(binds_in(&h.name));
        }
        if self.file.api.auth == "aws-sigv4" {
            out.insert("account".into());
            out.insert("region".into());
        }
        out
    }
}

/// A checked API plugin.
#[derive(Debug, Clone)]
pub struct ApiPlugin {
    pub catalog: Checked,
    pub plugin: ApiPluginFile,
    /// Not refused, but worth a look by the author.
    pub warnings: Vec<String>,
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

fn text_of<'a>(bytes: &'a [u8], shown: &str) -> std::result::Result<&'a str, Problems> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(Problems::one(format!(
            "{}: larger than the {} byte limit",
            shown, MAX_FILE_BYTES
        )));
    }
    std::str::from_utf8(bytes).map_err(|_| Problems::one(format!("{}: not valid UTF-8", shown)))
}

/// The table a line of a TOML file belongs to, for a message: `operation
/// get_thing`, `type x.y` or the table's header.
fn item_at(text: &str, line: usize) -> Option<String> {
    let lines: Vec<&str> = text.lines().collect();
    let at = line.min(lines.len());
    let start = (0..at).rev().find(|i| lines[*i].starts_with('['))?;
    let head = lines[start].trim_end();
    let (word, key) = match head {
        h if h.starts_with("[[op]]") => ("operation", "id"),
        h if h.starts_with("[[type]]") => ("type", "name"),
        h if h.starts_with("[[type.facet]]") => ("facet", "name"),
        h if h.starts_with("[[api.host]]") => ("host", "id"),
        h => return text_ok(h).then(|| h.chars().take(64).collect()),
    };
    lines[start + 1..]
        .iter()
        .take_while(|l| !l.starts_with('['))
        .find_map(|l| {
            let v = l.strip_prefix(key)?.trim_start().strip_prefix('=')?.trim();
            let v = v.strip_prefix('"')?.split('"').next()?;
            (v.len() <= 64
                && v.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.')))
            .then(|| format!("{} {}", word, v))
        })
        .or_else(|| Some(head.chars().take(64).collect()))
}

fn parse<T: DeserializeOwned>(bytes: &[u8], shown: &str) -> std::result::Result<T, Problems> {
    let text = text_of(bytes, shown)?;
    toml::from_str(text).map_err(|e: toml::de::Error| {
        let line = e
            .span()
            .map(|r| {
                text.as_bytes()[..r.start.min(text.len())]
                    .iter()
                    .filter(|b| **b == b'\n')
                    .count()
                    + 1
            })
            .unwrap_or(0);
        let item = item_at(text, line)
            .map(|i| format!("{}: ", i))
            .unwrap_or_default();
        Problems::one(format!(
            "{}: {}invalid format (line {}): {}",
            shown,
            item,
            line,
            clean(&without_values(e.message()))
        ))
    })
}

/// `format` and `transport`, before the strict parse.
fn check_kind(bytes: &[u8], shown: &str) -> std::result::Result<(), Problems> {
    #[derive(Deserialize)]
    struct H {
        #[serde(default)]
        format: Option<toml::Value>,
        #[serde(default)]
        transport: Option<toml::Value>,
    }
    let h: H = parse(bytes, shown)?;
    let mut p = Problems::default();
    match h.format {
        Some(toml::Value::Integer(n)) if n == i64::from(FORMAT) => {}
        Some(toml::Value::Integer(n)) => p.add(format!(
            "{}: format is {}, but compat.plugin_format in sinter-plugin.toml is {}: the three format statements must agree (an API plugin has 2 in all three; other third-party plugins are format 1 only)",
            shown, n, FORMAT
        )),
        _ => p.add(format!("{}: format must be {}", shown, FORMAT)),
    }
    match h.transport {
        Some(toml::Value::String(t)) if t == TRANSPORT => {}
        _ => p.add(format!(
            "{}: transport = \"{}\" is mandatory (the only transport of this Sinter)",
            shown, TRANSPORT
        )),
    }
    if p.is_empty() {
        Ok(())
    } else {
        Err(p)
    }
}

/// `requires_core`, read and checked before the rest of either file, so that
/// an unknown capability is named as such.
fn check_capabilities(
    bytes: &[u8],
    shown: &str,
) -> std::result::Result<BTreeSet<String>, Problems> {
    #[derive(Deserialize)]
    struct H {
        #[serde(default)]
        requires_core: Option<toml::Value>,
    }
    let have = || {
        CAPABILITIES
            .iter()
            .map(|c| format!("{}@{}", c.name, c.version))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let h: H = parse(bytes, shown)?;
    let bad_shape = || {
        Problems::one(format!(
            "{}: requires_core must be a list of 1 to {} different texts such as \"api.https@1\"",
            shown, MAX_CAPABILITIES
        ))
    };
    let Some(toml::Value::Array(list)) = h.requires_core else {
        return Err(bad_shape());
    };
    let mut out = BTreeSet::new();
    let mut p = Problems::default();
    for v in &list {
        let s = v.as_str().ok_or_else(bad_shape)?;
        if !out.insert(s.to_string()) {
            return Err(bad_shape());
        }
        let shape = s.split_once('@').and_then(|(n, v)| {
            let ok = n.len() <= 64
                && n.split('.').all(|x| lower_ident(x, 64))
                && v.bytes().all(|c| c.is_ascii_digit())
                && !v.starts_with('0');
            ok.then(|| v.parse::<u32>().ok().map(|v| (n, v))).flatten()
        });
        let Some((name, version)) = shape else {
            p.add(format!(
                "{}: requires_core: {} is not of the form name@N, for example \"api.https@1\"",
                shown,
                q(s)
            ));
            continue;
        };
        if RESERVED_CAPABILITIES.contains(&name) {
            p.add(format!(
                "{}: requires_core: {} is reserved for a later version and this Sinter does not have it (it has: {})",
                shown, s, have()
            ));
        } else if !CAPABILITIES
            .iter()
            .any(|c| c.name == name && c.version == version && c.schema)
        {
            p.add(format!(
                "{}: requires_core: this Sinter does not have the capability {} (it has: {}); a newer Sinter may have it",
                shown, s, have()
            ));
        }
    }
    if !p.is_empty() {
        return Err(p);
    }
    if out.is_empty() || out.len() > MAX_CAPABILITIES {
        return Err(bad_shape());
    }
    Ok(out)
}

/// The structure of both files: kinds, capabilities, keys, ids. It is the
/// part a package must pass to be read at all.
pub fn read(f: &ApiFiles<'_>) -> std::result::Result<(ApiCatalogFile, ApiPluginFile), Problems> {
    check_kind(f.plugin, f.plugin_shown)?;
    check_capabilities(f.plugin, f.plugin_shown)?;
    check_kind(f.catalog, f.catalog_shown)?;
    let c: ApiCatalogFile = parse(f.catalog, f.catalog_shown)?;
    let p: ApiPluginFile = parse(f.plugin, f.plugin_shown)?;
    let mut problems = Problems::default();
    for (shown, id, version) in [
        (f.catalog_shown, &c.id, &c.version),
        (f.plugin_shown, &p.id, &p.version),
    ] {
        if id != f.id || version != f.version || !id_ok(id) || !version_ok(version) {
            problems.add(format!(
                "{}: id and version are {} and {}; they must be \"{}\" and \"{}\" as in the manifest and the file name",
                shown,
                q(id),
                q(version),
                f.id,
                f.version
            ));
        }
    }
    if p.catalog.id != f.id || p.catalog.version != f.version {
        problems.add(format!(
            "{}: catalog names {} {}; a third-party plugin uses only its own catalog, \"{}\" \"{}\"",
            f.plugin_shown,
            q(&p.catalog.id),
            q(&p.catalog.version),
            f.id,
            f.version
        ));
    }
    if problems.is_empty() {
        Ok((c, p))
    } else {
        Err(problems)
    }
}

/// Every rule. The plugin file's rules are checked only against a catalog
/// without problems, because most of them depend on it.
pub fn check(f: &ApiFiles<'_>) -> std::result::Result<ApiPlugin, Problems> {
    let (cfile, plugin) = read(f)?;
    let requires: BTreeSet<String> = plugin.requires_core.iter().cloned().collect();
    let mut problems = Problems::default();
    let mut warnings = Vec::new();
    let catalog = {
        let mut r = Report {
            file: f.catalog_shown,
            problems: &mut problems,
        };
        check_catalog(cfile, &mut r, &mut warnings)
    };
    let mut r = Report {
        file: f.plugin_shown,
        problems: &mut problems,
    };
    let mut needed = needed_capabilities(&catalog.file);
    if let Some(t) = plugin.types.iter().find(|t| t.read_only) {
        needed.push((
            "api.read_only@1",
            format!("type {} is read_only", q(&t.name)),
        ));
    }
    if let Some(t) = plugin.types.iter().find(|t| !t.within.is_empty()) {
        needed.push(("api.within@1", format!("type {} has within", q(&t.name))));
    }
    for (name, why) in &needed {
        if !requires.contains(*name) {
            r.at(
                "requires_core",
                format!("\"{}\" is missing; it is needed because {}", name, why),
            );
        }
    }
    for c in &requires {
        if !needed.iter().any(|(n, _)| n == c) {
            warnings.push(format!(
                "{}: requires_core: {} is listed but nothing in the catalog needs it",
                f.plugin_shown, c
            ));
        }
    }
    if problems.is_empty() {
        let mut r = Report {
            file: f.plugin_shown,
            problems: &mut problems,
        };
        let used = check_types(&plugin, &catalog, &mut r, &mut warnings);
        for o in &catalog.file.op {
            if !used.contains(&o.id) {
                warnings.push(format!(
                    "{}: operation {}: no type, precheck or api.identity entry uses it",
                    f.catalog_shown, o.id
                ));
            }
        }
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    Ok(ApiPlugin {
        catalog,
        plugin,
        warnings,
    })
}

/// [`check`] with one error.
pub fn check_one(f: &ApiFiles<'_>) -> Result<ApiPlugin> {
    check(f).map_err(|p| p.error())
}

// ---------------------------------------------------------------------------
// Capabilities a catalog needs
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum BodyKind {
    Json,
    Xml,
}

/// The kinds of answer body the `success` rule reads.
fn success_kind(o: &ApiOpDef) -> Option<BodyKind> {
    let s = o.success.as_ref()?;
    if s.json_equals.is_some() || s.json_object.is_some() {
        Some(BodyKind::Json)
    } else if s.xml_root.is_some() {
        Some(BodyKind::Xml)
    } else {
        None
    }
}

fn needed_capabilities(c: &ApiCatalogFile) -> Vec<(&'static str, String)> {
    let mut out = vec![("api.https@1", "every API plugin needs it".to_string())];
    match c.api.auth.as_str() {
        "bearer" => out.push(("api.auth.bearer@1", "api.auth is \"bearer\"".into())),
        "aws-sigv4" => out.push(("api.auth.aws_sigv4@1", "api.auth is \"aws-sigv4\"".into())),
        _ => {}
    }
    let uses = |o: &&ApiOpDef, k: BodyKind| {
        let b = o.body.as_ref();
        let x = o.extract.as_ref();
        let e = o.error_code.as_ref();
        success_kind(o) == Some(k)
            || match k {
                BodyKind::Json => {
                    b.is_some_and(|b| b.json.is_some())
                        || x.is_some_and(|x| x.pointer.is_some())
                        || e.is_some_and(|e| e.json.is_some())
                }
                BodyKind::Xml => {
                    b.is_some_and(|b| b.xml.is_some())
                        || x.is_some_and(|x| x.xml.is_some())
                        || e.is_some_and(|e| e.xml.is_some())
                }
            }
    };
    if let Some(o) = c.op.iter().find(|o| uses(o, BodyKind::Json)) {
        out.push((
            "api.body.json@1",
            format!("operation {} sends or reads JSON", q(&o.id)),
        ));
    }
    if let Some(o) = c.op.iter().find(|o| uses(o, BodyKind::Xml)) {
        out.push((
            "api.body.xml@1",
            format!("operation {} sends or reads XML", q(&o.id)),
        ));
    }
    if let Some(o) =
        c.op.iter()
            .find(|o| o.extract.as_ref().is_some_and(|e| e.list.is_some()))
    {
        out.push((
            "api.list@1",
            format!("operation {} reads one element of a list", q(&o.id)),
        ));
    }
    if let Some(o) =
        c.op.iter()
            .find(|o| o.class == "observe" && o.method == "POST")
    {
        out.push((
            "api.read_post@1",
            format!("operation {} reads with POST", q(&o.id)),
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// Catalog
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Refs {
    slots: BTreeSet<String>,
    binds: BTreeSet<String>,
    /// A template could not be read, so a name may be missing here.
    incomplete: bool,
}

impl Refs {
    fn add(&mut self, s: &str) {
        self.add_read(value::parts(s));
    }
    fn add_read(&mut self, parts: std::result::Result<Vec<Part>, String>) {
        self.incomplete |= parts.is_err();
        self.add_parts(parts.unwrap_or_default());
    }
    fn add_parts(&mut self, parts: Vec<Part>) {
        for p in parts {
            match p {
                Part::Slot(n) => self.slots.insert(n),
                Part::Bind(n) => self.binds.insert(n),
                Part::Literal(_) => false,
            };
        }
    }
    fn add_json(&mut self, v: &toml::Value, depth: usize) {
        match v {
            toml::Value::String(s) => self.add(s),
            // Deeper than allowed: `json_body` refuses it.
            toml::Value::Array(_) | toml::Value::Table(_) if depth > MAX_JSON_DEPTH => {
                self.incomplete = true
            }
            toml::Value::Array(a) => a.iter().for_each(|x| self.add_json(x, depth + 1)),
            toml::Value::Table(t) => t.values().for_each(|x| self.add_json(x, depth + 1)),
            _ => {}
        }
    }
}

fn binds_in(s: &str) -> BTreeSet<String> {
    let mut r = Refs::default();
    r.add(s);
    r.binds
}

/// Every placeholder in the request of an operation.
fn op_refs(o: &ApiOpDef) -> Refs {
    let mut r = Refs::default();
    o.path
        .iter()
        .chain(o.query.values())
        .chain(o.headers.values())
        .for_each(|s| r.add(s));
    if let Some(b) = &o.body {
        if let Some(j) = &b.json {
            j.values().for_each(|v| r.add_json(v, 2));
        }
        if let Some(x) = &b.xml {
            r.add_read(value::xml_template(x));
        }
    }
    r
}

fn check_catalog(file: ApiCatalogFile, r: &mut Report<'_>, warnings: &mut Vec<String>) -> Checked {
    let sigv4 = match file.api.auth.as_str() {
        "bearer" => false,
        "aws-sigv4" => true,
        o => {
            r.at(
                "[api]",
                format!("auth is {}; allowed: \"bearer\" or \"aws-sigv4\"", q(o)),
            );
            false
        }
    };

    // Bindings.
    let mut binds = BTreeMap::new();
    if file.api.bind.len() > MAX_BINDS {
        r.at("[api.bind]", format!("at most {} names", MAX_BINDS));
    }
    for (name, d) in &file.api.bind {
        let item = format!("[api.bind] {}", q(name));
        if !lower_ident(name, 32) {
            r.at(
                &item,
                "a name is a-z, 0-9 and _, begins with a letter and has at most 32 bytes",
            );
            continue;
        }
        match Class::parse(d, "class") {
            Ok(Class::Text(_)) | Ok(Class::Bool) => r.at(
                &item,
                "a binding cannot be class text or bool (allowed: ident, name, label, hex, digits, int or enum)",
            ),
            Ok(c) => {
                binds.insert(name.clone(), c);
            }
            Err(e) => r.at(&item, e),
        }
    }
    if sigv4 {
        if binds.get("account") != Some(&Class::Digits(12)) {
            r.at(
                "[api.bind]",
                "auth \"aws-sigv4\" needs account = { class = \"digits\", max_len = 12 }",
            );
        }
        if !matches!(binds.get("region"), Some(Class::Label(_))) {
            r.at(
                "[api.bind]",
                "auth \"aws-sigv4\" needs region = { class = \"label\", max_len = N }",
            );
        }
    }

    // Hosts.
    if file.api.host.is_empty() || file.api.host.len() > MAX_HOSTS {
        r.at("[[api.host]]", format!("1 to {} entries", MAX_HOSTS));
    }
    let mut host_ids = BTreeSet::new();
    let mut used_binds = BTreeSet::new();
    for h in &file.api.host {
        let item = format!("host {}", q(&h.id));
        if !op_id_ok(&h.id) || !host_ids.insert(h.id.clone()) {
            r.at(
                &item,
                "id must be a different name for every host: a-z, 0-9 and _, beginning with a letter",
            );
        }
        if let Err(e) = host_name(&h.name, &binds) {
            r.at(&item, format!("name {}: {}", q(&h.name), e));
        }
        used_binds.extend(binds_in(&h.name));
        match (&h.signing_name, sigv4) {
            (Some(_), false) => r.at(&item, "signing_name is only for auth \"aws-sigv4\""),
            (None, true) => r.at(
                &item,
                "signing_name is mandatory with auth \"aws-sigv4\" (the service name in the signature, for example \"s3\")",
            ),
            (Some(s), true)
                if s.len() > 64
                    || s.is_empty()
                    || !s
                        .bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-') =>
            {
                r.at(&item, "signing_name must be 1 to 64 of a-z, 0-9 and '-'")
            }
            (Some(s), true)
                if CREDENTIAL_LABELS.contains(&s.as_str())
                    || CREDENTIAL_SIGNING_NAMES.contains(&s.as_str()) =>
            {
                r.at(
                    &item,
                    format!(
                        "signing_name {} is a credential service, which is not allowed; only Sinter itself may obtain credentials",
                        q(s)
                    ),
                )
            }
            _ => {}
        }
        if !file.op.iter().any(|o| o.host == h.id) {
            r.at(&item, "no operation uses this host; remove it");
        }
    }

    // Operations.
    if file.op.is_empty() || file.op.len() > MAX_OPS {
        r.at("[[op]]", format!("1 to {} operations", MAX_OPS));
    }
    let mut ids = BTreeSet::new();
    let mut slots = BTreeMap::new();
    for o in file.op.iter().take(MAX_OPS) {
        let item = format!("operation {}", q(&o.id));
        if !op_id_ok(&o.id) || !ids.insert(o.id.clone()) {
            r.at(
                &item,
                "id must be different for every operation: a-z, 0-9 and _, beginning with a letter, at most 64 bytes",
            );
            continue;
        }
        if !host_ids.contains(&o.host) {
            r.at(
                &item,
                format!("host {} is not the id of an [[api.host]]", q(&o.host)),
            );
        }
        let s = check_op(o, &item, sigv4, &binds, r, warnings);
        used_binds.extend(op_refs(o).binds);
        slots.insert(o.id.clone(), s);
    }

    check_identity(&file, sigv4, &binds, r);
    for i in &file.api.identity {
        used_binds.extend(binds_in(&i.equals));
    }
    for b in binds.keys() {
        if !used_binds.contains(b) && !(sigv4 && (b == "account" || b == "region")) {
            warnings.push(format!(
                "{}: [api.bind] \"{}\": nothing uses it, but every administrator would have to supply it",
                r.file, b
            ));
        }
    }
    Checked { file, binds, slots }
}

/// A host name of the catalog; `{bind.x}` only as one whole label.
pub(super) fn host_name(
    name: &str,
    binds: &BTreeMap<String, Class>,
) -> std::result::Result<(), String> {
    if name.contains(':') || name.contains('/') || name.contains('@') {
        return Err(
            "only a DNS name is allowed: no scheme, port, path, user or IPv6 address".into(),
        );
    }
    if name.contains('*') {
        return Err("a wildcard is not allowed".into());
    }
    let labels: Vec<&str> = split_labels(name);
    let reach = |s: &str| -> bool {
        PRIVATE_SUFFIXES
            .iter()
            .any(|p| s == *p || s.ends_with(&format!(".{}", p)))
    };
    if reach(name) {
        return Err(
            "a private or local name (localhost, .local, .internal, .home.arpa, .lan, .intranet, .corp) is not allowed"
                .into(),
        );
    }
    if !(2..=8).contains(&labels.len()) {
        return Err("a name has 2 to 8 labels".into());
    }
    let mut longest = labels.len() - 1;
    for (i, l) in labels.iter().enumerate() {
        match value::whole(l) {
            Ok(Part::Bind(b)) => {
                if i + 2 >= labels.len() {
                    return Err("the last two labels must be literal".into());
                }
                match binds.get(&b) {
                    Some(Class::Label(m)) => longest += m,
                    Some(_) => {
                        return Err(format!(
                            "{{bind.{}}} must be of class label to stand in a host name",
                            b
                        ))
                    }
                    None => return Err(format!("{{bind.{}}} is not in [api.bind]", b)),
                }
            }
            Ok(Part::Slot(_)) => {
                return Err("a value of a recipe cannot be part of a host name; use {bind.name}".into())
            }
            Ok(Part::Literal(l)) if value::label_ok(&l) => longest += l.len(),
            _ => {
                return Err(
                    "each label is 1 to 63 of a-z, 0-9 and '-' (not at the ends), or one whole {bind.name}"
                        .into(),
                )
            }
        }
    }
    if longest > 253 {
        return Err("the name can become longer than 253 bytes".into());
    }
    let last = labels[labels.len() - 1];
    if !last.as_bytes()[0].is_ascii_lowercase() {
        return Err("an IP address is not allowed".into());
    }
    let below_aws = labels
        .iter()
        .rposition(|l| matches!(*l, "amazonaws" | "aws"))
        .unwrap_or(0);
    let credential = labels[..below_aws]
        .iter()
        .any(|l| CREDENTIAL_LABELS.contains(&l.strip_suffix("-fips").unwrap_or(l)));
    if labels[0] == "metadata" || credential {
        return Err(
            "a credential or metadata service is not allowed; only Sinter itself may obtain credentials"
                .into(),
        );
    }
    Ok(())
}

/// Labels of a host name; the dot inside `{bind.x}` does not separate.
fn split_labels(name: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut start, mut inside) = (0, false);
    for (i, c) in name.char_indices() {
        match c {
            '{' => inside = true,
            '}' => inside = false,
            '.' if !inside => {
                out.push(&name[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&name[start..]);
    out
}

fn state_ok(s: &str) -> bool {
    lower_ident(s, 32) && s != "differs"
}

const STATE_RULE: &str =
    "a state name is a-z, 0-9 and _, begins with a letter, has at most 32 bytes and is not \"differs\"";

/// `CODE` or `CODE:text`.
fn status_code(s: &str) -> Option<(u16, Option<&str>)> {
    let (n, code) = match s.split_once(':') {
        Some((n, c)) => (n, Some(c)),
        None => (s, None),
    };
    let ok = n.len() == 3
        && n.bytes().all(|c| c.is_ascii_digit())
        && code.is_none_or(|c| {
            (1..=128).contains(&c.len())
                && c.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        });
    let n: u16 = n.parse().ok().filter(|_| ok)?;
    (100..=599).contains(&n).then_some((n, code))
}

/// The classes of the placeholders of one operation.
struct Names<'a> {
    slots: &'a BTreeMap<String, Class>,
    binds: &'a BTreeMap<String, Class>,
}

impl Names<'_> {
    fn class(&self, p: &Part) -> Option<&Class> {
        match p {
            Part::Slot(n) => self.slots.get(n),
            Part::Bind(n) => self.binds.get(n),
            Part::Literal(_) => None,
        }
    }

    /// The changing verb a text can begin with, as a whole word: what follows
    /// it is not a lower-case letter (`set`, `set-x`, `SetX`, but not
    /// `settings` or `address`). An enum placeholder counts with each of its
    /// values; the value of another placeholder is not known here.
    fn verb(&self, template: &str) -> Option<&'static str> {
        // What was read so far, in lower case, as long as it can still
        // become a verb. There are few such beginnings, so many enum values
        // cost little.
        let mut live: BTreeSet<String> = [String::new()].into();
        for p in value::parts(template).ok()? {
            let values: Vec<&str> = match &p {
                Part::Literal(l) => vec![l],
                p => match self.class(p) {
                    Some(Class::Enum(v)) => v.iter().map(String::as_str).collect(),
                    _ => {
                        live.retain(|s| verb_of(s).is_some());
                        break;
                    }
                },
            };
            let mut next = BTreeSet::new();
            for s in &live {
                for v in &values {
                    match grow(s, v) {
                        Grown::Verb(v) => return Some(v),
                        Grown::Beginning(b) => {
                            next.insert(b);
                        }
                        Grown::Other => {}
                    }
                }
            }
            live = next;
        }
        live.iter().find_map(|s| verb_of(s))
    }

    /// Whether the whole text is a placeholder whose values are not listed.
    fn open(&self, template: &str) -> bool {
        matches!(value::whole(template), Ok(p @ (Part::Slot(_) | Part::Bind(_)))
            if !matches!(self.class(&p), Some(Class::Enum(_))))
    }
}

fn verb_of(s: &str) -> Option<&'static str> {
    CHANGING_VERBS.iter().find(|v| **v == s).copied()
}

enum Grown {
    Verb(&'static str),
    Beginning(String),
    Other,
}

/// `begun` followed by `v`.
fn grow(begun: &str, v: &str) -> Grown {
    let mut s = begun.to_string();
    for (i, c) in v.char_indices() {
        if let Some(found) = verb_of(&s) {
            let run = &v[i..];
            let run = &run[..run
                .find(|c: char| !c.is_ascii_lowercase())
                .unwrap_or(run.len())];
            if run.is_empty()
                || (JOINED_VERBS.contains(&found) && !["s", "d", "r", "rs"].contains(&run))
            {
                return Grown::Verb(found);
            }
        }
        s.push(c.to_ascii_lowercase());
        if !CHANGING_VERBS.iter().any(|v| v.starts_with(&s)) {
            return Grown::Other;
        }
    }
    Grown::Beginning(s)
}

/// The keys of a request by which a service may choose an action: where they
/// are, the key, and its value.
fn action_values(o: &ApiOpDef) -> Vec<(&'static str, &str, &str)> {
    let is = |k: &str| ACTION_KEYS.iter().any(|a| a.eq_ignore_ascii_case(k));
    let mut out: Vec<(&'static str, &str, &str)> = o
        .query
        .iter()
        .filter(|(k, _)| is(k))
        .map(|(k, v)| ("query", k.as_str(), v.as_str()))
        .collect();
    if let Some(j) = o.body.as_ref().and_then(|b| b.json.as_ref()) {
        out.extend(
            j.iter()
                .filter(|(k, _)| is(k))
                .filter_map(|(k, v)| v.as_str().map(|v| ("body", k.as_str(), v))),
        );
    }
    out
}

/// The last path segment that is a literal.
fn last_literal(o: &ApiOpDef) -> Option<&str> {
    o.path
        .iter()
        .rev()
        .find(|s| !s.contains('{'))
        .map(String::as_str)
}

fn check_op(
    o: &ApiOpDef,
    item: &str,
    sigv4: bool,
    binds: &BTreeMap<String, Class>,
    r: &mut Report<'_>,
    warnings: &mut Vec<String>,
) -> BTreeMap<String, Class> {
    let observe = match o.class.as_str() {
        "observe" => true,
        "mutate" => false,
        c => {
            r.at(
                item,
                format!("class is {}; allowed: \"observe\" or \"mutate\"", q(c)),
            );
            return BTreeMap::new();
        }
    };
    let methods: &[&str] = if observe {
        &["GET", "HEAD", "POST"]
    } else {
        &["PUT", "PATCH", "POST", "DELETE"]
    };
    if !methods.contains(&o.method.as_str()) {
        r.at(
            item,
            format!(
                "method is {}; allowed for class {}: {}",
                q(&o.method),
                o.class,
                methods.join(", ")
            ),
        );
    }
    let bodyless = matches!(o.method.as_str(), "GET" | "HEAD");

    // Slots.
    let mut slots = BTreeMap::new();
    if o.slots.len() > MAX_SLOTS {
        r.at(item, format!("slots: at most {}", MAX_SLOTS));
    }
    for (name, d) in &o.slots {
        if !lower_ident(name, 32) {
            r.at(
                item,
                format!(
                    "slots: {} is not a slot name (a-z, 0-9 and _, beginning with a letter, at most 32 bytes)",
                    q(name)
                ),
            );
            continue;
        }
        match Class::parse(d, "class") {
            Ok(c) => {
                slots.insert(name.clone(), c);
            }
            Err(e) => r.at(item, format!("slots: \"{}\": {}", name, e)),
        }
    }
    let refs = op_refs(o);
    for s in &refs.slots {
        if !o.slots.contains_key(s) {
            r.at(item, format!("{{{}}} is used but not defined in slots", s));
        }
    }
    for s in o.slots.keys() {
        if !refs.incomplete && !refs.slots.contains(s) {
            r.at(
                item,
                format!(
                    "slots: {} is defined but not used in path, query or body",
                    q(s)
                ),
            );
        }
    }
    for b in &refs.binds {
        if !binds.contains_key(b) {
            r.at(
                item,
                format!("{{bind.{}}} is not a valid [api.bind] name", b),
            );
        }
    }
    let names = Names {
        slots: &slots,
        binds,
    };
    let is_text =
        |p: &Part| matches!(p, Part::Slot(s) if matches!(slots.get(s), Some(Class::Text(_))));

    // Path.
    if o.path.len() > MAX_PATH {
        r.at(item, format!("path: at most {} segments", MAX_PATH));
    }
    for seg in &o.path {
        match value::whole(seg) {
            Ok(Part::Literal(l)) => {
                if l.is_empty()
                    || l == "."
                    || l == ".."
                    || l.len() > 128
                    || !l.bytes().all(|c| {
                        c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'~' | b'-')
                    })
                {
                    r.at(item, format!("path: {} is not a segment: use 1 to 128 letters, digits, '.', '_', '~' or '-' (not \".\" or \"..\"), and one list item per segment", q(seg)));
                }
            }
            Ok(p) if is_text(&p) => r.at(
                item,
                format!(
                    "path: {} is of class text, which is allowed only in a JSON body",
                    q(seg)
                ),
            ),
            Ok(p) if matches!(names.class(&p), Some(Class::Enum(v)) if v.contains(".") || v.contains("..")) => {
                r.at(
                    item,
                    format!(
                        "path: {}: the enum values \".\" and \"..\" are not allowed in a path",
                        q(seg)
                    ),
                )
            }
            Ok(_) => {}
            Err(e) => r.at(item, format!("path: {}: {}", q(seg), e)),
        }
    }

    // Query.
    if o.query.len() > MAX_QUERY {
        r.at(item, format!("query: at most {} keys", MAX_QUERY));
    }
    for (k, v) in &o.query {
        if k.is_empty()
            || k.len() > 128
            || !k
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'~' | b'-'))
        {
            r.at(
                item,
                format!(
                    "query: the key {} must be 1 to 128 letters, digits, '.', '_', '~' or '-'",
                    q(k)
                ),
            );
        }
        match value::whole(v) {
            Ok(Part::Literal(l)) => {
                if l.len() > 256 || !l.bytes().all(|c| c == b' ' || c.is_ascii_graphic()) {
                    r.at(
                        item,
                        format!(
                            "query: the value of {} must be at most 256 printable ASCII characters",
                            q(k)
                        ),
                    );
                }
            }
            Ok(p) if is_text(&p) => r.at(
                item,
                format!(
                    "query: the value of {} is of class text, which is allowed only in a JSON body",
                    q(k)
                ),
            ),
            Ok(_) => {}
            Err(e) => r.at(item, format!("query: the value of {}: {}", q(k), e)),
        }
    }

    check_headers(o, item, sigv4, r);
    check_body(o, item, bodyless, &slots, r, warnings);

    if !(1..=60).contains(&o.timeout_secs) {
        r.at(item, "timeout_secs must be 1 to 60");
    }

    let kind = check_success(o, item, r);
    check_answers(o, item, observe, kind, r);
    if observe {
        check_read(o, item, &names, r, warnings);
    } else {
        for (set, key) in [
            (o.error_map.is_some(), "error_map"),
            (o.extract.is_some(), "extract"),
            (o.read.is_some(), "read"),
        ] {
            if set {
                r.at(item, format!("{} is only for class observe", key));
            }
        }
    }
    slots
}

fn check_headers(o: &ApiOpDef, item: &str, sigv4: bool, r: &mut Report<'_>) {
    for (k, v) in &o.headers {
        match k.as_str() {
            "accept" | "content-type" => {
                if !CONTENT_TYPES.contains(&v.as_str()) {
                    r.at(
                        item,
                        format!(
                            "headers: {} is {}; allowed: {}",
                            k,
                            q(v),
                            CONTENT_TYPES.join(", ")
                        ),
                    );
                }
            }
            "x-amz-target" if sigv4 => {
                let ok = v.len() <= 128
                    && v.contains('.')
                    && v.split('.').all(|p| {
                        !p.is_empty()
                            && p.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                    });
                if !ok {
                    r.at(
                        item,
                        "headers: x-amz-target must be a literal Service.Action of letters, digits, '_' and '.'",
                    );
                }
            }
            "x-amz-expected-bucket-owner" if sigv4 => {
                if v != "{bind.account}" {
                    r.at(
                        item,
                        "headers: x-amz-expected-bucket-owner must be exactly \"{bind.account}\"",
                    );
                }
            }
            _ => r.at(
                item,
                format!(
                    "headers: {} is not allowed; allowed (in lower case): accept, content-type{}. Sinter sets every other header itself",
                    q(k),
                    if sigv4 {
                        ", x-amz-target, x-amz-expected-bucket-owner"
                    } else {
                        ""
                    }
                ),
            ),
        }
    }
}

fn check_body(
    o: &ApiOpDef,
    item: &str,
    bodyless: bool,
    slots: &BTreeMap<String, Class>,
    r: &mut Report<'_>,
    warnings: &mut Vec<String>,
) {
    if let Some(d) = &o.body_digest {
        if d != "content-md5" {
            r.at(
                item,
                format!("body_digest is {}; allowed: \"content-md5\"", q(d)),
            );
        }
        if o.body.is_none() {
            r.at(item, "body_digest is only for an operation with a body");
        }
    }
    let Some(b) = &o.body else { return };
    if bodyless {
        r.at(item, format!("body: a {} request has no body", o.method));
    }
    let ctype = o.headers.get("content-type").map(String::as_str);
    let mismatch = |xml: bool| ctype.is_some_and(|c| c.ends_with("xml") != xml);
    match (&b.json, &b.xml) {
        (Some(t), None) => {
            let v = toml::Value::Table(t.clone());
            if let Err(e) = json_body(&v, 1, slots) {
                r.at(item, format!("body.json: {}", e));
            } else if super::digest::toml_json(&v).to_string().len() > MAX_BODY_BYTES {
                r.at(item, format!("body.json: at most {} bytes", MAX_BODY_BYTES));
            }
            if mismatch(false) {
                warnings.push(format!(
                    "{}: {}: the body is JSON but content-type names XML",
                    r.file, item
                ));
            }
        }
        (None, Some(x)) => {
            if x.len() > MAX_XML_BYTES {
                r.at(item, format!("body.xml: at most {} bytes", MAX_XML_BYTES));
            } else {
                match value::xml_template(x) {
                    Err(e) => r.at(item, format!("body.xml: {}", e)),
                    Ok(parts) => {
                        for p in parts {
                            if let Part::Slot(s) = p {
                                if matches!(slots.get(&s), Some(Class::Text(_))) {
                                    r.at(item, format!("body.xml: {{{}}} is of class text, which is allowed only in a JSON body", s));
                                }
                            }
                        }
                    }
                }
            }
            if mismatch(true) {
                warnings.push(format!(
                    "{}: {}: the body is XML but content-type names JSON",
                    r.file, item
                ));
            }
        }
        _ => r.at(item, "body needs exactly one of json and xml"),
    }
}

/// One value of a JSON body. The first problem is enough.
fn json_body(
    v: &toml::Value,
    depth: usize,
    slots: &BTreeMap<String, Class>,
) -> std::result::Result<(), String> {
    match v {
        toml::Value::String(s) => {
            if !text_ok(s) {
                return Err(format!(
                    "{}: a control or bidirectional formatting character is not allowed",
                    q(s)
                ));
            }
            let parts = value::parts(s).map_err(|e| format!("{}: {}", q(s), e))?;
            if parts.len() > 1 {
                if let Some(Part::Slot(n)) = parts.iter().find(|p| {
                    matches!(p, Part::Slot(n) if matches!(slots.get(n), Some(Class::Text(_))))
                }) {
                    return Err(format!(
                        "{}: {{{}}} is of class text and must be the whole value",
                        q(s),
                        n
                    ));
                }
            }
            Ok(())
        }
        toml::Value::Integer(_) | toml::Value::Boolean(_) => Ok(()),
        toml::Value::Float(_) | toml::Value::Datetime(_) => Err(
            "a decimal number or a date is not allowed (allowed: text, whole number, true or false, list, table)"
                .into(),
        ),
        toml::Value::Array(_) | toml::Value::Table(_) if depth > MAX_JSON_DEPTH => {
            Err(format!("at most {} levels", MAX_JSON_DEPTH))
        }
        toml::Value::Array(a) => a.iter().try_for_each(|x| json_body(x, depth + 1, slots)),
        toml::Value::Table(t) => t.iter().try_for_each(|(k, x)| {
            if k.is_empty() || k.len() > 128 || !text_ok(k) || k.contains(['{', '}']) {
                return Err(format!(
                    "the key {} must be a literal of 1 to 128 bytes without braces or control characters",
                    q(k)
                ));
            }
            json_body(x, depth + 1, slots)
        }),
    }
}

fn check_success(o: &ApiOpDef, item: &str, r: &mut Report<'_>) -> Option<BodyKind> {
    const HOW: &str = "exactly one of empty = true, json_equals, json_object and xml_root";
    let Some(s) = &o.success else {
        r.at(
            item,
            format!(
                "success is mandatory: it says how a 2xx answer shows that the call worked ({})",
                HOW
            ),
        );
        return None;
    };
    let n = [
        s.empty.is_some(),
        s.json_equals.is_some(),
        s.json_object.is_some(),
        s.xml_root.is_some(),
    ]
    .iter()
    .filter(|x| **x)
    .count();
    if n != 1 || s.empty == Some(false) {
        r.at(item, format!("success needs {}", HOW));
    }
    let pointer = |r: &mut Report<'_>, key: &str, p: &str| {
        if !value::pointer_ok(p) {
            r.at(
                item,
                format!(
                    "{}: {} is not a JSON Pointer such as \"/result/value\" (at most 256 bytes)",
                    key,
                    q(p)
                ),
            );
        }
    };
    if let Some(e) = &s.json_equals {
        pointer(r, "success.json_equals", &e.pointer);
        let ok = match &e.value {
            toml::Value::String(t) => t.len() <= 256 && text_ok(t) && !t.contains(['{', '}']),
            toml::Value::Integer(_) | toml::Value::Boolean(_) => true,
            _ => false,
        };
        if !ok {
            r.at(
                item,
                "success.json_equals.value must be a literal text, whole number, true or false",
            );
        }
    }
    if let Some(e) = &s.json_object {
        if e.has.len() + e.without.len() > 16 {
            r.at(item, "success.json_object: at most 16 pointers");
        }
        for p in e.has.iter().chain(&e.without) {
            pointer(r, "success.json_object", p);
        }
        if e.has.iter().any(|p| e.without.contains(p)) {
            r.at(
                item,
                "success.json_object: the same pointer is in has and without",
            );
        }
    }
    if let Some(x) = &s.xml_root {
        if !value::element_ok(x) {
            r.at(
                item,
                "success.xml_root must be one element name without a prefix",
            );
        }
    }
    let kind = success_kind(o);
    if o.method == "HEAD" {
        if kind.is_some() {
            r.at(
                item,
                "a HEAD answer has no body: success must be { empty = true }",
            );
        }
        for (set, key) in [
            (o.extract.is_some(), "extract"),
            (o.error_code.is_some(), "error_code"),
        ] {
            if set {
                r.at(
                    item,
                    format!("a HEAD answer has no body: {} is not possible", key),
                );
            }
        }
    }
    kind
}

/// `status`, `error_code`, `error_map`, `rejected` and `extract`.
fn check_answers(
    o: &ApiOpDef,
    item: &str,
    observe: bool,
    kind: Option<BodyKind>,
    r: &mut Report<'_>,
) {
    if o.status.is_empty() || o.status.len() > MAX_STATUS {
        r.at(item, format!("status needs 1 to {} codes", MAX_STATUS));
    }
    let mut any_2xx = false;
    for (code, state) in &o.status {
        let n = match status_code(code) {
            Some((n, None)) => n,
            _ => 0,
        };
        let is_2xx = (200..=299).contains(&n);
        any_2xx |= is_2xx;
        if !(is_2xx || observe && (n == 404 || n == 410)) {
            r.at(
                item,
                format!(
                    "status: {} is not allowed; allowed for class {}: 200 to 299{}",
                    q(code),
                    o.class,
                    if observe { ", 404 and 410" } else { "" }
                ),
            );
        }
        if !observe && state != "ok" {
            r.at(
                item,
                format!("status: a mutate operation maps {} to \"ok\" only", code),
            );
        } else if !state_ok(state) {
            r.at(item, format!("status: {}: {}", q(state), STATE_RULE));
        } else if o.extract.is_some() && is_2xx && state != "ok" {
            r.at(
                item,
                format!(
                    "status: with extract, {} maps to \"ok\" (the extracted value gives the result)",
                    code
                ),
            );
        }
    }
    if !any_2xx && !o.status.is_empty() {
        r.at(item, "status needs at least one code from 200 to 299");
    }

    if let Some(e) = &o.error_code {
        match (&e.json, &e.xml) {
            (Some(p), None) => {
                if !value::pointer_ok(p) {
                    r.at(
                        item,
                        format!("error_code.json: {} is not a JSON Pointer", q(p)),
                    );
                }
                if kind == Some(BodyKind::Xml) {
                    r.at(item, "error_code.json does not fit success.xml_root: both read the same service's answers");
                }
            }
            (None, Some(p)) => {
                if !value::element_path_ok(p) {
                    r.at(item, format!("error_code.xml: {} is not a path of at most 8 element names such as \"Error/Code\"", q(p)));
                }
                if kind == Some(BodyKind::Json) {
                    r.at(item, "error_code.xml does not fit a JSON success rule: both read the same service's answers");
                }
            }
            _ => r.at(item, "error_code needs exactly one of json and xml"),
        }
        if e.after.as_deref().is_some_and(|a| a != "#") {
            r.at(item, "error_code.after: the only allowed value is \"#\"");
        }
    }

    if let Some(m) = &o.error_map {
        if o.error_code.is_none() {
            r.at(
                item,
                "error_map needs error_code (where the code is in the answer)",
            );
        }
        if m.is_empty() || m.len() > MAX_CODES {
            r.at(item, format!("error_map needs 1 to {} entries", MAX_CODES));
        }
        for (k, state) in m {
            match status_code(k) {
                Some((n, Some(_))) if (400..=499).contains(&n) && !matches!(n, 408 | 425 | 429) => {}
                _ => r.at(item, format!("error_map: {} is not allowed; use \"400:Code\" with a status from 400 to 499 other than 408, 425 and 429", q(k))),
            }
            if !state_ok(state) {
                r.at(item, format!("error_map: {}: {}", q(state), STATE_RULE));
            }
        }
    }

    if let Some(list) = &o.rejected {
        if observe {
            r.at(item, "rejected is only for class mutate");
        }
        let distinct: BTreeSet<&String> = list.iter().collect();
        if distinct.len() != list.len() || list.len() > MAX_CODES {
            r.at(
                item,
                format!("rejected: at most {} different entries", MAX_CODES),
            );
        }
        for x in distinct {
            match status_code(x) {
                Some((408 | 425 | 429, _)) | Some((300..=399, _)) | Some((500..=599, _)) => {
                    r.at(item, format!("rejected: {} does not prove that nothing was applied", q(x)))
                }
                Some((400 | 403, None)) => r.at(
                    item,
                    format!("rejected: {} needs an error code, for example \"{}:Code\" (throttling can use the same status)", q(x), x),
                ),
                Some((400..=499, code)) => {
                    if code.is_some() && o.error_code.is_none() {
                        r.at(item, format!("rejected: {} needs error_code (where the code is in the answer)", q(x)));
                    }
                }
                _ => r.at(item, format!("rejected: {} is not allowed; use a status from 400 to 499 such as \"409\" or \"400:Code\"", q(x))),
            }
        }
    }

    if let Some(e) = &o.extract {
        let want = match (&e.pointer, &e.xml) {
            (Some(p), None) => {
                if !value::pointer_ok(p) {
                    r.at(
                        item,
                        format!(
                            "extract.pointer: {} is not a JSON Pointer such as \"/result/value\"",
                            q(p)
                        ),
                    );
                }
                Some(BodyKind::Json)
            }
            (None, Some(p)) => {
                if !value::element_path_ok(p) {
                    r.at(item, format!("extract.xml: {} is not a path of at most 8 element names such as \"Root/Child\"", q(p)));
                } else if let Some(root) = o.success.as_ref().and_then(|s| s.xml_root.as_deref()) {
                    if p.split('/').next() != Some(root) {
                        r.at(item, format!("extract.xml: {} does not begin with the root element of success.xml_root, {}", q(p), q(root)));
                    }
                }
                Some(BodyKind::Xml)
            }
            _ => {
                r.at(item, "extract needs exactly one of pointer and xml");
                None
            }
        };
        if want.is_some() && o.success.is_some() && o.method != "HEAD" && kind != want {
            r.at(
                item,
                "extract does not fit success: a pointer needs json_equals or json_object, xml needs xml_root",
            );
        }
        if let Some(l) = &e.list {
            check_list(o, l, item, want == Some(BodyKind::Json), r);
        }
        let is_enum = e.as_ == "enum";
        if !matches!(
            e.as_.as_str(),
            "ident" | "name" | "label" | "hex" | "digits" | "int" | "bool" | "enum" | "text"
        ) {
            r.at(
                item,
                format!("extract.as is {}; allowed: {}", q(&e.as_), value::CLASSES),
            );
        }
        match &e.value_map {
            None if is_enum => r.at(
                item,
                "extract: as = \"enum\" needs value_map (text in the answer = state)",
            ),
            Some(_) if !is_enum => r.at(item, "extract: value_map is only for as = \"enum\""),
            Some(m) => {
                if m.is_empty() || m.len() > MAX_CODES {
                    r.at(
                        item,
                        format!("extract.value_map needs 1 to {} entries", MAX_CODES),
                    );
                }
                for (k, state) in m {
                    if k.is_empty() || k.len() > 128 || !text_ok(k) || k.contains(['{', '}']) {
                        r.at(
                            item,
                            format!(
                                "extract.value_map: {} must be a literal of 1 to 128 bytes",
                                q(k)
                            ),
                        );
                    }
                    if !state_ok(state) {
                        r.at(
                            item,
                            format!("extract.value_map: {}: {}", q(state), STATE_RULE),
                        );
                    }
                }
            }
            None => {}
        }
    }
}

/// `extract.list`: the pointers, a proof that the answer is complete, and
/// what each element must be. The request must filter by the same values.
fn check_list(o: &ApiOpDef, l: &ListDef, item: &str, json: bool, r: &mut Report<'_>) {
    if !json || o.class != "observe" {
        r.at(
            item,
            "extract.list is only for an observe operation with extract.pointer (a pointer inside the element)",
        );
    }
    for (key, p) in [
        ("at", Some(&l.at)),
        ("total", l.total.as_ref()),
        ("pages", l.pages.as_ref()),
    ] {
        if p.is_some_and(|p| !value::pointer_ok(p)) {
            r.at(
                item,
                format!("extract.list.{}: this is not a JSON Pointer", key),
            );
        }
    }
    if l.total.is_none() && l.pages.is_none() {
        r.at(
            item,
            "extract.list needs total, pages or both: without them an incomplete answer looks complete",
        );
    }
    if l.same.is_empty() || l.same.len() > MAX_QUERY {
        r.at(
            item,
            format!("extract.list.same needs 1 to {} entries", MAX_QUERY),
        );
    }
    for (p, v) in &l.same {
        if !value::pointer_ok(p) {
            r.at(
                item,
                format!("extract.list.same: {} is not a JSON Pointer", q(p)),
            );
        }
        if value::whole(v).is_err() || !o.query.values().any(|x| x == v) {
            r.at(
                item,
                format!(
                    "extract.list.same: {} must be a value of query, so that the request asks for exactly these elements",
                    q(v)
                ),
            );
        }
    }
}

fn check_read(
    o: &ApiOpDef,
    item: &str,
    names: &Names<'_>,
    r: &mut Report<'_>,
    warnings: &mut Vec<String>,
) {
    let Some(d) = &o.read else {
        r.at(
            item,
            "read is mandatory for class observe: read = { effect = \"none\", reference = \"https://...\" }",
        );
        return;
    };
    match d.effect.as_str() {
        "none" => {
            if d.effect_note.is_some() {
                r.at(item, "read.effect_note is only for effect = \"documented\"");
            }
        }
        "documented" => {
            let ok = d
                .effect_note
                .as_deref()
                .is_some_and(|n| (1..=200).contains(&n.chars().count()) && text_ok(n));
            if !ok {
                r.at(item, "read: effect = \"documented\" needs effect_note, 1 to 200 characters about the effect");
            }
        }
        e => r.at(
            item,
            format!(
                "read.effect is {}; allowed: \"none\" or \"documented\"",
                q(e)
            ),
        ),
    }
    if !reference_ok(&d.reference) {
        r.at(
            item,
            "read.reference must be an https:// address of the service's description, at most 300 bytes, without a user name",
        );
    }
    check_action_keys(o, item, names, r, warnings);
    let literal = last_literal(o);
    if o.method != "POST" {
        if d.action.is_some() {
            r.at(item, "read.action is only for method POST");
        }
        let segments = o.path.last().map(String::as_str).into_iter().chain(literal);
        if let Some((seg, v)) = segments
            .filter_map(|s| names.verb(s).map(|v| (s, v)))
            .next()
        {
            warnings.push(format!(
                "{}: {}: the path ends in {}, which begins like a change (\"{}\"); check that this really only reads",
                r.file,
                item,
                q(seg),
                v
            ));
        }
        return;
    }
    let source = match o.headers.get("x-amz-target") {
        Some(t) => t.rsplit('.').next(),
        None => literal,
    };
    match (&d.action, source) {
        (None, _) => r.at(
            item,
            "read.action is mandatory for a POST that reads: the name of the called action",
        ),
        (Some(a), Some(s)) if a == s => {}
        (Some(a), _) => r.at(
            item,
            format!(
                "read.action is {}, but the request calls {} (the last part of x-amz-target, or without that header the last literal path segment)",
                q(a),
                source.map(q).unwrap_or_else(|| "nothing with a name".into())
            ),
        ),
    }
    let last = o.path.last();
    let named = d
        .action
        .as_deref()
        .into_iter()
        .chain(source)
        .chain(last.map(String::as_str));
    if let Some((n, v)) = named.filter_map(|n| names.verb(n).map(|v| (n, v))).next() {
        r.at(
            item,
            format!(
                "read: {} begins with the changing word \"{}\"{}, so it cannot be declared as a read",
                q(n),
                v,
                if n.contains('{') {
                    " for a value it can have"
                } else {
                    ""
                }
            ),
        );
    }
}

/// An action named outside the path. A POST that names a change is refused;
/// for GET and HEAD the same is refused where the name decides what a service
/// does (`x-amz-target`, `Action`) and a warning elsewhere.
fn check_action_keys(
    o: &ApiOpDef,
    item: &str,
    names: &Names<'_>,
    r: &mut Report<'_>,
    warnings: &mut Vec<String>,
) {
    let post = o.method == "POST";
    // For POST, `x-amz-target` is the called action and is checked with it.
    if let Some(t) = o.headers.get("x-amz-target").filter(|_| !post) {
        if let Some(v) = t.rsplit('.').next().and_then(|a| names.verb(a)) {
            r.at(
                item,
                format!(
                    "read: x-amz-target {} begins with the changing word \"{}\", so it cannot be declared as a read",
                    q(t),
                    v
                ),
            );
        }
    }
    for (place, key, val) in action_values(o) {
        if let Some(v) = names.verb(val) {
            let what = format!(
                "the {} key {} has the value {}, which begins with the changing word \"{}\"",
                place,
                q(key),
                q(val),
                v
            );
            if post || key == "Action" {
                r.at(
                    item,
                    format!("read: {}, so it cannot be declared as a read", what),
                );
            } else {
                warnings.push(format!(
                    "{}: {}: {}; check that this really only reads",
                    r.file, item, what
                ));
            }
        } else if names.open(val) {
            warnings.push(format!(
                "{}: {}: the {} key {} may choose an action, and its value {} is not a list of known values; check that this really only reads",
                r.file, item, place, q(key), q(val)
            ));
        }
    }
}

fn reference_ok(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    u.len() <= 300
        && !host.is_empty()
        && !host.contains('@')
        && u.bytes()
            .all(|c| c.is_ascii_graphic() && !matches!(c, b'"' | b'<' | b'>' | b'\\' | b'`'))
}

fn check_identity(
    file: &ApiCatalogFile,
    sigv4: bool,
    binds: &BTreeMap<String, Class>,
    r: &mut Report<'_>,
) {
    let list = &file.api.identity;
    if sigv4 {
        if !list.is_empty() {
            r.at(
                "[[api.identity]]",
                "not allowed with auth \"aws-sigv4\": Sinter checks the caller against the account binding itself",
            );
        }
        return;
    }
    if list.len() > MAX_IDENTITY {
        r.at(
            "[[api.identity]]",
            format!("at most {} entries", MAX_IDENTITY),
        );
    }
    let mutates = file.op.iter().any(|o| o.class == "mutate");
    if list.is_empty() {
        if mutates {
            r.at(
                "[[api.identity]]",
                "a catalog with a mutate operation needs at least one entry that compares a value of an answer with a {bind.name}, so that it is known whom the credential acts as",
            );
        }
        return;
    }
    let mut compares_bind = false;
    for i in list {
        let item = format!("[[api.identity]] op {}", q(&i.op));
        match file.op.iter().find(|o| o.id == i.op) {
            Some(o) if o.class == "observe" => {
                if !o.slots.is_empty() {
                    r.at(
                        &item,
                        "the operation has slots; an identity operation uses only {bind.name}",
                    );
                }
                if o.success.is_some() && success_kind(o) != Some(BodyKind::Json) {
                    r.at(&item, "pointer reads a JSON answer, so the operation's success must be json_equals or json_object");
                }
            }
            _ => r.at(&item, "op must be the id of an observe operation"),
        }
        if !value::pointer_ok(&i.pointer) {
            r.at(
                &item,
                format!(
                    "pointer: {} is not a JSON Pointer such as \"/result/name\"",
                    q(&i.pointer)
                ),
            );
        }
        match value::whole(&i.equals) {
            Ok(Part::Bind(b)) if binds.contains_key(&b) => compares_bind = true,
            Ok(Part::Bind(b)) => r.at(
                &item,
                format!("equals: {{bind.{}}} is not a valid [api.bind] name", b),
            ),
            Ok(Part::Literal(l)) if (1..=256).contains(&l.len()) && text_ok(&l) => {}
            _ => r.at(
                &item,
                "equals must be a literal of 1 to 256 bytes or one whole {bind.name}",
            ),
        }
    }
    if !compares_bind {
        r.at(
            "[[api.identity]]",
            "at least one entry must compare with a {bind.name}; a literal alone does not show whom the credential acts as",
        );
    }
}

// ---------------------------------------------------------------------------
// Plugin
// ---------------------------------------------------------------------------

/// What an observe operation can report.
struct Reports {
    states: BTreeSet<String>,
    /// The class name of an extracted value (`None`: only states).
    value: Option<String>,
}

fn reports(o: &ApiOpDef) -> Reports {
    let mut states: BTreeSet<String> = o
        .status
        .iter()
        .filter(|(c, _)| o.extract.is_none() || !c.starts_with('2'))
        .map(|(_, s)| s.clone())
        .collect();
    states.extend(o.error_map.iter().flat_map(|m| m.values().cloned()));
    let mut value = None;
    if let Some(e) = &o.extract {
        states.extend(e.value_map.iter().flat_map(|m| m.values().cloned()));
        if e.absent_if_missing {
            states.insert("absent".into());
        }
        if e.as_ != "enum" {
            value = Some(e.as_.clone());
        }
    }
    Reports { states, value }
}

fn names(s: &BTreeSet<String>) -> String {
    s.iter().cloned().collect::<Vec<_>>().join(", ")
}

/// Check every type; returns the operations that are used.
fn check_types(
    p: &ApiPluginFile,
    cat: &Checked,
    r: &mut Report<'_>,
    warnings: &mut Vec<String>,
) -> BTreeSet<String> {
    let mut used: BTreeSet<String> = cat.file.api.identity.iter().map(|i| i.op.clone()).collect();
    if p.types.is_empty() || p.types.len() > MAX_TYPES {
        r.at("[[type]]", format!("1 to {} types", MAX_TYPES));
    }
    let mut seen = BTreeSet::new();
    for t in p.types.iter().take(MAX_TYPES) {
        let item = format!("type {}", q(&t.name));
        let suffix = t.name.strip_prefix(&format!("{}.", p.id)).unwrap_or("");
        if !lower_ident(suffix, 32)
            || BUILTIN_RESOURCE_TYPES.contains(&t.name.as_str())
            || !seen.insert(t.name.clone())
        {
            r.at(
                &item,
                format!(
                    "name must be \"{}.<name>\", different for every type (a-z, 0-9 and _, beginning with a letter)",
                    p.id
                ),
            );
        }
        check_type(t, &item, cat, r, warnings, &mut used);
    }
    used
}

/// An operation of the wanted class, or a problem.
fn find_op<'a>(
    cat: &'a Checked,
    id: &str,
    class: &str,
    item: &str,
    key: &str,
    r: &mut Report<'_>,
) -> Option<&'a ApiOpDef> {
    match cat.op(id) {
        Some(o) if o.class == class => Some(o),
        Some(o) => {
            r.at(
                item,
                format!(
                    "{}: operation {} is of class {}; class {} is needed here",
                    key, id, o.class, class
                ),
            );
            None
        }
        None => {
            r.at(
                item,
                format!("{}: {} is not an operation of the catalog", key, q(id)),
            );
            None
        }
    }
}

fn check_type(
    t: &ApiTypeDef,
    item: &str,
    cat: &Checked,
    r: &mut Report<'_>,
    warnings: &mut Vec<String>,
    used: &mut BTreeSet<String>,
) {
    if t.fields.is_empty() || t.fields.len() > MAX_FIELDS {
        r.at(item, format!("fields: 1 to {} fields", MAX_FIELDS));
    }
    let mut fields = BTreeMap::new();
    for (name, d) in &t.fields {
        if !lower_ident(name, 32) {
            r.at(item, format!("fields: {} is not a field name (a-z, 0-9 and _, beginning with a letter, at most 32 bytes)", q(name)));
            continue;
        }
        match Class::parse(&d.as_slot(), "kind") {
            Ok(c) => {
                fields.insert(name.clone(), c);
            }
            Err(e) => r.at(item, format!("field \"{}\": {}", name, e)),
        }
    }

    for (field, bind) in &t.within {
        let is_name = |c: Option<&Class>| matches!(c, Some(Class::Name(_)));
        if !is_name(fields.get(field)) || !is_name(cat.binds.get(bind)) {
            r.at(
                item,
                format!(
                    "within: {} = {} needs a field and a binding of the class name",
                    q(field),
                    q(bind)
                ),
            );
        }
    }

    let mut ops: BTreeSet<&str> = BTreeSet::new();
    let mut effective: BTreeSet<String> = BTreeSet::new();
    if t.precheck.len() > MAX_PRECHECKS {
        r.at(item, format!("precheck: at most {}", MAX_PRECHECKS));
    }
    for pc in &t.precheck {
        if let Some(o) = find_op(cat, &pc.op, "observe", item, "precheck.op", r) {
            ops.insert(&o.id);
            let rep = reports(o);
            if !rep.states.contains(&pc.expect) {
                r.at(
                    item,
                    format!(
                        "precheck {}: expect is {}, which the operation cannot report (it reports: {})",
                        o.id,
                        q(&pc.expect),
                        names(&rep.states)
                    ),
                );
            }
        }
    }

    if t.facet.is_empty() || t.facet.len() > MAX_FACETS {
        r.at(item, format!("[[type.facet]]: 1 to {} facets", MAX_FACETS));
    }
    let mut facet_names = BTreeSet::new();
    for f in t.facet.iter().take(MAX_FACETS) {
        let item = format!("{} facet {}", item, q(&f.name));
        let item = item.as_str();
        if !lower_ident(&f.name, 32) || !facet_names.insert(&f.name) {
            r.at(item, "name must be different for every facet of the type (a-z, 0-9 and _, beginning with a letter)");
        }
        if t.read_only && !f.ensure.is_empty() {
            r.at(item, "ensure is not allowed in a type with read_only");
        }
        let mut ensure_ops = Vec::new();
        for (state, op) in &f.ensure {
            if let Some(o) = find_op(cat, op, "mutate", item, &format!("ensure.{}", q(state)), r) {
                ops.insert(&o.id);
                ensure_ops.push(o);
            }
        }
        let want_field = f.want.strip_prefix("field:");
        if let Some(w) = want_field {
            effective.insert(w.to_string());
        }
        let Some(o) = find_op(cat, &f.observe, "observe", item, "observe", r) else {
            continue;
        };
        ops.insert(&o.id);
        let rep = reports(o);
        match &rep.value {
            Some(v) => {
                check_value_facet(f, t.read_only, v, &rep, &fields, item, r);
                if let Some(w) = want_field {
                    for e in ensure_ops {
                        if !cat.slots(&e.id).contains_key(w) {
                            warnings.push(format!(
                                "{}: {}: operation {} does not send the wanted field {}",
                                r.file, item, e.id, w
                            ));
                        }
                    }
                }
            }
            None => {
                check_state_facet(f, t.read_only, &rep, &fields, item, r);
                if let Some(w) = want_field {
                    let values = match fields.get(w) {
                        Some(Class::Enum(v)) => v.clone(),
                        _ => BTreeSet::new(),
                    };
                    for id in ensure_ops.iter().map(|e| &e.id).collect::<BTreeSet<_>>() {
                        let states: BTreeSet<String> = f
                            .ensure
                            .iter()
                            .filter(|(s, e)| *e == id && values.contains(*s))
                            .map(|(s, _)| s.clone())
                            .collect();
                        if states.len() > 1 && !cat.slots(id).contains_key(w) {
                            warnings.push(format!(
                                "{}: {}: operation {} is used for the different states {}, but it does not send the wanted field {}",
                                r.file, item, id, names(&states), w
                            ));
                        }
                    }
                }
            }
        }
    }

    // Slots are filled by the fields of the same names.
    for id in &ops {
        for (slot, class) in cat.slots(id) {
            effective.insert(slot.clone());
            match fields.get(slot) {
                None if t.fields.contains_key(slot) => {}
                None => r.at(
                    item,
                    format!(
                        "operation {} has the slot {}, but the type has no field of that name",
                        id, slot
                    ),
                ),
                Some(c) => {
                    if let Err(e) = c.fits(class) {
                        r.at(
                            item,
                            format!("field \"{}\" and the slot of operation {}: {}", slot, id, e),
                        );
                    }
                }
            }
        }
    }
    used.extend(ops.iter().map(|s| s.to_string()));

    if t.deny.len() > MAX_DENY {
        r.at(item, format!("deny: at most {} entries", MAX_DENY));
    }
    for d in &t.deny {
        if d.is_empty() {
            r.at(item, "deny: an entry names at least one field");
        }
        for (field, v) in d {
            let Some(c) = fields.get(field) else {
                if !t.fields.contains_key(field) {
                    r.at(
                        item,
                        format!("deny: {} is not a field of the type", q(field)),
                    );
                }
                continue;
            };
            let ok = match (c, v) {
                (Class::Int(..), toml::Value::Integer(n)) => c.accepts(&n.to_string()),
                (Class::Bool, toml::Value::Boolean(_)) => true,
                (Class::Int(..) | Class::Bool, _) => false,
                (_, toml::Value::String(s)) => c.accepts(s),
                _ => false,
            };
            if !ok {
                r.at(
                    item,
                    format!(
                        "deny: the value of \"{}\" is not a value of that field ({})",
                        field,
                        c.shown()
                    ),
                );
            }
        }
    }
    for name in fields.keys() {
        if !effective.contains(name) {
            warnings.push(format!(
                "{}: {}: field \"{}\" is not sent, compared or used by any operation of the type",
                r.file, item, name
            ));
        }
    }
}

fn check_state_facet(
    f: &ApiFacetDef,
    read_only: bool,
    rep: &Reports,
    fields: &BTreeMap<String, Class>,
    item: &str,
    r: &mut Report<'_>,
) {
    let wanted: BTreeSet<String> = match f.want.strip_prefix("field:") {
        None => [f.want.clone()].into(),
        Some(n) => match fields.get(n) {
            Some(Class::Enum(v)) => v.clone(),
            _ => {
                r.at(
                    item,
                    format!("want is {}: operation {} reports states, so the field must be of kind enum", q(&f.want), f.observe),
                );
                return;
            }
        },
    };
    for w in &wanted {
        if !rep.states.contains(w) {
            r.at(
                item,
                format!(
                    "want: {} is a state that operation {} cannot report (it reports: {})",
                    q(w),
                    f.observe,
                    names(&rep.states)
                ),
            );
        } else if !read_only && !f.ensure.contains_key(w) {
            r.at(
                item,
                format!("ensure has no operation for the wanted state \"{}\"", w),
            );
        }
    }
    for k in f.ensure.keys() {
        if !rep.states.contains(k) {
            r.at(
                item,
                format!(
                    "ensure: {} is a state that operation {} cannot report (it reports: {})",
                    q(k),
                    f.observe,
                    names(&rep.states)
                ),
            );
        }
    }
}

fn check_value_facet(
    f: &ApiFacetDef,
    read_only: bool,
    class: &str,
    rep: &Reports,
    fields: &BTreeMap<String, Class>,
    item: &str,
    r: &mut Report<'_>,
) {
    let field = f.want.strip_prefix("field:").and_then(|n| fields.get(n));
    if field.is_none_or(|c| c.name() != class) {
        r.at(
            item,
            format!(
                "want is {}: operation {} extracts a value of class {}, so want must be \"field:<name>\" of a field of kind {}",
                q(&f.want),
                f.observe,
                class,
                class
            ),
        );
    }
    if let Some(s) = rep.states.iter().find(|s| *s != "absent") {
        r.at(
            item,
            format!(
                "operation {} extracts a value but also reports the state \"{}\"; with a value only \"absent\" is allowed",
                f.observe, s
            ),
        );
    }
    if f.ensure.is_empty() && !read_only {
        r.at(
            item,
            "ensure needs an operation for absent, differs or both",
        );
    }
    for k in f.ensure.keys() {
        match k.as_str() {
            "differs" => {}
            "absent" if rep.states.contains("absent") => {}
            "absent" => r.at(
                item,
                format!(
                    "ensure.absent: operation {} never reports absent (use absent_if_missing or map a status or error to it)",
                    f.observe
                ),
            ),
            k => r.at(
                item,
                format!("ensure: {} is not allowed for a value; allowed: absent and differs", q(k)),
            ),
        }
    }
}
