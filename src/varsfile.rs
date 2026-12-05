//! Variables files: common, group and host values for declared recipe
//! variables (DESIGN §19.5).
//!
//! ```yaml
//! version: 1
//! vars:                 # common: every host
//!   app_port: 8080
//! groups:               # inventory group names
//!   web:
//!     app_port: 8081
//! hosts:                # inventory host names (--host: that string; local: localhost)
//!   web01:
//!     app_root: /srv/web01
//! ```
//!
//! Precedence, lowest to highest: the recipe default, `vars`, `groups`,
//! `hosts`. Everything here runs before anything connects, and no message
//! built here contains a value from the file: the YAML/TOML front ends echo
//! source text in their errors, so this module reads the file through a
//! parser of its own that reports a fixed description and a position only.

use crate::bundle::Loaded;
use crate::document::valid_name;
use crate::inventory::Inventory;
use crate::model::{Model, Prepared, VarOverrides};
use crate::value::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Largest variables file accepted.
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// Most problems listed by one static gate; the rest are counted.
pub const MAX_REPORTED: usize = 50;

const TOP_LEVEL_FIELDS: &[&str] = &["version", "vars", "groups", "hosts"];

/// A variables file that passed its own checks (not yet the recipes').
#[derive(Debug, Clone)]
pub struct VarsFile {
    pub path: PathBuf,
    /// `vars`: common values.
    pub common: BTreeMap<String, Value>,
    /// `groups.<name>`.
    pub groups: BTreeMap<String, BTreeMap<String, Value>>,
    /// `hosts.<name>`.
    pub hosts: BTreeMap<String, BTreeMap<String, Value>>,
    /// After [`merge_vars_files`] of several files: which file the value of a
    /// `layer` + variable came from, for messages only.
    pub origins: BTreeMap<(String, String), PathBuf>,
    /// The files this one was merged from, lowest precedence first (one for
    /// a single file), with their SHA-256 and whether each is an environment
    /// file (v1.18.0 V1). Provenance and the environment rules only.
    pub files: Vec<FileRef>,
    /// Every file (index into `files`) that gives a `layer` + variable, in
    /// order: the last one is the value kept.
    pub history: BTreeMap<(String, String), Vec<usize>>,
    /// `--var` values (v1.18.0 V1): above every layer of every file, for the
    /// recipes that declare them. Checked by
    /// [`crate::varsresolve::cli_var_problems`], never by the file checks.
    /// Shared, not copied, by the merged file of every recipe of a run
    /// (AUDIT-V1 L-5).
    pub command_line: std::sync::Arc<BTreeMap<String, Value>>,
    /// With the project file's `recipe_vars` and environments: the names the
    /// environment files give are checked once against every recipe of the
    /// run ([`environment_name_problems`]), so a recipe's own check does not
    /// call another recipe's variable undeclared.
    pub environment_names_checked: bool,
}

/// One file a [`VarsFile`] holds values from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRef {
    pub path: PathBuf,
    /// SHA-256 (hex) of the bytes read.
    pub sha256: String,
    /// An environment file (`environments/<common>`, `environments/<env>`).
    pub environment: bool,
}

/// Layer several files, lowest precedence first (DESIGN §40.5). Inside each
/// layer a later file's variable replaces an earlier one's, whole: a map or list
/// value is never merged. The precedence of the layers is untouched: a host value
/// of an earlier file still beats a common value of a later one.
pub fn merge_vars_files(files: Vec<VarsFile>) -> Option<VarsFile> {
    let many = files.len() > 1;
    let mut iter = files.into_iter();
    let mut out = iter.next()?;
    if many {
        out.origins = origins_of(&out);
    }
    for f in iter {
        let from = origins_of(&f);
        let offset = out.files.len();
        for (k, list) in &f.history {
            out.history
                .entry(k.clone())
                .or_default()
                .extend(list.iter().map(|i| i + offset));
        }
        out.files.extend(f.files);
        out.common.extend(f.common);
        for (target, source) in [(&mut out.groups, f.groups), (&mut out.hosts, f.hosts)] {
            for (name, vars) in source {
                target.entry(name).or_default().extend(vars);
            }
        }
        out.origins.extend(from);
        if !f.command_line.is_empty() {
            std::sync::Arc::make_mut(&mut out.command_line)
                .extend(f.command_line.iter().map(|(k, v)| (k.clone(), v.clone())));
        }
        out.environment_names_checked |= f.environment_names_checked;
        out.path = f.path;
    }
    Some(out)
}

fn origins_of(f: &VarsFile) -> BTreeMap<(String, String), PathBuf> {
    f.entries()
        .into_iter()
        .map(|(_, label, name, _)| ((label, name.clone()), f.path.clone()))
        .collect()
}

/// What to do about a name no recipe of the run declares (DESIGN §40.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownVars {
    /// Exit 2: `--strict-vars`, `strict_vars: true`, and the library's default.
    Error,
    /// A warning, unless the name looks like a typo of a declared one.
    Warn,
}

/// How sure a near match is (DESIGN §40.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Typo<'a> {
    /// Nothing else explains the name: it differs from a declared one only in
    /// case or `-`/`_`, or by two neighbouring letters swapped. Stops the run.
    Certain(&'a str),
    /// One or two edits away. `db_port` and `db_host` are, and so are many pairs
    /// of real variables, so this is never a reason to stop on its own.
    Possible(&'a str),
}

/// Two neighbouring characters swapped, and nothing else.
fn is_transposition(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let differ: Vec<usize> = (0..a.len()).filter(|&i| a[i] != b[i]).collect();
    matches!(differ[..], [i, j] if j == i + 1 && a[i] == b[j] && a[j] == b[i])
}

/// The declared variable `name` may be a typo of. Names that differ only in digits
/// are told apart on purpose (`web1_port`, `web2_port`), and short names say too
/// little.
fn likely_typo<'a>(name: &str, declared: impl Iterator<Item = &'a str>) -> Option<Typo<'a>> {
    let norm = |s: &str| s.to_ascii_lowercase().replace('-', "_");
    let wanted = norm(name);
    let digitless = |s: &str| -> String { s.chars().filter(|c| !c.is_ascii_digit()).collect() };
    let mut certain = None;
    let mut possible: Option<(usize, &str)> = None;
    for d in declared {
        if d == name {
            return None;
        }
        let other = norm(d);
        if other == wanted {
            certain = certain.or(Some(d));
            continue;
        }
        if wanted.len() < 4
            || other.len() < 4
            || digitless(&wanted) == digitless(&other)
            || wanted.len().abs_diff(other.len()) > 2
        {
            continue;
        }
        if is_transposition(&wanted, &other) {
            certain = certain.or(Some(d));
            continue;
        }
        let dist = edit_distance(&wanted, &other);
        if dist <= 2 && possible.is_none_or(|(b, _)| dist < b) {
            possible = Some((dist, d));
        }
    }
    certain
        .map(Typo::Certain)
        .or(possible.map(|(_, d)| Typo::Possible(d)))
}

/// Levenshtein distance of two short names.
fn edit_distance(a: &str, b: &str) -> usize {
    let a = a.as_bytes();
    let b = b.as_bytes();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            cur.push((prev[j] + cost).min(prev[j + 1] + 1).min(cur[j] + 1));
        }
        prev = cur;
    }
    prev[b.len()]
}

/// Why a variables file or a run's variables were refused: every problem
/// found, one line each, none carrying a value from the file.
#[derive(Debug, Clone, PartialEq)]
pub struct Problems(pub Vec<String>);

/// Lines in first-seen order, each once. A set remembers what was seen, so
/// adding `n` lines costs O(n log n) rather than the O(n²) of scanning a list
/// for every line (AUDIT-V1 M-1: an environment file of tens of thousands of
/// undeclared names must be refused in about the time it takes to read it).
#[derive(Debug, Clone, Default)]
pub struct UniqueLines {
    list: Vec<String>,
    seen: std::collections::HashSet<String>,
}

impl UniqueLines {
    /// Add `line` unless it is already there; whether it was added.
    pub fn push(&mut self, line: String) -> bool {
        if self.seen.contains(&line) {
            return false;
        }
        self.seen.insert(line.clone());
        self.list.push(line);
        true
    }

    pub fn len(&self) -> usize {
        self.list.len()
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    pub fn into_vec(self) -> Vec<String> {
        self.list
    }
}

impl Extend<String> for UniqueLines {
    fn extend<I: IntoIterator<Item = String>>(&mut self, lines: I) {
        for l in lines {
            self.push(l);
        }
    }
}

impl FromIterator<String> for UniqueLines {
    fn from_iter<I: IntoIterator<Item = String>>(lines: I) -> Self {
        let mut u = UniqueLines::default();
        u.extend(lines);
        u
    }
}

/// `lines` without repeats (first-seen order), at most [`MAX_REPORTED`]
/// listed and the rest counted in one last line.
pub fn unique_capped(lines: impl IntoIterator<Item = String>) -> Vec<String> {
    capped(lines.into_iter().collect::<UniqueLines>().into_vec())
}

/// How the hosts of a run are named (DESIGN §19.5, modes).
pub enum Mode<'a> {
    /// `--inventory`: inventory names and group membership.
    Inventory(&'a Inventory),
    /// `--host <H>` or the local target (`localhost`): no group membership.
    Single,
    /// Tunnel apply (ADR 0005, finding Z-1, v1.18.0 Z0): the hosts are the
    /// operate policy's targets (`targets`), there is no group membership, and
    /// every problem line starts with a stable reason code. Never used by the
    /// terminal CLI.
    Tunnel { targets: &'a BTreeSet<String> },
}

/// Prefix `line` with the reason `code` through the tunnel; the terminal's
/// text is unchanged.
fn coded(mode: &Mode, code: &str, line: String) -> String {
    match mode {
        Mode::Tunnel { .. } => format!("{code}: {line}"),
        _ => line,
    }
}

/// Variable names a file may set: `[A-Za-z0-9_]`, 1–128 characters.
pub fn valid_var_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// A name from the file for a message: shown only when it is a valid name of
/// its kind, so text that is not a name (possibly a misplaced value) never is.
fn shown(name: &str, valid: bool) -> String {
    if valid {
        name.to_string()
    } else {
        "(invalid name, not shown)".to_string()
    }
}

/// Read and check a variables file. An unreadable or unparsable file is one
/// problem (nothing else is checked); otherwise every schema problem is
/// collected.
pub fn load_vars_file(path: &Path) -> Result<VarsFile, Problems> {
    let ctx = format!("variables file {}", path.display());
    let fail = |what: String| Problems(vec![format!("{ctx}: {what}")]);
    let meta = std::fs::metadata(path).map_err(|e| fail(format!("cannot read: {e}")))?;
    if !meta.is_file() {
        return Err(fail("is not a regular file".into()));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(fail(format!(
            "is larger than {MAX_FILE_BYTES} bytes (1 MiB)"
        )));
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let yaml = match ext.as_deref() {
        Some("yaml" | "yml") => true,
        Some("toml") => false,
        _ => {
            return Err(fail(
                "has an unsupported extension (use .yaml, .yml or .toml)".into(),
            ))
        }
    };
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| fail(format!("cannot read: {e}")))?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(fail(format!(
            "is larger than {MAX_FILE_BYTES} bytes (1 MiB)"
        )));
    }
    let text = match std::str::from_utf8(&bytes) {
        Ok(t) => t,
        Err(e) => {
            let (line, col) = line_col(&bytes[..e.valid_up_to()]);
            return Err(fail(format!(
                "is not valid UTF-8 (line {line}, column {col}); the content is not shown"
            )));
        }
    };
    let root = if yaml {
        parse_yaml_quiet(text)
    } else {
        parse_toml_quiet(text)
    }
    .map_err(fail)?;
    let mut vf = check_schema(path, &ctx, &root)?;
    vf.files = vec![FileRef {
        path: path.to_path_buf(),
        sha256: crate::risk::approval::sha256_hex(&bytes),
        environment: false,
    }];
    vf.history = vf
        .entries()
        .into_iter()
        .map(|(_, label, name, _)| ((label, name.clone()), vec![0]))
        .collect();
    Ok(vf)
}

/// Line and column (both from 1) just after `prefix`.
fn line_col(prefix: &[u8]) -> (usize, usize) {
    let line = prefix.iter().filter(|b| **b == b'\n').count() + 1;
    let start = prefix
        .iter()
        .rposition(|b| *b == b'\n')
        .map_or(0, |i| i + 1);
    let col = String::from_utf8_lossy(&prefix[start..]).chars().count() + 1;
    (line, col)
}

/// YAML through the strict front end, reporting a fixed description and a
/// position only. A scanner error carries its position; a problem the front
/// end finds afterwards (duplicate key, anchor, tag, number range, several
/// documents) has none that is free of content, so none is given.
pub(crate) fn parse_yaml_quiet(text: &str) -> Result<Value, String> {
    let mut parser = saphyr_parser::Parser::new_from_str(text);
    while let Some(ev) = parser.next_event() {
        if let Err(e) = ev {
            let m = e.marker();
            return Err(format!(
                "YAML syntax error at line {}, column {}; the content is not shown",
                m.line(),
                m.col() + 1
            ));
        }
    }
    crate::yaml::parse_yaml(text).map_err(|_| {
        "unsupported or invalid YAML content (a duplicate key, an anchor, alias or \
         merge key, a tag, an out-of-range number, nesting deeper than 128 levels, or \
         several documents); the position and the content are not shown"
            .to_string()
    })
}

/// TOML likewise: a syntax error with its position, a datetime or non-finite
/// number (refused by the front end) without one.
pub(crate) fn parse_toml_quiet(text: &str) -> Result<Value, String> {
    if let Err(e) = text.parse::<toml::Value>() {
        return Err(match e.span() {
            Some(span) => {
                let (line, col) = line_col(&text.as_bytes()[..span.start.min(text.len())]);
                format!("TOML syntax error at line {line}, column {col}; the content is not shown")
            }
            None => "TOML syntax error; the content is not shown".to_string(),
        });
    }
    crate::toml_front::parse_toml(text).map_err(|_| {
        "unsupported TOML value (a datetime or a non-finite number); the position and the \
         content are not shown"
            .to_string()
    })
}

fn check_schema(path: &Path, ctx: &str, root: &Value) -> Result<VarsFile, Problems> {
    let mut problems = Vec::new();
    let mut out = VarsFile {
        path: path.to_path_buf(),
        common: BTreeMap::new(),
        groups: BTreeMap::new(),
        hosts: BTreeMap::new(),
        origins: BTreeMap::new(),
        files: Vec::new(),
        history: BTreeMap::new(),
        command_line: Default::default(),
        environment_names_checked: false,
    };
    let Some(map) = root.as_map() else {
        return Err(Problems(vec![format!(
            "{ctx}: the top level must be a map"
        )]));
    };
    // An unknown key is never shown: only four are allowed, so its text
    // adds nothing a reader needs, and it could be a misplaced value.
    for k in map.keys() {
        if !TOP_LEVEL_FIELDS.contains(&k.as_str()) {
            problems.push(format!(
                "{ctx}: unknown top-level field (not shown; allowed: version, vars, groups, hosts)"
            ));
        }
    }
    match map.get("version") {
        Some(Value::Int(1)) => {}
        Some(_) => problems.push(format!("{ctx}: version must be 1")),
        None => problems.push(format!("{ctx}: missing required field version")),
    }
    if let Some(v) = map.get("vars") {
        out.common = layer(ctx, "vars", v, &mut problems);
    }
    for (key, target) in [("groups", &mut out.groups), ("hosts", &mut out.hosts)] {
        let Some(v) = map.get(key) else { continue };
        let Some(entries) = v.as_map() else {
            problems.push(format!("{ctx}: {key} must be a map of names to variables"));
            continue;
        };
        for (name, vars) in entries {
            if !valid_name(name) {
                problems.push(format!(
                    "{ctx}: {key}: {} (names match [A-Za-z0-9._-], start alphanumeric, \
                     at most 64 characters)",
                    shown(name, false)
                ));
                continue;
            }
            let label = format!("{key}.{name}");
            let vars = layer(ctx, &label, vars, &mut problems);
            target.insert(name.clone(), vars);
        }
    }
    if problems.is_empty() {
        Ok(out)
    } else {
        Err(Problems(problems))
    }
}

/// One layer: a map of variable name to a non-null value.
fn layer(ctx: &str, label: &str, v: &Value, problems: &mut Vec<String>) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    let Some(m) = v.as_map() else {
        problems.push(format!(
            "{ctx}: {label} must be a map of variable names to values"
        ));
        return out;
    };
    for (name, value) in m {
        if !valid_var_name(name) {
            problems.push(format!(
                "{ctx}: {label}: {} (variable names match [A-Za-z0-9_], 1-128 characters)",
                shown(name, false)
            ));
        } else if value.is_null() {
            problems.push(format!("{ctx}: {label}: variable {name} may not be null"));
        } else {
            out.insert(name.clone(), value.clone());
        }
    }
    out
}

/// Which layer of a variables file a value is in.
#[derive(Debug, Clone, Copy)]
enum Layer<'a> {
    Common,
    Group(&'a str),
    Host(&'a str),
}

/// How much of the file's host-specific layers the static gate checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Every layer of the file, whichever hosts run (the checks of v1.6.0;
    /// what a run without `--limit` uses).
    All,
    /// Only the layers that apply to the hosts in `pairs`: the common layer,
    /// the groups those hosts belong to and the hosts themselves. A type
    /// mismatch or an undeclared name in any other `groups.*`/`hosts.*` layer
    /// is not a reason to stop (DESIGN §19.5, `--limit`). The structure of
    /// the file and the inventory, the common layer, the ban on overriding a
    /// sensitive variable (in every layer) and group conflicts of the listed
    /// hosts are checked as always.
    Selected,
}

impl VarsFile {
    /// No file: no value for any variable (a recipe without files of its own
    /// in `recipe_vars`).
    pub fn empty() -> VarsFile {
        VarsFile {
            path: PathBuf::new(),
            common: BTreeMap::new(),
            groups: BTreeMap::new(),
            hosts: BTreeMap::new(),
            origins: BTreeMap::new(),
            files: Vec::new(),
            history: BTreeMap::new(),
            command_line: Default::default(),
            environment_names_checked: false,
        }
    }

    /// Mark every file of this one as an environment file.
    pub fn mark_environment(&mut self) {
        for f in &mut self.files {
            f.environment = true;
        }
    }

    /// Whether any value comes from an environment file.
    pub fn has_environment_files(&self) -> bool {
        self.files.iter().any(|f| f.environment)
    }

    /// Every file entry that gives `name` to `host` (in the groups
    /// `groups_of_host`), in precedence order (layer by layer, then file by
    /// file): `(layer label, file index)`. The last one is the value kept,
    /// unless `--var` sets the variable.
    pub fn contributions(
        &self,
        name: &str,
        host: &str,
        groups_of_host: &[String],
    ) -> Vec<(String, usize)> {
        let mut labels = vec!["vars".to_string()];
        let mut gs: Vec<&String> = groups_of_host.iter().collect();
        gs.sort();
        labels.extend(gs.into_iter().map(|g| format!("groups.{g}")));
        labels.push(format!("hosts.{host}"));
        let mut out = Vec::new();
        for label in labels {
            if let Some(list) = self.history.get(&(label.clone(), name.to_string())) {
                for i in list {
                    out.push((label.clone(), *i));
                }
            }
        }
        out
    }

    /// The provenance of `name` for `host`: the winning file entry and the
    /// layers below it (`--var` on top when it sets the variable).
    fn source_of(
        &self,
        name: &str,
        host: &str,
        groups_of_host: &[String],
    ) -> Option<crate::varsresolve::VarSource> {
        let contribs = self.contributions(name, host, groups_of_host);
        let shown = |(label, i): &(String, usize)| match self.files.get(*i) {
            Some(f) => format!("{} ({})", label, f.path.display()),
            None => label.clone(),
        };
        if self.command_line.contains_key(name) {
            return Some(crate::varsresolve::VarSource {
                layer: crate::varsresolve::LAYER_COMMAND_LINE.to_string(),
                file: None,
                file_sha256: None,
                overridden: contribs.iter().map(shown).collect(),
            });
        }
        let (last, below) = contribs.split_last()?;
        let file = self.files.get(last.1);
        Some(crate::varsresolve::VarSource {
            layer: last.0.clone(),
            file: file.map(|f| f.path.display().to_string()),
            file_sha256: file.map(|f| f.sha256.clone()),
            overridden: below.iter().map(shown).collect(),
        })
    }

    /// Every (layer, label, name, value) of the file, in a fixed order.
    fn entries(&self) -> Vec<(Layer<'_>, String, &String, &Value)> {
        let mut out: Vec<(Layer<'_>, String, &String, &Value)> = self
            .common
            .iter()
            .map(|(n, v)| (Layer::Common, "vars".to_string(), n, v))
            .collect();
        for (g, vars) in &self.groups {
            for (n, v) in vars {
                out.push((Layer::Group(g), format!("groups.{g}"), n, v));
            }
        }
        for (h, vars) in &self.hosts {
            for (n, v) in vars {
                out.push((Layer::Host(h), format!("hosts.{h}"), n, v));
            }
        }
        out
    }

    /// The values for host `host` of a recipe declaring `declared`: common,
    /// then the host's groups (`groups_of_host`, conflicts already refused),
    /// then the host layer.
    pub fn overrides_for(
        &self,
        declared: &BTreeSet<&str>,
        host: &str,
        groups_of_host: &[String],
    ) -> VarOverrides {
        let mut values: BTreeMap<&str, (&Value, String)> = BTreeMap::new();
        for (n, v) in &self.common {
            values.insert(n, (v, "vars".to_string()));
        }
        let mut from_groups: BTreeMap<&str, (&Value, Vec<&str>)> = BTreeMap::new();
        for g in groups_of_host {
            for (n, v) in self.groups.get(g).into_iter().flatten() {
                from_groups.entry(n).or_insert((v, Vec::new())).1.push(g);
            }
        }
        for (n, (v, gs)) in from_groups {
            let label = gs
                .iter()
                .map(|g| format!("groups.{g}"))
                .collect::<Vec<_>>()
                .join("+");
            values.insert(n, (v, label));
        }
        for (n, v) in self.hosts.get(host).into_iter().flatten() {
            values.insert(n, (v, format!("hosts.{host}")));
        }
        for (n, v) in self.command_line.iter() {
            values.insert(n, (v, crate::varsresolve::LAYER_COMMAND_LINE.to_string()));
        }
        let mut out = VarOverrides::default();
        for (n, (v, label)) in values {
            if declared.contains(n) {
                match self.source_of(n, host, groups_of_host) {
                    Some(mut src) => {
                        // Several groups giving one value: the label names them all.
                        src.layer = label;
                        out.insert_with_source(n, v.clone(), src)
                    }
                    None => out.insert(n, v.clone(), &label),
                }
            }
        }
        out
    }
}

/// The inventory groups that contain `host`, by name.
pub fn groups_of(inv: &Inventory, host: &str) -> Vec<String> {
    inv.groups
        .iter()
        .filter(|(_, members)| members.iter().any(|m| m == host))
        .map(|(g, _)| g.clone())
        .collect()
}

/// The static gate of a run with a variables file (DESIGN §19.5): check the
/// file against the recipes, the inventory and the mode, then freeze every
/// (recipe, host) execution of `pairs` with its own values. Returns one model
/// per pair, in order, or every problem found (deduplicated, at most
/// [`MAX_REPORTED`] listed). Nothing here contacts a host.
pub fn freeze_executions(
    units: &[Loaded<Prepared>],
    vf: &VarsFile,
    mode: &Mode,
    pairs: &[(usize, String)],
) -> Result<Vec<Model>, Problems> {
    freeze_executions_in(units, vf, mode, pairs, Scope::All)
}

/// [`freeze_executions`] with a choice of how many host-specific layers of
/// the file are checked ([`Scope`]).
pub fn freeze_executions_in(
    units: &[Loaded<Prepared>],
    vf: &VarsFile,
    mode: &Mode,
    pairs: &[(usize, String)],
    scope: Scope,
) -> Result<Vec<Model>, Problems> {
    let mut warnings = Vec::new();
    freeze_executions_with(
        units,
        vf,
        mode,
        pairs,
        scope,
        UnknownVars::Error,
        &BTreeSet::new(),
        &mut warnings,
    )
}

/// [`freeze_executions_in`] with a choice of what a name no recipe declares is
/// ([`UnknownVars`]). `elsewhere` holds names other recipes of the project declare
/// (DESIGN §40.5): such a name has an owner, so it is neither a warning nor a typo,
/// unless the run is strict. Warnings name variables and files, never a value.
#[allow(clippy::too_many_arguments)]
pub fn freeze_executions_with(
    units: &[Loaded<Prepared>],
    vf: &VarsFile,
    mode: &Mode,
    pairs: &[(usize, String)],
    scope: Scope,
    unknown: UnknownVars,
    elsewhere: &BTreeSet<String>,
    warnings: &mut Vec<String>,
) -> Result<Vec<Model>, Problems> {
    let mut seen: UniqueLines = std::mem::take(warnings).into_iter().collect();
    let r = freeze_for(
        units,
        vf,
        mode,
        pairs,
        scope,
        unknown,
        elsewhere,
        &mut seen,
        "any recipe of this run",
    );
    *warnings = seen.into_vec();
    r
}

/// The static gate with a variables file of its own for each recipe (the
/// project file's `recipe_vars`, DESIGN §40.5): `files[i]` holds the files of
/// recipe `i`, already merged, and nothing in it reaches another recipe. Each
/// recipe is checked and frozen against its own files exactly as a run of that
/// recipe alone with those files would be, except that a name its files hold
/// and it does not declare is never excused as another recipe's: the files
/// were named for this recipe. Returns one model per pair, in the order of
/// `pairs`, or every problem of every recipe.
pub fn freeze_executions_per_recipe(
    units: &[Loaded<Prepared>],
    files: &[VarsFile],
    mode: &Mode,
    pairs: &[(usize, String)],
    scope: Scope,
    unknown: UnknownVars,
    warnings: &mut Vec<String>,
) -> Result<Vec<Model>, Problems> {
    if files.len() != units.len() {
        return Err(Problems(vec![
            "internal error: the variables files do not match the recipes of this run".to_string(),
        ]));
    }
    let none = BTreeSet::new();
    let mut models: Vec<std::collections::VecDeque<Model>> = Vec::with_capacity(units.len());
    let mut problems = UniqueLines::default();
    let mut seen: UniqueLines = std::mem::take(warnings).into_iter().collect();
    for (i, unit) in units.iter().enumerate() {
        let own: Vec<(usize, String)> = pairs
            .iter()
            .filter(|(u, _)| *u == i)
            .map(|(_, h)| (0, h.clone()))
            .collect();
        let who = format!("recipe {}", unit.label);
        match freeze_for(
            std::slice::from_ref(unit),
            &files[i],
            mode,
            &own,
            scope,
            unknown,
            &none,
            &mut seen,
            &who,
        ) {
            Ok(m) => models.push(m.into()),
            Err(Problems(p)) => {
                models.push(Default::default());
                problems.extend(p);
            }
        }
    }
    *warnings = seen.into_vec();
    if !problems.is_empty() {
        return Err(Problems(capped(problems.into_vec())));
    }
    let mut out = Vec::with_capacity(pairs.len());
    for (u, _) in pairs {
        let m = models
            .get_mut(*u)
            .and_then(|q| q.pop_front())
            .ok_or_else(|| {
                Problems(vec![
                    "internal error: a recipe's models do not match its executions".to_string(),
                ])
            })?;
        out.push(m);
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn freeze_for(
    units: &[Loaded<Prepared>],
    vf: &VarsFile,
    mode: &Mode,
    pairs: &[(usize, String)],
    scope: Scope,
    unknown: UnknownVars,
    elsewhere: &BTreeSet<String>,
    warnings: &mut UniqueLines,
    who: &str,
) -> Result<Vec<Model>, Problems> {
    let problems = override_problems(
        units, vf, mode, pairs, scope, unknown, elsewhere, warnings, who,
    );
    if !problems.is_empty() {
        return Err(Problems(capped(problems)));
    }
    freeze_pairs(units, vf, mode, pairs)
}

/// Stage 3 of the static gate (DESIGN §19.5): every override problem (names,
/// types, sensitivity, layers against the inventory and the mode, group
/// conflicts), uncapped.
#[allow(clippy::too_many_arguments)]
fn override_problems(
    units: &[Loaded<Prepared>],
    vf: &VarsFile,
    mode: &Mode,
    pairs: &[(usize, String)],
    scope: Scope,
    unknown: UnknownVars,
    elsewhere: &BTreeSet<String>,
    warnings: &mut UniqueLines,
    who: &str,
) -> Vec<String> {
    // The layers that apply to the executions of `pairs`.
    let applicable: Option<(BTreeSet<&str>, BTreeSet<String>)> = match scope {
        Scope::All => None,
        Scope::Selected => {
            let hosts: BTreeSet<&str> = pairs.iter().map(|(_, h)| h.as_str()).collect();
            let groups = match mode {
                Mode::Inventory(inv) => hosts.iter().flat_map(|h| groups_of(inv, h)).collect(),
                Mode::Single | Mode::Tunnel { .. } => BTreeSet::new(),
            };
            Some((hosts, groups))
        }
    };
    let declared: Vec<BTreeMap<&str, (&'static str, bool)>> = units
        .iter()
        .map(|u| u.item.declared().map(|(n, v, s)| (n, (v, s))).collect())
        .collect();

    // Override problems: names, types, sensitivity, layers and the mode.
    let mut problems = Vec::new();
    for (layer, label, name, value) in vf.entries() {
        let in_scope = match (&applicable, layer) {
            (None, _) | (Some(_), Layer::Common) => true,
            (Some((hosts, _)), Layer::Host(h)) => hosts.contains(h),
            (Some((_, groups)), Layer::Group(g)) => groups.contains(g),
        };
        let from = vf
            .origins
            .get(&(label.clone(), name.clone()))
            .map_or(String::new(), |p| format!(" (in {})", p.display()));
        let mut declaring = 0;
        for (u, decl) in units.iter().zip(&declared) {
            let Some((default, sensitive)) = decl.get(name.as_str()) else {
                continue;
            };
            declaring += 1;
            if *sensitive {
                problems.push(coded(mode, "vars_sensitive", format!(
                    "{label}: variable {name}{from} is declared sensitive by recipe {}; a variables \
                     file cannot override a sensitive variable",
                    u.label
                )));
            } else if in_scope && *default != value.type_name() {
                problems.push(coded(
                    mode,
                    "vars_type",
                    format!(
                    "{label}: variable {name}{from}: recipe {} declares {} {}, the variables file \
                     gives {} {}",
                    u.label,
                    article(default),
                    *default,
                    article(value.type_name()),
                    value.type_name()
                ),
                ));
            }
        }
        // An environment file's name is checked against every recipe of the
        // run by `environment_name_problems` (recipe_vars and environments).
        let from_environment = vf
            .history
            .get(&(label.clone(), name.clone()))
            .and_then(|l| l.last())
            .and_then(|i| vf.files.get(*i))
            .is_some_and(|f| f.environment);
        if in_scope && declaring == 0 && !(vf.environment_names_checked && from_environment) {
            let names = declared.iter().flat_map(|d| d.keys().copied());
            let typo = likely_typo(name, names);
            let hint = match typo {
                Some(Typo::Certain(t) | Typo::Possible(t)) => format!("; did you mean {t}?"),
                None => String::new(),
            };
            if unknown == UnknownVars::Error {
                problems.push(coded(
                    mode,
                    "vars_undeclared",
                    format!("{label}: variable {name}{from} is not declared by {who}{hint}"),
                ));
            } else if elsewhere.contains(name.as_str()) {
                // Another recipe's variable, in a file shared between recipes.
            } else if matches!(typo, Some(Typo::Certain(_))) {
                problems.push(format!(
                    "{label}: variable {name}{from} is not declared by {who}{hint}"
                ));
            } else {
                let line = format!(
                    "{label}: variable {name}{from} is not declared by {who}{hint}; ignored (--strict-vars makes this an error)"
                );
                warnings.push(line);
            }
        }
    }
    problems.extend(environment_shadow_problems(units, vf, mode, pairs));
    match mode {
        Mode::Inventory(inv) => {
            for g in vf.groups.keys() {
                if !inv.groups.contains_key(g) {
                    problems.push(format!(
                        "groups.{g}: group {g} is not defined in inventory {}",
                        inv.path.display()
                    ));
                }
            }
            for h in vf.hosts.keys() {
                if !inv.hosts.contains_key(h) {
                    problems.push(format!(
                        "hosts.{h}: host {h} is not defined in inventory {}",
                        inv.path.display()
                    ));
                }
            }
            let hosts: BTreeSet<&str> = pairs.iter().map(|(_, h)| h.as_str()).collect();
            for h in hosts {
                problems.extend(group_conflicts(vf, h, &groups_of(inv, h)));
            }
        }
        Mode::Single => {
            for g in vf.groups.keys() {
                problems.push(format!(
                    "groups.{g}: group variables need --inventory; with --host or the local \
                     target there is no group membership (a one-host inventory gives a single \
                     host its groups)"
                ));
            }
        }
        Mode::Tunnel { targets } => {
            for g in vf.groups.keys() {
                problems.push(coded(
                    mode,
                    "vars_groups_layer",
                    format!(
                    "groups.{g}: tunnel apply has no group membership, so a groups layer would \
                     not be applied; move the values to vars or hosts.<target>"
                ),
                ));
            }
            for h in vf.hosts.keys() {
                if !targets.contains(h) {
                    problems.push(coded(
                        mode,
                        "vars_unknown_host",
                        format!("hosts.{h}: host {h} is not a target of the operate policy"),
                    ));
                }
            }
        }
    }
    problems
}

/// OD-V8 (b+) (v1.18.0 V1): a value an environment file gives a host may
/// not be overridden by a later file (`vars_files`, `recipe_vars`,
/// `--vars-file`), whatever the layers: the value that wins for a host comes
/// from an environment file whenever one gives it. `--var` is not a file and
/// may override (it is shown as such). Checked for every execution of
/// `pairs`; names and files only.
fn environment_shadow_problems(
    units: &[Loaded<Prepared>],
    vf: &VarsFile,
    mode: &Mode,
    pairs: &[(usize, String)],
) -> Vec<String> {
    if !vf.has_environment_files() {
        return Vec::new();
    }
    let mut out = UniqueLines::default();
    for (unit, host) in pairs {
        let groups = match mode {
            Mode::Inventory(inv) => groups_of(inv, host),
            Mode::Single | Mode::Tunnel { .. } => Vec::new(),
        };
        let Some(u) = units.get(*unit) else { continue };
        for (name, _, _) in u.item.declared() {
            let contribs = vf.contributions(name, host, &groups);
            let Some((win_label, win)) = contribs.last() else {
                continue;
            };
            let Some(wf) = vf.files.get(*win) else {
                continue;
            };
            if wf.environment {
                continue;
            }
            if let Some((env_label, ei)) = contribs
                .iter()
                .rev()
                .find(|(_, i)| vf.files.get(*i).is_some_and(|f| f.environment))
            {
                // A new message: it carries its reason code in every mode.
                let line = format!(
                    "environment_value_shadowed: {win_label}: variable {name} (in {}) overrides the value environment file {} gives in {env_label} for host {host}; a later file may not override an environment file: set the value in the environment file (its hosts.{host} for one host) or remove it from {}",
                    wf.path.display(),
                    vf.files[*ei].path.display(),
                    wf.path.display()
                );
                out.push(line);
            }
        }
    }
    out.into_vec()
}

/// The reserved name `environment` (OD-V9) in a file, with or without an
/// environment: it holds the name given to `--env`, and no file may set it.
pub fn reserved_problems(vf: &VarsFile) -> Vec<String> {
    let name = crate::varsresolve::RESERVED_ENVIRONMENT;
    vf.entries()
        .into_iter()
        .filter(|(_, _, n, _)| n.as_str() == name)
        .map(|(_, label, _, _)| {
            let from = vf
                .history
                .get(&(label.clone(), name.to_string()))
                .and_then(|l| l.last())
                .and_then(|i| vf.files.get(*i))
                .map_or(String::new(), |f| format!(" (in {})", f.path.display()));
            format!(
                "environment_reserved: {label}: variable {name}{from} holds the name given to --env and cannot be set by a file"
            )
        })
        .collect()
}

/// The names the environment files of a run give, checked once against every
/// recipe of the run (with the project file's `recipe_vars`, where each
/// recipe is otherwise checked against its own files alone): a name no recipe
/// of the run declares is reported as for `vars_files` (an error with
/// [`UnknownVars::Error`] or a certain typo, else a warning, and nothing for a
/// name another recipe of the project declares). Names and files only.
pub fn environment_name_problems(
    units: &[Loaded<Prepared>],
    env: &VarsFile,
    unknown: UnknownVars,
    elsewhere: &BTreeSet<String>,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    let declared: BTreeSet<&str> = units
        .iter()
        .flat_map(|u| u.item.declared().map(|(n, _, _)| n))
        .collect();
    let mut problems = Vec::new();
    let mut seen: UniqueLines = std::mem::take(warnings).into_iter().collect();
    for (_, label, name, _) in env.entries() {
        if declared.contains(name.as_str()) {
            continue;
        }
        let from = env
            .history
            .get(&(label.clone(), name.clone()))
            .and_then(|l| l.last())
            .and_then(|i| env.files.get(*i))
            .map_or(String::new(), |f| format!(" (in {})", f.path.display()));
        let typo = likely_typo(name, declared.iter().copied());
        let hint = match typo {
            Some(Typo::Certain(t) | Typo::Possible(t)) => format!("; did you mean {t}?"),
            None => String::new(),
        };
        let line = format!(
            "{label}: variable {name}{from} is not declared by any recipe of this run{hint}"
        );
        if unknown == UnknownVars::Error || matches!(typo, Some(Typo::Certain(_))) {
            problems.push(line);
        } else if !elsewhere.contains(name.as_str()) {
            seen.push(format!(
                "{line}; ignored (--strict-vars makes this an error)"
            ));
        }
    }
    *warnings = seen.into_vec();
    problems
}

/// Stage 4 of the static gate: freeze every execution of `pairs`.
fn freeze_pairs(
    units: &[Loaded<Prepared>],
    vf: &VarsFile,
    mode: &Mode,
    pairs: &[(usize, String)],
) -> Result<Vec<Model>, Problems> {
    let declared: Vec<BTreeMap<&str, (&'static str, bool)>> = units
        .iter()
        .map(|u| u.item.declared().map(|(n, v, s)| (n, (v, s))).collect())
        .collect();
    // Per-execution freeze. Executions of one recipe with identical values
    // share a model; nothing else is shared.
    let mut frozen: Vec<(usize, VarOverrides, Result<Model, String>)> = Vec::new();
    let mut failures: BTreeMap<(usize, String), Vec<&str>> = BTreeMap::new();
    let mut out = Vec::with_capacity(pairs.len());
    for (unit, host) in pairs {
        let names: BTreeSet<&str> = declared[*unit].keys().copied().collect();
        let groups = match mode {
            Mode::Inventory(inv) => groups_of(inv, host),
            Mode::Single | Mode::Tunnel { .. } => Vec::new(),
        };
        let ov = vf.overrides_for(&names, host, &groups);
        let i = match frozen.iter().position(|(u, o, _)| u == unit && *o == ov) {
            Some(i) => i,
            None => {
                let prepared = &units[*unit].item;
                let model = if ov.is_empty() {
                    prepared.clone().freeze_default()
                } else {
                    prepared.freeze_with(&ov)
                };
                frozen.push((*unit, ov, model.map_err(|e| e.message)));
                frozen.len() - 1
            }
        };
        match &frozen[i].2 {
            Ok(m) => {
                // Every file this execution's values were resolved from,
                // bound by a local approval (LOW-3 stage 1).
                let mut m = m.clone();
                m.var_files = vf.files.clone();
                out.push(m)
            }
            Err(msg) => failures.entry((*unit, msg.clone())).or_default().push(host),
        }
    }
    if failures.is_empty() {
        return Ok(out);
    }
    let lines = failures
        .into_iter()
        .map(|((unit, msg), hosts)| {
            format!(
                "recipe {} @ {}: {}",
                units[unit].label,
                hosts.join(", "),
                msg
            )
        })
        .collect();
    Err(Problems(capped(lines)))
}

/// The static gate of tunnel apply for one published variables file (ADR
/// 0005, finding Z-1, v1.18.0 Z0; DESIGN §24.6): the same override checks as
/// the terminal's gate, with what the terminal only warns about refused.
/// `policy_targets` are the operate policy's targets, `hosts` the targets of
/// the request. Returns every problem (at most [`MAX_REPORTED`] listed), each
/// starting with a reason code: `vars_groups_layer` (a `groups` layer: the
/// tunnel has no group membership), `vars_unknown_host` (a `hosts` key that
/// is not a policy target), `vars_undeclared` (a name the recipe does not
/// declare, in `vars` or the `hosts` entry of a requested target),
/// `vars_type` and `vars_sensitive`. Entries of `hosts` for policy targets
/// outside the request are not checked for names or types (they are not
/// used), but a sensitive variable is refused in every layer. No message
/// carries a value from the file.
pub fn tunnel_problems(
    prepared: &Prepared,
    recipe_label: &str,
    vf: &VarsFile,
    policy_targets: &BTreeSet<String>,
    hosts: &[String],
) -> Vec<String> {
    let units = [Loaded {
        label: recipe_label.to_string(),
        path: PathBuf::new(),
        item: prepared.clone(),
    }];
    let pairs: Vec<(usize, String)> = hosts.iter().map(|h| (0, h.clone())).collect();
    let mut warnings = UniqueLines::default();
    let problems = override_problems(
        &units,
        vf,
        &Mode::Tunnel {
            targets: policy_targets,
        },
        &pairs,
        Scope::Selected,
        UnknownVars::Error,
        &BTreeSet::new(),
        &mut warnings,
        &format!("recipe {recipe_label}"),
    );
    debug_assert!(warnings.is_empty(), "the tunnel gate never only warns");
    if problems.is_empty() {
        problems
    } else {
        capped(problems)
    }
}

/// Two of the host's groups giving one variable different values, with no
/// host value to settle it.
fn group_conflicts(vf: &VarsFile, host: &str, groups: &[String]) -> Vec<String> {
    let mut by_var: BTreeMap<&str, Vec<(&str, &Value)>> = BTreeMap::new();
    for g in groups {
        for (n, v) in vf.groups.get(g).into_iter().flatten() {
            by_var.entry(n).or_default().push((g, v));
        }
    }
    let host_vars = vf.hosts.get(host);
    let mut out = Vec::new();
    for (n, given) in by_var {
        let differ = given.windows(2).any(|w| w[0].1 != w[1].1);
        if differ && !host_vars.is_some_and(|h| h.contains_key(n)) {
            let gs: Vec<&str> = given.iter().map(|(g, _)| *g).collect();
            out.push(format!(
                "hosts.{host}: variable {n} is given different values by groups {}; set it in \
                 hosts.{host} to decide",
                gs.join(", ")
            ));
        }
    }
    out
}

/// The indefinite article for a [`Value::type_name`] ("an integer", "a string").
fn article(type_name: &str) -> &'static str {
    if type_name.starts_with(['a', 'e', 'i', 'o', 'u']) {
        "an"
    } else {
        "a"
    }
}

fn capped(mut lines: Vec<String>) -> Vec<String> {
    if lines.len() > MAX_REPORTED {
        let more = lines.len() - MAX_REPORTED;
        lines.truncate(MAX_REPORTED);
        lines.push(format!("... and {more} more problem(s) not listed"));
    }
    lines
}

#[cfg(test)]
mod layering_tests {
    use super::*;
    use crate::bundle::prepare_source;

    const CANARY: &str = "SINTER_LAYER_CANARY_DO_NOT_PRINT";

    fn write(d: &tempfile::TempDir, name: &str, body: &str) -> PathBuf {
        let p = d.path().join(name);
        std::fs::write(&p, body).unwrap();
        p
    }

    fn load(d: &tempfile::TempDir, name: &str, body: &str) -> VarsFile {
        load_vars_file(&write(d, name, body)).unwrap()
    }

    fn string(m: &Model, name: &str) -> String {
        m.vars[name].value.as_str().unwrap().to_string()
    }

    const RECIPE: &str = "version: 1\nvars:\n  app_port: { value: \"d\" }\n  app_root: { value: \"d\" }\n  conf: { value: { a: 1 } }\n";

    fn freeze(
        d: &tempfile::TempDir,
        recipe: &str,
        vf: &VarsFile,
        unknown: UnknownVars,
    ) -> (Result<Vec<Model>, Problems>, Vec<String>) {
        let units = prepare_source(&write(d, "r.yaml", recipe)).unwrap().units;
        let mut warnings = Vec::new();
        let r = freeze_executions_with(
            &units,
            vf,
            &Mode::Single,
            &[(0, "h".to_string())],
            Scope::All,
            unknown,
            &BTreeSet::new(),
            &mut warnings,
        );
        (r, warnings)
    }

    #[test]
    fn a_later_file_wins_variable_by_variable() {
        let d = tempfile::tempdir().unwrap();
        let a = load(
            &d,
            "a.yaml",
            "version: 1\nvars: { app_port: \"a\", app_root: \"a\" }\n",
        );
        let b = load(&d, "b.toml", "version = 1\n[vars]\napp_port = \"b\"\n");
        let vf = merge_vars_files(vec![a.clone(), b.clone()]).unwrap();
        let (r, _) = freeze(&d, RECIPE, &vf, UnknownVars::Error);
        let m = &r.unwrap()[0];
        assert_eq!(string(m, "app_port"), "b");
        assert_eq!(string(m, "app_root"), "a");
        // The other order gives the other answer: nothing is sorted.
        let vf = merge_vars_files(vec![b, a]).unwrap();
        let (r, _) = freeze(&d, RECIPE, &vf, UnknownVars::Error);
        assert_eq!(string(&r.unwrap()[0], "app_port"), "a");
    }

    #[test]
    fn a_map_value_is_replaced_whole_never_merged() {
        let d = tempfile::tempdir().unwrap();
        let a = load(&d, "a.yaml", "version: 1\nvars: { conf: { a: 2, b: 2 } }\n");
        let b = load(&d, "b.yaml", "version: 1\nvars: { conf: { c: 3 } }\n");
        let vf = merge_vars_files(vec![a, b]).unwrap();
        let (r, _) = freeze(&d, RECIPE, &vf, UnknownVars::Error);
        let v = r.unwrap()[0].vars["conf"].value.clone();
        let m = v.as_map().unwrap();
        assert_eq!(m.len(), 1, "{m:?}");
        assert!(m.contains_key("c"));
    }

    #[test]
    fn layers_merge_separately_and_a_host_value_of_an_earlier_file_still_wins() {
        let d = tempfile::tempdir().unwrap();
        let a = load(
            &d,
            "a.yaml",
            "version: 1\nhosts: { h: { app_port: \"host-a\" } }\n",
        );
        let b = load(
            &d,
            "b.yaml",
            "version: 1\nvars: { app_port: \"common-b\" }\n",
        );
        let vf = merge_vars_files(vec![a, b]).unwrap();
        let (r, _) = freeze(&d, RECIPE, &vf, UnknownVars::Error);
        assert_eq!(string(&r.unwrap()[0], "app_port"), "host-a");
    }

    #[test]
    fn a_sensitive_variable_cannot_be_set_from_any_file_even_when_shadowed() {
        let d = tempfile::tempdir().unwrap();
        let recipe = "version: 1\nvars:\n  tok: { value: \"x\", sensitive: true }\n";
        let a = load(
            &d,
            "a.yaml",
            &format!("version: 1\nvars: {{ tok: \"{CANARY}\" }}\n"),
        );
        let b = load(&d, "b.yaml", "version: 1\nvars: { tok: \"shadowing\" }\n");
        let vf = merge_vars_files(vec![a, b]).unwrap();
        let (r, _) = freeze(&d, recipe, &vf, UnknownVars::Warn);
        let p = r.unwrap_err().0.join("\n");
        assert!(p.contains("cannot override a sensitive variable"), "{p}");
        assert!(p.contains("b.yaml"), "the file is named: {p}");
        assert!(!p.contains(CANARY) && !p.contains("shadowing"), "{p}");
    }

    #[test]
    fn the_final_type_is_checked_and_no_value_is_shown() {
        let d = tempfile::tempdir().unwrap();
        let a = load(&d, "a.yaml", "version: 1\nvars: { app_port: \"ok\" }\n");
        let b = load(
            &d,
            "b.yaml",
            &format!("version: 1\nvars: {{ app_port: [\"{CANARY}\"] }}\n"),
        );
        let vf = merge_vars_files(vec![a, b]).unwrap();
        let (r, _) = freeze(&d, RECIPE, &vf, UnknownVars::Warn);
        let p = r.unwrap_err().0.join("\n");
        assert!(p.contains("declares a string"), "{p}");
        assert!(!p.contains(CANARY), "{p}");
    }

    #[test]
    fn an_unknown_name_is_a_warning_unless_strict_and_names_its_file() {
        let d = tempfile::tempdir().unwrap();
        let a = load(
            &d,
            "a.yaml",
            &format!("version: 1\nvars: {{ other_recipes_thing: \"{CANARY}\" }}\n"),
        );
        let b = load(&d, "b.yaml", "version: 1\n");
        let vf = merge_vars_files(vec![a, b]).unwrap();
        let (r, w) = freeze(&d, RECIPE, &vf, UnknownVars::Warn);
        assert!(r.is_ok());
        assert_eq!(w.len(), 1);
        assert!(
            w[0].contains("other_recipes_thing") && w[0].contains("a.yaml"),
            "{w:?}"
        );
        assert!(!w[0].contains(CANARY));
        let (r, w) = freeze(&d, RECIPE, &vf, UnknownVars::Error);
        assert!(r.is_err() && w.is_empty());
    }

    #[test]
    fn a_certain_typo_stops_the_run_in_every_mode() {
        let d = tempfile::tempdir().unwrap();
        for typo in ["app_prot", "APP_PORT", "App_Port"] {
            let v = load(
                &d,
                "a.yaml",
                &format!("version: 1\nvars: {{ {typo}: \"{CANARY}\" }}\n"),
            );
            for mode in [UnknownVars::Warn, UnknownVars::Error] {
                let (r, w) = freeze(&d, RECIPE, &v, mode);
                let p = r.unwrap_err().0.join("\n");
                assert!(p.contains("did you mean app_port?"), "{typo}: {p}");
                assert!(w.is_empty());
                assert!(!p.contains(CANARY));
            }
        }
    }

    #[test]
    fn a_near_name_that_may_be_real_warns_and_strict_stops_it() {
        let d = tempfile::tempdir().unwrap();
        // app_port is what RECIPE declares: all of these can be real variables of
        // another recipe, so none may stop the run on a guess.
        for near in ["app_ports", "ap_port", "app_host", "app_post", "api_port"] {
            let v = load(
                &d,
                "a.yaml",
                &format!("version: 1\nvars: {{ {near}: \"{CANARY}\" }}\n"),
            );
            let (r, w) = freeze(&d, RECIPE, &v, UnknownVars::Warn);
            assert!(r.is_ok(), "{near}");
            assert_eq!(w.len(), 1, "{near}");
            assert!(w[0].contains(near) && !w[0].contains(CANARY), "{w:?}");
            let (r, w) = freeze(&d, RECIPE, &v, UnknownVars::Error);
            assert!(r.unwrap_err().0.join("\n").contains(near));
            assert!(w.is_empty());
        }
    }

    #[test]
    fn the_reported_pairs_are_not_certain_typos() {
        for (surplus, declared) in [
            ("db_port", "db_host"),
            ("db_host", "db_port"),
            ("web_port", "web_host"),
            ("web_host", "web_port"),
            ("app_url", "api_url"),
            ("api_url", "app_url"),
            ("server", "servers"),
        ] {
            let got = likely_typo(surplus, [declared].into_iter());
            assert!(
                matches!(got, Some(Typo::Possible(_)) | None),
                "{surplus} {declared}: {got:?}"
            );
        }
        for (typo, declared) in [
            ("db_hots", "db_host"),
            ("DB_HOST", "db_host"),
            ("db-host", "db_host"),
            ("DB-Host", "db_host"),
        ] {
            assert_eq!(
                likely_typo(typo, [declared].into_iter()),
                Some(Typo::Certain(declared)),
                "{typo}"
            );
        }
    }

    #[test]
    fn a_name_another_recipe_declares_has_an_owner() {
        let d = tempfile::tempdir().unwrap();
        // Even the shape of a certain typo: the exact name is another recipe's.
        for name in ["db_port", "app_prot", "APP_PORT", "unrelated"] {
            let units = prepare_source(&write(&d, "r.yaml", RECIPE)).unwrap().units;
            let v = load(
                &d,
                "a.yaml",
                &format!("version: 1\nvars: {{ {name}: 1 }}\n"),
            );
            let elsewhere = BTreeSet::from([name.to_string()]);
            let run = |unknown, w: &mut Vec<String>| {
                freeze_executions_with(
                    &units,
                    &v,
                    &Mode::Single,
                    &[(0, "h".to_string())],
                    Scope::All,
                    unknown,
                    &elsewhere,
                    w,
                )
            };
            let mut w = Vec::new();
            assert!(run(UnknownVars::Warn, &mut w).is_ok(), "{name}");
            assert!(w.is_empty(), "{name}: {w:?}");
            // Strict means every name of the file is used by this run.
            assert!(run(UnknownVars::Error, &mut w).is_err(), "{name}");
        }
    }

    #[test]
    fn names_that_differ_only_in_digits_or_are_short_are_not_typos() {
        let names = ["web1_port", "abc", "db_host"];
        let found = |n: &str| likely_typo(n, names.iter().copied());
        assert_eq!(found("web2_port"), None);
        assert_eq!(found("abd"), None);
        assert_eq!(found("db_post"), Some(Typo::Possible("db_host")));
        assert_eq!(found("unrelated_name"), None);
        // A declared name is not a typo of itself.
        assert_eq!(found("db_host"), None);
        assert_eq!(found("DB-HOST"), Some(Typo::Certain("db_host")));
    }

    #[test]
    fn a_required_variable_needs_a_value_from_a_file() {
        let d = tempfile::tempdir().unwrap();
        let recipe = "version: 1\nvars:\n  need: { value: \"type\", required: true }\n";
        let empty = load(&d, "e.yaml", "version: 1\n");
        let (r, _) = freeze(&d, recipe, &empty, UnknownVars::Warn);
        let p = r.unwrap_err().0.join("\n");
        assert!(p.contains("variable need is required"), "{p}");
        let given = load(&d, "g.yaml", "version: 1\nvars: { need: \"v\" }\n");
        let (r, _) = freeze(&d, recipe, &given, UnknownVars::Warn);
        assert_eq!(string(&r.unwrap()[0], "need"), "v");
        // Without any file, loading it says so too; a recipe no host runs is not asked.
        let path = write(&d, "n.yaml", recipe);
        let e = crate::model::load_model(&path).unwrap_err();
        assert!(e.message.contains("required"), "{}", e.message);
        assert!(crate::model::prepare(&path)
            .unwrap()
            .check_structure()
            .is_ok());
    }

    #[test]
    fn required_and_sensitive_cannot_be_combined() {
        let d = tempfile::tempdir().unwrap();
        let path = write(
            &d,
            "x.yaml",
            "version: 1\nvars:\n  s: { value: \"v\", required: true, sensitive: true }\n",
        );
        let e = crate::model::load_model(&path).unwrap_err();
        assert!(
            e.message.contains("both required and sensitive"),
            "{}",
            e.message
        );
        let path = write(
            &d,
            "y.yaml",
            "version: 1\nvars:\n  s: { value: \"v\", required: 1 }\n",
        );
        assert!(crate::model::load_model(&path).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::InventoryHost;

    /// A fictitious value that must never reach a message.
    const CANARY: &str = "SINTER_VARS_CANARY_DO_NOT_PRINT_20261019";

    fn file(dir: &tempfile::TempDir, name: &str, body: &[u8]) -> PathBuf {
        let p = dir.path().join(name);
        std::fs::write(&p, body).unwrap();
        p
    }

    fn load(name: &str, body: &str) -> Result<VarsFile, Problems> {
        let d = tempfile::tempdir().unwrap();
        load_vars_file(&file(&d, name, body.as_bytes()))
    }

    fn problems(r: Result<VarsFile, Problems>) -> Vec<String> {
        let p = r.unwrap_err().0;
        for line in &p {
            assert!(!line.contains(CANARY), "LEAK: {line}");
        }
        p
    }

    fn s(v: &str) -> Value {
        Value::Str(v.to_string())
    }

    #[test]
    fn yaml_and_toml_read_the_same_layers() {
        let y = load(
            "v.yaml",
            "version: 1\nvars: { a: 1, b: x }\ngroups:\n  web: { a: 2 }\nhosts:\n  web01: { b: \"{{ not.evaluated }}\" }\n",
        )
        .unwrap();
        let t = load(
            "v.toml",
            "version = 1\n[vars]\na = 1\nb = \"x\"\n[groups.web]\na = 2\n[hosts.web01]\nb = \"{{ not.evaluated }}\"\n",
        )
        .unwrap();
        for v in [&y, &t] {
            assert_eq!(v.common["a"], Value::Int(1));
            assert_eq!(v.groups["web"]["a"], Value::Int(2));
            assert_eq!(v.hosts["web01"]["b"], s("{{ not.evaluated }}"));
        }
        // An empty file of layers is valid.
        assert!(load("v.yml", "version: 1\n").is_ok());
    }

    #[test]
    fn unreadable_files_are_one_problem() {
        let d = tempfile::tempdir().unwrap();
        let p = problems(load_vars_file(&d.path().join("missing.yaml")));
        assert!(p.len() == 1 && p[0].contains("cannot read"), "{p:?}");
        let p = problems(load_vars_file(d.path()));
        assert!(p[0].contains("is not a regular file"), "{p:?}");
        let big = file(&d, "big.yaml", &vec![b'#'; MAX_FILE_BYTES as usize + 1]);
        assert!(problems(load_vars_file(&big))[0].contains("larger than"));
        let at_limit = file(&d, "limit.yaml", &{
            let mut b = b"version: 1\n".to_vec();
            b.resize(MAX_FILE_BYTES as usize, b'#');
            b
        });
        assert!(load_vars_file(&at_limit).is_ok());
        let json = file(&d, "v.json", b"{}");
        assert!(problems(load_vars_file(&json))[0].contains("unsupported extension"));
    }

    #[test]
    fn parse_errors_show_a_position_and_never_the_content() {
        // (file, body, expected fragment)
        let cases: Vec<(&str, String, &str)> = vec![
            (
                "a.yaml",
                format!("version: 1\nhosts:\n  web01: {{ x: \"{CANARY}\n"),
                "YAML syntax error at line 3, column 15",
            ),
            (
                "b.yaml",
                format!("version: 1\nvars:\n  x: [{CANARY}\n"),
                "YAML syntax error at line",
            ),
            (
                "c.yaml",
                format!("version: 1\nvars:\n  x: 9{}\n", "9".repeat(40)),
                "unsupported or invalid YAML content",
            ),
            (
                "d.yaml",
                format!("version: 1\nvars:\n  x: !!bool {CANARY}\n"),
                "unsupported or invalid YAML content",
            ),
            (
                "e.yaml",
                format!("version: 1\nvars:\n  {CANARY}: 1\n  {CANARY}: 2\n"),
                "unsupported or invalid YAML content",
            ),
            (
                "f.yaml",
                format!("version: 1\nvars:\n  x: !custom {CANARY}\n"),
                "unsupported or invalid YAML content",
            ),
            (
                "g.yaml",
                format!("version: 1\nvars:\n  x: &a {CANARY}\n  y: *a\n"),
                "unsupported or invalid YAML content",
            ),
            (
                "h.toml",
                format!("version = 1\n[vars]\nx = \"{CANARY}\" trailing\n"),
                "TOML syntax error at line 3, column 48",
            ),
            (
                "i.toml",
                format!("version = 1\n[vars]\nx = \"{CANARY}\"\nx = \"{CANARY}\"\n"),
                "TOML syntax error at line 4",
            ),
            (
                "j.toml",
                "version = 1\n[vars]\nx = 1979-05-27\n".to_string(),
                "unsupported TOML value",
            ),
        ];
        for (name, body, want) in cases {
            let p = problems(load(name, &body));
            assert_eq!(p.len(), 1, "{name}: {p:?}");
            assert!(p[0].contains(want), "{name}: want {want:?}: {p:?}");
            assert!(p[0].contains("not shown"), "{name}: {p:?}");
        }
        // The shared front ends do echo content: why this module has its own.
        let toml = format!("x = \"{CANARY}\" trailing\n");
        assert!(crate::toml_front::parse_toml(&toml)
            .unwrap_err()
            .message
            .contains(CANARY));
        let yaml = format!("x: 9{}\n", "9".repeat(40));
        assert!(crate::yaml::parse_yaml(&yaml)
            .unwrap_err()
            .message
            .contains(&"9".repeat(40)));
    }

    #[test]
    fn invalid_utf8_is_reported_with_a_position_only() {
        let d = tempfile::tempdir().unwrap();
        let mut body = format!("version: 1\nvars:\n  x: \"{CANARY}").into_bytes();
        body.extend_from_slice(&[0xff, 0xfe]);
        let p = problems(load_vars_file(&file(&d, "u.yaml", &body)));
        assert!(
            p[0].contains("not valid UTF-8 (line 3, column 47)"),
            "{p:?}"
        );
    }

    #[test]
    fn schema_problems_are_all_reported_and_names_that_are_not_names_are_hidden() {
        let body = format!(
            "version: 2\nextra: 1\n\"{CANARY} x\": 1\nvars:\n  ok: 1\n  \"{CANARY} bad\": 1\n  nothing: null\ngroups:\n  \"{CANARY}!\": {{ a: 1 }}\n  web: [1]\nhosts: 5\n"
        );
        let p = problems(load("v.yaml", &body));
        let all = p.join("\n");
        for want in [
            "unknown top-level field (not shown; allowed: version, vars, groups, hosts)",
            "version must be 1",
            "vars: (invalid name, not shown)",
            "vars: variable nothing may not be null",
            "groups: (invalid name, not shown)",
            "groups.web must be a map of variable names to values",
            "hosts must be a map of names to variables",
        ] {
            assert!(all.contains(want), "want {want:?} in:\n{all}");
        }
        assert_eq!(p.len(), 8, "{all}");
        let p = problems(load("v.yaml", "vars: { a: 1 }\n"));
        assert_eq!(p.len(), 1);
        assert!(p[0].contains("missing required field version"));
        assert!(problems(load("v.yaml", "[1]\n"))[0].contains("top level must be a map"));
    }

    // ---- the static gate ------------------------------------------------

    fn recipe(dir: &tempfile::TempDir, name: &str, body: &str) -> Loaded<Prepared> {
        let p = file(dir, name, body.as_bytes());
        Loaded {
            label: name.trim_end_matches(".yaml").to_string(),
            path: p.clone(),
            item: crate::model::prepare(&p).unwrap(),
        }
    }

    fn vars(body: &str) -> VarsFile {
        load("v.yaml", body).unwrap()
    }

    fn inventory(groups: &[(&str, &[&str])]) -> Inventory {
        let mut hosts = BTreeMap::new();
        for (_, members) in groups {
            for h in *members {
                hosts.insert(
                    h.to_string(),
                    InventoryHost {
                        name: h.to_string(),
                        address: h.to_string(),
                        port: None,
                        user: None,
                        known_hosts: None,
                        identity_files: Vec::new(),
                        management_loopback: false,
                    },
                );
            }
        }
        Inventory {
            path: PathBuf::from("hosts.yaml"),
            hosts,
            groups: groups
                .iter()
                .map(|(g, m)| (g.to_string(), m.iter().map(|h| h.to_string()).collect()))
                .collect(),
        }
    }

    fn pairs(list: &[(usize, &str)]) -> Vec<(usize, String)> {
        list.iter().map(|(u, h)| (*u, h.to_string())).collect()
    }

    const SITE: &str = "version: 1\ntargets: { groups: [web] }\nvars:\n  root: { value: CHANGE_ME }\n  port: { value: 80 }\n  tier: { value: none }\nresources:\n  - id: index\n    type: file\n    with: { path: \"{{ vars.root }}/index.html\", content: \"{{ vars.port }} {{ vars.tier }}\" }\n";

    fn var(m: &Model, n: &str) -> Value {
        m.vars[n].value.clone()
    }

    #[test]
    fn precedence_is_default_common_group_host() {
        let d = tempfile::tempdir().unwrap();
        let units = vec![recipe(&d, "site.yaml", SITE)];
        let inv = inventory(&[("web", &["web01", "web02"]), ("eu", &["web02"])]);
        let vf = vars(
            "version: 1\nvars: { root: /srv/common, port: 8080 }\ngroups:\n  web: { port: 8081 }\n  eu: { tier: gold }\nhosts:\n  web02: { root: /srv/web02 }\n",
        );
        let m = freeze_executions(
            &units,
            &vf,
            &Mode::Inventory(&inv),
            &pairs(&[(0, "web01"), (0, "web02")]),
        )
        .unwrap();
        assert_eq!(
            m[0].resources[0].path.as_deref(),
            Some("/srv/common/index.html")
        );
        assert_eq!(var(&m[0], "port"), Value::Int(8081));
        assert_eq!(var(&m[0], "tier"), s("none"));
        assert_eq!(
            m[1].resources[0].path.as_deref(),
            Some("/srv/web02/index.html")
        );
        assert_eq!(var(&m[1], "port"), Value::Int(8081));
        assert_eq!(var(&m[1], "tier"), s("gold"));
    }

    #[test]
    fn each_layer_alone_applies() {
        let d = tempfile::tempdir().unwrap();
        let units = vec![recipe(&d, "site.yaml", SITE)];
        let inv = inventory(&[("web", &["web01", "web02"])]);
        let p = pairs(&[(0, "web01"), (0, "web02")]);
        for (body, w1, w2) in [
            ("version: 1\nvars: { root: /c }\n", "/c", "/c"),
            ("version: 1\ngroups: { web: { root: /g } }\n", "/g", "/g"),
            (
                "version: 1\nhosts: { web01: { root: /h1 }, web02: { root: /h2 } }\n",
                "/h1",
                "/h2",
            ),
        ] {
            let m = freeze_executions(&units, &vars(body), &Mode::Inventory(&inv), &p).unwrap();
            assert_eq!(var(&m[0], "root"), s(w1));
            assert_eq!(var(&m[1], "root"), s(w2));
            assert_eq!(var(&m[0], "port"), Value::Int(80), "default kept");
        }
    }

    /// `Scope::Selected` checks only the layers that apply to the hosts in
    /// `pairs`; everything structural, the common layer and the ban on
    /// overriding a sensitive variable stay global. `Scope::All` is v1.6.0.
    #[test]
    fn a_selected_scope_checks_only_the_layers_of_the_selected_hosts() {
        let d = tempfile::tempdir().unwrap();
        let sens = "version: 1\nvars:\n  root: { value: /ok }\n  port: { value: 80 }\n  tok: { value: s, sensitive: true }\nresources:\n  - id: index\n    type: file\n    with: { path: \"{{ vars.root }}/index.html\", content: \"{{ vars.port }} {{ vars.tok }}\" }\n";
        let units = vec![recipe(&d, "site.yaml", &SITE.replace("CHANGE_ME", "/ok"))];
        let sunits = vec![recipe(&d, "sens.yaml", sens)];
        let inv = inventory(&[
            ("web", &["web01", "web02"]),
            ("db", &["db01"]),
            ("linux", &["web01", "web02", "db01"]),
            ("ops", &["web01"]),
        ]);
        let mode = Mode::Inventory(&inv);
        let web = pairs(&[(0, "web01"), (0, "web02")]);
        let run = |units: &[Loaded<Prepared>], body: &str, scope: Scope| {
            freeze_executions_in(units, &vars(body), &mode, &web, scope)
        };
        // (file, outcome with Scope::Selected, outcome with Scope::All) for
        // the hosts web01 and web02; true = accepted.
        let cases: [(&str, bool, bool); 12] = [
            // db01 is not selected: its own layer and its group's layer are
            // not checked ...
            ("version: 1\nhosts: { db01: { port: x } }\n", true, false),
            ("version: 1\ngroups: { db: { port: x } }\n", true, false),
            ("version: 1\nhosts: { db01: { typo: 1 } }\n", true, false),
            // ... a selected host's, a selected group's and the common layer are.
            ("version: 1\nhosts: { web01: { port: x } }\n", false, false),
            ("version: 1\ngroups: { web: { port: x } }\n", false, false),
            ("version: 1\ngroups: { ops: { port: x } }\n", false, false),
            ("version: 1\ngroups: { linux: { port: x } }\n", false, false),
            ("version: 1\nvars: { port: x }\n", false, false),
            ("version: 1\nvars: { nope: 1 }\n", false, false),
            // The structure stays global: a host the inventory does not
            // define, a group it does not define.
            ("version: 1\nhosts: { ghost: { port: 1 } }\n", false, false),
            ("version: 1\ngroups: { ghost: { port: 1 } }\n", false, false),
            // Valid values for an unselected host change nothing.
            ("version: 1\nhosts: { db01: { port: 9 } }\n", true, true),
        ];
        for (i, (body, selected, all)) in cases.iter().enumerate() {
            assert_eq!(
                run(&units, body, Scope::Selected).is_ok(),
                *selected,
                "selected, case {i}"
            );
            assert_eq!(run(&units, body, Scope::All).is_ok(), *all, "all, case {i}");
        }
        // A sensitive variable cannot be overridden in any layer, selected or not.
        for body in [
            "version: 1\nhosts: { db01: { tok: x } }\n",
            "version: 1\ngroups: { db: { tok: x } }\n",
            "version: 1\nvars: { tok: x }\n",
        ] {
            for scope in [Scope::Selected, Scope::All] {
                let p = run(&sunits, body, scope).unwrap_err().0;
                assert!(p.iter().any(|l| l.contains("sensitive")), "{body}: {p:?}");
            }
        }
        // Group conflicts are only looked for in the selected hosts.
        let conflict = "version: 1\ngroups: { web: { port: 1 }, ops: { port: 2 } }\n";
        assert!(
            run(&units, conflict, Scope::Selected).is_err(),
            "web01 is in both"
        );
        let only_web02 = pairs(&[(0, "web02")]);
        assert!(
            freeze_executions_in(&units, &vars(conflict), &mode, &only_web02, Scope::Selected)
                .is_ok(),
            "web02 is only in web"
        );
        assert!(
            freeze_executions_in(&units, &vars(conflict), &mode, &only_web02, Scope::All).is_ok()
        );
    }

    #[test]
    fn group_conflicts_need_a_host_value() {
        let d = tempfile::tempdir().unwrap();
        let units = vec![recipe(&d, "site.yaml", SITE)];
        let inv = inventory(&[("web", &["web01", "web02"]), ("db", &["web01"])]);
        let p = pairs(&[(0, "web01"), (0, "web02")]);
        // Equal values are no conflict.
        let vf =
            vars("version: 1\nvars: { root: /r }\ngroups: { web: { port: 1 }, db: { port: 1 } }\n");
        assert!(freeze_executions(&units, &vf, &Mode::Inventory(&inv), &p).is_ok());
        // Different values: an error for web01 only.
        let vf = vars(&format!(
            "version: 1\nvars: {{ root: /r }}\ngroups: {{ web: {{ tier: a{CANARY} }}, db: {{ tier: b{CANARY} }} }}\n"
        ));
        let e = freeze_executions(&units, &vf, &Mode::Inventory(&inv), &p)
            .unwrap_err()
            .0;
        assert_eq!(
            e,
            vec!["hosts.web01: variable tier is given different values by groups db, web; set it in hosts.web01 to decide".to_string()]
        );
        // The host layer decides.
        let vf = vars(&format!(
            "version: 1\nvars: {{ root: /r }}\ngroups: {{ web: {{ tier: a{CANARY} }}, db: {{ tier: b{CANARY} }} }}\nhosts: {{ web01: {{ tier: c }} }}\n"
        ));
        let m = freeze_executions(&units, &vf, &Mode::Inventory(&inv), &p).unwrap();
        assert_eq!(var(&m[0], "tier"), s("c"));
        assert_eq!(var(&m[1], "tier"), s(&format!("a{CANARY}")));
        // Same type, different kind of number is a different value.
        let vf =
            vars("version: 1\nvars: { root: /r }\ngroups: { web: { port: 1 }, db: { port: 2 } }\n");
        assert_eq!(
            freeze_executions(&units, &vf, &Mode::Inventory(&inv), &p)
                .unwrap_err()
                .0
                .len(),
            1
        );
    }

    #[test]
    fn override_problems_are_collected_without_values() {
        let d = tempfile::tempdir().unwrap();
        let units = vec![recipe(
            &d,
            "site.yaml",
            "version: 1\nvars:\n  root: { value: /r }\n  port: { value: 80 }\n  tok: { value: t, sensitive: true }\nresources: []\n",
        )];
        let inv = inventory(&[("web", &["web01"])]);
        let vf = vars(&format!(
            "version: 1\nvars: {{ nope: {CANARY}, tok: {CANARY}, port: \"{CANARY}\" }}\ngroups: {{ ghost: {{ root: /x }} }}\nhosts: {{ web99: {{ root: /y }} }}\n"
        ));
        let e = freeze_executions(&units, &vf, &Mode::Inventory(&inv), &pairs(&[(0, "web01")]))
            .unwrap_err()
            .0;
        assert_eq!(
            e,
            vec![
                "vars: variable nope is not declared by any recipe of this run".to_string(),
                "vars: variable port: recipe site declares an integer, the variables file gives a string".to_string(),
                "vars: variable tok is declared sensitive by recipe site; a variables file cannot override a sensitive variable".to_string(),
                "groups.ghost: group ghost is not defined in inventory hosts.yaml".to_string(),
                "hosts.web99: host web99 is not defined in inventory hosts.yaml".to_string(),
            ]
        );
        // Deterministic.
        let again = freeze_executions(&units, &vf, &Mode::Inventory(&inv), &pairs(&[(0, "web01")]))
            .unwrap_err()
            .0;
        assert_eq!(e, again);
    }

    #[test]
    fn single_target_mode_has_no_groups() {
        let d = tempfile::tempdir().unwrap();
        let units = vec![recipe(&d, "site.yaml", SITE)];
        let vf = vars(
            "version: 1\nvars: { root: /c }\nhosts: { web01: { root: /h }, other: { root: /o } }\n",
        );
        for (host, want) in [("web01", "/h"), ("localhost", "/c"), ("192.0.2.1", "/c")] {
            let m = freeze_executions(&units, &vf, &Mode::Single, &pairs(&[(0, host)])).unwrap();
            assert_eq!(var(&m[0], "root"), s(want), "{host}");
        }
        let vf = vars("version: 1\nhosts: { localhost: { root: /local } }\n");
        let m = freeze_executions(&units, &vf, &Mode::Single, &pairs(&[(0, "localhost")])).unwrap();
        assert_eq!(var(&m[0], "root"), s("/local"));
        // Any group entry is refused, even an empty one.
        for body in [
            "version: 1\nvars: { root: /c }\ngroups: { web: { port: 1 } }\n",
            "version: 1\nvars: { root: /c }\ngroups: { web: {} }\n",
        ] {
            let e = freeze_executions(&units, &vars(body), &Mode::Single, &pairs(&[(0, "web01")]))
                .unwrap_err()
                .0;
            assert_eq!(e.len(), 1);
            assert!(
                e[0].starts_with("groups.web: group variables need --inventory"),
                "{e:?}"
            );
        }
        // `groups: {}` defines no group layer.
        let vf = vars("version: 1\nvars: { root: /c }\ngroups: {}\n");
        assert!(freeze_executions(&units, &vf, &Mode::Single, &pairs(&[(0, "web01")])).is_ok());
    }

    /// Z0 (finding Z-1): the tunnel's gate refuses, with a reason code, what
    /// the terminal applies with an inventory, refuses with --host or only
    /// warns about, and never shows a value.
    #[test]
    fn tunnel_gate_refuses_with_reason_codes_and_no_values() {
        let d = tempfile::tempdir().unwrap();
        let unit = recipe(
            &d,
            "site.yaml",
            "version: 1\nvars:\n  root: { value: /r }\n  port: { value: 80 }\n  tok: { value: t, sensitive: true }\nresources: []\n",
        );
        let policy: BTreeSet<String> = ["web01", "web02"].iter().map(|h| h.to_string()).collect();
        let req = vec!["web01".to_string()];
        let gate =
            |body: &str| tunnel_problems(&unit.item, "site.yaml", &vars(body), &policy, &req);
        assert_eq!(
            gate(&format!(
                "version: 1\nvars: {{ nope: {CANARY}, tok: {CANARY}, port: \"{CANARY}\", Root: /x }}\ngroups: {{ web: {{ root: /g }}, empty: {{}} }}\nhosts: {{ web99: {{ root: /y }}, Web01: {{ root: /z }} }}\n"
            )),
            vec![
                "vars_undeclared: vars: variable Root is not declared by recipe site.yaml; did you mean root?".to_string(),
                "vars_undeclared: vars: variable nope is not declared by recipe site.yaml".to_string(),
                "vars_type: vars: variable port: recipe site.yaml declares an integer, the variables file gives a string".to_string(),
                "vars_sensitive: vars: variable tok is declared sensitive by recipe site.yaml; a variables file cannot override a sensitive variable".to_string(),
                "vars_groups_layer: groups.empty: tunnel apply has no group membership, so a groups layer would not be applied; move the values to vars or hosts.<target>".to_string(),
                "vars_groups_layer: groups.web: tunnel apply has no group membership, so a groups layer would not be applied; move the values to vars or hosts.<target>".to_string(),
                "vars_unknown_host: hosts.Web01: host Web01 is not a target of the operate policy".to_string(),
                "vars_unknown_host: hosts.web99: host web99 is not a target of the operate policy".to_string(),
            ]
        );
        // Absent groups and `groups: {}` are no groups layer; declared but
        // unset variables keep their defaults.
        for body in [
            "version: 1\n",
            "version: 1\nvars: { port: 81 }\n",
            "version: 1\ngroups: {}\nhosts: {}\n",
            "version: 1\nvars: { root: /c }\nhosts: { web01: { port: 82 } }\n",
        ] {
            assert_eq!(gate(body), Vec::<String>::new(), "{body}");
        }
        // An undeclared name or a wrong type in the entry of a requested
        // target is refused.
        let e = gate("version: 1\nhosts: { web01: { prot: 1, root: 2 } }\n");
        assert_eq!(e.len(), 2, "{e:?}");
        assert!(
            e[0].starts_with("vars_undeclared: hosts.web01: variable prot"),
            "{e:?}"
        );
        assert!(
            e[1].starts_with("vars_type: hosts.web01: variable root"),
            "{e:?}"
        );
        // The entry of a policy target outside the request is not used and
        // not checked for names or types, but a sensitive override is refused
        // in every layer.
        assert_eq!(
            gate("version: 1\nhosts: { web02: { prot: 1, root: 2 } }\n"),
            Vec::<String>::new()
        );
        assert_eq!(
            gate("version: 1\nhosts: { web02: { tok: x } }\n"),
            vec!["vars_sensitive: hosts.web02: variable tok is declared sensitive by recipe site.yaml; a variables file cannot override a sensitive variable".to_string()]
        );
        // Requesting both targets checks both entries.
        let both = vec!["web01".to_string(), "web02".to_string()];
        let e = tunnel_problems(
            &unit.item,
            "site.yaml",
            &vars("version: 1\nhosts: { web02: { prot: 1 } }\n"),
            &policy,
            &both,
        );
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(
            e[0].starts_with("vars_undeclared: hosts.web02: variable prot"),
            "{e:?}"
        );
        // Never a value.
        let e = gate(&format!(
            "version: 1\nvars: {{ x_{0}: 1, port: \"{CANARY}\" }}\n",
            "a"
        ));
        assert!(!e.join("\n").contains(CANARY), "{e:?}");
    }

    /// The terminal's gate is unchanged by Z0: no reason codes, the same
    /// texts, and the same file only warns without --strict-vars.
    #[test]
    fn terminal_gate_is_unchanged_by_the_tunnel_mode() {
        let d = tempfile::tempdir().unwrap();
        let units = vec![recipe(&d, "site.yaml", SITE)];
        let vf = vars("version: 1\nvars: { root: /c, extra_thing: 1 }\nhosts: { web01: { root: /h }, other: { root: /o } }\n");
        let mut warnings = Vec::new();
        let m = freeze_executions_with(
            &units,
            &vf,
            &Mode::Single,
            &pairs(&[(0, "web01")]),
            Scope::All,
            UnknownVars::Warn,
            &BTreeSet::new(),
            &mut warnings,
        )
        .unwrap();
        assert_eq!(var(&m[0], "root"), s("/h"));
        assert_eq!(
            warnings,
            vec!["vars: variable extra_thing is not declared by any recipe of this run; ignored (--strict-vars makes this an error)".to_string()]
        );
        let policy: BTreeSet<String> = ["web01".to_string()].into_iter().collect();
        let t = tunnel_problems(
            &units[0].item,
            "site.yaml",
            &vf,
            &policy,
            &["web01".to_string()],
        );
        assert_eq!(
            t,
            vec![
                "vars_undeclared: vars: variable extra_thing is not declared by recipe site.yaml"
                    .to_string(),
                "vars_unknown_host: hosts.other: host other is not a target of the operate policy"
                    .to_string(),
            ]
        );
    }

    #[test]
    fn bundle_recipes_receive_the_hosts_values_by_declared_name() {
        let d = tempfile::tempdir().unwrap();
        let a = "version: 1\nvars:\n  port: { value: 80 }\n  root: { value: /a }\nresources:\n  - id: a\n    type: file\n    with: { path: \"{{ vars.root }}/a\", content: \"{{ vars.port }}\" }\n";
        let b = "version: 1\nvars:\n  port: { value: 9000 }\nresources:\n  - id: b\n    type: file\n    with: { path: /etc/b, content: \"{{ vars.port }}\" }\n";
        let c = "version: 1\nvars:\n  other: { value: 1 }\nresources: []\n";
        let units = vec![
            recipe(&d, "a.yaml", a),
            recipe(&d, "b.yaml", b),
            recipe(&d, "c.yaml", c),
        ];
        let vf = vars("version: 1\nhosts: { h1: { port: 1 }, h2: { port: 2, root: /two } }\n");
        let p = pairs(&[
            (0, "h1"),
            (0, "h2"),
            (1, "h1"),
            (1, "h2"),
            (2, "h1"),
            (2, "h2"),
        ]);
        let m = freeze_executions(&units, &vf, &Mode::Single, &p).unwrap();
        assert_eq!(var(&m[0], "port"), Value::Int(1));
        assert_eq!(m[0].resources[0].path.as_deref(), Some("/a/a"));
        assert_eq!(var(&m[1], "port"), Value::Int(2));
        assert_eq!(m[1].resources[0].path.as_deref(), Some("/two/a"));
        assert_eq!(var(&m[2], "port"), Value::Int(1));
        assert_eq!(var(&m[3], "port"), Value::Int(2));
        assert!(!m[4].vars.contains_key("port"));
        assert_eq!(var(&m[5], "other"), Value::Int(1));
        // A name declared with different types: the recipe that disagrees.
        let units = vec![
            recipe(&d, "a.yaml", a),
            recipe(
                &d,
                "s.yaml",
                "version: 1\nvars:\n  port: { value: \"80\" }\nresources: []\n",
            ),
        ];
        let e = freeze_executions(&units, &vf, &Mode::Single, &pairs(&[(0, "h1"), (1, "h1")]))
            .unwrap_err()
            .0;
        assert_eq!(
            e,
            vec![
                "hosts.h1: variable port: recipe s declares a string, the variables file gives an integer".to_string(),
                "hosts.h2: variable port: recipe s declares a string, the variables file gives an integer".to_string(),
            ]
        );
    }

    #[test]
    fn per_execution_failures_are_collected_merged_and_withheld() {
        let d = tempfile::tempdir().unwrap();
        let units = vec![
            recipe(&d, "site.yaml", SITE),
            recipe(&d, "dup.yaml", "version: 1\nvars:\n  root: { value: /r }\nresources:\n  - id: x\n    type: file\n    with: { path: /etc/x, content: a }\n  - id: x\n    type: file\n    with: { path: /etc/y, content: b }\n"),
        ];
        let inv = inventory(&[("web", &["web01", "web02", "web03"])]);
        let vf = vars(&format!(
            "version: 1\nvars: {{ root: rel{CANARY} }}\nhosts: {{ web03: {{ root: /ok }} }}\n"
        ));
        let p = pairs(&[
            (0, "web01"),
            (0, "web02"),
            (0, "web03"),
            (1, "web01"),
            (1, "web02"),
        ]);
        let e = freeze_executions(&units, &vf, &Mode::Inventory(&inv), &p)
            .unwrap_err()
            .0;
        assert_eq!(
            e,
            vec![
                "recipe site @ web01, web02: index: file static check failed: field path; it depends on variables from the variables file: root (vars); the value is withheld".to_string(),
                "recipe dup @ web01, web02: duplicate resource id: x".to_string(),
            ]
        );
        assert!(!e.join("\n").contains(CANARY));
        // Problems with the file itself come first and stop before freezing.
        let vf = vars("version: 1\nvars: { root: rel, nope: 1 }\n");
        let e = freeze_executions(&units, &vf, &Mode::Inventory(&inv), &p)
            .unwrap_err()
            .0;
        assert_eq!(
            e,
            vec!["vars: variable nope is not declared by any recipe of this run".to_string()]
        );
    }

    #[test]
    fn at_most_fifty_problems_are_listed() {
        let d = tempfile::tempdir().unwrap();
        let units = vec![recipe(&d, "site.yaml", SITE)];
        let mut body = String::from("version: 1\nvars:\n");
        for i in 0..60 {
            body.push_str(&format!("  v{i:02}: 1\n"));
        }
        let e = freeze_executions(&units, &vars(&body), &Mode::Single, &pairs(&[(0, "h")]))
            .unwrap_err()
            .0;
        assert_eq!(e.len(), MAX_REPORTED + 1);
        assert_eq!(e[MAX_REPORTED], "... and 10 more problem(s) not listed");
        assert!(e[0].contains("v00") && e[49].contains("v49"));
    }

    /// AUDIT-V1 M-1: lines are deduplicated by a set in first-seen order, and
    /// past MAX_REPORTED only counted. 200 000 lines with every line repeated
    /// once would take hours with a scan of the list per line; the result is
    /// checked exactly, the time is not (the set makes it linear).
    #[test]
    fn unique_lines_keep_the_first_of_each_and_cap_the_rest() {
        let mut u = UniqueLines::default();
        assert!(u.push("b".into()));
        assert!(u.push("a".into()));
        assert!(!u.push("b".into()));
        assert_eq!(
            (u.len(), u.into_vec()),
            (2, vec!["b".to_string(), "a".to_string()])
        );
        let lines = (0..100_000)
            .flat_map(|i| [format!("p{i}"), format!("p{i}")])
            .collect::<Vec<_>>();
        let out = unique_capped(lines);
        assert_eq!(out.len(), MAX_REPORTED + 1);
        assert_eq!(out[0], "p0");
        assert_eq!(out[MAX_REPORTED - 1], format!("p{}", MAX_REPORTED - 1));
        assert_eq!(
            out[MAX_REPORTED],
            format!(
                "... and {} more problem(s) not listed",
                100_000 - MAX_REPORTED
            )
        );
        assert_eq!(
            unique_capped(vec!["x".into(), "x".into()]),
            vec!["x".to_string()]
        );
    }

    #[test]
    fn identical_values_share_one_model_and_others_do_not() {
        let d = tempfile::tempdir().unwrap();
        let units = vec![recipe(&d, "site.yaml", SITE)];
        let inv = inventory(&[("web", &["a", "b", "c"])]);
        let vf = vars("version: 1\nvars: { root: /same }\nhosts: { c: { root: /own } }\n");
        let m = freeze_executions(
            &units,
            &vf,
            &Mode::Inventory(&inv),
            &pairs(&[(0, "a"), (0, "b"), (0, "c")]),
        )
        .unwrap();
        assert_eq!(format!("{:?}", m[0]), format!("{:?}", m[1]));
        assert_eq!(m[2].resources[0].path.as_deref(), Some("/own/index.html"));
        // Nothing overridden: the established model.
        let vf = vars("version: 1\n");
        let units = vec![recipe(&d, "plain.yaml", "version: 1\nvars:\n  x: { value: 1 }\nresources:\n  - id: f\n    type: file\n    with: { path: /etc/f, content: \"{{ vars.x }}\" }\n")];
        let mut m = freeze_executions(&units, &vf, &Mode::Single, &pairs(&[(0, "h")])).unwrap();
        let established = crate::model::load_model(&units[0].path).unwrap();
        // The file consulted is recorded for the approval binding (LOW-3
        // stage 1); everything a run evaluates is the established model.
        assert_eq!(m[0].var_files, vf.files);
        assert_eq!(m[0].var_files.len(), 1);
        m[0].var_files.clear();
        assert_eq!(format!("{:?}", m[0]), format!("{established:?}"));
    }

    #[test]
    fn group_membership_comes_from_the_inventory() {
        let inv = inventory(&[("web", &["web01", "web02"]), ("db", &["db01", "web01"])]);
        assert_eq!(groups_of(&inv, "web01"), vec!["db", "web"]);
        assert_eq!(groups_of(&inv, "web02"), vec!["web"]);
        assert!(groups_of(&inv, "nope").is_empty());
    }

    #[test]
    fn variable_names_are_identifiers() {
        assert!(
            valid_var_name("app_port") && valid_var_name("A1") && valid_var_name(&"x".repeat(128))
        );
        for bad in ["", "a-b", "a.b", "a b", "ä", &"x".repeat(129)] {
            assert!(!valid_var_name(bad), "{bad}");
        }
    }

    #[test]
    fn every_type_name_takes_its_article() {
        let all = [
            Value::Null,
            Value::Bool(true),
            Value::Int(1),
            Value::Float(1.5),
            Value::Str(String::new()),
            Value::List(Vec::new()),
            Value::Map(BTreeMap::new()),
        ];
        let phrases: Vec<String> = all
            .iter()
            .map(|v| format!("{} {}", article(v.type_name()), v.type_name()))
            .collect();
        assert_eq!(
            phrases,
            [
                "a null",
                "a boolean",
                "an integer",
                "a float",
                "a string",
                "a list",
                "a map"
            ]
        );
    }

    // -----------------------------------------------------------------
    // recipe_vars: each recipe with its own files (DESIGN §40.5).
    // -----------------------------------------------------------------

    const RV_A: &str = "version: 1\nvars:\n  port: { value: 80 }\n  root: { value: /a }\nresources:\n  - id: a\n    type: file\n    with: { path: \"{{ vars.root }}/a\", content: \"{{ vars.port }}\" }\n";
    const RV_B: &str = "version: 1\nvars:\n  port: { value: 9000 }\nresources:\n  - id: b\n    type: file\n    with: { path: /etc/b, content: \"{{ vars.port }}\" }\n";
    const RV_C: &str = "version: 1\nvars:\n  other: { value: 1 }\nresources: []\n";

    fn per_recipe(
        units: &[Loaded<Prepared>],
        files: &[VarsFile],
        p: &[(usize, String)],
        unknown: UnknownVars,
    ) -> (Result<Vec<Model>, Problems>, Vec<String>) {
        let mut w = Vec::new();
        let r = freeze_executions_per_recipe(
            units,
            files,
            &Mode::Single,
            p,
            Scope::All,
            unknown,
            &mut w,
        );
        (r, w)
    }

    #[test]
    fn recipe_vars_give_each_recipe_only_its_own_files() {
        let d = tempfile::tempdir().unwrap();
        let units = vec![
            recipe(&d, "05_a.yaml", RV_A),
            recipe(&d, "10_b.yaml", RV_B),
            recipe(&d, "20_c.yaml", RV_C),
        ];
        // b's file also names `root`, which a declares: it must not reach a.
        let a = vars("version: 1\nvars: { port: 1 }\n");
        let b = vars(&format!(
            "version: 1\nvars: {{ port: 2, root: /{CANARY} }}\n"
        ));
        let files = vec![a, b, VarsFile::empty()];
        // Interleaved on purpose: the models come back in the order of `pairs`.
        let p = pairs(&[(1, "h1"), (0, "h1"), (2, "h1"), (0, "h2")]);
        let (r, w) = per_recipe(&units, &files, &p, UnknownVars::Warn);
        let m = r.unwrap();
        assert_eq!(var(&m[0], "port"), Value::Int(2));
        assert_eq!(var(&m[1], "port"), Value::Int(1));
        assert_eq!(var(&m[1], "root"), s("/a"), "b's root never reaches a");
        assert_eq!(m[1].resources[0].path.as_deref(), Some("/a/a"));
        assert_eq!(var(&m[2], "other"), Value::Int(1));
        assert_eq!(var(&m[3], "port"), Value::Int(1));
        // The name b does not declare is b's problem, said of recipe b only.
        assert_eq!(
            w,
            vec!["vars: variable root is not declared by recipe 10_b; did you mean port?; ignored (--strict-vars makes this an error)".to_string()]
        );
        assert!(!w.concat().contains(CANARY));
        // Strict: an error, of recipe b.
        let (r, _) = per_recipe(&units, &files, &p, UnknownVars::Error);
        assert_eq!(
            r.unwrap_err().0,
            vec![
                "vars: variable root is not declared by recipe 10_b; did you mean port?"
                    .to_string()
            ]
        );
    }

    #[test]
    fn recipe_vars_layer_a_recipes_files_in_order() {
        let d = tempfile::tempdir().unwrap();
        let units = vec![recipe(&d, "web.yaml", RV_A)];
        let common =
            vars("version: 1\nvars: { port: 1, root: /common }\nhosts: { h1: { port: 7 } }\n");
        let mut web = vars("version: 1\nvars: { port: 2 }\n");
        web.path = PathBuf::from("web.yaml");
        let merged = merge_vars_files(vec![common, web]).unwrap();
        let p = pairs(&[(0, "h1"), (0, "h2")]);
        let m = per_recipe(&units, &[merged], &p, UnknownVars::Error)
            .0
            .unwrap();
        // The host layer of the earlier file beats the common layer of the later.
        assert_eq!(var(&m[0], "port"), Value::Int(7));
        // A later file wins inside a layer; what it does not name stays.
        assert_eq!(var(&m[1], "port"), Value::Int(2));
        assert_eq!(var(&m[1], "root"), s("/common"));
    }

    #[test]
    fn recipe_vars_keep_every_check_of_a_recipes_own_files() {
        let d = tempfile::tempdir().unwrap();
        let units = vec![
            recipe(&d, "a.yaml", RV_A),
            recipe(
                &d,
                "t.yaml",
                "version: 1\nvars:\n  tok: { value: x, sensitive: true }\n  app_root: { value: /r }\nresources: []\n",
            ),
        ];
        let p = pairs(&[(0, "h1"), (1, "h1")]);
        // A wrong type, a sensitive override and a certain typo, in two recipes.
        let files = vec![
            vars(&format!("version: 1\nvars: {{ port: \"{CANARY}\" }}\n")),
            vars(&format!(
                "version: 1\nvars: {{ tok: \"{CANARY}\", app_roto: \"{CANARY}\" }}\n"
            )),
        ];
        let (r, _) = per_recipe(&units, &files, &p, UnknownVars::Warn);
        let e = r.unwrap_err().0;
        assert_eq!(
            e,
            vec![
                "vars: variable port: recipe a declares an integer, the variables file gives a string".to_string(),
                "vars: variable app_roto is not declared by recipe t; did you mean app_root?".to_string(),
                "vars: variable tok is declared sensitive by recipe t; a variables file cannot override a sensitive variable".to_string(),
            ]
        );
        assert!(!e.concat().contains(CANARY));
        // A recipe without files is frozen with its defaults, as without a file.
        let files = vec![VarsFile::empty(), VarsFile::empty()];
        let m = per_recipe(&units, &files, &p, UnknownVars::Error)
            .0
            .unwrap();
        assert_eq!(var(&m[0], "port"), Value::Int(80));
        // The files must match the recipes one to one.
        let (r, _) = per_recipe(&units, &files[..1], &p, UnknownVars::Error);
        assert!(r.unwrap_err().0[0].starts_with("internal error"));
    }
}
