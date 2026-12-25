//! The project file and the recipe search (DESIGN §40.1, §40.2).
//!
//! A project file is found only in the current directory, or named with
//! `--config`. It is never searched for upwards. A file that arrives without
//! having been named is held to the rules of [`crate::inventory_detect`], and so
//! is everything a project file names.

use crate::error::{Result, SinterError};
use crate::inventory_detect::{read_candidate_trusted, read_named_trusted, Who};
use crate::value::Value;
use std::path::{Component, Path, PathBuf};

/// The names looked for in the current directory.
pub const PROJECT_NAMES: [&str; 3] = ["sinter.yaml", "sinter.yml", "sinter.toml"];

const FIELDS: &[&str] = &[
    "version",
    "recipe_paths",
    "inventory",
    "vars_files",
    "recipe_vars",
    "backup",
    "default_target",
    "allow_implicit_apply",
    "strict_vars",
    "environments",
    "defaults",
    "approval",
];

/// The keys of `defaults` (v1.19.0 V19-UX-02): a closed set of connection and
/// display options. Nothing that grants privilege (`--sudo`), approves or
/// confirms, names identity or host-key material, selects hosts or an
/// environment, or loosens a check can be given a default.
pub const DEFAULT_KEYS: &[&str] = &[
    "user",
    "port",
    "no_ssh_config",
    "format",
    "verbose",
    "strict_vars",
];

/// Options that exist on the command line and are deliberately not
/// `defaults` keys, with what to do instead.
const REFUSED_DEFAULTS: &[(&str, &str)] = &[
    ("sudo", "privilege is given on each command line (--sudo), never by a file"),
    ("yes", "a confirmation is never given by a project file"),
    ("approval", "an approval, or how it is asked for, is not a default; for how it is asked for use the top-level approval.mode, or your own ~/.config/sinter/config.toml"),
    ("approvals", "an approval is never given by a project file"),
    ("approval_mode", "use the top-level approval.mode, or your own ~/.config/sinter/config.toml"),
    ("approval_request", "give --approval-request on the command line"),
    ("identity", "identity files are named in the inventory or with --identity"),
    ("identity_files", "identity files are named in the inventory or with --identity"),
    ("known_hosts", "a known_hosts file is named on the command line (--known-hosts) or in an inventory you name"),
    ("host", "a single host is named on the command line (--host)"),
    ("inventory", "use the top-level inventory field"),
    ("limit", "name the hosts on the command line, or use default_target"),
    ("selector", "use default_target"),
    ("env", "there is no default environment: give --env"),
    ("environment", "there is no default environment: give --env"),
    ("var", "use vars_files or recipe_vars"),
    ("vars_file", "use vars_files or recipe_vars"),
    ("expect_vars_digest", "give --expect-vars-digest on the command line"),
    ("config", "a project file cannot choose another one"),
    ("no_config", "a project file cannot switch itself off"),
    ("skip_recipe", "give --skip-recipe on the command line"),
    ("skip_resource", "give --skip-resource on the command line"),
    ("plugin_root", "give --plugin-root on the command line"),
    ("management_path", "give --management-path on the command line"),
    ("audit_policy", "give --audit-policy on the command line"),
];

/// Typed defaults of a project file (`defaults`, v1.19.0 V19-UX-02). An option
/// given on the command line always wins; an inventory host's own `user` and
/// `port` win over these too.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProjectDefaults {
    pub user: Option<String>,
    pub port: Option<u16>,
    pub no_ssh_config: Option<bool>,
    /// `text` or `json`.
    pub format: Option<String>,
    pub verbose: Option<bool>,
}

impl ProjectDefaults {
    pub fn is_empty(&self) -> bool {
        *self == ProjectDefaults::default()
    }
}

/// A key as it may be shown in a message: a plain identifier, else not shown.
fn shown_key(k: &str) -> String {
    if !k.is_empty()
        && k.len() <= 40
        && k.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
    {
        k.to_string()
    } else {
        "(a key that is not a plain name, not shown)".to_string()
    }
}

/// A login name of a `defaults.user`: what an SSH user name can be, and never
/// something `ssh` would read as an option.
fn valid_login(u: &str) -> bool {
    let b = u.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_alphanumeric() || b[0] == b'_')
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
}

/// `defaults`: returns the defaults and the `strict_vars` it sets, if any.
fn parse_defaults(path: &Path, v: &Value) -> Result<(ProjectDefaults, Option<bool>)> {
    let m = v.as_map().ok_or_else(|| {
        bad(
            path,
            format!(
                "defaults must be a map (allowed keys: {})",
                DEFAULT_KEYS.join(", ")
            ),
        )
    })?;
    let mut d = ProjectDefaults::default();
    let mut strict_vars = None;
    let flag_of = |k: &str, v: &Value| -> Result<bool> {
        match v {
            Value::Bool(b) => Ok(*b),
            _ => Err(bad(path, format!("defaults.{k} must be true or false"))),
        }
    };
    for (k, v) in m {
        match k.as_str() {
            "user" => match v {
                Value::Str(u) if valid_login(u) => d.user = Some(u.clone()),
                _ => {
                    return Err(bad(
                        path,
                        "defaults.user must be a user name (letters, digits, '_', '-', '.'; starting with a letter, a digit or '_'; at most 64 characters)",
                    ))
                }
            },
            "port" => match v {
                Value::Int(p) if (1..=65535).contains(p) => d.port = Some(*p as u16),
                _ => return Err(bad(path, "defaults.port must be an integer from 1 to 65535")),
            },
            "no_ssh_config" => d.no_ssh_config = Some(flag_of(k, v)?),
            "verbose" => d.verbose = Some(flag_of(k, v)?),
            "strict_vars" => strict_vars = Some(flag_of(k, v)?),
            "format" => match v {
                Value::Str(f) if f == "text" || f == "json" => d.format = Some(f.clone()),
                _ => return Err(bad(path, "defaults.format must be text or json")),
            },
            other => {
                let key = shown_key(other);
                let normalized = other.replace('-', "_");
                if let Some((_, why)) = REFUSED_DEFAULTS.iter().find(|(n, _)| *n == normalized) {
                    return Err(bad(
                        path,
                        format!("defaults.{key} is not allowed: {why}"),
                    ));
                }
                let hint = if DEFAULT_KEYS.contains(&normalized.as_str()) {
                    format!(" (write {normalized})")
                } else {
                    String::new()
                };
                return Err(bad(
                    path,
                    format!(
                        "defaults has an unknown key {key}{hint}; allowed: {}",
                        DEFAULT_KEYS.join(", ")
                    ),
                ));
            }
        }
    }
    Ok((d, strict_vars))
}

/// Most environments one project file may name.
pub const MAX_ENVIRONMENTS: usize = 64;

/// The project file's `environments` (v1.18.0 V1, DESIGN §19.6): a closed
/// list of environment names, the directory of their files, an optional
/// common file and, for every environment, the inventory it is bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Environments {
    /// Where `<common>` and `<name>` files are (`dir`, default
    /// `./environments`, relative to the project file).
    pub dir: PathBuf,
    /// The only names `--env` accepts, in the order given.
    pub names: Vec<String>,
    /// `common`: the stem of a file every environment starts from.
    pub common: Option<String>,
    /// `bind.<name>.inventory`, one for every name (OD-V4).
    pub bind: std::collections::BTreeMap<String, PathBuf>,
}

/// An environment name: `[A-Za-z0-9][A-Za-z0-9_-]{0,63}` (no `.`, so a file
/// name built from it has one extension).
pub fn valid_environment_name(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
}

impl Environments {
    /// The file of `stem` in `dir`: exactly one of `<stem>.yaml`, `.yml`,
    /// `.toml` must exist; it is then held to the rules of a file the project
    /// file names (DESIGN §40.1).
    pub fn file_of(&self, stem: &str) -> Result<PathBuf> {
        let mut found = Vec::new();
        for ext in ["yaml", "yml", "toml"] {
            let p = self.dir.join(format!("{stem}.{ext}"));
            match std::fs::symlink_metadata(&p) {
                Ok(_) => found.push(p),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(SinterError::schema(format!(
                        "environment_file_unreadable: {}: {e}",
                        p.display()
                    )))
                }
            }
        }
        match found.len() {
            0 => Err(SinterError::schema(format!(
                "environment_file_missing: there is no {stem}.yaml, {stem}.yml or {stem}.toml in {}",
                self.dir.display()
            ))),
            1 => {
                let p = found.pop().expect("one");
                check_named_file(&p)?;
                Ok(p)
            }
            _ => Err(SinterError::schema(format!(
                "environment_file_ambiguous: several files for {stem} in {} ({}); Sinter never picks one, keep one",
                self.dir.display(),
                found
                    .iter()
                    .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
                    .collect::<Vec<_>>()
                    .join(", ")
            ))),
        }
    }

    /// The files of environment `env`, lowest precedence first: the common
    /// file (when `common` is set), then the environment's own.
    pub fn files_of(&self, env: &str) -> Result<Vec<PathBuf>> {
        let mut out = Vec::new();
        if let Some(c) = &self.common {
            out.push(self.file_of(c)?);
        }
        out.push(self.file_of(env)?);
        Ok(out)
    }
}

fn parse_environments(path: &Path, base: &Path, v: &Value) -> Result<Environments> {
    let m = v.as_map().ok_or_else(|| {
        bad(
            path,
            "environments must be a map (dir, names, common, bind)",
        )
    })?;
    for k in m.keys() {
        if !["dir", "names", "common", "bind"].contains(&k.as_str()) {
            return Err(bad(
                path,
                "environments: unknown field (not shown; allowed: dir, names, common, bind)",
            ));
        }
    }
    let dir = match m.get("dir") {
        None => joined(base, "environments"),
        Some(v) => joined(base, &path_string(path, "environments.dir", v)?),
    };
    let list = m.get("names").and_then(Value::as_list).ok_or_else(|| {
        bad(
            path,
            "environments.names must be a list of environment names",
        )
    })?;
    if list.is_empty() || list.len() > MAX_ENVIRONMENTS {
        return Err(bad(
            path,
            format!("environments.names must list 1 to {MAX_ENVIRONMENTS} names"),
        ));
    }
    let mut names: Vec<String> = Vec::new();
    for item in list {
        let n = item
            .as_str()
            .filter(|n| valid_environment_name(n))
            .ok_or_else(|| {
                bad(
                path,
                "environments.names: an environment name matches [A-Za-z0-9][A-Za-z0-9_-]{0,63}",
            )
            })?;
        if names.iter().any(|x| x == n) {
            return Err(bad(
                path,
                format!("environments.names lists {n} more than once"),
            ));
        }
        names.push(n.to_string());
    }
    let common = match m.get("common") {
        None => None,
        Some(Value::Str(c)) if valid_environment_name(c) => {
            if names.contains(c) {
                return Err(bad(
                    path,
                    format!("environments.common {c} is also an environment name; give the common file another name"),
                ));
            }
            Some(c.clone())
        }
        Some(_) => {
            return Err(bad(
                path,
                "environments.common must be a file stem matching [A-Za-z0-9][A-Za-z0-9_-]{0,63}",
            ))
        }
    };
    let bind_map = match m.get("bind") {
        Some(v) => v
            .as_map()
            .ok_or_else(|| bad(path, "environments.bind must be a map of environment names"))?
            .clone(),
        None => Default::default(),
    };
    let mut bind = std::collections::BTreeMap::new();
    for (env, entry) in &bind_map {
        if !names.contains(env) {
            return Err(bad(
                path,
                format!(
                    "environment_unknown: environments.bind names {}, which is not in environments.names",
                    if valid_environment_name(env) { env.as_str() } else { "(an invalid name, not shown)" }
                ),
            ));
        }
        let e = entry.as_map().ok_or_else(|| {
            bad(
                path,
                format!("environments.bind.{env} must be a map with inventory"),
            )
        })?;
        for k in e.keys() {
            if k != "inventory" {
                return Err(bad(
                    path,
                    format!("environments.bind.{env}: the only field is inventory"),
                ));
            }
        }
        let inv = e.get("inventory").ok_or_else(|| {
            bad(
                path,
                format!("environments.bind.{env}: missing required field inventory"),
            )
        })?;
        let field = format!("environments.bind.{env}.inventory");
        bind.insert(env.clone(), joined(base, &path_string(path, &field, inv)?));
    }
    // OD-V4: every environment is bound to its inventory, so `--env prod`
    // never runs on hosts another environment's inventory names.
    let unbound: Vec<&str> = names
        .iter()
        .filter(|n| !bind.contains_key(*n))
        .map(String::as_str)
        .collect();
    if !unbound.is_empty() {
        return Err(bad(
            path,
            format!(
                "environment_unbound: environments.bind has no inventory for {}; bind every environment to its inventory (bind.<name>.inventory)",
                unbound.join(", ")
            ),
        ));
    }
    Ok(Environments {
        dir,
        names,
        common,
        bind,
    })
}

/// Largest project file read.
pub const MAX_PROJECT_BYTES: u64 = 1024 * 1024;

const DETECTED: Who = Who {
    label: "project file",
    ask: "name a file you trust with --config, or ignore it with --no-config",
};
const FOR_APPROVAL: Who = Who {
    label: "project file",
    ask: "fix it, or ignore it with --no-config",
};
const NAMED: Who = Who {
    label: "file named by the project file",
    ask: "fix its owner or mode, or name it on the command line",
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectSource {
    /// `--config`.
    Explicit,
    /// Found in the current directory.
    Detected,
}

impl ProjectSource {
    pub fn label(self) -> &'static str {
        match self {
            ProjectSource::Explicit => "--config",
            ProjectSource::Detected => "auto-detected",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            ProjectSource::Explicit => "explicit",
            ProjectSource::Detected => "detected",
        }
    }
}

/// A project file that passed its own checks. Every path is absolute or relative
/// to the current directory as given by `path`'s directory, already joined.
#[derive(Debug, Clone)]
pub struct ProjectFile {
    pub path: PathBuf,
    pub source: ProjectSource,
    pub recipe_paths: Vec<PathBuf>,
    pub inventory: Option<PathBuf>,
    pub vars_files: Vec<PathBuf>,
    /// `recipe_vars`: the variables files of each recipe, by its label (the
    /// file stem, as `--skip-recipe` names it), lowest precedence first. A
    /// recipe of the run that is not listed gets no variables file. Never set
    /// together with `vars_files` (DESIGN §40.5).
    pub recipe_vars: Option<std::collections::BTreeMap<String, Vec<PathBuf>>>,
    pub backup_directory: Option<String>,
    /// `backup.timestamp`: the layout of recipes that do not say (DESIGN §40.12).
    pub backup_timestamp: Option<bool>,
    /// `backup.recipients`: for recipes that name none (DESIGN §40.13).
    pub backup_recipients: Vec<String>,
    pub default_target: Option<String>,
    pub allow_implicit_apply: bool,
    pub strict_vars: bool,
    /// `environments` (v1.18.0 V1): with it, `--env` is required.
    pub environments: Option<Environments>,
    /// `defaults` (v1.19.0): typed defaults of command-line options.
    pub defaults: ProjectDefaults,
    /// `approval.mode` (v1.24.0): how an approval is given. Used only through
    /// [`crate::approval_mode::effective`], which reads the file by
    /// [`load_project_for_approval`].
    pub approval_mode: Option<crate::approval_mode::Mode>,
}

/// Where the recipe argument was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RecipeVia {
    /// As given on the command line.
    #[default]
    Given,
    /// Found through `recipe_paths`.
    RecipePaths,
    /// A bundle directory directly in the current directory.
    CurrentDirectory,
}

impl RecipeVia {
    pub fn key(self) -> &'static str {
        match self {
            RecipeVia::Given => "given",
            RecipeVia::RecipePaths => "recipe_paths",
            RecipeVia::CurrentDirectory => "current_directory",
        }
    }
}

/// How the name matched (DESIGN §40.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RecipeMatch {
    /// The argument as given, or the exact name of v1.10.0.
    #[default]
    Exact,
    /// A single recipe found below a `recipe_paths` directory, or by a name of
    /// several components.
    Search,
    /// The name of a bundle directory.
    BundleDirectory,
}

impl RecipeMatch {
    pub fn key(self) -> &'static str {
        match self {
            RecipeMatch::Exact => "exact",
            RecipeMatch::Search => "search",
            RecipeMatch::BundleDirectory => "bundle_directory",
        }
    }
}

/// The file a recipe argument means, and how it was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRecipe {
    pub path: PathBuf,
    pub via: RecipeVia,
    pub how: RecipeMatch,
}

fn bad(path: &Path, what: impl std::fmt::Display) -> SinterError {
    SinterError::schema(format!("project file {}: {what}", path.display()))
}

/// Find and read the project file of this command. `Ok(None)` means there is
/// none, and the command is what it was without this feature.
pub fn load_project(explicit: Option<&Path>, no_config: bool) -> Result<Option<ProjectFile>> {
    if no_config {
        return Ok(None);
    }
    if let Some(path) = explicit {
        return load_explicit(path).map(Some);
    }
    let Ok(cwd) = std::env::current_dir() else {
        // A current directory that no longer exists holds no file.
        return Ok(None);
    };
    load_detected(&cwd)
}

/// [`load_project`] for the approval mode, which this file may set: one named
/// with `--config` is held to the rules of a found one too (not a symbolic link,
/// file and directory owned by this user or root and not writable by group or
/// others, judged on the descriptor that is read), and a current directory that
/// cannot be determined is an error, since its file could ask for a stricter mode.
pub fn load_project_for_approval(
    explicit: Option<&Path>,
    no_config: bool,
) -> Result<Option<ProjectFile>> {
    if no_config {
        return Ok(None);
    }
    if let Some(path) = explicit {
        let (bytes, path) = read_named_trusted(FOR_APPROVAL, &absolute(path)?)?;
        return parse_project(&bytes, &path, ProjectSource::Explicit).map(Some);
    }
    match std::env::current_dir() {
        Ok(cwd) => load_detected(&cwd),
        // A current directory that no longer exists holds no file.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(SinterError::schema(format!(
            "cannot determine the current directory to look for a project file: {e}; name one with --config, or use --no-config"
        ))),
    }
}

fn load_explicit(path: &Path) -> Result<ProjectFile> {
    use std::io::Read;
    let abs = absolute(path)?;
    let meta = std::fs::metadata(&abs).map_err(|e| bad(&abs, format!("cannot read: {e}")))?;
    if !meta.is_file() {
        return Err(bad(&abs, "is not a regular file"));
    }
    let mut bytes = Vec::new();
    std::fs::File::open(&abs)
        .and_then(|f| f.take(MAX_PROJECT_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| bad(&abs, format!("cannot read: {e}")))?;
    if bytes.len() as u64 > MAX_PROJECT_BYTES {
        return Err(bad(&abs, format!("larger than {MAX_PROJECT_BYTES} bytes")));
    }
    parse_project(&bytes, &abs, ProjectSource::Explicit)
}

fn load_detected(cwd: &Path) -> Result<Option<ProjectFile>> {
    let mut present = Vec::new();
    for name in PROJECT_NAMES {
        match std::fs::symlink_metadata(cwd.join(name)) {
            Ok(_) => present.push(name),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(bad(&cwd.join(name), format!("cannot inspect it: {e}")));
            }
        }
    }
    if present.is_empty() {
        return Ok(None);
    }
    if present.len() > 1 {
        return Err(SinterError::schema(format!(
            "several project files were found in {} ({}); Sinter never picks one, {}",
            cwd.display(),
            present.join(", "),
            DETECTED.ask
        )));
    }
    let (bytes, path) = read_candidate_trusted(DETECTED, cwd, present[0])?;
    parse_project(&bytes, &path, ProjectSource::Detected).map(Some)
}

/// How far up [`unused_parent_project`] looks.
const PARENT_NOTE_LEVELS: usize = 8;

/// A project file in a directory above `cwd`, which is not used: a command run from
/// a subdirectory should not look as if it had its project's settings. The name is
/// only looked at, never opened, so this cannot change what the command does. Stops
/// at `home` (not looked at) and at a repository's top.
pub fn unused_parent_project(cwd: &Path, home: Option<&Path>) -> Option<PathBuf> {
    for dir in cwd.ancestors().skip(1).take(PARENT_NOTE_LEVELS) {
        if Some(dir) == home {
            return None;
        }
        for name in PROJECT_NAMES {
            let candidate = dir.join(name);
            if std::fs::symlink_metadata(&candidate).is_ok() {
                return Some(candidate);
            }
        }
        if std::fs::symlink_metadata(dir.join(".git")).is_ok() {
            return None;
        }
    }
    None
}

fn absolute(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        return Ok(path.components().collect());
    }
    let cwd = std::env::current_dir().map_err(|e| {
        SinterError::schema(format!(
            "cannot determine the current directory for {}: {e}",
            path.display()
        ))
    })?;
    Ok(cwd.join(path).components().collect())
}

/// A path of the file: relative means relative to the file's directory.
fn joined(base: &Path, value: &str) -> PathBuf {
    if Path::new(value).is_absolute() {
        Path::new(value).components().collect()
    } else {
        base.join(value).components().collect()
    }
}

fn path_string(path: &Path, field: &str, v: &Value) -> Result<String> {
    let s = v
        .as_str()
        .ok_or_else(|| bad(path, format!("{field} must be a path string")))?;
    if s.is_empty() || s.contains('\0') || s.chars().any(char::is_control) {
        return Err(bad(
            path,
            format!("{field} must be a non-empty path without control characters"),
        ));
    }
    if s.starts_with('~') || s.contains('$') {
        return Err(bad(
            path,
            format!("{field}: ~ and environment variables are not expanded; write the path"),
        ));
    }
    Ok(s.to_string())
}

fn path_list(path: &Path, base: &Path, field: &str, v: &Value) -> Result<Vec<PathBuf>> {
    let items = v
        .as_list()
        .ok_or_else(|| bad(path, format!("{field} must be a list of paths")))?;
    let mut out: Vec<PathBuf> = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let p = joined(base, &path_string(path, &format!("{field}[{i}]"), item)?);
        if out.contains(&p) {
            return Err(bad(
                path,
                format!("{field} lists {} more than once", p.display()),
            ));
        }
        out.push(p);
    }
    Ok(out)
}

fn flag(path: &Path, field: &str, v: Option<&Value>) -> Result<bool> {
    match v {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(bad(path, format!("{field} must be true or false"))),
    }
}

/// `approval`: the only key is `mode`, one of the approval modes.
fn parse_approval(path: &Path, v: &Value) -> Result<Option<crate::approval_mode::Mode>> {
    use crate::approval_mode::Mode;
    let m = v
        .as_map()
        .ok_or_else(|| bad(path, "approval must be a map with mode"))?;
    if m.keys().any(|k| k != "mode") {
        return Err(bad(path, "approval: the only field is mode"));
    }
    match m.get("mode") {
        None => Ok(None),
        Some(v) => v.as_str().and_then(Mode::parse).map(Some).ok_or_else(|| {
            bad(
                path,
                format!("approval.mode must be one of {}", Mode::NAMES.join(", ")),
            )
        }),
    }
}

/// The schema of a project file. Messages carry field names and paths, and the
/// parsers report positions only.
pub(crate) fn parse_project(
    bytes: &[u8],
    path: &Path,
    source: ProjectSource,
) -> Result<ProjectFile> {
    let text = std::str::from_utf8(bytes).map_err(|_| bad(path, "is not valid UTF-8"))?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let root = match ext.as_deref() {
        Some("yaml" | "yml") => crate::varsfile::parse_yaml_quiet(text),
        Some("toml") => crate::varsfile::parse_toml_quiet(text),
        _ => Err("has an unsupported extension (use .yaml, .yml or .toml)".to_string()),
    }
    .map_err(|e| bad(path, e))?;
    let map = root
        .as_map()
        .ok_or_else(|| bad(path, "the top level must be a map"))?;
    for k in map.keys() {
        if !FIELDS.contains(&k.as_str()) {
            return Err(bad(
                path,
                format!(
                    "unknown field (not shown; allowed: {}). Is this a recipe? {} in the current directory is read as the project file: rename it, or run with --no-config",
                    FIELDS.join(", "),
                    path.file_name().map_or(String::new(), |n| n.to_string_lossy().to_string())
                ),
            ));
        }
    }
    match map.get("version") {
        Some(Value::Int(1)) => {}
        Some(_) => return Err(bad(path, "version must be 1")),
        None => return Err(bad(path, "missing required field version")),
    }
    let base = path.parent().unwrap_or_else(|| Path::new("/"));
    let list = |field: &str| -> Result<Vec<PathBuf>> {
        map.get(field)
            .map_or(Ok(Vec::new()), |v| path_list(path, base, field, v))
    };
    let backup_timestamp = match map
        .get("backup")
        .and_then(Value::as_map)
        .and_then(|b| b.get("timestamp"))
    {
        None => None,
        Some(Value::Bool(t)) => Some(*t),
        Some(_) => return Err(bad(path, "backup.timestamp must be true or false")),
    };
    let backup_recipients = match map
        .get("backup")
        .and_then(Value::as_map)
        .and_then(|b| b.get("recipients"))
    {
        None => Vec::new(),
        Some(v) => crate::backup::parse_recipient_list(v).map_err(|e| bad(path, e))?,
    };
    let backup_directory = match map.get("backup") {
        None => None,
        Some(v) => {
            let b = v
                .as_map()
                .ok_or_else(|| bad(path, "backup must be a map"))?;
            for k in b.keys() {
                if k != "directory" && k != "timestamp" && k != "recipients" {
                    return Err(bad(
                        path,
                        "backup: the fields are directory, timestamp and recipients",
                    ));
                }
            }
            match b.get("directory") {
                None if b.contains_key("timestamp") || b.contains_key("recipients") => None,
                None => return Err(bad(path, "backup: missing required field directory")),
                Some(Value::Str(s)) => {
                    crate::backup::validate_store_dir(s).map_err(|e| {
                        bad(
                            path,
                            format!(
                                "backup.directory is a path on the target and must be absolute and normalized: {}",
                                e.message
                            ),
                        )
                    })?;
                    Some(s.clone())
                }
                Some(_) => return Err(bad(path, "backup.directory must be a path string")),
            }
        }
    };
    let default_target = match map.get("default_target") {
        None => None,
        Some(Value::Str(s)) => {
            let parsed = crate::inventory::parse_selector(s)
                .map_err(|e| bad(path, format!("default_target: {}", e.message)))?;
            // Every host is selected only by a command line that says so.
            if parsed
                .items()
                .iter()
                .any(|i| i == crate::inventory::SELECT_ALL)
            {
                return Err(bad(
                    path,
                    "default_target: @all is not allowed here; write @all on the command line, or name the hosts or groups",
                ));
            }
            Some(s.clone())
        }
        Some(_) => return Err(bad(path, "default_target must be a selector string")),
    };
    let allow_implicit_apply = flag(
        path,
        "allow_implicit_apply",
        map.get("allow_implicit_apply"),
    )?;
    let recipe_vars = match map.get("recipe_vars") {
        None => None,
        Some(v) => {
            let m = v.as_map().ok_or_else(|| {
                bad(
                    path,
                    "recipe_vars must be a map of recipe names to lists of paths",
                )
            })?;
            if m.is_empty() {
                return Err(bad(path, "recipe_vars must not be empty"));
            }
            if map.contains_key("vars_files") {
                return Err(bad(
                    path,
                    "recipe_vars and vars_files cannot both be set: list the shared files under each recipe of recipe_vars",
                ));
            }
            let mut out = std::collections::BTreeMap::new();
            for (name, files) in m {
                // A recipe of a nested bundle is named by its full label
                // (`postgresql/03_package`; DESIGN §19.3): every part a name.
                if name.len() > 1024 || !name.split('/').all(crate::document::valid_name) {
                    return Err(bad(
                        path,
                        "recipe_vars: a key must be a recipe name (its label: its file name without the extension, after the names of the nested bundles it is in, joined by /; each part [A-Za-z0-9._-], starting alphanumeric, at most 64 characters)",
                    ));
                }
                let field = format!("recipe_vars.{name}");
                out.insert(name.clone(), path_list(path, base, &field, files)?);
            }
            Some(out)
        }
    };
    let inventory = map
        .get("inventory")
        .map(|v| path_string(path, "inventory", v).map(|s| joined(base, &s)))
        .transpose()?;
    let environments = match map.get("environments") {
        None => None,
        Some(v) => {
            if inventory.is_some() {
                return Err(bad(
                    path,
                    "environments and inventory cannot both be set: each environment is bound to its own inventory (environments.bind.<name>.inventory)",
                ));
            }
            Some(parse_environments(path, base, v)?)
        }
    };
    let (defaults, defaults_strict) = match map.get("defaults") {
        None => (ProjectDefaults::default(), None),
        Some(v) => parse_defaults(path, v)?,
    };
    let strict_vars = match (map.get("strict_vars"), defaults_strict) {
        (Some(_), Some(_)) => {
            return Err(bad(
                path,
                "strict_vars is set both at the top level and in defaults; keep one",
            ))
        }
        (_, Some(b)) => b,
        (v, None) => flag(path, "strict_vars", v)?,
    };
    let approval_mode = match map.get("approval") {
        None => None,
        Some(v) => parse_approval(path, v)?,
    };
    Ok(ProjectFile {
        path: path.to_path_buf(),
        source,
        recipe_paths: list("recipe_paths")?,
        inventory,
        vars_files: list("vars_files")?,
        recipe_vars,
        backup_directory,
        backup_timestamp,
        backup_recipients,
        default_target,
        allow_implicit_apply,
        strict_vars,
        environments,
        defaults,
        approval_mode,
    })
}

/// Most files looked at in one directory of `recipe_paths` for variable names.
const MAX_DECLARATION_FILES: usize = 1000;

/// The variable names the recipes in `recipe_paths` declare (DESIGN §40.5): the
/// keys of each file's top-level `vars`, and nothing else. Only the files directly
/// in those directories, held to the rules of a file the project names; `include`
/// is not followed and nothing is run. No value is kept. A file that cannot be read
/// or understood adds nothing and never fails the run: it is not this run's recipe.
pub fn declared_elsewhere(project: &ProjectFile) -> std::collections::BTreeSet<String> {
    let mut names = std::collections::BTreeSet::new();
    for dir in &project.recipe_paths {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten().take(MAX_DECLARATION_FILES) {
            let path = entry.path();
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase);
            let parse: fn(&str) -> std::result::Result<Value, String> = match ext.as_deref() {
                Some("yaml" | "yml") => crate::varsfile::parse_yaml_quiet,
                Some("toml") => crate::varsfile::parse_toml_quiet,
                _ => continue,
            };
            let Ok((bytes, _)) = read_named_trusted(NAMED, &path) else {
                continue;
            };
            let Some(root) = std::str::from_utf8(&bytes).ok().and_then(|t| parse(t).ok()) else {
                continue;
            };
            let vars = root.as_map().and_then(|m| m.get("vars"));
            if let Some(vars) = vars.and_then(Value::as_map) {
                names.extend(vars.keys().cloned());
            }
        }
    }
    names
}

/// A file a project file names, or a recipe found through it: the rules of a
/// detected file, whichever way the project file was found (DESIGN §40.1).
pub fn check_named_file(path: &Path) -> Result<()> {
    read_named_trusted(NAMED, path).map(|_| ())
}

const FOUND: Who = Who {
    label: "recipe file found by name",
    ask: "fix its owner or mode, or name it by its path",
};

/// A recipe or bundle file found by the search of DESIGN §40.2 (also a member
/// of a bundle found that way): the same rules as [`check_named_file`].
pub fn check_found_file(path: &Path) -> Result<()> {
    read_named_trusted(FOUND, path).map(|_| ())
}

/// The check of a file the run reads because of how the argument was resolved:
/// none for a path given on the command line, as before.
pub fn check_resolved_file(via: RecipeVia, path: &Path) -> Result<()> {
    match via {
        RecipeVia::Given => Ok(()),
        RecipeVia::RecipePaths => check_named_file(path),
        RecipeVia::CurrentDirectory => check_found_file(path),
    }
}

type Candidate = (PathBuf, Option<(u64, u64)>, bool);

fn is_search_name(arg: &Path) -> bool {
    let mut parts = arg.components();
    matches!(
        (parts.next(), parts.next()),
        (Some(Component::Normal(_)), None)
    ) && !arg.to_string_lossy().contains('/')
}

/// Which file the recipe argument means (DESIGN §40.2), without how it matched.
pub fn resolve_recipe(arg: &Path, project: Option<&ProjectFile>) -> Result<(PathBuf, RecipeVia)> {
    resolve(arg, project).map(|r| (r.path, r.via))
}

/// Which file the recipe argument means (DESIGN §40.2).
///
/// First the rule of v1.10.0: an argument with a `/` is a path, and a bare name
/// is looked for exactly in the current directory and directly in every
/// `recipe_paths` directory. Only when that finds nothing (a directory is not a
/// recipe, so it is not counted) does the search of [`crate::recipe_search`]
/// run, and then only for a name: a path that does not exist stays a path
/// unless it is a name of several components and the project has
/// `recipe_paths`.
pub fn resolve(arg: &Path, project: Option<&ProjectFile>) -> Result<ResolvedRecipe> {
    let given = || {
        Ok(ResolvedRecipe {
            path: arg.to_path_buf(),
            via: RecipeVia::Given,
            how: RecipeMatch::Exact,
        })
    };
    let roots: &[PathBuf] = project.map_or(&[], |p| p.recipe_paths.as_slice());
    let query = crate::recipe_search::Query::parse(arg);
    if !roots.is_empty() && is_search_name(arg) {
        if let Some(found) = exact(arg, roots)? {
            return Ok(found);
        }
        if query.is_none() {
            // Not a name the search takes: the answer of v1.10.0.
            let places: Vec<String> = std::iter::once("the current directory".to_string())
                .chain(roots.iter().map(|d| d.display().to_string()))
                .collect();
            return Err(SinterError::schema(format!(
                "recipe {} was not found in {} (no other recipe is tried and no extension is added)",
                arg.display(),
                places.join(", ")
            )));
        }
    } else {
        // What the command line names, unless it is a directory, is used as
        // given, as before; a directory never was a recipe.
        match std::fs::symlink_metadata(arg) {
            Ok(m) if !m.is_dir() => return given(),
            _ => {}
        }
    }
    let Some(query) = query else {
        return given();
    };
    if roots.is_empty() && !(query.is_bare() && query.is_bundle()) {
        // Without recipe_paths only a bundle directory in the current directory
        // is new; everything else is what it was.
        return given();
    }
    let outcome = crate::recipe_search::search(&query, true, roots)?;
    if roots.is_empty() && outcome.candidates.is_empty() {
        // No bundle directory here: the argument means what it meant before.
        return given();
    }
    pick(arg, &query, roots, outcome)
}

/// The rule of v1.10.0 for a bare name with `recipe_paths`. `None`: nothing found.
fn exact(arg: &Path, roots: &[PathBuf]) -> Result<Option<ResolvedRecipe>> {
    // (path, device and inode when it can be followed, in the current directory)
    let mut hits: Vec<Candidate> = Vec::new();
    let identity = |p: &Path| {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(p).ok().map(|m| (m.dev(), m.ino()))
    };
    let mut note = |p: PathBuf, here: bool| {
        // Anything at the name counts, a link too: it is judged later, never
        // passed over for another candidate. A directory is not a recipe; it may
        // be a bundle directory, which the search finds.
        if std::fs::symlink_metadata(&p).is_ok_and(|m| !m.is_dir()) {
            let id = identity(&p);
            if !hits.iter().any(|(_, seen, _)| id.is_some() && *seen == id) {
                hits.push((p, id, here));
            }
        }
    };
    note(arg.to_path_buf(), true);
    for dir in roots {
        note(dir.join(arg), false);
    }
    match hits.len() {
        0 => Ok(None),
        1 => {
            let (p, _, here) = hits.remove(0);
            if here {
                return Ok(Some(ResolvedRecipe {
                    path: arg.to_path_buf(),
                    via: RecipeVia::Given,
                    how: RecipeMatch::Exact,
                }));
            }
            check_named_file(&p)?;
            Ok(Some(ResolvedRecipe {
                path: p,
                via: RecipeVia::RecipePaths,
                how: RecipeMatch::Exact,
            }))
        }
        _ => {
            let list: Vec<String> = hits
                .iter()
                .map(|(p, _, _)| p.display().to_string())
                .collect();
            Err(SinterError::schema(format!(
                "recipe {} is ambiguous: {}; Sinter never picks one, write ./{} or a full path",
                arg.display(),
                list.join(", "),
                arg.display()
            )))
        }
    }
}

/// Judge what the search found: exactly one usable candidate, or exit 2.
fn pick(
    arg: &Path,
    query: &crate::recipe_search::Query,
    roots: &[PathBuf],
    mut outcome: crate::recipe_search::Outcome,
) -> Result<ResolvedRecipe> {
    use crate::recipe_search::{bundle_file, Kind, MAX_DEPTH};
    let what = if query.is_bundle() {
        "bundle directory"
    } else {
        "recipe"
    };
    match outcome.candidates.len() {
        0 => {
            let mut places = Vec::new();
            if query.is_bare() && query.is_bundle() {
                places.push("the current directory".to_string());
            }
            places.extend(roots.iter().map(|d| {
                if outcome.missing.contains(d) {
                    format!("{} (does not exist)", d.display())
                } else {
                    format!("{} ({MAX_DEPTH} levels)", d.display())
                }
            }));
            let rule = if query.is_bundle() {
                "a bundle is named by its directory, which holds one bundle.yaml, bundle.yml or bundle.toml, and a single recipe by its file name with the extension, which is never added"
            } else {
                "a single recipe is named with its extension; a bundle directory is named without one (never as <name>.yaml)"
            };
            let hints = if outcome.hints.is_empty() {
                String::new()
            } else {
                let list: Vec<String> = outcome
                    .hints
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect();
                format!("; not used, since the name differs: {}", list.join(", "))
            };
            Err(SinterError::schema(format!(
                "{what} {} was not found in {} ({rule}; no other recipe is tried){hints}",
                arg.display(),
                places.join(", ")
            )))
        }
        1 => {
            let c = outcome.candidates.remove(0);
            let via = if c.here {
                RecipeVia::CurrentDirectory
            } else {
                RecipeVia::RecipePaths
            };
            match c.kind {
                Kind::File => {
                    check_resolved_file(via, &c.path)?;
                    Ok(ResolvedRecipe {
                        path: c.path,
                        via,
                        how: RecipeMatch::Search,
                    })
                }
                Kind::BundleDirectory => {
                    let file = bundle_file(&c.path)?;
                    check_resolved_file(via, &file)?;
                    let value = crate::document::parse_file_value(&file)?;
                    if !crate::bundle::is_bundle_value(&value) {
                        return Err(SinterError::schema(format!(
                            "{} is in the place of a bundle file but has no top-level recipes; a bundle directory holds a bundle",
                            file.display()
                        )));
                    }
                    Ok(ResolvedRecipe {
                        path: file,
                        via,
                        how: RecipeMatch::BundleDirectory,
                    })
                }
                Kind::NotADirectory => Err(SinterError::schema(format!(
                    "{} is not a directory, so it is not the bundle directory {}; name a recipe file with its extension, or by its path",
                    c.path.display(),
                    arg.display()
                ))),
            }
        }
        _ => {
            let list: Vec<String> = outcome
                .candidates
                .iter()
                .map(|c| c.path.display().to_string())
                .collect();
            Err(SinterError::schema(format!(
                "{what} {} is ambiguous: {}; Sinter never picks one, write more of its path (dir/{}) or the path itself",
                arg.display(),
                list.join(", "),
                arg.display()
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn parse(body: &str) -> Result<ProjectFile> {
        parse_project(
            body.as_bytes(),
            Path::new("/p/sinter.yaml"),
            ProjectSource::Explicit,
        )
    }

    #[test]
    fn a_full_file_is_understood_and_paths_are_relative_to_it() {
        let p = parse(
            "version: 1\nrecipe_paths: [/opt/r, ./recipes]\ninventory: ../i/hosts.yaml\nvars_files: [v/a.yaml, /v/b.toml]\nbackup:\n  directory: /var/backups/sinter\ndefault_target: \"@web\"\nallow_implicit_apply: true\nstrict_vars: true\n",
        )
        .unwrap();
        assert_eq!(p.recipe_paths[0], Path::new("/opt/r"));
        assert_eq!(p.recipe_paths[1], Path::new("/p/recipes"));
        assert_eq!(
            p.inventory.as_deref(),
            Some(Path::new("/p/../i/hosts.yaml"))
        );
        assert_eq!(p.vars_files[0], Path::new("/p/v/a.yaml"));
        assert_eq!(p.vars_files[1], Path::new("/v/b.toml"));
        assert_eq!(p.backup_directory.as_deref(), Some("/var/backups/sinter"));
        assert_eq!(p.default_target.as_deref(), Some("@web"));
        assert!(p.allow_implicit_apply && p.strict_vars);
    }

    #[test]
    fn typed_defaults_are_understood() {
        let p = parse(
            "version: 1\ndefaults:\n  user: deploy\n  port: 2222\n  no_ssh_config: true\n  format: json\n  verbose: false\n  strict_vars: true\n",
        )
        .unwrap();
        assert_eq!(p.defaults.user.as_deref(), Some("deploy"));
        assert_eq!(p.defaults.port, Some(2222));
        assert_eq!(p.defaults.no_ssh_config, Some(true));
        assert_eq!(p.defaults.format.as_deref(), Some("json"));
        assert_eq!(p.defaults.verbose, Some(false));
        assert!(p.strict_vars);
        assert!(parse("version: 1\n").unwrap().defaults.is_empty());
        assert!(parse("version: 1\ndefaults: {}\n")
            .unwrap()
            .defaults
            .is_empty());
        // TOML says the same.
        let t = parse_project(
            b"version = 1\n[defaults]\nuser = \"deploy\"\nport = 2222\nformat = \"text\"\n",
            Path::new("/p/sinter.toml"),
            ProjectSource::Explicit,
        )
        .unwrap();
        assert_eq!(t.defaults.user.as_deref(), Some("deploy"));
        assert_eq!(t.defaults.port, Some(2222));
        assert_eq!(t.defaults.format.as_deref(), Some("text"));
    }

    #[test]
    fn defaults_refuse_unknown_keys_wrong_types_and_unsafe_options() {
        for (body, says) in [
            ("defaults: [a]\n", "defaults must be a map"),
            ("defaults: {colour: true}\n", "unknown key colour"),
            ("defaults: {no-ssh-config: true}\n", "write no_ssh_config"),
            ("defaults: {\"Wei rd\": 1}\n", "not a plain name, not shown"),
            ("defaults: {port: 0}\n", "defaults.port must be an integer"),
            (
                "defaults: {port: 65536}\n",
                "defaults.port must be an integer",
            ),
            (
                "defaults: {port: \"22\"}\n",
                "defaults.port must be an integer",
            ),
            ("defaults: {user: \"\"}\n", "defaults.user must be"),
            (
                "defaults: {user: -oProxyCommand=x}\n",
                "defaults.user must be",
            ),
            ("defaults: {user: \"a b\"}\n", "defaults.user must be"),
            ("defaults: {user: 7}\n", "defaults.user must be"),
            (
                "defaults: {format: yaml}\n",
                "defaults.format must be text or json",
            ),
            (
                "defaults: {verbose: yes}\n",
                "defaults.verbose must be true or false",
            ),
            ("defaults: {no_ssh_config: 1}\n", "must be true or false"),
            (
                "defaults: {strict_vars: \"true\"}\n",
                "must be true or false",
            ),
            (
                "strict_vars: true\ndefaults: {strict_vars: true}\n",
                "keep one",
            ),
            ("defaults: {sudo: true}\n", "defaults.sudo is not allowed"),
            ("defaults: {yes: true}\n", "defaults.yes is not allowed"),
            (
                "defaults: {identity: /k}\n",
                "defaults.identity is not allowed",
            ),
            (
                "defaults: {known_hosts: /k}\n",
                "defaults.known_hosts is not allowed",
            ),
            (
                "defaults: {known-hosts: /k}\n",
                "defaults.known-hosts is not allowed",
            ),
            ("defaults: {host: h}\n", "defaults.host is not allowed"),
            ("defaults: {inventory: h.yaml}\n", "top-level inventory"),
            ("defaults: {limit: web}\n", "defaults.limit is not allowed"),
            ("defaults: {env: prod}\n", "no default environment"),
            (
                "defaults: {approval: x}\n",
                "defaults.approval is not allowed",
            ),
            ("defaults: {config: x}\n", "defaults.config is not allowed"),
            (
                "defaults: {no_config: true}\n",
                "defaults.no_config is not allowed",
            ),
            (
                "defaults: {plugin_root: /p}\n",
                "defaults.plugin_root is not allowed",
            ),
            (
                "defaults: {audit_policy: strict}\n",
                "defaults.audit_policy is not allowed",
            ),
        ] {
            let e = parse(&format!("version: 1\n{body}")).expect_err(body);
            assert!(e.message.contains(says), "{body}: {}", e.message);
        }
    }

    #[test]
    fn default_target_never_selects_every_host() {
        for t in ["@all", "web01,@all"] {
            let e = parse(&format!("version: 1\ndefault_target: \"{t}\"\n")).unwrap_err();
            assert!(
                e.message.contains("@all is not allowed here"),
                "{}",
                e.message
            );
        }
        // `group:all` is a group name, as it always was.
        assert!(parse("version: 1\ndefault_target: \"group:all\"\n").is_ok());
    }

    #[test]
    fn the_approval_mode_is_understood_in_yaml_and_toml() {
        use crate::approval_mode::Mode;
        for name in Mode::NAMES {
            let y = parse(&format!("version: 1\napproval:\n  mode: {name}\n")).unwrap();
            assert_eq!(y.approval_mode, Mode::parse(name));
            let t = parse_project(
                format!("version = 1\n[approval]\nmode = \"{name}\"\n").as_bytes(),
                Path::new("/p/sinter.toml"),
                ProjectSource::Detected,
            )
            .unwrap();
            assert_eq!(t.approval_mode, Mode::parse(name));
        }
        assert_eq!(parse("version: 1\n").unwrap().approval_mode, None);
        let empty = parse("version: 1\napproval: {}\n").unwrap();
        assert_eq!(empty.approval_mode, None);
    }

    #[test]
    fn only_a_version_is_required() {
        let p = parse("version: 1\n").unwrap();
        assert!(p.recipe_paths.is_empty() && p.inventory.is_none() && !p.strict_vars);
    }

    #[test]
    fn invalid_files_are_refused() {
        for (body, says) in [
            ("recipe_paths: []\n", "missing required field version"),
            ("version: 2\n", "version must be 1"),
            ("version: 1\nresources: []\n", "unknown field"),
            ("version: 1\nrecipe_paths: x\n", "must be a list"),
            ("version: 1\nrecipe_paths: [1]\n", "must be a path string"),
            ("version: 1\nrecipe_paths: [a, ./a]\n", "more than once"),
            ("version: 1\nvars_files: [\"~/v.yaml\"]\n", "not expanded"),
            (
                "version: 1\nvars_files: [\"$HOME/v.yaml\"]\n",
                "not expanded",
            ),
            ("version: 1\ninventory: 3\n", "must be a path string"),
            ("version: 1\nbackup: /x\n", "backup must be a map"),
            (
                "version: 1\nbackup: {}\n",
                "missing required field directory",
            ),
            (
                "version: 1\nbackup: {dir: /x}\n",
                "the fields are directory, timestamp and recipients",
            ),
            (
                "version: 1\nbackup: {directory: /x, timestamp: \"no\"}\n",
                "timestamp must be true or false",
            ),
            (
                "version: 1\ndefaults: {approval_mode: auto}\n",
                "use the top-level approval.mode",
            ),
            ("version: 1\napproval: auto\n", "approval must be a map"),
            ("version: 1\napproval:\n", "approval must be a map"),
            (
                "version: 1\napproval: {mode: auto, x: 1}\n",
                "only field is mode",
            ),
            (
                "version: 1\napproval: {modes: auto}\n",
                "only field is mode",
            ),
            (
                "version: 1\napproval: {mode: AUTO}\n",
                "approval.mode must be one of",
            ),
            (
                "version: 1\napproval: {mode: \"\"}\n",
                "approval.mode must be one of",
            ),
            (
                "version: 1\napproval: {mode: true}\n",
                "approval.mode must be one of",
            ),
            (
                "version: 1\napproval: {mode: }\n",
                "approval.mode must be one of",
            ),
            (
                "version: 1\napproval: {mode: [auto]}\n",
                "approval.mode must be one of",
            ),
            ("version: 1\napproval_mode: auto\n", "unknown field"),
            ("version: 1\nbackup: {directory: rel}\n", "absolute"),
            ("version: 1\nbackup: {directory: /a/../b}\n", "normalized"),
            ("version: 1\nbackup: {directory: /}\n", "root directory"),
            ("version: 1\ndefault_target: \"\"\n", "default_target"),
            ("version: 1\nstrict_vars: 1\n", "must be true or false"),
            (
                "version: 1\nrecipe_vars: [a]\n",
                "recipe_vars must be a map",
            ),
            (
                "version: 1\nrecipe_vars: {}\n",
                "recipe_vars must not be empty",
            ),
            (
                "version: 1\nrecipe_vars: {web: v.yaml}\n",
                "must be a list of paths",
            ),
            (
                "version: 1\nrecipe_vars: {web: [1]}\n",
                "must be a path string",
            ),
            (
                "version: 1\nrecipe_vars: {web: [a.yaml, ./a.yaml]}\n",
                "more than once",
            ),
            // A nested bundle's recipe is named `a/b`; an empty or bad part is not.
            (
                "version: 1\nrecipe_vars: {\"a//b\": [v.yaml]}\n",
                "a key must be a recipe name",
            ),
            (
                "version: 1\nrecipe_vars: {\"/a\": [v.yaml]}\n",
                "a key must be a recipe name",
            ),
            (
                "version: 1\nrecipe_vars: {\"a/_b\": [v.yaml]}\n",
                "a key must be a recipe name",
            ),
            (
                "version: 1\nrecipe_vars: {_x: [v.yaml]}\n",
                "a key must be a recipe name",
            ),
            (
                "version: 1\nrecipe_vars: {web: [\"~/v.yaml\"]}\n",
                "not expanded",
            ),
            (
                "version: 1\nvars_files: [c.yaml]\nrecipe_vars: {web: [v.yaml]}\n",
                "cannot both be set",
            ),
            ("a: b: c\n", "YAML"),
        ] {
            let e = parse(body).expect_err(body);
            assert!(e.message.contains(says), "{body}: {}", e.message);
            assert_eq!(e.kind, crate::error::ErrorKind::Schema);
        }
    }

    #[test]
    fn a_syntax_error_shows_no_content() {
        let e = parse("version: 1\nbackup: {directory: \"SECRET_CANARY\n").unwrap_err();
        assert!(!e.message.contains("SECRET_CANARY"), "{}", e.message);
    }

    fn project(recipe_paths: Vec<PathBuf>) -> ProjectFile {
        ProjectFile {
            path: PathBuf::from("/p/sinter.yaml"),
            source: ProjectSource::Explicit,
            recipe_paths,
            inventory: None,
            vars_files: Vec::new(),
            recipe_vars: None,
            backup_directory: None,
            backup_timestamp: None,
            backup_recipients: Vec::new(),
            default_target: None,
            allow_implicit_apply: false,
            strict_vars: false,
            environments: None,
            defaults: ProjectDefaults::default(),
            approval_mode: None,
        }
    }

    fn private_dir() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        d
    }

    fn write(dir: &Path, name: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, "version: 1\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        p
    }

    #[test]
    fn a_path_is_never_searched_for() {
        let d = private_dir();
        write(d.path(), "r.yaml");
        let p = project(vec![d.path().to_path_buf()]);
        let (got, via) = resolve_recipe(Path::new("./r.yaml"), Some(&p)).unwrap();
        assert_eq!(got, Path::new("./r.yaml"));
        assert_eq!(via, RecipeVia::Given);
        // A path that exists is used as given, however it is spelt
        // (src/lib.rs exists in the crate directory the tests run in).
        let (got, via) = resolve_recipe(Path::new("src/lib.rs"), Some(&p)).unwrap();
        assert_eq!(got, Path::new("src/lib.rs"));
        assert_eq!(via, RecipeVia::Given);
        // Changed in SR-2 (DESIGN §40.2): a missing `dir/name` with recipe_paths
        // is a name of several components and is searched for; until v1.10.0 it
        // was used as given and failed to load. Either way nothing else runs.
        let e = resolve_recipe(Path::new("sub/r.yaml"), Some(&p)).unwrap_err();
        assert!(e.message.contains("was not found"), "{}", e.message);
        // Without recipe_paths it is still used as given.
        let (got, _) = resolve_recipe(Path::new("sub/r.yaml"), None).unwrap();
        assert_eq!(got, Path::new("sub/r.yaml"));
    }

    #[test]
    fn without_recipe_paths_the_argument_is_used_as_given() {
        let p = project(Vec::new());
        let (got, via) = resolve_recipe(Path::new("missing.yaml"), Some(&p)).unwrap();
        assert_eq!(got, Path::new("missing.yaml"));
        assert_eq!(via, RecipeVia::Given);
        let (got, _) = resolve_recipe(Path::new("missing.yaml"), None).unwrap();
        assert_eq!(got, Path::new("missing.yaml"));
    }

    #[test]
    fn a_name_is_found_in_one_place_and_only_one() {
        let (a, b) = (private_dir(), private_dir());
        let found = write(b.path(), "search-one.yaml");
        let p = project(vec![a.path().to_path_buf(), b.path().to_path_buf()]);
        let (got, via) = resolve_recipe(Path::new("search-one.yaml"), Some(&p)).unwrap();
        assert_eq!(got, found);
        assert_eq!(via, RecipeVia::RecipePaths);

        write(a.path(), "search-one.yaml");
        let e = resolve_recipe(Path::new("search-one.yaml"), Some(&p)).unwrap_err();
        assert!(e.message.contains("ambiguous"), "{}", e.message);
        assert!(e.message.contains(&found.display().to_string()));

        let e = resolve_recipe(Path::new("nowhere.yaml"), Some(&p)).unwrap_err();
        assert!(e.message.contains("was not found"), "{}", e.message);
        assert!(e.message.contains(&a.path().display().to_string()));
        // No extension is added.
        assert!(resolve_recipe(Path::new("search-one"), Some(&p)).is_err());
    }

    #[test]
    fn a_directory_is_not_a_recipe_but_may_be_a_bundle_directory() {
        // Directly in a recipe_paths directory: the exact rule of v1.10.0
        // counted the directory and failed; now it is left to the search.
        let d = private_dir();
        let b = d.path().join("sr2-bundle-dir");
        std::fs::create_dir(&b).unwrap();
        std::fs::set_permissions(&b, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(b.join("bundle.yaml"), "version: 1\nrecipes: [a.yaml]\n").unwrap();
        std::fs::set_permissions(
            b.join("bundle.yaml"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let p = project(vec![d.path().to_path_buf()]);
        let r = resolve(Path::new("sr2-bundle-dir"), Some(&p)).unwrap();
        assert_eq!(r.path, b.join("bundle.yaml"));
        assert_eq!(r.via, RecipeVia::RecipePaths);
        assert_eq!(r.how, RecipeMatch::BundleDirectory);
        // An exact file still wins first and is reported as before.
        write(d.path(), "sr2-exact.yaml");
        let r = resolve(Path::new("sr2-exact.yaml"), Some(&p)).unwrap();
        assert_eq!((r.via, r.how), (RecipeVia::RecipePaths, RecipeMatch::Exact));
    }

    #[test]
    fn the_same_file_reached_twice_is_one_candidate() {
        let a = private_dir();
        let found = write(a.path(), "twice.yaml");
        let alias = a.path().join(".");
        let p = project(vec![a.path().to_path_buf(), alias]);
        assert_eq!(
            resolve_recipe(Path::new("twice.yaml"), Some(&p)).unwrap().0,
            found
        );
    }

    #[test]
    fn a_project_file_above_is_noticed_only_within_its_limits() {
        let top = private_dir();
        let deep = top.path().join("a/b");
        std::fs::create_dir_all(&deep).unwrap();
        assert_eq!(unused_parent_project(&deep, None), None);
        // Content does not matter: it is never opened.
        std::fs::write(top.path().join("sinter.yaml"), "not: [valid\n").unwrap();
        assert_eq!(
            unused_parent_project(&deep, None).as_deref(),
            Some(top.path().join("sinter.yaml").as_path())
        );
        // The current directory itself is not "above".
        assert_eq!(unused_parent_project(top.path(), None), None);
        // Home is not looked at, nor anything above it.
        assert_eq!(unused_parent_project(&deep, Some(top.path())), None);
        // A repository's top ends the walk.
        std::fs::create_dir(top.path().join("a/.git")).unwrap();
        assert_eq!(unused_parent_project(&deep, None), None);
    }

    #[test]
    fn other_recipes_give_their_variable_names_and_nothing_else() {
        let a = private_dir();
        let body = |v: &str| format!("version: 1\nvars:\n  {v}: {{ value: \"SECRET_CANARY\" }}\n");
        let put = |name: &str, text: &str| {
            let p = a.path().join(name);
            std::fs::write(&p, text).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
            p
        };
        put("one.yaml", &body("db_port"));
        put("two.yml", &body("web_port"));
        put("three.toml", "version = 1\n[vars]\ntoml_var = \"x\"\n");
        // None of these may fail anything, or add a name.
        put("broken.yaml", "a: b: c: [\n");
        put("list.yaml", "- not\n- a map\n");
        put("novars.yaml", "version: 1\n");
        put("notes.txt", &body("in_a_text_file"));
        let open = put("open.yaml", &body("from_a_writable_file"));
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o666)).unwrap();
        std::os::unix::fs::symlink(a.path().join("one.yaml"), a.path().join("link.yaml")).unwrap();
        std::fs::create_dir(a.path().join("sub")).unwrap();
        std::fs::write(a.path().join("sub/deep.yaml"), body("below_the_directory")).unwrap();
        let p = project(vec![a.path().to_path_buf(), a.path().join("missing")]);
        let got = declared_elsewhere(&p);
        let want: std::collections::BTreeSet<String> = ["db_port", "toml_var", "web_port"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn a_recipe_found_by_search_is_held_to_the_file_rules() {
        let a = private_dir();
        let f = write(a.path(), "shared.yaml");
        let p = project(vec![a.path().to_path_buf()]);
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o666)).unwrap();
        let e = resolve_recipe(Path::new("shared.yaml"), Some(&p)).unwrap_err();
        assert!(
            e.message.contains("writable by group or others"),
            "{}",
            e.message
        );
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(a.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let e = resolve_recipe(Path::new("shared.yaml"), Some(&p)).unwrap_err();
        assert!(
            e.message.contains("its directory is writable"),
            "{}",
            e.message
        );
        std::fs::set_permissions(a.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        // A link is not followed, and is not passed over for another candidate.
        let b = private_dir();
        std::os::unix::fs::symlink(&f, b.path().join("linked.yaml")).unwrap();
        let p = project(vec![b.path().to_path_buf()]);
        let e = resolve_recipe(Path::new("linked.yaml"), Some(&p)).unwrap_err();
        assert!(e.message.contains("symbolic link"), "{}", e.message);
    }
}
