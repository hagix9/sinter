use crate::error::{Result, SinterError};
use crate::ir::{
    CommandHandlerSpec, HandlerAction, HandlerDecl, HandlerKind, ResourceDecl, VarDecl,
    BACKUP_FIELDS, BACKUP_PATH_FIELDS, COMMON_RESOURCE_FIELDS, HANDLER_COMMAND_FIELDS,
    HANDLER_DEFAULT_TIMEOUT_SECS, HANDLER_FIELDS, HANDLER_MAX_ARGS, HANDLER_MAX_ARG_BYTES,
    HANDLER_MAX_TIMEOUT_SECS, TARGET_FIELDS, TOP_LEVEL_FIELDS, VAR_FIELDS,
};
use crate::toml_front::parse_toml;
use crate::value::Value;
use crate::yaml::parse_yaml;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// A single parsed recipe file, before include expansion.
#[derive(Debug, Clone)]
pub struct Document {
    pub path: PathBuf,
    pub version: i64,
    pub vars: Vec<VarDecl>,
    pub includes: Vec<IncludeRef>,
    pub resources: Vec<ResourceDecl>,
    pub handlers: Vec<HandlerDecl>,
    /// Paths declared under `backup.paths`, in declaration order.
    pub backup_paths: Vec<String>,
    /// The store a path of `backup_paths` names (DESIGN §40.6): its own, or the
    /// `backup.directory` of this document.
    pub backup_stores: BTreeMap<String, String>,
    /// `backup.timestamp` (DESIGN §40.12).
    pub backup_timestamp: Option<bool>,
    /// `backup.recipients`: the age public keys encrypted copies are for
    /// (DESIGN §40.13).
    pub backup_recipients: Vec<String>,
    /// The paths of `backup_paths` declared with `encrypt: true`.
    pub backup_encrypt: Vec<String>,
    /// The resources a path of `backup_paths` is declared for
    /// (`resources: [id, ...]`, DESIGN §49.6). A path not here is backed up
    /// for the recipe as a whole.
    pub backup_resources: BTreeMap<String, Vec<String>>,
    /// Inventory hosts/groups this recipe may be applied to (`targets`).
    pub targets: Option<TargetSelector>,
    /// Recipe-wide default environment for `package`/`command` resources
    /// (`env`), from the entry recipe only.
    pub env: Option<Value>,
    /// Resource Plugins this recipe enables (`plugins`, DESIGN §38.7), from
    /// the entry recipe only. Empty when the key is absent.
    pub plugins: Vec<crate::plugin::PluginRef>,
    /// Declarative read-only probes (`probes`, v1.18.0 F3), from the entry
    /// recipe only. Empty when the key is absent.
    pub probes: Vec<crate::probes::ProbeDecl>,
    /// Running-state checks of audit (`checks`, v1.23.0), from the entry
    /// recipe only. Empty when the key is absent.
    pub checks: Vec<crate::checks::CheckDecl>,
}

/// A recipe's explicit execution targets, by inventory host and group
/// name. The selected set is the union. Names are resolved only against an
/// inventory (`--inventory`); they never name network hosts directly.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetSelector {
    pub hosts: Vec<String>,
    pub groups: Vec<String>,
}

/// Inventory host / group / bundle name rule: ASCII alphanumerics, `-`, `_`
/// and `.`, starting alphanumeric, at most 64 characters.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
}

#[derive(Debug, Clone)]
pub struct IncludeRef {
    pub path: String,
    pub origin: String,
}

pub fn parse_document(path: &Path) -> Result<Document> {
    let root = parse_file_value(path)?;
    let origin = path.display().to_string();
    document_from_value(root, path, &origin)
}

/// Largest recipe or bundle file read (v1.18.0 AB1, D7): the same bound as
/// one controller file ([`crate::ctlfile`]).
pub const MAX_RECIPE_BYTES: u64 = 16 * 1024 * 1024;

/// Read a recipe or bundle file into the common value model, choosing the
/// YAML or TOML front end by extension.
///
/// v1.18.0 AB1 (D7): at most [`MAX_RECIPE_BYTES`] are read; a larger file
/// is refused (never truncated).
pub fn parse_file_value(path: &Path) -> Result<Value> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|e| {
        SinterError::schema(format!("cannot read recipe {}: {}", path.display(), e))
    })?;
    let mut bytes = Vec::new();
    file.take(MAX_RECIPE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            SinterError::schema(format!("cannot read recipe {}: {}", path.display(), e))
        })?;
    if bytes.len() as u64 > MAX_RECIPE_BYTES {
        return Err(SinterError::schema(format!(
            "recipe {} is larger than {} bytes; it is not read",
            path.display(),
            MAX_RECIPE_BYTES
        )));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        SinterError::schema(format!(
            "cannot read recipe {}: stream did not contain valid UTF-8",
            path.display()
        ))
    })?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "yaml" | "yml" => parse_yaml(&text),
        "toml" => parse_toml(&text),
        other => Err(SinterError::schema(format!(
            "unsupported recipe extension .{}: {}",
            other,
            path.display()
        ))),
    }
}

/// One entry of `vars:` (DESIGN §4.4; v1.18.0 V2 adds `type`, constraints and
/// `optional`, see [`crate::varschema`]). Errors name the variable and the
/// rule, never a value.
fn parse_var_decl(name: &str, dm: &BTreeMap<String, Value>, origin: &str) -> Result<VarDecl> {
    let fail = |m: String| SinterError::schema(format!("{}: variable {} {}", origin, name, m));
    let flag = |key: &str| -> Result<bool> {
        match dm.get(key) {
            None => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(fail(format!("{} must be a boolean", key))),
        }
    };
    let schema = crate::varschema::parse_decl_schema(dm)
        .map_err(|e| fail(format!("has an invalid schema: {}", e)))?;
    let sensitive = flag("sensitive")?;
    let required = flag("required")?;
    let optional = flag("optional")?;
    let value = dm.get("value").cloned();
    if value.as_ref().is_some_and(Value::is_null) {
        return Err(SinterError::schema(format!(
            "{}: variable {} may not be null",
            origin, name
        )));
    }
    if required && sensitive {
        return Err(SinterError::schema(format!(
            "{}: variable {} cannot be both required and sensitive: a variables file cannot set a sensitive variable",
            origin, name
        )));
    }
    if optional {
        if required {
            return Err(fail(
                "cannot be both required and optional (required: a value must be given; optional: it may be absent)"
                    .to_string(),
            ));
        }
        if schema.is_none() {
            return Err(fail(
                "is optional and so needs type (there is no value to infer it from)".to_string(),
            ));
        }
        if value.is_some() {
            return Err(fail(
                "cannot be optional and have a value (a variable with a default is never absent)"
                    .to_string(),
            ));
        }
        if sensitive {
            return Err(fail(
                "cannot be both optional and sensitive: no file, bundle or --var can give a sensitive variable a value, so it would always be absent"
                    .to_string(),
            ));
        }
    }
    if value.is_none() {
        if schema.is_none() {
            return Err(SinterError::schema(format!(
                "{}: variable {} is missing required field value",
                origin, name
            )));
        }
        if !required && !optional {
            return Err(fail(
                "has a type but no value: give it a value, or declare it required or optional"
                    .to_string(),
            ));
        }
    }
    if let (Some(sch), Some(v)) = (&schema, &value) {
        crate::varschema::validate(sch, v).map_err(|e| {
            SinterError::schema(format!(
                "{}: {} (recipe default)",
                origin,
                e.message(name, sensitive)
            ))
        })?;
    }
    Ok(VarDecl {
        name: name.to_string(),
        value,
        sensitive,
        required,
        optional,
        schema: schema.map(std::sync::Arc::new),
        origin: origin.to_string(),
    })
}

pub fn document_from_value(root: Value, path: &Path, origin: &str) -> Result<Document> {
    let map = root.as_map().ok_or_else(|| {
        SinterError::schema(format!("{}: recipe top level must be a map", origin))
    })?;
    // v1.22.0 (safe-system-config-edit §5): the top-level list was replaced
    // by a per-resource allowance; no compatibility shim is kept.
    if let Some(v) = map.get("allow_writable_parents") {
        return Err(writable_parents_migration(v, origin));
    }
    only_fields(map, TOP_LEVEL_FIELDS, origin)?;

    let version = match map.get("version") {
        Some(Value::Int(v)) => *v,
        Some(_) => {
            return Err(SinterError::schema(format!(
                "{}: version must be an integer",
                origin
            )))
        }
        None => {
            return Err(SinterError::schema(format!(
                "{}: missing required field version",
                origin
            )))
        }
    };
    if version != 1 {
        return Err(SinterError::schema(format!(
            "{}: unsupported recipe version {} (v0.1 requires version: 1)",
            origin, version
        )));
    }

    let mut vars = Vec::new();
    if let Some(v) = map.get("vars") {
        let vm = v
            .as_map()
            .ok_or_else(|| SinterError::schema(format!("{}: vars must be a map", origin)))?;
        let mut seen = std::collections::HashSet::new();
        for (name, decl) in vm {
            if !seen.insert(name.clone()) {
                return Err(SinterError::schema(format!(
                    "{}: duplicate variable {}",
                    origin, name
                )));
            }
            let dm = decl.as_map().ok_or_else(|| {
                SinterError::schema(format!(
                    "{}: variable {} must be a map with value",
                    origin, name
                ))
            })?;
            only_fields(dm, VAR_FIELDS, &format!("{}: variable {}", origin, name))?;
            vars.push(parse_var_decl(name, dm, origin)?);
        }
    }

    let mut includes = Vec::new();
    if let Some(v) = map.get("include") {
        let list = v
            .as_list()
            .ok_or_else(|| SinterError::schema(format!("{}: include must be a list", origin)))?;
        for item in list {
            match item {
                Value::Str(s) => includes.push(IncludeRef {
                    path: s.clone(),
                    origin: origin.to_string(),
                }),
                _ => {
                    return Err(SinterError::schema(format!(
                        "{}: include entries must be strings",
                        origin
                    )))
                }
            }
        }
    }

    let mut resources = Vec::new();
    if let Some(v) = map.get("resources") {
        let list = v
            .as_list()
            .ok_or_else(|| SinterError::schema(format!("{}: resources must be a list", origin)))?;
        for (idx, item) in list.iter().enumerate() {
            resources.push(parse_resource(item, origin, idx)?);
        }
    }

    let mut handlers = Vec::new();
    if let Some(v) = map.get("handlers") {
        let list = v
            .as_list()
            .ok_or_else(|| SinterError::schema(format!("{}: handlers must be a list", origin)))?;
        for (idx, item) in list.iter().enumerate() {
            handlers.push(parse_handler(item, origin, idx)?);
        }
    }

    let backup_timestamp = match map.get("backup").and_then(Value::as_map) {
        Some(b) => match b.get("timestamp") {
            None => None,
            Some(Value::Bool(t)) => Some(*t),
            Some(_) => {
                return Err(SinterError::schema(format!(
                    "{origin}: backup.timestamp must be true or false"
                )))
            }
        },
        None => None,
    };
    let backup = match map.get("backup") {
        None => BackupDecl::default(),
        Some(v) => parse_backup(v, origin)?,
    };
    let targets = match map.get("targets") {
        None => None,
        Some(v) => Some(parse_targets(v, origin)?),
    };
    // Recipe-wide default environment for `package`/`command` resources. A
    // resource's own `env` overrides these per variable name (see
    // `merge_recipe_env` in the model freeze step).
    let env = match map.get("env") {
        None | Some(Value::Null) => None,
        Some(v) => {
            validate_recipe_env(v, origin)?;
            Some(v.clone())
        }
    };

    let plugins = match map.get("plugins") {
        None => Vec::new(),
        Some(v) => parse_plugins(v, origin)?,
    };
    let probes = match map.get("probes") {
        None => Vec::new(),
        Some(v) => crate::probes::parse_decls(v, origin)?,
    };
    let checks = match map.get("checks") {
        None => Vec::new(),
        Some(v) => crate::checks::parse_decls(v, origin)?,
    };

    Ok(Document {
        path: path.to_path_buf(),
        version,
        vars,
        includes,
        resources,
        handlers,
        backup_paths: backup.paths,
        backup_stores: backup.stores,
        backup_timestamp,
        backup_recipients: backup.recipients,
        backup_encrypt: backup.encrypt,
        backup_resources: backup.for_resources,
        targets,
        env,
        plugins,
        probes,
        checks,
    })
}

/// The load error of the top-level `allow_writable_parents` (removed in
/// v1.22.0, safe-system-config-edit §5): it names the listed directories and
/// the per-resource form that replaced it.
fn writable_parents_migration(v: &Value, origin: &str) -> SinterError {
    let listed: Vec<String> = v
        .as_list()
        .map(|l| {
            l.iter()
                .filter_map(Value::as_str)
                .map(crate::diff::sanitize_line)
                .collect()
        })
        .unwrap_or_default();
    SinterError::schema(format!(
        "{}: allow_writable_parents was replaced in v1.22.0{}: declare accept_risk: \
         [writable-parent] on each resource that publishes a whole file directly in such a \
         directory and run with --accept-risk writable-parent",
        origin,
        if listed.is_empty() {
            String::new()
        } else {
            format!(" (it lists {})", listed.join(", "))
        }
    ))
}

/// `plugins: [{ id, version }, ...]`: a non-empty list of distinct plugin
/// ids, each with an exact `MAJOR.MINOR.PATCH` version. Where the plugins
/// come from is never part of a recipe (DESIGN §38.7).
fn parse_plugins(v: &Value, origin: &str) -> Result<Vec<crate::plugin::PluginRef>> {
    let bad = |why: &str| SinterError::schema(format!("{}: plugins: {}", origin, why));
    let list = match v {
        Value::List(l) if !l.is_empty() => l,
        _ => return Err(bad("must be a non-empty list of { id, version } maps")),
    };
    let mut out: Vec<crate::plugin::PluginRef> = Vec::new();
    for item in list {
        let m = item
            .as_map()
            .ok_or_else(|| bad("each entry must be a map with id and version"))?;
        only_fields(
            m,
            crate::ir::PLUGIN_REF_FIELDS,
            &format!("{} plugins entry", origin),
        )?;
        let field = |k: &str| match m.get(k) {
            Some(Value::Str(s)) => Ok(s.clone()),
            _ => Err(bad(&format!("{} must be a string", k))),
        };
        let (id, version) = (field("id")?, field("version")?);
        if !crate::plugin::verify::id_ok(&id) {
            return Err(bad("id must be [a-z][a-z0-9_]* (at most 32 bytes)"));
        }
        if !crate::plugin::verify::version_ok(&version) {
            return Err(bad("version must be MAJOR.MINOR.PATCH"));
        }
        if out.iter().any(|p| p.id == id) {
            return Err(bad(&format!("plugin {} is listed more than once", id)));
        }
        out.push(crate::plugin::PluginRef { id, version });
    }
    Ok(out)
}

/// Validate a recipe-level `env` map: string keys that are valid environment
/// variable names and not reserved by Sinter's command baseline, with string
/// values. The same rules a `command`/`package` `env` map follows.
fn validate_recipe_env(v: &Value, origin: &str) -> Result<()> {
    let m = v
        .as_map()
        .ok_or_else(|| SinterError::schema(format!("{}: env must be a map of strings", origin)))?;
    for (key, val) in m {
        let mut chars = key.chars();
        let valid = chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid {
            return Err(SinterError::schema(format!(
                "{}: invalid environment variable name {:?}",
                origin, key
            )));
        }
        if crate::model::RESERVED_ENV.contains(&key.as_str()) {
            return Err(SinterError::schema(format!(
                "{}: env name {} is reserved by the command baseline",
                origin, key
            )));
        }
        if !matches!(val, Value::Str(_)) {
            return Err(SinterError::schema(format!(
                "{}: env values must be strings",
                origin
            )));
        }
    }
    Ok(())
}

/// Parse the top-level `targets` declaration:
///
/// ```yaml
/// targets:
///   groups: [web]
///   hosts: [special01]
/// ```
///
/// At least one name is required; names are static (no interpolation) and
/// unique within each list.
fn parse_targets(v: &Value, origin: &str) -> Result<TargetSelector> {
    let ctx = format!("{}: targets", origin);
    let map = v.as_map().ok_or_else(|| {
        SinterError::schema(format!("{} must be a map with hosts and/or groups", ctx))
    })?;
    only_fields(map, TARGET_FIELDS, &ctx)?;
    let list = |key: &str| -> Result<Vec<String>> {
        let Some(v) = map.get(key) else {
            return Ok(Vec::new());
        };
        let items = v
            .as_list()
            .ok_or_else(|| SinterError::schema(format!("{}.{} must be a list", ctx, key)))?;
        let mut out: Vec<String> = Vec::new();
        for (i, item) in items.iter().enumerate() {
            let name = item.as_str().ok_or_else(|| {
                SinterError::schema(format!("{}.{}[{}] must be a string", ctx, key, i))
            })?;
            if !valid_name(name) {
                return Err(SinterError::schema(format!(
                    "{}.{}[{}]: invalid name {:?} (allowed: [A-Za-z0-9._-], start alphanumeric, max 64 chars)",
                    ctx, key, i, name
                )));
            }
            if out.iter().any(|n| n == name) {
                return Err(SinterError::schema(format!(
                    "{}.{}: duplicate name {}",
                    ctx, key, name
                )));
            }
            out.push(name.to_string());
        }
        Ok(out)
    };
    let sel = TargetSelector {
        hosts: list("hosts")?,
        groups: list("groups")?,
    };
    if sel.hosts.is_empty() && sel.groups.is_empty() {
        return Err(SinterError::schema(format!(
            "{} must name at least one host or group",
            ctx
        )));
    }
    Ok(sel)
}

/// Parse the top-level `backup` declaration:
///
/// ```yaml
/// backup:
///   directory: /var/backups/web      # optional: the store of this document's paths
///   paths:
///     - /etc/ssh/sshd_config
///     - path: /var/lib/pgsql/.pgpass  # optional: a store of its own
///       directory: /var/backups/pg
/// ```
///
/// Paths and stores are static target identifiers (DESIGN §4.9, §40.6): literal
/// canonical absolute paths, never interpolated. `/` is rejected because a
/// whole-root copy would contain the backup store itself.
#[allow(clippy::type_complexity)]
#[derive(Default)]
struct BackupDecl {
    paths: Vec<String>,
    stores: BTreeMap<String, String>,
    recipients: Vec<String>,
    encrypt: Vec<String>,
    for_resources: BTreeMap<String, Vec<String>>,
}

fn parse_backup(v: &Value, origin: &str) -> Result<BackupDecl> {
    let ctx = format!("{}: backup", origin);
    let map = v
        .as_map()
        .ok_or_else(|| SinterError::schema(format!("{} must be a map with paths", ctx)))?;
    only_fields(map, BACKUP_FIELDS, &ctx)?;
    let store = |v: &Value, what: String| -> Result<String> {
        let s = v
            .as_str()
            .ok_or_else(|| SinterError::schema(format!("{what} must be a string")))?;
        if s.contains("{{") || s.contains("}}") {
            return Err(SinterError::schema(format!(
                "{what} must be a static path; interpolation is not allowed"
            )));
        }
        crate::backup::validate_store_dir(s)
            .map_err(|e| SinterError::schema(format!("{what}: {}", e.message)))?;
        Ok(s.to_string())
    };
    let common = map
        .get("directory")
        .map(|d| store(d, format!("{ctx}.directory")))
        .transpose()?;
    let recipients = match map.get("recipients") {
        None => Vec::new(),
        Some(v) => crate::backup::parse_recipient_list(v)
            .map_err(|e| SinterError::schema(format!("{origin}: {e}")))?,
    };
    let mut encrypt = Vec::new();
    let list = match map.get("paths") {
        None => {
            return Err(SinterError::schema(format!(
                "{} is missing required field paths",
                ctx
            )))
        }
        Some(p) => p
            .as_list()
            .ok_or_else(|| SinterError::schema(format!("{}.paths must be a list", ctx)))?,
    };
    if list.is_empty() {
        return Err(SinterError::schema(format!(
            "{}.paths must not be empty",
            ctx
        )));
    }
    let mut out = Vec::new();
    let mut stores = BTreeMap::new();
    let mut for_resources: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (i, item) in list.iter().enumerate() {
        let mut ids: Option<Vec<String>> = None;
        let (p, own) = match item.as_map() {
            Some(entry) => {
                let at = format!("{}.paths[{}]", ctx, i);
                only_fields(entry, BACKUP_PATH_FIELDS, &at)?;
                let p = entry
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| SinterError::schema(format!("{at}.path must be a string")))?;
                let own = entry
                    .get("directory")
                    .map(|d| store(d, format!("{at}.directory")))
                    .transpose()?;
                match entry.get("encrypt") {
                    None | Some(Value::Bool(false)) => {}
                    Some(Value::Bool(true)) => encrypt.push(p.to_string()),
                    Some(_) => {
                        return Err(SinterError::schema(format!(
                            "{at}.encrypt must be true or false"
                        )))
                    }
                }
                // `resources`: the resource ids this backup is for. Literal
                // ids, at least one, each once.
                if let Some(r) = entry.get("resources") {
                    let bad = || {
                        SinterError::schema(format!(
                            "{at}.resources must be a non-empty list of resource ids"
                        ))
                    };
                    let l = r.as_list().ok_or_else(bad)?;
                    let mut out: Vec<String> = Vec::new();
                    for v in l {
                        let id = v.as_str().filter(|s| !s.is_empty()).ok_or_else(bad)?;
                        if id.contains("{{") || out.iter().any(|x| x == id) {
                            return Err(bad());
                        }
                        out.push(id.to_string());
                    }
                    if out.is_empty() {
                        return Err(bad());
                    }
                    ids = Some(out);
                }
                (p, own)
            }
            None => (
                item.as_str().ok_or_else(|| {
                    SinterError::schema(format!("{}.paths[{}] must be a string or a map", ctx, i))
                })?,
                None,
            ),
        };
        if p.contains("{{") || p.contains("}}") {
            return Err(SinterError::schema(format!(
                "{}.paths[{}] must be a static path; interpolation is not allowed",
                ctx, i
            )));
        }
        crate::paths::validate_path(p)
            .map_err(|e| SinterError::schema(format!("{}.paths[{}]: {}", ctx, i, e.message)))?;
        if p == "/" {
            return Err(SinterError::schema(format!(
                "{}.paths[{}]: the root directory cannot be backed up",
                ctx, i
            )));
        }
        out.push(p.to_string());
        if let Some(dir) = own.or_else(|| common.clone()) {
            stores.insert(p.to_string(), dir);
        }
        if let Some(ids) = ids {
            for_resources.insert(p.to_string(), ids);
        }
    }
    Ok(BackupDecl {
        paths: out,
        stores,
        recipients,
        encrypt,
        for_resources,
    })
}

fn parse_resource(item: &Value, origin: &str, idx: usize) -> Result<ResourceDecl> {
    let ctx = format!("{}: resources[{}]", origin, idx);
    let map = item
        .as_map()
        .ok_or_else(|| SinterError::schema(format!("{}: resource must be a map", ctx)))?;
    // The origin record of an expanded plugin resource is set by Core only
    // (plugin-platform §6.1.1): a recipe may not name it, at the resource
    // level or in `with`, whatever the type.
    let names_origin = map.contains_key(crate::plugin::v2::ORIGIN_KEY)
        || map
            .get("with")
            .and_then(Value::as_map)
            .is_some_and(|w| w.contains_key(crate::plugin::v2::ORIGIN_KEY));
    if names_origin {
        return Err(SinterError::schema(
            crate::plugin::reason::ReasonCode::SchemaRefused.msg(format!(
                "{}: {} is set by Sinter for resources expanded from a plugin and may not be written in a recipe",
                ctx,
                crate::plugin::v2::ORIGIN_KEY
            )),
        ));
    }
    only_fields(map, COMMON_RESOURCE_FIELDS, &ctx)?;

    let id = match map.get("id") {
        Some(Value::Str(s)) => s.clone(),
        _ => {
            return Err(SinterError::schema(format!(
                "{}: id is required and must be a string",
                ctx
            )))
        }
    };
    if id.is_empty() {
        return Err(SinterError::schema(format!(
            "{}: id must not be empty",
            ctx
        )));
    }
    if id.contains("{{") {
        return Err(SinterError::schema(format!(
            "{}: resource id must be a static literal, not an interpolated value",
            ctx
        )));
    }
    let type_ = match map.get("type") {
        Some(Value::Str(s)) => s.clone(),
        _ => {
            return Err(SinterError::schema(format!(
                "{}: type is required and must be a string",
                ctx
            )))
        }
    };
    let with = match map.get("with") {
        Some(v) => v
            .as_map()
            .ok_or_else(|| SinterError::schema(format!("{}: with must be a map", ctx)))?
            .clone(),
        None => BTreeMap::new(),
    };
    let when = match map.get("when") {
        None => None,
        Some(Value::Str(s)) => Some(s.clone()),
        Some(_) => {
            return Err(SinterError::schema(format!(
                "{}: when must be a string",
                ctx
            )))
        }
    };
    let loop_values = match map.get("loop") {
        None => None,
        Some(Value::List(l)) => Some(l.clone()),
        Some(_) => return Err(SinterError::schema(format!("{}: loop must be a list", ctx))),
    };
    let (depends_on, allow_skipped) =
        depends_list(map.get("depends_on"), &format!("{}: depends_on", ctx))?;
    let notify = string_list(map.get("notify"), &format!("{}: notify", ctx))?;
    let sensitive = match map.get("sensitive") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(SinterError::schema(format!(
                "{}: sensitive must be a boolean",
                ctx
            )))
        }
    };
    // v1.22.0 (DESIGN §1.6): a literal list of rule ids that apply to the
    // type, checked here, before anything is evaluated.
    let accept_risk = match map.get(crate::allowance::KEY) {
        None => Default::default(),
        Some(v) => crate::allowance::parse_declaration(v, &type_, &format!("{} ({})", ctx, id))?,
    };

    Ok(ResourceDecl {
        id,
        type_,
        with,
        when,
        loop_values,
        depends_on,
        allow_skipped,
        notify,
        sensitive,
        origin: origin.to_string(),
        accept_risk,
    })
}

fn parse_handler(item: &Value, origin: &str, idx: usize) -> Result<HandlerDecl> {
    let ctx = format!("{}: handlers[{}]", origin, idx);
    let map = item
        .as_map()
        .ok_or_else(|| SinterError::schema(format!("{}: handler must be a map", ctx)))?;
    // `type` is optional and defaults to `service`, so every recipe written
    // before handler types existed keeps its meaning. Any other value must be
    // one of the known types: an unknown or malformed type is refused here, at
    // validation, and is never frozen, queued by a notification or run.
    let kind = match map.get("type") {
        None => HandlerKind::Service,
        Some(Value::Str(s)) => HandlerKind::from_label(s).ok_or_else(|| {
            SinterError::schema(format!(
                "{}: unknown handler type {} (supported: service, ca_trust, command, plugin)",
                ctx,
                printable_token(s)
            ))
        })?,
        Some(_) => {
            return Err(SinterError::schema(format!(
                "{}: type must be a string",
                ctx
            )))
        }
    };
    // v1.22.0 (DESIGN §1.6): an allowance belongs to the resource whose
    // change needs it; a handler only runs what resources notified.
    if map.contains_key(crate::allowance::KEY) {
        return Err(SinterError::schema(format!(
            "{}: accept_risk is not allowed on a handler: declare it on the resource whose \
             change needs the allowance",
            ctx
        )));
    }
    only_fields(map, HANDLER_FIELDS, &ctx)?;
    let id = match map.get("id") {
        Some(Value::Str(s)) => s.clone(),
        _ => {
            return Err(SinterError::schema(format!(
                "{}: id is required and must be a string",
                ctx
            )))
        }
    };
    let sensitive = match map.get("sensitive") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(SinterError::schema(format!(
                "{}: sensitive must be a boolean",
                ctx
            )))
        }
    };
    // Each field belongs to a type, and a field on the wrong type is mistaken
    // and refused rather than ignored: `service` and `action` are the service
    // handler's, `with` is the command handler's. A `ca_trust` handler has none
    // of them (it refreshes the trust store with a fixed, OS-chosen tool).
    let foreign: &[&str] = match kind {
        HandlerKind::Service => &["with", "plugin", "op"],
        HandlerKind::CaTrust => &["service", "action", "with", "plugin", "op"],
        HandlerKind::Command => &["service", "action", "plugin", "op"],
        HandlerKind::Plugin => &["service", "action", "with"],
    };
    for f in foreign {
        if map.contains_key(*f) {
            return Err(SinterError::schema(format!(
                "{}: {} is not a field of a {} handler",
                ctx,
                f,
                kind.label()
            )));
        }
    }
    let (service, action) = if kind == HandlerKind::Service {
        let service = match map.get("service") {
            Some(Value::Str(s)) if s.is_empty() => {
                return Err(SinterError::schema(format!(
                    "{}: service must not be empty",
                    ctx
                )))
            }
            Some(Value::Str(s)) => s.clone(),
            _ => {
                return Err(SinterError::schema(format!(
                    "{}: service is required and must be a string",
                    ctx
                )))
            }
        };
        let action = match map.get("action") {
            Some(Value::Str(s)) if s == "restart" => HandlerAction::Restart,
            Some(Value::Str(s)) if s == "reload" => HandlerAction::Reload,
            _ => {
                return Err(SinterError::schema(format!(
                    "{}: action is required and must be restart or reload",
                    ctx
                )))
            }
        };
        (service, action)
    } else {
        // No unit, and a placeholder action that nothing reads.
        (String::new(), HandlerAction::Restart)
    };
    let command = if kind == HandlerKind::Command {
        Some(parse_command_handler(map.get("with"), &ctx, sensitive)?)
    } else {
        None
    };
    let plugin_op = if kind == HandlerKind::Plugin {
        let name = |key: &str| -> Result<String> {
            match map.get(key) {
                Some(Value::Str(s))
                    if !s.is_empty()
                        && s.len() <= 64
                        && s.bytes().all(|b| {
                            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'
                        }) =>
                {
                    Ok(s.clone())
                }
                _ => Err(SinterError::schema(format!(
                    "{}: a plugin handler needs {} (a plugin id or catalog operation name)",
                    ctx, key
                ))),
            }
        };
        Some((name("plugin")?, name("op")?))
    } else {
        None
    };
    Ok(HandlerDecl {
        id,
        kind,
        service,
        action,
        command,
        sensitive,
        origin: origin.to_string(),
        plugin_op,
    })
}

/// The `with` block of a `command` handler: `program` (an absolute path),
/// `args` and `timeout_seconds`, nothing else. Every value is static text. The
/// limits are the handler's own (DESIGN §4.3); the `command` resource keeps its
/// existing ones. A sensitive handler never has a value of its own echoed in an
/// error message.
fn parse_command_handler(
    with: Option<&Value>,
    ctx: &str,
    sensitive: bool,
) -> Result<CommandHandlerSpec> {
    let ctx = format!("{ctx}: with");
    let map = match with {
        Some(Value::Map(m)) => m,
        Some(_) => {
            return Err(SinterError::schema(format!(
                "{ctx} must be a map (program, args, timeout_seconds)"
            )))
        }
        None => {
            return Err(SinterError::schema(format!(
                "{}: a command handler needs a with block (program, args, timeout_seconds)",
                ctx.trim_end_matches(": with")
            )))
        }
    };
    only_fields(map, HANDLER_COMMAND_FIELDS, &ctx)?;
    let program = match map.get("program") {
        Some(Value::Str(p)) => p.clone(),
        _ => {
            return Err(SinterError::schema(format!(
                "{ctx}: program is required and must be a string"
            )))
        }
    };
    if let Err(e) = crate::paths::validate_path(&program) {
        return Err(SinterError::schema(if sensitive {
            format!("{ctx}: program must be a valid absolute path")
        } else {
            format!("{ctx}: program: {}", e.message)
        }));
    }
    if program == "/" {
        return Err(SinterError::schema(format!(
            "{ctx}: program must name a file, not the root directory"
        )));
    }
    reject_expression(&program, &ctx, "program")?;
    let args = match map.get("args") {
        None => Vec::new(),
        Some(Value::List(items)) => {
            if items.len() > HANDLER_MAX_ARGS {
                return Err(SinterError::schema(format!(
                    "{ctx}: args has {} entries; at most {HANDLER_MAX_ARGS} are allowed",
                    items.len()
                )));
            }
            let mut out = Vec::with_capacity(items.len());
            for (i, item) in items.iter().enumerate() {
                let Value::Str(a) = item else {
                    return Err(SinterError::schema(format!(
                        "{ctx}: args[{i}] must be a string"
                    )));
                };
                if a.contains('\0') {
                    return Err(SinterError::schema(format!(
                        "{ctx}: args[{i}] may not contain NUL"
                    )));
                }
                if a.len() > HANDLER_MAX_ARG_BYTES {
                    return Err(SinterError::schema(format!(
                        "{ctx}: args[{i}] is {} bytes; at most {HANDLER_MAX_ARG_BYTES} are allowed",
                        a.len()
                    )));
                }
                reject_expression(a, &ctx, "args")?;
                out.push(a.clone());
            }
            out
        }
        Some(_) => {
            return Err(SinterError::schema(format!(
                "{ctx}: args must be a list of strings"
            )))
        }
    };
    let timeout_secs = match map.get("timeout_seconds") {
        None => HANDLER_DEFAULT_TIMEOUT_SECS,
        Some(Value::Int(n)) if (1..=HANDLER_MAX_TIMEOUT_SECS as i64).contains(n) => *n as u64,
        Some(_) => {
            return Err(SinterError::schema(format!(
                "{ctx}: timeout_seconds must be an integer in 1..{HANDLER_MAX_TIMEOUT_SECS}"
            )))
        }
    };
    Ok(CommandHandlerSpec {
        program,
        args,
        timeout_secs,
    })
}

/// Handler values are static: a `{{ ... }}` would be run literally, which is
/// never what the author meant, so it is refused instead.
fn reject_expression(value: &str, ctx: &str, field: &str) -> Result<()> {
    if value.contains("{{") {
        return Err(SinterError::schema(format!(
            "{ctx}: {field} is static text in a handler; expressions ({{{{ ... }}}}) are not supported"
        )));
    }
    Ok(())
}

/// A recipe-supplied token for an error message: short and printable, or a
/// fixed placeholder, so an odd value cannot inject text into diagnostics.
fn printable_token(s: &str) -> String {
    if !s.is_empty() && s.chars().count() <= 64 && s.chars().all(|c| c.is_ascii_graphic()) {
        s.to_string()
    } else {
        "<invalid>".to_string()
    }
}

/// `depends_on`: a list whose entries are a resource id, or (v1.18.0 W1,
/// design §12.2) a map `{ id: <id>, allow_skipped: <bool> }`. Returns the
/// ids in order and the ids written with `allow_skipped: true`. An id listed
/// more than once where one of the entries is a map is refused (it could
/// otherwise be both plain and allow_skipped); plain duplicates keep their
/// old meaning.
fn depends_list(v: Option<&Value>, ctx: &str) -> Result<(Vec<String>, Vec<String>)> {
    let Some(v) = v else {
        return Ok((Vec::new(), Vec::new()));
    };
    let Value::List(l) = v else {
        return Err(SinterError::schema(format!("{}: must be a list", ctx)));
    };
    let mut ids = Vec::with_capacity(l.len());
    let mut allow = Vec::new();
    let mut mapped: Vec<String> = Vec::new();
    for item in l {
        let (id, allowed) = match item {
            Value::Str(s) => (s.clone(), false),
            Value::Map(m) => {
                only_fields(m, crate::ir::DEPENDS_ON_ENTRY_FIELDS, ctx)?;
                let id = match m.get("id") {
                    Some(Value::Str(s)) => s.clone(),
                    _ => {
                        return Err(SinterError::schema(format!(
                            "{}: an entry written as a map needs id, a string",
                            ctx
                        )))
                    }
                };
                let allowed = match m.get("allow_skipped") {
                    None => false,
                    Some(Value::Bool(b)) => *b,
                    Some(_) => {
                        return Err(SinterError::schema(format!(
                            "{}: allow_skipped must be a boolean",
                            ctx
                        )))
                    }
                };
                if ids.contains(&id) {
                    return Err(SinterError::schema(format!(
                        "{}: {} is listed more than once",
                        ctx,
                        printable_token(&id)
                    )));
                }
                mapped.push(id.clone());
                (id, allowed)
            }
            _ => {
                return Err(SinterError::schema(format!(
                    "{}: entries must be strings or {{ id, allow_skipped }} maps",
                    ctx
                )))
            }
        };
        if mapped.contains(&id) && ids.contains(&id) {
            return Err(SinterError::schema(format!(
                "{}: {} is listed more than once",
                ctx,
                printable_token(&id)
            )));
        }
        if allowed {
            allow.push(id.clone());
        }
        ids.push(id);
    }
    Ok((ids, allow))
}

fn string_list(v: Option<&Value>, ctx: &str) -> Result<Vec<String>> {
    match v {
        None => Ok(Vec::new()),
        Some(Value::List(l)) => {
            let mut out = Vec::with_capacity(l.len());
            for item in l {
                match item {
                    Value::Str(s) => out.push(s.clone()),
                    _ => {
                        return Err(SinterError::schema(format!(
                            "{}: entries must be strings",
                            ctx
                        )))
                    }
                }
            }
            Ok(out)
        }
        Some(_) => Err(SinterError::schema(format!("{}: must be a list", ctx))),
    }
}

pub fn only_fields(map: &BTreeMap<String, Value>, allowed: &[&str], ctx: &str) -> Result<()> {
    for k in map.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(SinterError::schema(format!("{}: unknown field {}", ctx, k)));
        }
    }
    Ok(())
}

#[cfg(test)]
mod ab1_d7_tests {
    use super::*;

    /// v1.18.0 AB1 D7: a recipe file larger than [`MAX_RECIPE_BYTES`] is
    /// refused (never truncated); one at the limit is read. A deeply nested
    /// TOML recipe is refused by the TOML front end's own recursion limit
    /// without exhausting the stack.
    #[test]
    fn recipe_size_and_toml_depth_are_bounded() {
        let d = tempfile::tempdir().unwrap();
        let big = d.path().join("big.yaml");
        let mut body = b"version: 1\n# ".to_vec();
        body.resize(MAX_RECIPE_BYTES as usize + 1, b'x');
        std::fs::write(&big, &body).unwrap();
        let e = parse_file_value(&big).unwrap_err();
        assert!(e.message.contains("larger than"), "{}", e.message);
        body.truncate(MAX_RECIPE_BYTES as usize - 1);
        body.push(b'\n');
        std::fs::write(&big, &body).unwrap();
        assert!(parse_file_value(&big).is_ok());
        let deep = d.path().join("deep.toml");
        std::fs::write(
            &deep,
            format!("x = {}1{}\n", "[".repeat(100_000), "]".repeat(100_000)),
        )
        .unwrap();
        assert!(parse_file_value(&deep).is_err());
        let bad = d.path().join("bad.yaml");
        std::fs::write(&bad, [b'a', b':', b' ', 0xff, b'\n']).unwrap();
        let e = parse_file_value(&bad).unwrap_err();
        assert!(e.message.contains("valid UTF-8"), "{}", e.message);
    }
}
