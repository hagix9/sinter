//! Resolved variables (v1.18.0 V1, DESIGN §19.5, §19.6): where each value of
//! an execution came from (provenance), the resolved-variables digest that
//! binds the values a run applies, and `--var NAME=VALUE`.
//!
//! Nothing here contacts a host, and no message built here carries a value:
//! a `--var` value is read through the quiet parser of the variables files
//! (fixed descriptions and positions only), and provenance names layers and
//! files, never what they hold.

use crate::model::Model;
use crate::value::Value;
use serde_json::{json, Value as J};
use std::collections::BTreeSet;

/// The layer of a recipe's own default.
pub const LAYER_DEFAULT: &str = "recipe default";
/// The layer of `--var`.
pub const LAYER_COMMAND_LINE: &str = "command line";
/// The layer of the built-in `environment` variable (the name given to `--env`).
pub const LAYER_ENVIRONMENT: &str = "environment (--env)";
/// The variable name reserved for the environment when environments are used
/// (OD-V2, OD-V9).
pub const RESERVED_ENVIRONMENT: &str = "environment";

/// Most `--var` options of one command.
pub const MAX_CLI_VARS: usize = 64;
/// Largest `--var` value, in bytes.
pub const MAX_CLI_VAR_BYTES: usize = 64 * 1024;

/// Schema of the resolved-variables digest of one execution.
pub const DIGEST_SCHEMA: &str = "sinter-resolved-vars/1";
/// Schema of the resolved-variables digest of a run.
pub const RUN_DIGEST_SCHEMA: &str = "sinter-resolved-vars-run/1";

/// Where a variable's value came from, when it is not the recipe default.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VarSource {
    /// `bundle <label>`, `vars`, `groups.<g>`, `hosts.<h>`, `command line` or
    /// `environment (--env)`.
    pub layer: String,
    /// The variables or environment file of a file layer, as named.
    pub file: Option<String>,
    /// SHA-256 of that file's bytes.
    pub file_sha256: Option<String>,
    /// The layers this value overrides, lowest first (labels and files only).
    pub overridden: Vec<String>,
}

impl VarSource {
    /// The layer with its file, for display.
    pub fn shown(&self) -> String {
        match &self.file {
            Some(f) => format!("{} ({})", self.layer, f),
            None => self.layer.clone(),
        }
    }

    /// The built-in `environment` variable.
    pub fn is_environment(&self) -> bool {
        self.layer == LAYER_ENVIRONMENT
    }
}

/// The indefinite article for a [`Value::type_name`] ("an integer", "a string").
pub fn article(type_name: &str) -> &'static str {
    if type_name.starts_with(['a', 'e', 'i', 'o', 'u']) {
        "an"
    } else {
        "a"
    }
}

/// JSON of a value for a digest: maps sorted, floats as their shortest
/// decimal text (canonical JSON holds integers and strings only).
pub fn value_json(v: &Value) -> J {
    match v {
        Value::Null => J::Null,
        Value::Bool(b) => J::Bool(*b),
        Value::Int(i) => json!(i),
        Value::Float(f) => J::String(format!("{}", f)),
        Value::Str(s) => J::String(s.clone()),
        Value::List(l) => J::Array(l.iter().map(value_json).collect()),
        Value::Map(m) => J::Object(m.iter().map(|(k, v)| (k.clone(), value_json(v))).collect()),
    }
}

fn sha256_hex(b: &[u8]) -> String {
    crate::risk::approval::sha256_hex(b)
}

fn canonical(v: &J) -> String {
    crate::risk::approval::canonical(v)
}

/// The provenance entries of an execution's variables, by name, without any
/// value: `name`, `type`, `sensitive`, `layer`, `file`, `file_sha256`,
/// `overridden` and, for `--var`, `command_line: true`.
pub fn provenance(model: &Model) -> Vec<J> {
    model
        .vars
        .values()
        .map(|v| {
            let src = v.source.clone().unwrap_or_else(|| VarSource {
                layer: LAYER_DEFAULT.to_string(),
                ..Default::default()
            });
            let mut o = json!({
                "name": v.name,
                "type": v.value.type_name(),
                "sensitive": v.sensitive,
                "layer": src.layer,
                "file": src.file,
                "file_sha256": src.file_sha256,
                "overridden": src.overridden,
            });
            if src.layer == LAYER_COMMAND_LINE {
                o["command_line"] = J::Bool(true);
            }
            o
        })
        .collect()
}

/// How a sensitive value enters a digest.
#[derive(Clone, Copy)]
pub enum SensitiveValues {
    /// Not at all: only its name, type and layer. In this version a sensitive
    /// variable can only hold its recipe default (no file, bundle or `--var`
    /// can set it), so its value is part of the recipe, not of the variables.
    Omitted,
    // The keyed form a local approval used before LOW-3 stage 1 is gone: a
    // local approval binds the variables through [`approval_binding`] and
    // the typed canonical form of [`crate::canonical`].
}

/// The canonical object of the resolved-variables digest of one execution
/// (DESIGN §19.6): environment, recipe label, host and, for every variable
/// by name, its type, layer, file digest and value (a sensitive value per
/// `sensitive`).
pub fn digest_object(
    environment: Option<&str>,
    recipe: &str,
    host: &str,
    model: &Model,
    sensitive: SensitiveValues,
) -> J {
    let vars: Vec<J> = model
        .vars
        .values()
        .map(|v| {
            let src = v.source.clone().unwrap_or_else(|| VarSource {
                layer: LAYER_DEFAULT.to_string(),
                ..Default::default()
            });
            let mut o = json!({
                "name": v.name,
                "type": v.value.type_name(),
                "sensitive": v.sensitive,
                "layer": src.layer,
                "file_sha256": src.file_sha256,
            });
            match (v.sensitive, sensitive) {
                (false, _) => o["value"] = value_json(&v.value),
                (true, SensitiveValues::Omitted) => o["value"] = J::Null,
            }
            o
        })
        .collect();
    json!({
        "schema": DIGEST_SCHEMA,
        "environment": environment,
        "recipe": recipe,
        "host": host,
        "vars": vars,
    })
}

/// SHA-256 (hex) of [`digest_object`].
pub fn resolved_vars_digest(
    environment: Option<&str>,
    recipe: &str,
    host: &str,
    model: &Model,
    sensitive: SensitiveValues,
) -> String {
    sha256_hex(canonical(&digest_object(environment, recipe, host, model, sensitive)).as_bytes())
}

/// Schema of the tunnel's resolved-variables digest since v1.18.0 AB1
/// (request `sinter-operate-request/3`, approval body `sinter-approval/4`;
/// LOW-3 L3S1-L2): every value in the typed canonical form of
/// [`crate::canonical`] (type tags at every depth), the schema of every
/// typed variable and every Absent optional variable, as the local binding
/// ([`approval_binding`]) has them. The display digest ([`DIGEST_SCHEMA`],
/// `sinter vars`, run summaries) is unchanged.
pub const TUNNEL_DIGEST_SCHEMA: &str = "sinter-resolved-vars/2";

/// The tunnel's resolved-variables digest of one host
/// ([`TUNNEL_DIGEST_SCHEMA`]): unkeyed SHA-256 (neither the approver nor
/// the runner reads the controller key) over the environment, recipe label,
/// host and every variable entry in name order, Absent optional ones
/// included; a sensitive value is left out (`value` null: in this version a
/// sensitive variable can only hold its recipe default, and sensitive
/// resources are refused through the tunnel). `Err`: a value is nested too
/// deeply (the request is refused).
pub fn tunnel_vars_digest(
    environment: Option<&str>,
    recipe: &str,
    host: &str,
    model: &Model,
) -> Result<String, crate::canonical::TooDeep> {
    let schemas = &model.var_schemas;
    let mut entries: Vec<(String, J)> = Vec::new();
    for v in model.vars.values() {
        let mut e = binding_entry(v, schemas.get(&v.name).map(|s| &**s))?;
        if v.sensitive {
            e["value"] = J::Null;
        }
        entries.push((v.name.clone(), e));
    }
    for name in &model.absent_vars {
        entries.push((
            name.clone(),
            absent_entry(name, schemas.get(name).map(|s| &**s)),
        ));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let vars: Vec<J> = entries.into_iter().map(|(_, e)| e).collect();
    Ok(sha256_hex(
        canonical(&json!({
            "schema": TUNNEL_DIGEST_SCHEMA,
            "environment": environment,
            "recipe": recipe,
            "host": host,
            "vars": vars,
        }))
        .as_bytes(),
    ))
}

/// The digest of a run: every execution's digest, in run order.
pub fn run_digest(environment: Option<&str>, executions: &[(String, String, String)]) -> String {
    let list: Vec<J> = executions
        .iter()
        .map(|(recipe, host, d)| json!({"recipe": recipe, "host": host, "digest": d}))
        .collect();
    sha256_hex(
        canonical(&json!({
            "schema": RUN_DIGEST_SCHEMA,
            "environment": environment,
            "executions": list,
        }))
        .as_bytes(),
    )
}

/// Schema of the variables binding of a local approval (v1.18.0 LOW-3
/// stage 1, DESIGN §43.4): every local approval request and record holds one,
/// whatever options the plan ran with.
pub const APPROVAL_BINDING_SCHEMA: &str = "sinter-approval-vars/2";
const DOMAIN_SET: &str = "sinter-approval-vars/2 set";
const DOMAIN_VARIABLE: &str = "sinter-approval-vars/2 variable";
const DOMAIN_SENSITIVE: &str = "sinter-approval-vars/2 sensitive";
const DOMAIN_FILES: &str = "sinter-approval-vars/2 files";
/// Most names one mismatch message lists.
pub const MAX_NAMES_SHOWN: usize = 20;

/// The schemas of an execution's typed variables, by name (v1.18.0 V2,
/// [`crate::model::Model::var_schemas`]).
pub type VarSchemas = std::collections::BTreeMap<String, std::sync::Arc<crate::varschema::Schema>>;

/// One variable as a local approval binds it: name, type, sensitivity,
/// provenance (layer and file digest, OD-L3-4) and the typed value
/// ([`crate::canonical`]); for a typed variable also its schema (v1.18.0 V2,
/// design §6.8 I-4). Never written anywhere; only digested with the
/// controller key. An untyped variable's entry has no `schema` key, exactly
/// as LOW-3 stage 1 bound it.
fn binding_entry(
    v: &crate::model::VarDef,
    schema: Option<&crate::varschema::Schema>,
) -> Result<J, crate::canonical::TooDeep> {
    let src = v.source.clone().unwrap_or_else(|| VarSource {
        layer: LAYER_DEFAULT.to_string(),
        ..Default::default()
    });
    let mut e = json!({
        "name": v.name,
        "type": v.value.type_name(),
        "sensitive": v.sensitive,
        "layer": src.layer,
        "file_sha256": src.file_sha256,
        "value": crate::canonical::typed_json(&v.value)?,
    });
    if let Some(schema) = schema {
        e["schema"] = schema.binding_json();
    }
    Ok(e)
}

/// The entry of an `optional` variable no layer gave a value (v1.18.0 V2,
/// design §6.8 I-1): bound explicitly, never omitted. It has `absent: true`
/// and no `value`, `layer` or `file_sha256`, so it differs from the entry of
/// every value (`null` included: a variable is never null). Optional
/// variables are never sensitive (V2-D5) and always typed.
fn absent_entry(name: &str, schema: Option<&crate::varschema::Schema>) -> J {
    json!({
        "name": name,
        "absent": true,
        "type": schema.map(|s| s.ty.value_type_name()),
        "sensitive": false,
        "schema": schema.map(crate::varschema::Schema::binding_json),
    })
}

/// The variables binding of a local approval for one host (v1.18.0 LOW-3
/// stage 1, DESIGN §43.4, OD-L3-1 (a), OD-L3-4, OD-L3-5; v1.18.0 V2 design
/// §6.8 I-1, I-4):
///
/// * `schema`: [`APPROVAL_BINDING_SCHEMA`];
/// * `environment`: the name given to `--env`, or null;
/// * `variables`: how many variables the execution declares, Absent optional
///   ones included (0 is an explicit binding of "no variables", never an
///   omission);
/// * `digest`: keyed digest of the whole set: environment, host, every
///   variable (used or not, sensitive or not, Absent or not) with its type,
///   schema (typed variables), provenance and typed value, and every
///   variables or environment file consulted
///   ([`crate::model::Model::var_files`], digests only);
/// * `named`: for each non-sensitive variable (Absent ones included), by
///   name, a keyed digest of its entry, so a mismatch can name it (OD-L3-5);
/// * `sensitive_digest`: one keyed digest of all sensitive variables
///   together (their names are not listed: a mismatch there is reported
///   without a name);
/// * `files_digest`: keyed digest of the files consulted.
///
/// `schemas` holds the schema of every typed variable and `absent` the
/// Absent optional variables ([`crate::model::Model::var_schemas`],
/// [`crate::model::Model::absent_vars`]). A name both in `vars` and in
/// `absent` cannot come from a frozen model; it would be bound twice, which
/// [`check_approval_binding`] refuses (names strictly ordered), so it fails
/// closed.
///
/// Every digest is HMAC-SHA256 with the controller key
/// ([`crate::canonical::keyed_digest`], one domain each), so the request,
/// the record and every message hold no value and no unkeyed digest of one.
pub fn approval_binding(
    key: &[u8],
    environment: Option<&str>,
    host: &str,
    vars: &std::collections::BTreeMap<String, crate::model::VarDef>,
    schemas: &VarSchemas,
    absent: &BTreeSet<String>,
    files: &[crate::varsfile::FileRef],
) -> Result<J, crate::canonical::TooDeep> {
    use crate::canonical::keyed_digest;
    // Name order over both kinds; a name in both yields two entries.
    let mut entries: Vec<(&str, bool, J)> = Vec::with_capacity(vars.len() + absent.len());
    for v in vars.values() {
        let e = binding_entry(v, schemas.get(&v.name).map(|s| &**s))?;
        entries.push((v.name.as_str(), v.sensitive, e));
    }
    for name in absent {
        let e = absent_entry(name, schemas.get(name).map(|s| &**s));
        entries.push((name.as_str(), false, e));
    }
    entries.sort_by(|a, b| a.0.cmp(b.0));
    let mut all = Vec::with_capacity(entries.len());
    let mut sensitive = Vec::new();
    let mut named = Vec::new();
    for (name, is_sensitive, e) in entries {
        if is_sensitive {
            sensitive.push(e.clone());
        } else {
            named.push(json!({
                "name": name,
                "digest": keyed_digest(key, DOMAIN_VARIABLE, &e),
            }));
        }
        all.push(e);
    }
    let count = all.len();
    let files: Vec<J> = files
        .iter()
        .map(|f| json!({"environment": f.environment, "sha256": f.sha256}))
        .collect();
    let set = json!({
        "environment": environment,
        "host": host,
        "vars": all,
        "files": files,
    });
    Ok(json!({
        "schema": APPROVAL_BINDING_SCHEMA,
        "environment": environment,
        "variables": count,
        "digest": keyed_digest(key, DOMAIN_SET, &set),
        "named": named,
        "sensitive_digest": keyed_digest(key, DOMAIN_SENSITIVE, &J::Array(sensitive)),
        "files_digest": keyed_digest(key, DOMAIN_FILES, &J::Array(files)),
    }))
}

fn is_digest(v: &J) -> bool {
    v.as_str().is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}

/// Check the shape of a variables binding read from a request or record:
/// exactly the keys of [`approval_binding`], the current schema, digests of
/// 64 lowercase hex digits, valid and strictly ordered names. `Err` holds a
/// fixed description (no content of the binding).
pub fn check_approval_binding(v: &J) -> Result<(), &'static str> {
    let Some(o) = v.as_object() else {
        return Err("missing (every local approval binds the variables)");
    };
    let keys: BTreeSet<&str> = o.keys().map(String::as_str).collect();
    let want: BTreeSet<&str> = [
        "schema",
        "environment",
        "variables",
        "digest",
        "named",
        "sensitive_digest",
        "files_digest",
    ]
    .into_iter()
    .collect();
    if keys != want {
        return Err("malformed (unexpected or missing keys)");
    }
    if o["schema"] != APPROVAL_BINDING_SCHEMA {
        return Err("of an unsupported schema");
    }
    match &o["environment"] {
        J::Null => {}
        J::String(e) if crate::project::valid_environment_name(e) => {}
        _ => return Err("malformed (environment)"),
    }
    let Some(count) = o["variables"].as_u64() else {
        return Err("malformed (variables)");
    };
    if !is_digest(&o["digest"])
        || !is_digest(&o["sensitive_digest"])
        || !is_digest(&o["files_digest"])
    {
        return Err("malformed (digest)");
    }
    let Some(named) = o["named"].as_array() else {
        return Err("malformed (named)");
    };
    if named.len() as u64 > count {
        return Err("malformed (named)");
    }
    let mut last: Option<&str> = None;
    for n in named {
        let Some(e) = n.as_object() else {
            return Err("malformed (named)");
        };
        if e.len() != 2 || !is_digest(&e.get("digest").cloned().unwrap_or(J::Null)) {
            return Err("malformed (named)");
        }
        let Some(name) = e.get("name").and_then(J::as_str) else {
            return Err("malformed (named)");
        };
        if !crate::varsfile::valid_var_name(name) || last.is_some_and(|l| l >= name) {
            return Err("malformed (named)");
        }
        last = Some(name);
    }
    Ok(())
}

/// What differs between an approved binding and this run's (OD-L3-5): the
/// environment (names of environments are not secret), the names of the
/// non-sensitive variables whose entry differs or that only one side has,
/// that some sensitive variable differs (never which), and that the files
/// consulted differ. Never a value or a digest. When nothing can be told
/// apart safely, the whole set is reported as different. Both bindings must
/// have passed [`check_approval_binding`]. `now_sensitive` holds the names
/// this run's recipe declares sensitive: a name the approval listed that is
/// sensitive now is not shown (it counts as a sensitive difference).
pub fn binding_mismatch(approved: &J, now: &J, now_sensitive: &BTreeSet<String>) -> String {
    let mut parts = Vec::new();
    if approved["environment"] != now["environment"] {
        let shown = |v: &J| v.as_str().unwrap_or("(none)").to_string();
        parts.push(format!(
            "the environment differs (approved: {}, this run: {})",
            shown(&approved["environment"]),
            shown(&now["environment"])
        ));
    }
    let entries = |v: &J| -> std::collections::BTreeMap<String, String> {
        v["named"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|e| {
                        Some((
                            e["name"].as_str()?.to_string(),
                            e["digest"].as_str()?.to_string(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let (a, b) = (entries(approved), entries(now));
    let mut changed = Vec::new();
    let mut hidden = false;
    for (name, d) in &a {
        match b.get(name) {
            Some(e) if crate::risk::approval::same_digest(d, e) => {}
            Some(_) => changed.push(name.clone()),
            None if now_sensitive.contains(name) => hidden = true,
            None => changed.push(format!("{name} (only in the approval)")),
        }
    }
    for name in b.keys() {
        if !a.contains_key(name) {
            changed.push(format!("{name} (only in this run)"));
        }
    }
    if !changed.is_empty() {
        let more = changed.len().saturating_sub(MAX_NAMES_SHOWN);
        changed.truncate(MAX_NAMES_SHOWN);
        let mut list = changed.join(", ");
        if more > 0 {
            list.push_str(&format!(" and {more} more"));
        }
        parts.push(format!("variables differ: {list}"));
    }
    let digest_differs = |k: &str| {
        !crate::risk::approval::same_digest(
            approved[k].as_str().unwrap_or(""),
            now[k].as_str().unwrap_or(""),
        )
    };
    if hidden || digest_differs("sensitive_digest") {
        parts.push("a sensitive variable differs (not named)".to_string());
    }
    if digest_differs("files_digest") {
        parts.push(
            "the variables or environment files consulted differ (contents, set or order)"
                .to_string(),
        );
    }
    if parts.is_empty() {
        "the variables differ as a whole".to_string()
    } else {
        parts.join("; ")
    }
}

/// One `--var` option, checked on its own.
#[derive(Debug, Clone, PartialEq)]
pub struct CliVar {
    pub name: String,
    pub value: Value,
}

/// Parse every `--var NAME=VALUE` (OD-V7): `VALUE` is one YAML literal read
/// by the quiet parser of the variables files, so its type is exactly what
/// it is written as (`8080` an integer, `'"8080"'` a string; no conversion).
/// At most [`MAX_CLI_VARS`] options, a value of at most
/// [`MAX_CLI_VAR_BYTES`], a name once, never null. Every problem is
/// collected; no message carries a value, and a name is shown only when it is
/// a valid variable name.
pub fn parse_cli_vars(args: &[String]) -> Result<Vec<CliVar>, Vec<String>> {
    let mut problems = Vec::new();
    if args.len() > MAX_CLI_VARS {
        return Err(vec![format!(
            "--var is given {} times; at most {MAX_CLI_VARS} are allowed (use a variables file)",
            args.len()
        )]);
    }
    let mut out: Vec<CliVar> = Vec::new();
    let mut seen = BTreeSet::new();
    for (i, arg) in args.iter().enumerate() {
        let n = i + 1;
        let Some((name, text)) = arg.split_once('=') else {
            problems.push(format!(
                "--var #{n}: expected NAME=VALUE (the value is not shown)"
            ));
            continue;
        };
        if !crate::varsfile::valid_var_name(name) {
            problems.push(format!(
                "--var #{n}: (invalid name, not shown) (variable names match [A-Za-z0-9_], 1-128 characters)"
            ));
            continue;
        }
        if !seen.insert(name.to_string()) {
            problems.push(format!(
                "--var {name}: given more than once; give each variable once"
            ));
            continue;
        }
        if text.len() > MAX_CLI_VAR_BYTES {
            problems.push(format!(
                "--var {name}: the value is larger than {MAX_CLI_VAR_BYTES} bytes (64 KiB); use a variables file"
            ));
            continue;
        }
        if text.chars().any(char::is_control) {
            problems.push(format!(
                "--var {name}: the value contains a control character (one line only; the value is not shown)"
            ));
            continue;
        }
        // An empty value is no document at all: refused as null is.
        if text.trim().is_empty() {
            problems.push(format!(
                "--var {name}: the value may not be null or empty (write '\"\"' for an empty string)"
            ));
            continue;
        }
        let value = match crate::varsfile::parse_yaml_quiet(text) {
            Ok(v) => v,
            Err(e) => {
                problems.push(format!("--var {name}: {e}"));
                continue;
            }
        };
        if value.is_null() {
            problems.push(format!(
                "--var {name}: the value may not be null or empty (write '\"\"' for an empty string)"
            ));
            continue;
        }
        out.push(CliVar {
            name: name.to_string(),
            value,
        });
    }
    if problems.is_empty() {
        Ok(out)
    } else {
        Err(problems)
    }
}

/// The checks of `--var` against every recipe of the run, independent of the
/// hosts (DESIGN §19.5): a name no recipe of the run declares is an error
/// whatever `strict_vars` says (a name written on the command line is more
/// likely a mistake), so is a sensitive variable (the command line ends up in
/// shell history and process lists), the reserved `environment` (with or
/// without environments, OD-V9), and a value whose type differs from what a
/// declaring recipe declares. No value is shown.
pub fn cli_var_problems(
    units: &[crate::bundle::Loaded<crate::model::Prepared>],
    vars: &[CliVar],
) -> Vec<String> {
    let mut problems = Vec::new();
    for cv in vars {
        let name = cv.name.as_str();
        if name == RESERVED_ENVIRONMENT {
            problems.push(format!(
                "environment_reserved: --var {name}: the variable {name} holds the name given to --env and cannot be set"
            ));
            continue;
        }
        let mut declaring = 0;
        for u in units {
            let Some((_, default, sensitive)) = u.item.declared().find(|(n, _, _)| *n == name)
            else {
                continue;
            };
            declaring += 1;
            if sensitive {
                problems.push(format!(
                    "--var {name}: recipe {} declares it sensitive; a sensitive variable cannot be given on the command line",
                    u.label
                ));
            } else if default != cv.value.type_name() {
                problems.push(format!(
                    "--var {name}: recipe {} declares {} {}, the command line gives {} {} (no conversion: quote a string, e.g. --var '{name}=\"...\"')",
                    u.label,
                    article(default),
                    default,
                    article(cv.value.type_name()),
                    cv.value.type_name()
                ));
            }
        }
        if declaring == 0 {
            problems.push(format!(
                "--var {name}: no recipe of this run declares this variable"
            ));
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    const CANARY: &str = "CANARY_v1_cli_value_7f3e";

    #[test]
    fn values_keep_the_type_they_are_written_as() {
        let v = parse_cli_vars(&args(&[
            "port=8080",
            "name=\"8080\"",
            "ratio=1.5",
            "on=true",
            "list=[a, 1]",
            "map={k: v}",
            "plain=web",
        ]))
        .unwrap();
        let t: Vec<(&str, &str)> = v
            .iter()
            .map(|c| (c.name.as_str(), c.value.type_name()))
            .collect();
        assert_eq!(
            t,
            vec![
                ("port", "integer"),
                ("name", "string"),
                ("ratio", "float"),
                ("on", "boolean"),
                ("list", "list"),
                ("map", "map"),
                ("plain", "string"),
            ]
        );
    }

    #[test]
    fn every_problem_is_listed_and_no_value_is_shown() {
        let secret_name = format!("{CANARY}-x");
        let e = parse_cli_vars(&args(&[
            &format!("{secret_name}=1"),
            &format!("noeq{CANARY}"),
            "a=1",
            &format!("a={CANARY}"),
            "n=",
            "z=~",
            &format!("c=x\n{CANARY}"),
            &format!("y=[{CANARY}"),
            "k=&anchor x",
        ]))
        .unwrap_err();
        let all = e.join("\n");
        assert!(!all.contains(CANARY), "{all}");
        assert!(all.contains("(invalid name, not shown)"), "{all}");
        assert!(all.contains("expected NAME=VALUE"), "{all}");
        assert!(all.contains("--var a: given more than once"), "{all}");
        assert!(all.contains("--var n: the value may not be null"), "{all}");
        assert!(all.contains("--var z: the value may not be null"), "{all}");
        assert!(
            all.contains("--var c: the value contains a control"),
            "{all}"
        );
        assert!(all.contains("--var y: YAML syntax error"), "{all}");
        assert!(
            all.contains("--var k: unsupported or invalid YAML"),
            "{all}"
        );
        assert_eq!(e.len(), 8, "{all}");
    }

    #[test]
    fn at_most_64_options_and_64_kib_per_value() {
        let ok: Vec<String> = (0..MAX_CLI_VARS).map(|i| format!("v{i}=1")).collect();
        assert_eq!(parse_cli_vars(&ok).unwrap().len(), 64);
        let mut over = ok.clone();
        over.push("v64=1".into());
        let e = parse_cli_vars(&over).unwrap_err();
        assert!(e[0].contains("given 65 times"), "{e:?}");
        let exact = format!("s=\"{}\"", "x".repeat(MAX_CLI_VAR_BYTES - 2));
        assert_eq!(exact.len() - 2, MAX_CLI_VAR_BYTES);
        assert!(parse_cli_vars(&[exact]).is_ok());
        let big = format!("s=\"{}\"", "x".repeat(MAX_CLI_VAR_BYTES - 1));
        let e = parse_cli_vars(&[big]).unwrap_err();
        assert!(e[0].contains("larger than 65536 bytes"), "{e:?}");
        assert!(!e[0].contains("xxxx"));
    }

    // ---- LOW-3 stage 1: the variables binding of a local approval ----

    use crate::model::VarDef;
    use crate::varsfile::FileRef;
    use std::collections::BTreeMap;

    const KEY: [u8; 32] = [42u8; 32];

    fn var(name: &str, value: Value, sensitive: bool, source: Option<VarSource>) -> VarDef {
        VarDef {
            name: name.to_string(),
            value,
            sensitive,
            required: false,
            origin: "r.yaml".to_string(),
            source,
        }
    }

    fn set(vars: Vec<VarDef>) -> BTreeMap<String, VarDef> {
        vars.into_iter().map(|v| (v.name.clone(), v)).collect()
    }

    fn bind(vars: &BTreeMap<String, VarDef>, files: &[FileRef]) -> J {
        approval_binding(
            &KEY,
            None,
            "web01",
            vars,
            &Default::default(),
            &Default::default(),
            files,
        )
        .unwrap()
    }

    #[test]
    fn binding_separates_types_at_every_depth() {
        let s = |x: &str| Value::Str(x.into());
        let values = vec![
            Value::Null,
            s(""),
            s("1"),
            Value::Int(1),
            Value::Float(1.0),
            Value::Bool(true),
            Value::List(vec![]),
            Value::Map(BTreeMap::new()),
            Value::List(vec![Value::Float(1.5)]),
            Value::List(vec![s("1.5")]),
            Value::List(vec![Value::Int(1)]),
            Value::List(vec![s("1")]),
            Value::Map([("k".to_string(), Value::Null)].into()),
            Value::Map([("k".to_string(), s(""))].into()),
            Value::Float(0.0),
            Value::Float(-0.0),
        ];
        let digests: Vec<String> = values
            .iter()
            .map(|v| bind(&set(vec![var("x", v.clone(), false, None)]), &[])["digest"].to_string())
            .collect();
        for (i, a) in digests.iter().enumerate() {
            for (j, b) in digests.iter().enumerate() {
                assert!(i == j || a != b, "{:?} and {:?}", values[i], values[j]);
            }
        }
        // Absent (undeclared) differs from null and from the empty string.
        let none = bind(&BTreeMap::new(), &[]);
        assert!(!digests.contains(&none["digest"].to_string()));
        assert_eq!(none["variables"], 0);
    }

    #[test]
    fn binding_covers_environment_provenance_files_and_sensitive_values() {
        let base = set(vec![
            var("port", Value::Int(80), false, None),
            var("token", Value::Str("s3cret".into()), true, None),
        ]);
        let b0 = bind(&base, &[]);
        assert!(check_approval_binding(&b0).is_ok(), "{b0}");
        assert_eq!(
            b0["named"].as_array().unwrap().len(),
            1,
            "sensitive not named"
        );
        // Environment.
        let env = approval_binding(
            &KEY,
            Some("prod"),
            "web01",
            &base,
            &Default::default(),
            &Default::default(),
            &[],
        )
        .unwrap();
        assert_ne!(env["digest"], b0["digest"]);
        assert_eq!(env["environment"], "prod");
        // Another host.
        assert_ne!(
            approval_binding(
                &KEY,
                None,
                "web02",
                &base,
                &Default::default(),
                &Default::default(),
                &[]
            )
            .unwrap()["digest"],
            b0["digest"]
        );
        // Provenance: same value from a file layer (OD-L3-4).
        let mut from_file = base.clone();
        from_file.get_mut("port").unwrap().source = Some(VarSource {
            layer: "vars".into(),
            file: Some("v.yaml".into()),
            file_sha256: Some("ab".repeat(32)),
            overridden: vec![],
        });
        let b1 = bind(&from_file, &[]);
        assert_ne!(b1["digest"], b0["digest"]);
        assert_ne!(b1["named"], b0["named"]);
        assert_eq!(b1["sensitive_digest"], b0["sensitive_digest"]);
        // A sensitive value: only the sensitive and whole digests move.
        let mut sens = base.clone();
        sens.get_mut("token").unwrap().value = Value::Str("other".into());
        let b2 = bind(&sens, &[]);
        assert_ne!(b2["digest"], b0["digest"]);
        assert_eq!(b2["named"], b0["named"]);
        assert_ne!(b2["sensitive_digest"], b0["sensitive_digest"]);
        // Files consulted: contents, order and the environment mark.
        let f = |sha: &str, environment: bool| FileRef {
            path: "x.yaml".into(),
            sha256: sha.repeat(32),
            environment,
        };
        let one = bind(&base, &[f("01", false)]);
        assert_ne!(one["digest"], b0["digest"]);
        assert_ne!(one["files_digest"], b0["files_digest"]);
        assert_eq!(one["named"], b0["named"]);
        let ab = bind(&base, &[f("01", false), f("02", false)]);
        let ba = bind(&base, &[f("02", false), f("01", false)]);
        assert_ne!(ab["digest"], ba["digest"]);
        assert_ne!(one["digest"], bind(&base, &[f("01", true)])["digest"]);
        // The path a file is named by is not bound, only its bytes.
        let mut moved = f("01", false);
        moved.path = "elsewhere/x.yaml".into();
        assert_eq!(one["digest"], bind(&base, &[moved])["digest"]);
        // Keyed: another key, other digests.
        let k2 = approval_binding(
            &[1u8; 32],
            None,
            "web01",
            &base,
            &Default::default(),
            &Default::default(),
            &[],
        )
        .unwrap();
        assert_ne!(k2["digest"], b0["digest"]);
        assert_ne!(k2["named"], b0["named"]);
        // Deterministic.
        assert_eq!(bind(&base, &[]), b0);
    }

    #[test]
    fn binding_holds_no_value_and_no_unkeyed_digest() {
        let secret = "LOW3_UNIT_SECRET_CANARY";
        let plain = "LOW3_UNIT_PLAIN_CANARY";
        let vars = set(vec![
            var("a", Value::Str(plain.into()), false, None),
            var("t", Value::Str(secret.into()), true, None),
            var("flag", Value::Bool(true), false, None),
        ]);
        let text = bind(&vars, &[]).to_string();
        assert!(!text.contains(secret) && !text.contains(plain));
        for v in [
            Value::Str(secret.into()),
            Value::Str(plain.into()),
            Value::Bool(true),
        ] {
            let typed = crate::canonical::canonical_value(&v).unwrap();
            assert!(!text.contains(&crate::risk::approval::sha256_hex(typed.as_bytes())));
        }
        assert!(!text.contains(&crate::risk::approval::sha256_hex(b"true")));
        // The sensitive name is not listed.
        assert!(!text.contains("\"t\""), "{text}");
    }

    #[test]
    fn binding_shape_is_checked_strictly() {
        let good = bind(&set(vec![var("a", Value::Int(1), false, None)]), &[]);
        assert!(check_approval_binding(&good).is_ok());
        let edit = |f: &dyn Fn(&mut J)| {
            let mut b = good.clone();
            f(&mut b);
            check_approval_binding(&b)
        };
        assert!(check_approval_binding(&J::Null)
            .unwrap_err()
            .contains("missing"));
        assert!(edit(&|b| b["schema"] = json!("sinter-approval-vars/1")).is_err());
        assert!(edit(&|b| b["extra"] = json!(1)).is_err());
        assert!(edit(&|b| {
            b.as_object_mut().unwrap().remove("files_digest");
        })
        .is_err());
        assert!(edit(&|b| b["digest"] = json!("AB".repeat(32))).is_err());
        assert!(edit(&|b| b["digest"] = json!("ab")).is_err());
        assert!(edit(&|b| b["environment"] = json!("bad name")).is_err());
        assert!(edit(&|b| b["environment"] = json!(3)).is_err());
        assert!(edit(&|b| b["variables"] = json!(-1)).is_err());
        assert!(
            edit(&|b| b["variables"] = json!(0)).is_err(),
            "more named than variables"
        );
        assert!(edit(&|b| b["named"][0]["name"] = json!("bad-name!")).is_err());
        assert!(edit(&|b| b["named"][0]["extra"] = json!(1)).is_err());
        let two = bind(
            &set(vec![
                var("a", Value::Int(1), false, None),
                var("b", Value::Int(1), false, None),
            ]),
            &[],
        );
        assert!(check_approval_binding(&two).is_ok());
        let mut swapped = two.clone();
        swapped["named"].as_array_mut().unwrap().reverse();
        assert!(
            check_approval_binding(&swapped).is_err(),
            "names out of order"
        );
        let mut dup = two.clone();
        dup["named"][1] = dup["named"][0].clone();
        assert!(check_approval_binding(&dup).is_err(), "a name twice");
    }

    #[test]
    fn mismatch_names_only_what_is_safe() {
        let vars = |a: i64, t: &str, extra: bool| {
            let mut v = vec![
                var("a", Value::Int(a), false, None),
                var("b", Value::Int(2), false, None),
                var("db_token", Value::Str(t.into()), true, None),
            ];
            if extra {
                v.push(var("c", Value::Int(3), false, None));
            }
            set(v)
        };
        let none = BTreeSet::new();
        let base = bind(&vars(1, "s1", false), &[]);
        let m = binding_mismatch(&base, &bind(&vars(9, "s1", false), &[]), &none);
        assert_eq!(m, "variables differ: a");
        let m = binding_mismatch(&base, &bind(&vars(1, "s2", false), &[]), &none);
        assert_eq!(m, "a sensitive variable differs (not named)");
        assert!(!m.contains("db_token") && !m.contains("s1") && !m.contains("s2"));
        let m = binding_mismatch(&base, &bind(&vars(1, "s1", true), &[]), &none);
        assert_eq!(m, "variables differ: c (only in this run)");
        let m = binding_mismatch(&bind(&vars(1, "s1", true), &[]), &base, &none);
        assert_eq!(m, "variables differ: c (only in the approval)");
        let env = approval_binding(
            &KEY,
            Some("prod"),
            "web01",
            &vars(1, "s1", false),
            &Default::default(),
            &Default::default(),
            &[],
        )
        .unwrap();
        let m = binding_mismatch(&base, &env, &none);
        assert_eq!(
            m,
            "the environment differs (approved: (none), this run: prod)"
        );
        let f = FileRef {
            path: "x".into(),
            sha256: "0".repeat(64),
            environment: false,
        };
        let m = binding_mismatch(&base, &bind(&vars(1, "s1", false), &[f]), &none);
        assert!(m.contains("files consulted differ"), "{m}");
        // A variable that became sensitive is not named.
        let mut became = vars(1, "s1", false);
        became.get_mut("a").unwrap().sensitive = true;
        let sens_now: BTreeSet<String> = ["a".to_string(), "db_token".to_string()].into();
        let m = binding_mismatch(&base, &bind(&became, &[]), &sens_now);
        assert_eq!(m, "a sensitive variable differs (not named)");
        // Nothing to tell apart: the whole set.
        let mut whole = base.clone();
        whole["digest"] = json!("0".repeat(64));
        assert_eq!(
            binding_mismatch(&base, &whole, &none),
            "the variables differ as a whole"
        );
        // At most MAX_NAMES_SHOWN names.
        let many = |v: i64| {
            set((0..30)
                .map(|i| var(&format!("v{i:02}"), Value::Int(v), false, None))
                .collect())
        };
        let m = binding_mismatch(&bind(&many(1), &[]), &bind(&many(2), &[]), &none);
        assert!(m.ends_with(" and 10 more"), "{m}");
        assert_eq!(m.matches(", ").count(), MAX_NAMES_SHOWN - 1);
    }

    #[test]
    fn too_deep_values_are_refused_not_truncated() {
        let mut v = Value::Int(1);
        for _ in 0..=crate::canonical::MAX_DEPTH {
            v = Value::List(vec![v]);
        }
        let e = approval_binding(
            &KEY,
            None,
            "h",
            &set(vec![var("x", v, false, None)]),
            &Default::default(),
            &Default::default(),
            &[],
        )
        .unwrap_err();
        assert!(e.to_string().contains("not shown"));
    }

    #[test]
    fn article_matches_type_names() {
        assert_eq!(article("integer"), "an");
        assert_eq!(article("string"), "a");
    }
}
