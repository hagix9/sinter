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
pub enum SensitiveValues<'k> {
    /// Not at all: only its name, type and layer. In this version a sensitive
    /// variable can only hold its recipe default (no file, bundle or `--var`
    /// can set it), so its value is part of the recipe, not of the variables.
    Omitted,
    /// As an HMAC with the controller key (local approval, DESIGN §43.4).
    Keyed(&'k [u8]),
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
                (true, SensitiveValues::Keyed(key)) => {
                    o["value_hmac"] = J::String(crate::risk::approval::keyed(
                        key,
                        &json!({"name": v.name, "value": value_json(&v.value)}),
                    ))
                }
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
            } else if default.type_name() != cv.value.type_name() {
                problems.push(format!(
                    "--var {name}: recipe {} declares {} {}, the command line gives {} {} (no conversion: quote a string, e.g. --var '{name}=\"...\"')",
                    u.label,
                    article(default.type_name()),
                    default.type_name(),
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

    #[test]
    fn article_matches_type_names() {
        assert_eq!(article("integer"), "an");
        assert_eq!(article("string"), "a");
    }
}
