//! Change records and digest v2 (ADR 0005 §4.2, §11 H-3, M-2).
//!
//! Digest v2 is unkeyed SHA-256 over canonical JSON: neither the runner nor
//! the approver ever reads `approval.key` (HMAC is never used for tunnel
//! approvals), and every sensitive resource is refused through the tunnel,
//! so no digest of secret material exists.
//!
//! A change record is `{id, type, class, desired, observed, steps}`:
//! `desired` and `class` come from the frozen model alone (the approver
//! recomputes them locally from the verified recipe and variables);
//! `observed` is the plan outcome of the host (change label, flags and the
//! full diff), without message text; `steps` is empty for the types offered
//! through the tunnel in v1.17.0 (connection-risk types, whose planned
//! operations are steps, are refused). `change_digest` is the SHA-256 of the
//! canonical record.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value as J};

use super::err;
use crate::error::Result;
use crate::model::{FrozenResource, Model};
use crate::result::{DiffBody, ResourceResult};
use crate::value::Value;

/// JSON of a recipe value (maps sorted, as `BTreeMap`).
pub fn value_json(v: &Value) -> J {
    match v {
        Value::Null => J::Null,
        Value::Bool(b) => J::Bool(*b),
        Value::Int(i) => json!(i),
        // Floats as their shortest decimal text: canonical JSON holds integers
        // and strings only.
        Value::Float(f) => J::String(format!("{}", f)),
        Value::Str(s) => J::String(s.clone()),
        Value::List(l) => J::Array(l.iter().map(value_json).collect()),
        Value::Map(m) => J::Object(m.iter().map(|(k, v)| (k.clone(), value_json(v))).collect()),
    }
}

/// The normalized declared fields of a resource, and (since v1.17.1,
/// audit H-1) under `resolved` the value that is applied for every
/// identifier the policy checks whose declared text contains an
/// interpolation: the frozen `path`, and the frozen `name` of a `package`
/// or `service`. The approver is shown it and the policy reads it
/// ([`super::policy::applied_path`]); it is part of the change digest.
/// Absent when no such field is interpolated (the record is then the same
/// as before).
pub fn desired(r: &FrozenResource) -> J {
    let with: Map<String, J> = r
        .with
        .iter()
        .map(|(k, v)| (k.clone(), value_json(v)))
        .collect();
    let mut d = json!({
        "with": with,
        "when": r.when,
        "depends_on": r.depends_on,
        "notify": r.notify,
        "loop_index": r.loop_index,
    });
    // C-3 (v1.18.0 P1): the origin record of an expanded resource is part of
    // its digest entry (plugin-platform §6.1.1, §8.4). Absent for every other
    // resource, so their digests are unchanged.
    if let Some(o) = &r.plugin_origin {
        d["plugin_origin"] = o.to_json();
    }
    let resolved = resolved(r);
    if !resolved.is_empty() {
        d["resolved"] = J::Object(resolved);
    }
    d
}

/// H-1: the applied values of the interpolated identifiers (see
/// [`desired`]). A missing frozen value is shown as `null` (and refused by
/// the policy).
fn resolved(r: &FrozenResource) -> Map<String, J> {
    let interpolated = |k: &str| match r.with.get(k) {
        Some(Value::Str(s)) => crate::expressions::has_interpolation(s),
        _ => false,
    };
    let mut m = Map::new();
    if interpolated("path") {
        m.insert("path".into(), json!(r.path));
    }
    if interpolated("name") {
        match r.type_.as_str() {
            "package" => {
                m.insert("name".into(), json!(r.package_name));
            }
            "service" => {
                m.insert("name".into(), json!(r.service_name));
            }
            _ => {}
        }
    }
    // v1.20.0: the `mode` resolved from variables and the loop item. Only
    // when it is written as an expression, so every other digest is unchanged
    // (the tunnel refuses such a mode; `super::policy`).
    if r.mode_is_expression() {
        m.insert("mode".into(), json!(r.mode.as_ref().map(value_json)));
    }
    m
}

/// Unkeyed model digest: every resource's id, type, fields, condition,
/// dependencies, notifications, sensitivity and loop position, and every
/// handler's id, kind, unit, action and command.
pub fn model_digest(model: &Model) -> String {
    let resources: Vec<J> = model
        .resources
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "type": r.type_,
                "desired": desired(r),
                "sensitive": r.sensitive || r.derived_sensitive,
                "loop_item": r.loop_item.as_ref().map(value_json),
            })
        })
        .collect();
    let handlers: Vec<J> = model
        .handlers
        .iter()
        .map(|h| {
            json!({
                "id": h.id,
                "kind": format!("{:?}", h.kind),
                "service": h.service,
                "action": h.action_label(),
                "command": h.command.as_ref().map(|c| format!("{:?}", c)),
                "plugin_op": h.plugin_op,
            })
        })
        .collect();
    // Which copies are encrypted, and to whom, is part of what is approved; a
    // path without either keeps the form it always had.
    let backups: Vec<J> = model
        .backups
        .iter()
        .map(|b| match model.backup_recipients.get(b) {
            None if !model.backup_encrypt.contains(b) => json!(b),
            to => json!({"path": b, "recipients": to, "encrypt": model.backup_encrypt.contains(b)}),
        })
        .collect();
    super::digest(&json!({"resources": resources, "handlers": handlers, "backups": backups}))
}

/// The plan outcome of a resource, without message text, and (since
/// v1.18.0 AB1, request `/3`) what it binds for the apply: its applied
/// digest and inputs digest, unkeyed ([`crate::approved_plan`]); `null` for
/// a resource the plan did not dispatch or did not evaluate, or whose
/// applied content could not be determined (the approver refuses a
/// dispatched one without it, and the runner never runs it).
pub fn observed(r: &ResourceResult, entry: &crate::approved_plan::ApprovedResource) -> J {
    let diff = r.diff.as_ref().map(|d| match &d.body {
        DiffBody::Text { removed, added } => {
            json!({"kind": "text", "removed": removed, "added": added})
        }
        DiffBody::Summary { current, desired } => {
            json!({"kind": "summary", "current": current, "desired": desired})
        }
        DiffBody::Redacted => json!({"kind": "redacted"}),
    });
    json!({
        "change": r.change.label(),
        "unknown": r.unknown,
        "execution": r.execution.label(),
        "disposition": r.disposition.label(),
        "diff": diff,
        "applied_digest": entry.applied_digest,
        "inputs_digest": entry.inputs_digest,
    })
}

/// The record without its digest.
pub fn record(
    res: &FrozenResource,
    rr: &ResourceResult,
    entry: &crate::approved_plan::ApprovedResource,
) -> J {
    json!({
        "id": res.id,
        "type": res.type_,
        "class": super::policy::class_of(res),
        "desired": desired(res),
        "observed": observed(rr, entry),
        "steps": J::Array(Vec::new()),
    })
}

/// SHA-256 of the canonical `{id, type, class, desired, observed, steps}` of
/// a record (any other key is ignored).
pub fn change_digest(rec: &J) -> String {
    super::digest(&json!({
        "id": rec["id"],
        "type": rec["type"],
        "class": rec["class"],
        "desired": rec["desired"],
        "observed": rec["observed"],
        "steps": rec["steps"],
    }))
}

/// The plan of one host: model digest and every record with its digest.
/// The plan must have made unkeyed applied digests
/// ([`crate::engine::Engine::with_approval_binding`] with
/// [`crate::approved_plan::Binding::Unkeyed`]); any other is refused.
pub fn host_plan(
    host: &str,
    model: &Model,
    report: &crate::engine::RunReport,
    resolved_vars_digest: &str,
) -> Result<J> {
    if report.binding_kind != Some(crate::approved_plan::BindingKind::Unkeyed)
        || report.applied_digests.is_none()
    {
        return Err(err(
            "the plan made no unkeyed applied digests; a tunnel request needs them",
        ));
    }
    let unkeyed = crate::approved_plan::Binding::Unkeyed;
    let by_id: BTreeMap<&str, &ResourceResult> = report
        .resources
        .iter()
        .map(|r| (r.id.as_str(), r))
        .collect();
    let mut resources = Vec::with_capacity(model.resources.len());
    for res in &model.resources {
        let rr = by_id
            .get(res.id.as_str())
            .ok_or_else(|| err(format!("{}: missing from the plan", res.id)))?;
        let inputs = report
            .resource_inputs
            .get(&res.id)
            .map(|i| unkeyed.inputs(i));
        let entry = crate::approved_plan::entry_of(
            rr,
            report,
            inputs,
            crate::approved_plan::BindingKind::Unkeyed,
        );
        let mut rec = record(res, rr, &entry);
        rec["change_digest"] = J::String(change_digest(&rec));
        resources.push(rec);
    }
    if report.resources.len() != model.resources.len() {
        return Err(err("the plan and the model list different resources"));
    }
    Ok(json!({
        "host": host,
        "model_digest": model_digest(model),
        "resolved_vars_digest": resolved_vars_digest,
        "resources": resources,
        "handlers_pending": report.handlers_pending,
    }))
}

/// Whether a high-risk resource is in a host plan.
pub fn has_high(plan: &J) -> bool {
    plan["resources"]
        .as_array()
        .map(|a| a.iter().any(|r| r["class"] == "high"))
        .unwrap_or(false)
}

/// A private staging directory for recipe text (0700, removed on drop).
pub struct Stage {
    dir: tempfile::TempDir,
}

impl Stage {
    pub fn new() -> Result<Stage> {
        let dir = tempfile::Builder::new()
            .prefix("sinter-op-")
            .tempdir()
            .map_err(|e| err(format!("cannot create a staging directory: {}", e.kind())))?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .map_err(|e| err(format!("cannot secure the staging directory: {}", e)))?;
        Ok(Stage { dir })
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    fn write(&self, name: &str, text: &str) -> Result<PathBuf> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let p = self.dir.path().join(name);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
            .map_err(|e| err(format!("cannot stage {}: {}", name, e)))?;
        f.write_all(text.as_bytes())
            .map_err(|e| err(format!("cannot stage {}: {}", name, e)))?;
        Ok(p)
    }
}

/// The extension of a published recipe or variables file name.
fn ext(name: &str) -> Result<&'static str> {
    if name.ends_with(".yaml") || name.ends_with(".yml") {
        Ok("yaml")
    } else if name.ends_with(".toml") {
        Ok("toml")
    } else {
        Err(err(format!(
            "{}: a recipe or variables file name ends in .yaml, .yml or .toml",
            name
        )))
    }
}

/// Load the model of `host` alone: [`load_for_hosts`] with `host` as the
/// only policy target and the only requested host (so every other `hosts`
/// entry of the variables file is refused). The request tool, the approver
/// and the runner use [`load_for_hosts`] with the whole policy.
pub fn load_for_host(
    recipe_name: &str,
    recipe_text: &str,
    vars: Option<(&str, &str)>,
    host: &str,
) -> Result<Model> {
    let only: std::collections::BTreeSet<String> = std::iter::once(host.to_string()).collect();
    let mut models = load_for_hosts(
        recipe_name,
        recipe_text,
        &TunnelVars {
            vars,
            ..Default::default()
        },
        &only,
        std::slice::from_ref(&host.to_string()),
    )?;
    models
        .pop()
        .ok_or_else(|| err("internal: no model for the host"))
}

/// Load the model of every host of `hosts` (the targets of one request, in
/// order) from recipe text and optional variables text, offline. The recipe
/// passes the MCP manifest boundary first (no `include`, `source`, plugins,
/// `accept_risk` or secret references; the types MCP does not
/// offer are refused), so the only file read is the staged text.
///
/// A variables file passes the tunnel's static gate first, for all hosts at
/// once and before any model is frozen (finding Z-1, v1.18.0 Z0; DESIGN
/// §24.6): a `groups` layer, a `hosts` key that is not one of
/// `policy_targets`, a name the recipe does not declare (in `vars` or the
/// entry of a requested host), a type mismatch or a sensitive override
/// refuses the whole request with `vars_refused`, so nothing is ignored
/// silently and no host is contacted. The request tool, the approver and the
/// runner call this with the same request and policy and so reach the same
/// result.
pub fn load_for_hosts(
    recipe_name: &str,
    recipe_text: &str,
    input: &TunnelVars,
    policy_targets: &std::collections::BTreeSet<String>,
    hosts: &[String],
) -> Result<Vec<Model>> {
    let stage = Stage::new()?;
    let rp = stage.write(&format!("recipe.{}", ext(recipe_name)?), recipe_text)?;
    let doc = crate::document::parse_document(&rp)
        .map_err(|e| err(redact_stage(&e.message, stage.path())))?;
    crate::mcp::check_operate_manifest(&doc).map_err(err)?;
    let mut prepared =
        crate::model::prepare(&rp).map_err(|e| err(redact_stage(&e.message, stage.path())))?;
    // v1.18.0 V1: the environment's built-in variable and its files, lowest
    // precedence first, under the same static gate as a variables file.
    let mut files = Vec::new();
    if let Some(env) = input.environment {
        prepared.inject_environment(env).map_err(|m| {
            err(format!(
                "vars_refused: environment {}: {}",
                env,
                redact_stage(&m, stage.path())
            ))
        })?;
        if input.environment_files.is_empty() {
            return Err(err(
                "vars_refused: an environment needs its environment file",
            ));
        }
        for (name, text) in input.environment_files {
            if super::environment_stem(name).is_none() {
                return Err(err("vars_refused: invalid environment file name"));
            }
            let p = stage.write(name, text)?;
            let mut vf = crate::varsfile::load_vars_file(&p).map_err(|pr| {
                err(format!(
                    "vars_refused: vars_parse: environment file {} cannot be read: {}",
                    name,
                    redact_stage(&pr.0.join("; "), stage.path())
                ))
            })?;
            vf.mark_environment();
            files.push(vf);
        }
    } else if !input.environment_files.is_empty() {
        return Err(err(
            "vars_refused: environment files without an environment",
        ));
    }
    let vars = input.vars;
    if let Some((vname, vtext)) = vars {
        let vp = stage.write(&format!("vars.{}", ext(vname)?), vtext)?;
        // Z0 LOW-2: a file that does not parse is refused with the reason
        // code of every other variables refusal.
        files.push(crate::varsfile::load_vars_file(&vp).map_err(|p| {
            err(format!(
                "vars_refused: vars_parse: variables file {} cannot be read: {}",
                vname,
                redact_stage(&p.0.join("; "), stage.path())
            ))
        })?);
    }
    let merged = crate::varsfile::merge_vars_files(files);
    let mut models = Vec::with_capacity(hosts.len());
    match merged {
        None => {
            for _ in hosts {
                models.push(
                    prepared
                        .clone()
                        .freeze_default()
                        .map_err(|e| err(redact_stage(&e.message, stage.path())))?,
                );
            }
        }
        Some(vf) => {
            let mut problems = crate::varsfile::tunnel_problems(
                &prepared,
                recipe_name,
                &vf,
                policy_targets,
                hosts,
            );
            problems.extend(crate::varsfile::reserved_problems(&vf));
            if !problems.is_empty() {
                let mut names: Vec<&str> =
                    input.environment_files.iter().map(|(n, _)| *n).collect();
                names.extend(vars.map(|(n, _)| n));
                return Err(err(format!(
                    "vars_refused: variables {} {} cannot be used through the tunnel: {}",
                    if names.len() == 1 { "file" } else { "files" },
                    names.join(", "),
                    redact_stage(&problems.join("; "), stage.path())
                )));
            }
            let declared: std::collections::BTreeSet<&str> =
                prepared.declared().map(|(n, _, _)| n).collect();
            for host in hosts {
                // No group membership through the tunnel: a groups layer was
                // refused above, so nothing is left out here.
                let ov = vf.overrides_for(&declared, host, &[]);
                models.push(
                    prepared
                        .freeze_with(&ov)
                        .map_err(|e| err(redact_stage(&e.message, stage.path())))?,
                );
            }
        }
    }
    Ok(models)
}

/// The variables input of a tunnel request (v1.18.0 V1): the environment,
/// its files (name, text) in the order the policy derives, and the
/// variables file.
#[derive(Default, Clone, Copy)]
pub struct TunnelVars<'a> {
    pub environment: Option<&'a str>,
    pub environment_files: &'a [(&'a str, &'a str)],
    pub vars: Option<(&'a str, &'a str)>,
}

/// The resolved-variables digest of one host of a tunnel request (unkeyed,
/// DESIGN §19.6; typed `sinter-resolved-vars/2` since v1.18.0 AB1,
/// [`crate::varsresolve::tunnel_vars_digest`]): a sensitive value is left
/// out (a sensitive variable can only hold its recipe default, and
/// sensitive resources are refused through the tunnel). A value nested too
/// deeply is refused.
pub fn resolved_vars_digest(
    environment: Option<&str>,
    recipe_name: &str,
    host: &str,
    model: &Model,
) -> Result<String> {
    crate::varsresolve::tunnel_vars_digest(environment, recipe_name, host, model)
        .map_err(|e| err(format!("host {}: {}", host, e)))
}

fn redact_stage(msg: &str, dir: &Path) -> String {
    let d = dir.display().to_string();
    let canon = std::fs::canonicalize(dir)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| d.clone());
    msg.replace(&canon, "recipe:").replace(&d, "recipe:")
}
