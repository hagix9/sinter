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
    let backups: Vec<J> = model.backups.iter().map(|b| json!(b)).collect();
    super::digest(&json!({"resources": resources, "handlers": handlers, "backups": backups}))
}

/// The plan outcome of a resource, without message text.
pub fn observed(r: &ResourceResult) -> J {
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
    })
}

/// The record without its digest.
pub fn record(res: &FrozenResource, rr: &ResourceResult) -> J {
    json!({
        "id": res.id,
        "type": res.type_,
        "class": super::policy::class_of(res),
        "desired": desired(res),
        "observed": observed(rr),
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
pub fn host_plan(host: &str, model: &Model, report: &crate::engine::RunReport) -> Result<J> {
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
        let mut rec = record(res, rr);
        rec["change_digest"] = J::String(change_digest(&rec));
        resources.push(rec);
    }
    if report.resources.len() != model.resources.len() {
        return Err(err("the plan and the model list different resources"));
    }
    Ok(json!({
        "host": host,
        "model_digest": model_digest(model),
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
            .map_err(|e| err(format!("cannot create a staging directory: {}", e)))?;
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
        vars,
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
/// `allow_writable_parents` or secret references; the types MCP does not
/// offer are refused), so the only file read is the staged text.
///
/// A variables file passes the tunnel's static gate first, for all hosts at
/// once and before any model is frozen (finding Z-1, v1.18.0 Z0; DESIGN
/// §24.4): a `groups` layer, a `hosts` key that is not one of
/// `policy_targets`, a name the recipe does not declare (in `vars` or the
/// entry of a requested host), a type mismatch or a sensitive override
/// refuses the whole request with `vars_refused`, so nothing is ignored
/// silently and no host is contacted. The request tool, the approver and the
/// runner call this with the same request and policy and so reach the same
/// result.
pub fn load_for_hosts(
    recipe_name: &str,
    recipe_text: &str,
    vars: Option<(&str, &str)>,
    policy_targets: &std::collections::BTreeSet<String>,
    hosts: &[String],
) -> Result<Vec<Model>> {
    let stage = Stage::new()?;
    let rp = stage.write(&format!("recipe.{}", ext(recipe_name)?), recipe_text)?;
    let doc = crate::document::parse_document(&rp)
        .map_err(|e| err(redact_stage(&e.message, stage.path())))?;
    crate::mcp::check_operate_manifest(&doc).map_err(err)?;
    let prepared =
        crate::model::prepare(&rp).map_err(|e| err(redact_stage(&e.message, stage.path())))?;
    let mut models = Vec::with_capacity(hosts.len());
    match vars {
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
        Some((vname, vtext)) => {
            let vp = stage.write(&format!("vars.{}", ext(vname)?), vtext)?;
            let vf = crate::varsfile::load_vars_file(&vp).map_err(|p| {
                err(format!(
                    "variables file: {}",
                    redact_stage(&p.0.join("; "), stage.path())
                ))
            })?;
            let problems = crate::varsfile::tunnel_problems(
                &prepared,
                recipe_name,
                &vf,
                policy_targets,
                hosts,
            );
            if !problems.is_empty() {
                return Err(err(format!(
                    "vars_refused: variables file {} cannot be used through the tunnel: {}",
                    vname,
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

fn redact_stage(msg: &str, dir: &Path) -> String {
    let d = dir.display().to_string();
    let canon = std::fs::canonicalize(dir)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| d.clone());
    msg.replace(&canon, "recipe:").replace(&d, "recipe:")
}
