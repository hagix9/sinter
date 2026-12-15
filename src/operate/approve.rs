//! The approver CLI: show, sign and co-sign approvals, sign cancellations
//! (ADR 0005 §4.2, §4.5, §10 M-1..M-3, M-5, §11 H-3, M-3).
//!
//! What the approver sees is what the digest binds (§11 H-3): the request is
//! read once into memory; every recipe text must hash to its listed SHA-256
//! and equal the root-owned published file, and so must the variables file;
//! the model of every host is rebuilt locally (offline) from the verified
//! texts and every record's `desired` and `class` must equal the local ones,
//! and every `change_digest` must equal the digest of the displayed record;
//! the operate policy must pass. Only then is the rendering shown and the
//! digest prefix asked for. Rendering, approval body and snapshot all come
//! from the same bytes. The targets, executor fingerprint and runner id come
//! from `executor.toml` (root-owned), never from the request.

use std::path::{Path, PathBuf};

use serde_json::{json, Value as J};

use super::accounts::{self, Accounts, Role};
use super::err;
use super::fsx::{Dir, Kind};
use super::layout::{self, Store};
use super::ledger::Ledger;
use super::policy::{Executor, Loaded, Policy};
use super::render::Renderer;
use super::request::{self, Request};
use super::sshsig;
use crate::error::Result;
use crate::model::Model;

/// Everything the approver CLI works with.
pub struct Ctx {
    pub store: Store,
    pub policy: Loaded,
    pub exec: Executor,
    pub signers: sshsig::Signers,
    pub keygen: PathBuf,
    pub ledger: Ledger,
    pub now: u64,
}

/// Load the configuration files of a checked store.
pub fn load_config(store: &Store) -> Result<(Loaded, Executor, sshsig::Signers)> {
    let policy = Policy::parse(&store.read_config(layout::POLICY, 1024 * 1024)?)?;
    let exec = Executor::parse(&store.read_config(layout::EXECUTOR, 1024 * 1024)?)?;
    exec.check_against(&policy.policy)?;
    let signers = sshsig::parse_signers(&store.read_config(layout::SIGNERS, 1024 * 1024)?)?;
    Ok((policy, exec, signers))
}

/// Open the store as the approver (identity, accounts, layout, config).
pub fn open(store_path: &Path) -> Result<Ctx> {
    let bootstrap = bootstrap_policy(store_path)?;
    if !bootstrap.operate.enabled {
        return Err(err(
            "tunnel apply is disabled ([operate] enabled = false in policy.toml)",
        ));
    }
    let acc = Accounts::resolve(&bootstrap.names())?;
    accounts::check_identity(Role::Approver, super::euid(), &acc)?;
    let store = layout::open(store_path, &acc)?;
    let (policy, exec, signers) = load_config(&store)?;
    Ok(Ctx {
        store,
        policy,
        exec,
        signers,
        keygen: PathBuf::from(super::SSH_KEYGEN),
        ledger: Ledger::approver()?,
        now: super::now(),
    })
}

/// Read the policy once to learn the account names (the layout check that
/// follows re-reads and checks it from the store descriptor).
pub fn bootstrap_policy(store_path: &Path) -> Result<Policy> {
    let p = store_path.join(layout::POLICY);
    let m = std::fs::symlink_metadata(&p).map_err(|e| err(format!("{}: {}", p.display(), e)))?;
    if !m.is_file() || m.len() > 1024 * 1024 {
        return Err(err(format!(
            "{}: not a regular file of at most 1 MiB",
            p.display()
        )));
    }
    let bytes = std::fs::read(&p).map_err(|e| err(format!("{}: {}", p.display(), e)))?;
    Ok(Policy::parse(&bytes)?.policy)
}

/// Find and read a published file (recipe or variables) in the policy's
/// recipe roots: the first root that has it. The root and the file must be
/// owned by root (or this user) and not writable by others; no symbolic
/// link is followed.
pub fn read_published(policy: &Policy, name: &str) -> Result<Vec<u8>> {
    read_published_opt(policy, name)?.ok_or_else(|| {
        err(format!(
            "{} is not a published recipe or variables file",
            name
        ))
    })
}

/// [`read_published`], with `None` when no recipe root has the file.
pub fn read_published_opt(policy: &Policy, name: &str) -> Result<Option<Vec<u8>>> {
    if !request::file_name_ok(name) {
        return Err(err("invalid published file name"));
    }
    for root in &policy.operate.recipe_roots {
        let td = match crate::plugin::protect::TrustedDir::open_root(
            Path::new(root),
            &crate::plugin::protect::Ancestors::All,
        ) {
            Ok(t) => t,
            Err(e) => {
                return Err(err(format!(
                    "recipe root: {}",
                    e.message.trim_start_matches("plugin: ")
                )))
            }
        };
        let d = Dir::from_fd(td.dup_fd()?, root.clone());
        match d.stat(name)? {
            None => continue,
            Some(st) if st.kind == Kind::File => {
                let (bytes, st) = d.read(name, super::MAX_REQUEST_BYTES / 2)?;
                if !(st.uid == 0 || st.uid == super::euid())
                    || st.mode & 0o022 != 0
                    || st.nlink != 1
                {
                    return Err(err(format!(
                        "{}/{}: a published file must be owned by root and not writable by others",
                        root, name
                    )));
                }
                return Ok(Some(bytes));
            }
            Some(_) => return Err(err(format!("{}/{}: not a regular file", root, name))),
        }
    }
    Ok(None)
}

/// The environment stems of a request for `environment` (v1.18.0 V1): the
/// policy's `environment_common`, then the environment. Derived from the
/// policy alone, never from the request.
pub fn environment_stems<'a>(policy: &'a Policy, environment: &'a str) -> Vec<&'a str> {
    policy
        .operate
        .environment_common
        .as_deref()
        .into_iter()
        .chain(std::iter::once(environment))
        .collect()
}

/// The published file of an environment stem: exactly one of
/// `environment-<stem>.yaml`, `.yml`, `.toml` in the recipe roots.
pub fn published_environment_file(policy: &Policy, stem: &str) -> Result<(String, Vec<u8>)> {
    let mut found = Vec::new();
    for ext in ["yaml", "yml", "toml"] {
        let name = format!("environment-{}.{}", stem, ext);
        if let Some(bytes) = read_published_opt(policy, &name)? {
            found.push((name, bytes));
        }
    }
    match found.len() {
        1 => Ok(found.pop().expect("one")),
        0 => Err(err(format!(
            "environment_file_missing: no published environment file environment-{}.yaml, .yml or .toml",
            stem
        ))),
        _ => Err(err(format!(
            "environment_file_ambiguous: more than one published environment file for {}",
            stem
        ))),
    }
}

/// The environment rules of a request (v1.18.0 V1, DESIGN §43.4), before any
/// model is built or any host is contacted: every target's policy names the
/// request's environment (a target with an environment takes only requests
/// for it, one without takes none that names an environment), and the
/// environment files are exactly the policy's stems in the policy's order.
/// With `check_published`, each file must equal the one published file of
/// its stem (approver); the runner checks the structure only.
pub fn check_environment(req: &Request, policy: &Policy, check_published: bool) -> Result<()> {
    for t in &req.targets {
        let tp = policy.target(t)?;
        match (tp.environment.as_deref(), req.environment.as_deref()) {
            (Some(want), None) => {
                return Err(err(format!(
                    "request refused: environment_required_by_target: target {} takes only requests for environment {}",
                    t, want
                )))
            }
            (Some(want), Some(got)) if want != got => {
                return Err(err(format!(
                    "request refused: environment_mismatch: target {} takes only requests for environment {}, not {}",
                    t, want, got
                )))
            }
            (None, Some(got)) => {
                return Err(err(format!(
                    "request refused: environment_not_configured: target {} names no environment in the policy, so a request for environment {} cannot use it",
                    t, got
                )))
            }
            _ => {}
        }
    }
    let Some(env) = req.environment.as_deref() else {
        if !req.environment_files.is_empty() {
            return Err(err(
                "request refused: environment files without an environment",
            ));
        }
        return Ok(());
    };
    let stems = environment_stems(policy, env);
    if stems.len() != req.environment_files.len()
        || stems
            .iter()
            .zip(&req.environment_files)
            .any(|(s, f)| super::environment_stem(&f.name) != Some(*s))
    {
        return Err(err(format!(
            "request refused: environment_files_mismatch: the environment files of environment {} are not the ones the policy derives ({}), in that order",
            env,
            stems
                .iter()
                .map(|s| format!("environment-{}", s))
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    if check_published {
        for (stem, f) in stems.iter().zip(&req.environment_files) {
            let (name, bytes) = published_environment_file(policy, stem)?;
            if name != f.name || bytes != f.text.as_bytes() {
                return Err(err(format!(
                    "request refused: the environment file {} differs from the published file {}",
                    f.name, name
                )));
            }
        }
    }
    Ok(())
}

/// The variables input of a request, for [`super::plan::load_for_hosts`].
pub fn tunnel_vars_parts(req: &Request) -> Vec<(&str, &str)> {
    req.environment_files
        .iter()
        .map(|f| (f.name.as_str(), f.text.as_str()))
        .collect()
}

/// The `vars_digest` of an approval body (v1.18.0 V1): the digest of the
/// list of variables files, environment files first, each by name and
/// SHA-256.
pub fn vars_list_digest(req: &Request) -> String {
    super::digest(&J::Array(
        req.environment_files
            .iter()
            .chain(req.vars.iter())
            .map(|f| json!({"name": f.name, "sha256": f.sha256}))
            .collect(),
    ))
}

/// §11 H-3: rebuild every host's model from the verified texts and check
/// the request against it. Returns the models.
pub fn verify_request_locally(
    req: &Request,
    policy: &Policy,
    check_published: bool,
) -> Result<Vec<Model>> {
    req.check()?;
    if check_published {
        let pub_recipe = read_published(policy, &req.recipe.name)?;
        if pub_recipe != req.recipe.text.as_bytes() {
            return Err(err(format!(
                "request refused: the recipe text differs from the published file {}",
                req.recipe.name
            )));
        }
        if let Some(v) = &req.vars {
            if read_published(policy, &v.name)? != v.text.as_bytes() {
                return Err(err(format!(
                    "request refused: the variables text differs from the published file {}",
                    v.name
                )));
            }
        }
    }
    for h in &req.hosts {
        policy.target(&h.host)?;
    }
    check_environment(req, policy, check_published)?;
    // Every host's model, and the variables files' static gate (Z-1), from
    // the request and the policy alone: the same result as the request tool.
    let policy_targets: std::collections::BTreeSet<String> =
        policy.targets.keys().cloned().collect();
    let env_parts = tunnel_vars_parts(req);
    let loaded = super::plan::load_for_hosts(
        &req.recipe.name,
        &req.recipe.text,
        &super::plan::TunnelVars {
            environment: req.environment.as_deref(),
            environment_files: &env_parts,
            vars: req
                .vars
                .as_ref()
                .map(|v| (v.name.as_str(), v.text.as_str())),
        },
        &policy_targets,
        &req.targets,
    )?;
    let mut models = Vec::new();
    for (h, model) in req.hosts.iter().zip(loaded) {
        let tp = policy.target(&h.host)?;
        let refusals = super::policy::refusals(&model, &h.host, tp);
        if !refusals.is_empty() {
            return Err(err(format!(
                "request refused by the policy: {}",
                refusals.join("; ")
            )));
        }
        if super::plan::model_digest(&model) != h.model_digest {
            return Err(err(format!(
                "request refused: host {}: the model digest differs from the recipe and variables",
                h.host
            )));
        }
        if super::plan::resolved_vars_digest(
            req.environment.as_deref(),
            &req.recipe.name,
            &h.host,
            &model,
        )
        .map_err(|e| err(format!("request refused: {}", e.message)))?
            != h.resolved_vars_digest
        {
            return Err(err(format!(
                "request refused: host {}: the resolved-variables digest differs from the recipe, environment and variables",
                h.host
            )));
        }
        if model.resources.len() != h.resources.len() {
            return Err(err(format!(
                "request refused: host {}: the resource list differs",
                h.host
            )));
        }
        for (res, rec) in model.resources.iter().zip(&h.resources) {
            if res.id != rec.id || res.type_ != rec.type_ {
                return Err(err(format!(
                    "request refused: host {}: the resource list differs",
                    h.host
                )));
            }
            if super::policy::class_of(res) != rec.class {
                return Err(err(format!(
                    "request refused: {}: the class differs from the recipe",
                    rec.id
                )));
            }
            if super::plan::desired(res) != rec.desired {
                return Err(err(format!(
                    "request refused: {}: the desired values differ from the recipe",
                    rec.id
                )));
            }
            let shown = json!({
                "id": rec.id, "type": rec.type_, "class": rec.class,
                "desired": rec.desired, "observed": rec.observed, "steps": rec.steps,
            });
            if super::plan::change_digest(&shown) != rec.change_digest {
                return Err(err(format!(
                    "request refused: {}: the displayed change differs from its change_digest",
                    rec.id
                )));
            }
            if !rec.steps.is_empty() {
                return Err(err(format!(
                    "request refused: {}: unexpected planned steps",
                    rec.id
                )));
            }
            // v1.18.0 AB1: what the runner checks before the resource runs
            // (applied and inputs digests) is well formed, and a resource
            // the plan ran has a determined applied content; otherwise the
            // runner would refuse it, so it is not approved.
            let entry = crate::approved_plan::parse_entry(&rec.observed).map_err(|why| {
                err(format!(
                    "request refused: {}: the per-resource binding is {}",
                    rec.id, why
                ))
            })?;
            // AB1-M1: the same rule as the local request, `sinter approve`
            // and the local record (one function).
            if let Some(m) = crate::approved_plan::unusable(&rec.id, &entry) {
                return Err(err(format!("request refused: {m}")));
            }
            // A resource that did not run must still say it is not unknown.
            if rec.observed["unknown"] != json!(false) {
                return Err(err(format!(
                    "request refused: {}: an unknown plan cannot be approved",
                    rec.id
                )));
            }
        }
        models.push(model);
    }
    Ok(models)
}

/// The approval body (digest v2).
pub fn body(
    req: &Request,
    exec: &Executor,
    runner_user: &str,
    policy_digest: &str,
    nonce: &str,
    created_at: u64,
    expires_at: u64,
) -> Result<J> {
    let mut targets = Vec::new();
    for t in &req.targets {
        let e = exec.target(t)?;
        targets.push(json!({
            "name": t, "host_key_sha256": e.host_key_sha256, "ssh_user": e.ssh_user, "sudo": e.sudo,
        }));
    }
    let plan: Vec<J> = req
        .hosts
        .iter()
        .map(|h| {
            json!({
                "host": h.host,
                "model_digest": h.model_digest,
                "resolved_vars_digest": h.resolved_vars_digest,
                // Bound too (audit L-4): the approver cannot recompute the
                // handlers a plan would run, so the runner's re-plan must
                // reproduce exactly the list that was shown.
                "handlers_pending": h.handlers_pending,
                "resources": h.resources.iter().map(|r| json!({
                    "id": r.id, "type": r.type_, "class": r.class, "change_digest": r.change_digest,
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    let model_digest = super::digest(&J::Array(
        req.hosts
            .iter()
            .map(|h| json!({"host": h.host, "model_digest": h.model_digest}))
            .collect(),
    ));
    Ok(json!({
        "schema": super::APPROVAL_SCHEMA,
        "request_id": req.request_id,
        "nonce": nonce,
        "sinter_version": env!("CARGO_PKG_VERSION"),
        "operation": "apply",
        "recipe_set": [{"name": req.recipe.name, "normalized_sha256": req.recipe.sha256}],
        "environment": req.environment,
        "vars_digest": vars_list_digest(req),
        "model_digest": model_digest,
        "targets": targets,
        "executor": {
            "account": runner_user,
            "write_identity_fingerprint": exec.write_key_sha256,
            "runner_id": exec.runner_id,
        },
        "plan": plan,
        "policy_digest": policy_digest,
        "high_risk": req.high(),
        "created_at": created_at,
        "expires_at": expires_at,
    }))
}

/// Everything of the body that follows from the request equals it (runner
/// and approver).
pub fn body_matches_request(b: &J, req: &Request) -> Result<()> {
    let mut probe = body_shape(b)?;
    let exp = json!({
        "request_id": req.request_id,
        "sinter_version": req.sinter_version,
        "operation": req.operation,
        "recipe_set": [{"name": req.recipe.name, "normalized_sha256": req.recipe.sha256}],
        "environment": req.environment,
        "vars_digest": vars_list_digest(req),
        "high_risk": req.high(),
        "plan": req.hosts.iter().map(|h| json!({
            "host": h.host, "model_digest": h.model_digest,
            "resolved_vars_digest": h.resolved_vars_digest,
            "handlers_pending": h.handlers_pending,
            "resources": h.resources.iter().map(|r| json!({
                "id": r.id, "type": r.type_, "class": r.class, "change_digest": r.change_digest,
            })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "model_digest": super::digest(&J::Array(req.hosts.iter().map(|h| json!({"host": h.host, "model_digest": h.model_digest})).collect())),
        "target_names": req.targets,
    });
    probe["target_names"] = J::Array(
        b["targets"]
            .as_array()
            .map(|a| a.iter().map(|t| t["name"].clone()).collect())
            .unwrap_or_default(),
    );
    for k in exp.as_object().unwrap().keys() {
        if probe[k] != exp[k] {
            return Err(err(format!(
                "approval refused: the body's {} differs from the request",
                k
            )));
        }
    }
    Ok(())
}

/// Strict shape of an approval body: exactly the expected keys.
fn body_shape(b: &J) -> Result<J> {
    const KEYS: &[&str] = &[
        "schema",
        "request_id",
        "nonce",
        "sinter_version",
        "operation",
        "recipe_set",
        "environment",
        "vars_digest",
        "model_digest",
        "targets",
        "executor",
        "plan",
        "policy_digest",
        "high_risk",
        "created_at",
        "expires_at",
    ];
    let o = b
        .as_object()
        .ok_or_else(|| err("approval refused: the body is not an object"))?;
    if o.len() != KEYS.len() || !KEYS.iter().all(|k| o.contains_key(*k)) {
        return Err(err(
            "approval refused: the body does not match the approval schema",
        ));
    }
    if b["schema"]
        .as_str()
        .is_some_and(|s| super::OLD_APPROVAL_SCHEMAS.contains(&s))
    {
        return Err(err(
            "approval refused: the body was made by an older Sinter, before the per-resource binding of the applied content (v1.18.0 AB1); approve a new request",
        ));
    }
    if b["schema"] != super::APPROVAL_SCHEMA
        || !b["nonce"].as_str().is_some_and(|n| super::is_hex(n, 32))
    {
        return Err(err(
            "approval refused: the body does not match the approval schema",
        ));
    }
    if b["created_at"].as_u64().is_none() || b["expires_at"].as_u64().is_none() {
        return Err(err(
            "approval refused: the body does not match the approval schema",
        ));
    }
    Ok(b.clone())
}

/// One request prepared for signing: read once, verified, rendered.
pub struct Prepared {
    pub request: Request,
    pub request_bytes: Vec<u8>,
    pub body: J,
    pub digest: String,
    pub rendering: String,
    pub truncated: bool,
    pub warnings: Vec<String>,
}

/// Render a verified request and its approval body (one renderer, §10 M-5).
pub fn render(req: &Request, body: &J, digest: &str) -> (String, bool) {
    render_with(req, body, digest, None)
}

/// [`render`] with the store's tunnel profile (ADR 0007): the profile is
/// bound into the approval through the policy digest (the policy names it),
/// and shown here so that the approver sees which tunnel the request came
/// through.
pub fn render_with(req: &Request, body: &J, digest: &str, profile: Option<&str>) -> (String, bool) {
    let mut r = Renderer::new();
    r.line("", "Sinter tunnel apply: approval review (ADR 0005)");
    r.line(
        "tunnel profile: ",
        profile.unwrap_or("(none: single store without [operate] profile)"),
    );
    r.line(
        "policy: ",
        &format!("sha256={}", body["policy_digest"].as_str().unwrap_or("?")),
    );
    r.line("request: ", &req.request_id);
    r.line("operation: ", "apply");
    r.line("sinter: ", &req.sinter_version);
    r.line(
        "recipe: ",
        &format!("{} sha256={}", req.recipe.name, req.recipe.sha256),
    );
    r.block(&format!("recipe {}", req.recipe.name), &req.recipe.text);
    match &req.environment {
        Some(e) => r.line("environment: ", e),
        None => r.line("environment: ", "(none)"),
    }
    for f in &req.environment_files {
        r.line(
            "environment file: ",
            &format!("{} sha256={}", f.name, f.sha256),
        );
        r.block(&format!("environment file {}", f.name), &f.text);
    }
    if let Some(v) = &req.vars {
        r.line("variables: ", &format!("{} sha256={}", v.name, v.sha256));
        r.block(&format!("variables {}", v.name), &v.text);
    } else {
        r.line("variables: ", "(none)");
    }
    for t in body["targets"].as_array().into_iter().flatten() {
        r.line(
            "target: ",
            &format!(
                "{} ssh_user={} sudo={} host_key_sha256={}",
                t["name"].as_str().unwrap_or("?"),
                t["ssh_user"].as_str().unwrap_or("?"),
                t["sudo"],
                t["host_key_sha256"].as_str().unwrap_or("?")
            ),
        );
    }
    r.line(
        "executor: ",
        &format!(
            "account={} write_key_sha256={} runner_id={}",
            body["executor"]["account"].as_str().unwrap_or("?"),
            body["executor"]["write_identity_fingerprint"]
                .as_str()
                .unwrap_or("?"),
            body["executor"]["runner_id"].as_str().unwrap_or("?")
        ),
    );
    for h in &req.hosts {
        r.line(
            "",
            &format!("=== plan of host {} (model {}) ===", h.host, h.model_digest),
        );
        r.line(
            "  resolved variables: ",
            &format!("sha256={}", h.resolved_vars_digest),
        );
        for rec in &h.resources {
            r.line(
                "  resource: ",
                &format!(
                    "{} type={} class={} change={} change_digest={}",
                    rec.id,
                    rec.type_,
                    rec.class,
                    rec.observed["change"].as_str().unwrap_or("?"),
                    rec.change_digest
                ),
            );
            r.line(
                "    desired: ",
                &serde_json::to_string(&rec.desired).unwrap_or_default(),
            );
            // H-1: the value that is applied and checked, for every field
            // whose declared text uses variables (recomputed locally and
            // compared with the request before anything is shown).
            if let Some(m) = rec.desired["resolved"].as_object() {
                for (k, v) in m {
                    r.line(
                        "    applies to: ",
                        &format!(
                            "{} = {} (declared with variables; this value is checked and applied)",
                            k,
                            v.as_str().unwrap_or("?")
                        ),
                    );
                }
            }
            match rec.observed["diff"]["kind"].as_str() {
                Some("text") => {
                    let mut t = String::new();
                    for l in rec.observed["diff"]["removed"]
                        .as_array()
                        .into_iter()
                        .flatten()
                    {
                        t.push_str(&format!("-{}\n", l.as_str().unwrap_or("")));
                    }
                    for l in rec.observed["diff"]["added"]
                        .as_array()
                        .into_iter()
                        .flatten()
                    {
                        t.push_str(&format!("+{}\n", l.as_str().unwrap_or("")));
                    }
                    r.block(&format!("diff of {}", rec.id), t.trim_end_matches('\n'));
                }
                Some("summary") => r.line(
                    "    change: ",
                    &format!(
                        "{} -> {}",
                        rec.observed["diff"]["current"].as_str().unwrap_or("?"),
                        rec.observed["diff"]["desired"].as_str().unwrap_or("?")
                    ),
                ),
                _ => r.line(
                    "    observed: ",
                    &serde_json::to_string(&rec.observed).unwrap_or_default(),
                ),
            }
        }
        if !h.handlers_pending.is_empty() {
            r.line(
                "  handlers that would run: ",
                &h.handlers_pending.join(", "),
            );
        }
    }
    r.line("high-risk class: ", if req.high() { "yes" } else { "no" });
    r.line(
        "valid: ",
        &format!(
            "from {} until {} (epoch seconds, runner clock)",
            body["created_at"], body["expires_at"]
        ),
    );
    r.line("approval digest: ", digest);
    r.finish()
}

/// Read, verify and render one request; nothing is written.
pub fn prepare(ctx: &Ctx, id: &str, expires_minutes: Option<u64>) -> Result<Prepared> {
    let reqs = ctx.store.dir(layout::REQUESTS)?;
    let (bytes, req) = request::read(&reqs, id, ctx.store.acc.mcp_uid)?;
    if req.policy_digest != ctx.policy.digest {
        return Err(err(
            "request refused: the policy changed since the request was made; ask for a new request",
        ));
    }
    verify_request_locally(&req, &ctx.policy.policy, true)?;
    let high = req.high();
    let max = ctx.policy.policy.max_expiry_secs(high);
    let def = if high {
        ctx.policy
            .policy
            .operate
            .high_risk_max_expiry_minutes
            .min(ctx.policy.policy.operate.default_expiry_minutes)
            * 60
    } else {
        ctx.policy.policy.operate.default_expiry_minutes * 60
    };
    let secs = expires_minutes.map(|m| m * 60).unwrap_or(def);
    if secs == 0 || secs > max {
        return Err(err(format!(
            "the expiry must be 1 to {} minutes for this request",
            max / 60
        )));
    }
    let mut warnings = Vec::new();
    // Re-check S-2: what a broad path allow-list gives away, before signing.
    for t in &req.targets {
        if let Ok(tp) = ctx.policy.policy.target(t) {
            warnings.extend(super::policy::path_warnings(t, tp));
        }
    }
    if req.created_at > ctx.now + super::CLOCK_SKEW_SECS {
        warnings.push("the request was made in the future by this clock: check the clocks (the runner uses only its own)".to_string());
    } else if ctx.now.saturating_sub(req.created_at) > 24 * 3600 {
        warnings.push("the request is more than a day old: its plan may be stale".to_string());
    }
    let nonce = super::fsx::random_hex(16)?;
    let b = body(
        &req,
        &ctx.exec,
        &ctx.policy.policy.operate.runner_user,
        &ctx.policy.digest,
        &nonce,
        ctx.now,
        ctx.now + secs,
    )?;
    body_matches_request(&b, &req)?;
    let digest = super::digest(&b);
    let (rendering, truncated) = render_with(
        &req,
        &b,
        &digest,
        ctx.policy.policy.operate.profile.as_deref(),
    );
    Ok(Prepared {
        request: req,
        request_bytes: bytes,
        body: b,
        digest,
        rendering,
        truncated,
        warnings,
    })
}

/// The snapshot bytes for a prepared approval.
pub fn snapshot_bytes(p: &Prepared) -> Vec<u8> {
    super::canonical(&json!({
        "schema": super::SNAPSHOT_SCHEMA,
        "approval": p.body,
        "request": p.request.to_json(),
    }))
    .into_bytes()
}

/// Approvals already published for `request_id` (digests).
pub fn existing_for_request(appr: &Dir, request_id: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for n in appr.list()? {
        let Some(d) = n.strip_suffix(".json") else {
            continue;
        };
        if !super::is_hex(d, 64) {
            continue;
        }
        let (bytes, _) = appr.read(&n, super::MAX_SNAPSHOT_BYTES)?;
        let v: J =
            serde_json::from_slice(&bytes).map_err(|_| err("an existing snapshot is not JSON"))?;
        if v["approval"]["request_id"] == request_id {
            out.push(d.to_string());
        }
    }
    Ok(out)
}

/// The state of a run as the run store shows it (approver view).
pub fn run_state(store: &Store, run_id: &str) -> Option<String> {
    run_state_json(store, run_id).and_then(|v| v["state"].as_str().map(str::to_string))
}

/// The state of an approval's run for listings (B-D2): "approved" only when
/// no run record exists; a record (or the runs directory) that cannot be
/// read is "unknown", never "approved".
fn run_state_shown(store: &Store, run_id: &str) -> String {
    const UNKNOWN: &str = "unknown (the run record cannot be read)";
    let Ok(runs) = store.dir(layout::RUNS) else {
        return UNKNOWN.into();
    };
    match runs.exists(run_id) {
        Ok(false) => "approved".into(),
        Ok(true) => run_state(store, run_id).unwrap_or_else(|| UNKNOWN.into()),
        Err(_) => UNKNOWN.into(),
    }
}

fn run_state_json(store: &Store, run_id: &str) -> Option<J> {
    let runs = store.dir(layout::RUNS).ok()?;
    let d = runs.open_dir(run_id).ok()?.open_dir("public").ok()?;
    let (b, _) = d.read("state.json", 1024 * 1024).ok()?;
    serde_json::from_slice(&b).ok()
}

/// Whether a request may be approved again after this earlier approval:
/// only when the runner cancelled it before the claim (`claimed: false`).
/// A run cancelled after the claim spent the request's single-use marker,
/// so the runner would refuse a new approval (audit L-R2).
fn cancelled_before_claim(store: &Store, run_id: &str) -> bool {
    run_state_json(store, run_id)
        .is_some_and(|v| v["state"] == "cancelled" && v["claimed"] == J::Bool(false))
}

/// Sign a prepared approval. `confirm` gets the rendering and the digest
/// and returns whether the approver confirmed (the CLI asks for the first 16
/// hex digits on the terminal). The signature is checked locally against the
/// policy before anything is published; the signature file is published
/// before the snapshot, so the runner never sees a snapshot without it.
pub fn sign(
    ctx: &Ctx,
    p: &Prepared,
    key: &Path,
    confirm: impl FnOnce(&str, &str) -> Result<bool>,
) -> Result<String> {
    if p.truncated {
        return Err(err(
            "the rendering was truncated at the size cap; this request cannot be approved here",
        ));
    }
    let reqs = ctx.store.dir(layout::REQUESTS)?;
    if reqs.exists(&request::withdrawn_name(&p.request.request_id))? {
        return Err(err("the request was withdrawn; it cannot be approved"));
    }
    let appr = ctx.store.dir(layout::APPROVALS)?;
    for d in existing_for_request(&appr, &p.request.request_id)? {
        if !cancelled_before_claim(&ctx.store, &d[..32]) {
            return Err(err(format!(
                "this request already has an approval ({}…); it can be approved again only after that one was cancelled before the runner claimed it (a run cancelled later spent the request; request again)",
                &d[..16]
            )));
        }
    }
    ledger_requested(ctx, &p.request)?;
    if !confirm(&p.rendering, &p.digest)? {
        return Err(err("not approved"));
    }
    let msg = super::canonical(&p.body).into_bytes();
    let sig = sshsig::keygen_sign(&ctx.keygen, key, super::NS_APPROVAL, &msg)?;
    let verified = sshsig::check(
        &ctx.keygen,
        &ctx.policy.policy,
        &ctx.signers,
        std::slice::from_ref(&sig),
        super::NS_APPROVAL,
        &msg,
        &p.request.targets,
        p.request.high(),
    );
    let verified = match verified {
        Ok(v) => v,
        Err(e) if e.message.contains("two_person") => {
            // The first of two signatures: published, the runner waits for
            // the co-signature until expiry.
            vec![first_of_two(ctx, &sig, &msg, &p.request)?]
        }
        Err(e) => return Err(e),
    };
    let snap = snapshot_bytes(p);
    let gid = Some(ctx.store.acc.runner_gid);
    if !appr.publish_excl(&format!("{}.sig", p.digest), &sig, 0o640, gid)? {
        return Err(err("a signature for this approval already exists"));
    }
    if !appr.publish_excl(&format!("{}.json", p.digest), &snap, 0o640, gid)? {
        return Err(err("this approval already exists"));
    }
    #[cfg(test)]
    if FAIL_APPROVED_APPEND.with(|f| f.get()) {
        return Err(published_but_unrecorded(
            "the approval",
            &p.digest,
            true,
            "injected: the ledger could not be written",
        ));
    }
    ctx.ledger
        .append(
            "approved",
            json!({
                "request_id": p.request.request_id,
                "approval_digest": p.digest,
                "principal": verified[0].principal,
                "key_sha256": verified[0].fingerprint,
                "channel": "terminal",
                "expires_at": p.body["expires_at"],
            }),
        )
        .map_err(|e| published_but_unrecorded("the approval", &p.digest, true, &e.message))?;
    Ok(p.digest.clone())
}

fn first_of_two(ctx: &Ctx, sig: &[u8], msg: &[u8], req: &Request) -> Result<sshsig::Verified> {
    let s = sshsig::parse(sig, super::NS_APPROVAL)?;
    let signer = sshsig::principal_for(&ctx.signers, &s.pubkey, super::NS_APPROVAL)?;
    for t in &req.targets {
        if !ctx
            .policy
            .policy
            .target(t)?
            .principals
            .iter()
            .any(|p| p == &signer.principal)
        {
            return Err(err(
                "this principal may not approve for every target of the request",
            ));
        }
    }
    let high = req.high();
    let flags = s.sk_flags.unwrap_or(0);
    if ctx.policy.policy.needs_sk(high) && !(s.is_sk() && flags & sshsig::FLAG_UP != 0) {
        return Err(err(
            "signature refused: the policy requires an sk-* key with user presence",
        ));
    }
    if ctx.policy.policy.needs_uv(high) && !(s.is_sk() && flags & sshsig::FLAG_UV != 0) {
        return Err(err(
            "signature refused: the policy requires user verification for this class",
        ));
    }
    sshsig::keygen_verify(
        &ctx.keygen,
        &ctx.signers,
        &signer.principal,
        super::NS_APPROVAL,
        &s,
        msg,
    )?;
    Ok(sshsig::Verified {
        principal: signer.principal.clone(),
        fingerprint: s.fingerprint(),
        key_type: s.key_type.clone(),
        up: s.is_sk() && flags & sshsig::FLAG_UP != 0,
        uv: s.is_sk() && flags & sshsig::FLAG_UV != 0,
    })
}

/// Add the second signature of a two-person approval (`--cosign`): the
/// snapshot is read, its body re-derived and verified as for a first
/// signature, shown, confirmed and signed by a different principal and key.
pub fn cosign(
    ctx: &Ctx,
    digest: &str,
    key: &Path,
    confirm: impl FnOnce(&str, &str) -> Result<bool>,
) -> Result<()> {
    if !super::is_hex(digest, 64) {
        return Err(err("an approval digest is 64 lowercase hex digits"));
    }
    let appr = ctx.store.dir(layout::APPROVALS)?;
    let (snap, st) = appr.read(&format!("{}.json", digest), super::MAX_SNAPSHOT_BYTES)?;
    layout::expect(
        &appr.shown,
        &st,
        Kind::File,
        ctx.store.acc.approver_uid,
        ctx.store.acc.runner_gid,
        0o640,
    )?;
    let (b, req) = parse_snapshot(&snap, digest)?;
    verify_request_locally(&req, &ctx.policy.policy, true)?;
    body_matches_request(&b, &req)?;
    let (rendering, truncated) = render_with(
        &req,
        &b,
        digest,
        ctx.policy.policy.operate.profile.as_deref(),
    );
    if truncated {
        return Err(err(
            "the rendering was truncated; this approval cannot be co-signed here",
        ));
    }
    if !confirm(&rendering, digest)? {
        return Err(err("not approved"));
    }
    let msg = super::canonical(&b).into_bytes();
    let first = appr.read(&format!("{}.sig", digest), 16 * 1024)?.0;
    let second = sshsig::keygen_sign(&ctx.keygen, key, super::NS_APPROVAL, &msg)?;
    let v = sshsig::check(
        &ctx.keygen,
        &ctx.policy.policy,
        &ctx.signers,
        &[first, second.clone()],
        super::NS_APPROVAL,
        &msg,
        &req.targets,
        req.high(),
    )?;
    if !appr.publish_excl(
        &format!("{}.sig2", digest),
        &second,
        0o640,
        Some(ctx.store.acc.runner_gid),
    )? {
        return Err(err("a second signature already exists"));
    }
    ctx.ledger
        .append(
            "approved",
            json!({"request_id": req.request_id, "approval_digest": digest, "principal": v[1].principal,
                   "key_sha256": v[1].fingerprint, "channel": "terminal", "second": true}),
        )
        .map_err(|e| published_but_unrecorded("the second signature", digest, true, &e.message))?;
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// Test fault (#84 A3): the `approved` ledger append after the approval
    /// was published fails.
    pub(crate) static FAIL_APPROVED_APPEND: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The error for a signature or cancellation that WAS published (so it takes
/// effect) but whose ledger entry could not be written (#84 A3): it never
/// reads as "nothing happened", so the Owner is not led to believe that the
/// approval will not run.
fn published_but_unrecorded(
    what: &str,
    digest: &str,
    runs: bool,
    why: &str,
) -> crate::error::SinterError {
    err(format!(
        "{} for approval {} WAS PUBLISHED and takes effect{}; only its ledger entry could not be written ({}). Do not sign again; repair the ledger",
        what,
        digest,
        if runs {
            ": the runner will execute the approval unless it is cancelled (sinter runs cancel)"
        } else {
            ""
        },
        why
    ))
}

/// Parse a snapshot strictly: (body, request). The digest of the body must
/// be `digest`.
pub fn parse_snapshot(bytes: &[u8], digest: &str) -> Result<(J, Request)> {
    let v: J = serde_json::from_slice(bytes).map_err(|_| err("snapshot refused: not JSON"))?;
    let o = v
        .as_object()
        .ok_or_else(|| err("snapshot refused: not an object"))?;
    if o.len() != 3
        || v["schema"] != super::SNAPSHOT_SCHEMA
        || !o.contains_key("approval")
        || !o.contains_key("request")
    {
        return Err(err(
            "snapshot refused: it does not match the snapshot schema",
        ));
    }
    if super::canonical(&v).as_bytes() != bytes {
        return Err(err("snapshot refused: not canonical"));
    }
    let b = body_shape(&v["approval"])?;
    if super::digest(&b) != digest {
        return Err(err(
            "snapshot refused: the approval body does not hash to its name",
        ));
    }
    let req: Request = serde_json::from_value(v["request"].clone())
        .map_err(|_| err("snapshot refused: the request does not match the request schema"))?;
    req.check()?;
    body_matches_request(&b, &req)?;
    Ok((b, req))
}

fn ledger_requested(ctx: &Ctx, req: &Request) -> Result<()> {
    let seen = ctx
        .ledger
        .lines()?
        .iter()
        .any(|l| l["event"] == "requested" && l["request_id"] == req.request_id.as_str());
    if !seen {
        ctx.ledger.append(
            "requested",
            json!({"request_id": req.request_id, "request_sha256": super::digest(&req.to_json()),
                   "targets": req.targets, "recipe": req.recipe.name}),
        )?;
    }
    Ok(())
}

/// The cancellation body (§10 M-3).
pub fn cancel_body(
    run_id: &str,
    approval_digest: &str,
    nonce: &str,
    issued_at: u64,
    expires_at: u64,
    skip_handlers: bool,
) -> J {
    json!({
        "schema": super::CANCEL_SCHEMA,
        "run_id": run_id,
        "approval_digest": approval_digest,
        "action": "cancel",
        "nonce": nonce,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "skip_handlers": skip_handlers,
    })
}

/// Sign a cancellation of run `run_id` (32 hex: the first half of the
/// approval digest). Writes `approvals/cancel-<nonce>.sig` then `.json`.
pub fn sign_cancel(
    ctx: &Ctx,
    run_id: &str,
    key: &Path,
    expires_minutes: u64,
    skip_handlers: bool,
    confirm: impl FnOnce(&str) -> Result<bool>,
) -> Result<String> {
    if !super::is_hex(run_id, 32) {
        return Err(err("a run id is 32 lowercase hex digits"));
    }
    if expires_minutes == 0 || expires_minutes > 60 {
        return Err(err("a cancellation is valid 1 to 60 minutes"));
    }
    let appr = ctx.store.dir(layout::APPROVALS)?;
    let digest = appr
        .list()?
        .into_iter()
        .filter_map(|n| n.strip_suffix(".json").map(str::to_string))
        .find(|d| super::is_hex(d, 64) && d.starts_with(run_id))
        .ok_or_else(|| err(format!("no approval for run {}", run_id)))?;
    let (snap, _) = appr.read(&format!("{}.json", digest), super::MAX_SNAPSHOT_BYTES)?;
    let (_, req) = parse_snapshot(&snap, &digest)?;
    let nonce = super::fsx::random_hex(16)?;
    let b = cancel_body(
        run_id,
        &digest,
        &nonce,
        ctx.now,
        ctx.now + expires_minutes * 60,
        skip_handlers,
    );
    let mut r = Renderer::new();
    r.line("cancel run: ", run_id);
    r.line("approval digest: ", &digest);
    r.line("request: ", &req.request_id);
    r.line("targets: ", &req.targets.join(", "));
    r.line(
        "skip handlers: ",
        if skip_handlers {
            "yes"
        } else {
            "no (handlers of applied changes run)"
        },
    );
    let (text, _) = r.finish();
    if !confirm(&text)? {
        return Err(err("not confirmed"));
    }
    let msg = super::canonical(&b).into_bytes();
    let sig = sshsig::keygen_sign(&ctx.keygen, key, super::NS_CANCEL, &msg)?;
    let v = sshsig::check(
        &ctx.keygen,
        &ctx.policy.policy,
        &ctx.signers,
        std::slice::from_ref(&sig),
        super::NS_CANCEL,
        &msg,
        &req.targets,
        false,
    )
    .or_else(|e| {
        if e.message.contains("two_person") {
            first_of_two_cancel(ctx, &sig, &msg, &req)
        } else {
            Err(e)
        }
    })?;
    let gid = Some(ctx.store.acc.runner_gid);
    appr.publish_excl(&format!("cancel-{}.sig", nonce), &sig, 0o640, gid)?;
    appr.publish_excl(&format!("cancel-{}.json", nonce), &msg, 0o640, gid)?;
    ctx.ledger
        .append(
            "cancel_signed",
            json!({"run_id": run_id, "approval_digest": digest, "principal": v[0].principal, "nonce": nonce}),
        )
        .map_err(|e| published_but_unrecorded("the cancellation", &digest, false, &e.message))?;
    Ok(nonce)
}

fn first_of_two_cancel(
    ctx: &Ctx,
    sig: &[u8],
    msg: &[u8],
    req: &Request,
) -> Result<Vec<sshsig::Verified>> {
    // A cancellation only stops work: one authorised signature suffices even
    // where approvals need two.
    let s = sshsig::parse(sig, super::NS_CANCEL)?;
    let signer = sshsig::principal_for(&ctx.signers, &s.pubkey, super::NS_CANCEL)?;
    for t in &req.targets {
        if !ctx
            .policy
            .policy
            .target(t)?
            .principals
            .iter()
            .any(|p| p == &signer.principal)
        {
            return Err(err("this principal may not cancel for every target"));
        }
    }
    if ctx.policy.policy.needs_sk(false) && !s.is_sk() {
        return Err(err("signature refused: the policy requires an sk-* key"));
    }
    sshsig::keygen_verify(
        &ctx.keygen,
        &ctx.signers,
        &signer.principal,
        super::NS_CANCEL,
        &s,
        msg,
    )?;
    Ok(vec![sshsig::Verified {
        principal: signer.principal.clone(),
        fingerprint: s.fingerprint(),
        key_type: s.key_type.clone(),
        up: false,
        uv: false,
    }])
}

/// Requests and cancel wishes for `sinter approve --list` (approver side;
/// records `cancel_wish_seen`).
pub fn list(ctx: &Ctx) -> Result<Vec<J>> {
    let reqs = ctx.store.dir(layout::REQUESTS)?;
    let appr = ctx.store.dir(layout::APPROVALS)?;
    let mut out = Vec::new();
    for id in request::list_ids(&reqs)? {
        let state = match request::read(&reqs, &id, ctx.store.acc.mcp_uid) {
            Err(_) => "unreadable (refused)".to_string(),
            Ok((_, r)) => {
                let approved = existing_for_request(&appr, &r.request_id)?;
                if let Some(d) = approved.last() {
                    run_state_shown(&ctx.store, &d[..32])
                } else if reqs.exists(&request::withdrawn_name(&id))? {
                    "withdrawn".into()
                } else {
                    "queued".into()
                }
            }
        };
        out.push(json!({"request_id": id, "state": state}));
    }
    let seen: Vec<J> = ctx.ledger.lines()?;
    for n in reqs.list()? {
        if let Some(run) = n
            .strip_prefix("cancel-")
            .and_then(|s| s.strip_suffix(".wish"))
        {
            if !super::is_hex(run, 32) {
                continue;
            }
            out.push(json!({"cancel_wish_for_run": run, "note": "a tunnel wish has no effect; sign a cancellation with `sinter runs cancel --sign` to act on it"}));
            if !seen
                .iter()
                .any(|l| l["event"] == "cancel_wish_seen" && l["run_id"] == run)
            {
                ctx.ledger
                    .append("cancel_wish_seen", json!({"run_id": run}))?;
            }
        }
        if let Some(id) = n.strip_suffix(".withdrawn") {
            if super::is_hex(id, 32)
                && !seen
                    .iter()
                    .any(|l| l["event"] == "withdrawn" && l["request_id"] == id)
            {
                ctx.ledger.append("withdrawn", json!({"request_id": id}))?;
            }
        }
    }
    Ok(out)
}
