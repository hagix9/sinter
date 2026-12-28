//! The operate MCP tools of `sinter mcp --profile operate` (ADR 0005 §4.1).
//!
//! They create records only: requests, withdrawal markers and cancel wishes
//! in `requests/`, which is the only part of the store `sinter-mcp` can
//! write. No tool approves, starts, stops or changes anything on a host; a
//! confirmation dialog of the client is a UX step, never an approval. Host
//! contact is read-only planning with the read identity (`Mode::Plan`).
//! Responses never contain connection details, file content diffs of hosts
//! (text diffs are redacted as for `sinter_plan_host`), secret values or
//! approver data.

use serde_json::{json, Value as J};

use super::approve;
use super::fsx::Dir;
use super::layout::{self, Store};
use super::policy::Loaded;
use super::request::{self, HostPlan, Record, Request, TextFile};
use super::runs;
use crate::engine::{Engine, Mode, RunOptions, TargetSpec};
use crate::error::SinterError;
use crate::targets::TargetRegistry;

/// A tool error: category and message (no content echoed).
#[derive(Debug)]
pub struct OpError {
    pub category: &'static str,
    pub message: String,
}

fn invalid(m: impl Into<String>) -> OpError {
    OpError {
        category: "invalid_request",
        message: m.into(),
    }
}

fn refused(m: impl Into<String>) -> OpError {
    OpError {
        category: "refused",
        message: m.into(),
    }
}

fn core(e: SinterError) -> OpError {
    OpError {
        category: "refused",
        message: e.message,
    }
}

/// Error of an operation on the store: the client gets the entry below the
/// store, never where the store is on the controller.
fn at_store(ctx: &OperateContext) -> impl Fn(SinterError) -> OpError + '_ {
    let root = ctx.store.root.shown.as_str();
    move |e| refused(e.message.replace(root, "store:"))
}

/// The text of a published file. Why an existing one cannot be used names
/// directories of the controller, so that goes to stderr only.
fn published(ctx: &OperateContext, name: &str) -> Result<String, OpError> {
    let bytes = approve::read_published_opt(&ctx.policy.policy, name)
        .map_err(unusable_published)?
        .ok_or_else(|| {
            refused(format!(
                "{name} is not a published recipe or variables file"
            ))
        })?;
    String::from_utf8(bytes).map_err(|_| refused(format!("{name} is not UTF-8")))
}

fn unusable_published(e: SinterError) -> OpError {
    eprintln!("sinter-mcp: {}", crate::diff::sanitize_line(&e.message));
    refused(
        "a published file or its recipe root cannot be used (owner, mode, links or access); \
         the log on the controller names it",
    )
}

/// Whether a published text holds something its author marked `sensitive`
/// (a variable, a resource or a handler). Such a value is written out in the
/// recipe, so the text must not reach a client. A text that cannot be parsed
/// is treated as one.
fn declares_sensitive(name: &str, text: &str) -> bool {
    use crate::value::Value;
    fn walk(v: &Value) -> bool {
        match v {
            Value::Map(m) => m.iter().any(|(k, v)| {
                (k == "sensitive"
                    && !matches!(v, Value::Bool(false) | Value::Map(_) | Value::List(_)))
                    || walk(v)
            }),
            Value::List(l) => l.iter().any(walk),
            _ => false,
        }
    }
    let parsed = if name.ends_with(".toml") {
        crate::toml_front::parse_toml(text)
    } else {
        crate::yaml::parse_yaml(text)
    };
    parsed.map_or(true, |v| walk(&v))
}

/// How the request tool plans (read identity).
pub trait ReadConnector: Send + Sync {
    fn options(&self, reg: &TargetRegistry, target: &str) -> Result<RunOptions, SinterError>;
}

/// Production: the read profile of the targets file, `Mode::Plan`.
pub struct SshRead;

impl ReadConnector for SshRead {
    fn options(&self, reg: &TargetRegistry, target: &str) -> Result<RunOptions, SinterError> {
        let p = reg
            .get(target)
            .ok_or_else(|| SinterError::schema(format!("unknown target {}", target)))?;
        Ok(RunOptions {
            mode: Mode::Plan,
            sudo: p.sudo,
            target: TargetSpec {
                ssh: Some(p.spec.clone()),
            },
            verbose: false,
            fault: None,
            fake_target: None,
        })
    }
}

/// The operate state of one `sinter mcp --profile operate` process.
pub struct OperateContext {
    pub store: Store,
    pub policy: Loaded,
    pub connector: Box<dyn ReadConnector>,
    pub clock: fn() -> u64,
}

impl std::fmt::Debug for OperateContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperateContext").finish_non_exhaustive()
    }
}

/// Start-up of the operate profile: default off, identity (§11 H-2), the
/// layout (C-6), the read profiles (§11 H-1). Any failure is fatal.
pub fn open(
    store_path: &std::path::Path,
    reg: &TargetRegistry,
) -> crate::error::Result<OperateContext> {
    let boot = approve::bootstrap_policy(store_path)?;
    if !boot.operate.enabled {
        return Err(super::err(
            "--profile operate: tunnel apply is disabled ([operate] enabled = false in policy.toml)",
        ));
    }
    let acc = super::accounts::Accounts::resolve(&boot.names())?;
    super::accounts::check_identity(super::accounts::Role::Mcp, super::euid(), &acc)?;
    let store = layout::open(store_path, &acc)?;
    open_checked(store, reg, Box::new(SshRead))
}

/// An administrator's check of an operate store (`sinter serve check|start
/// --name/--all`, ADR 0007): the same checks as [`open`] except the
/// `sinter-mcp` identity, which only the tunnel's own start can satisfy (and
/// does: `sinter serve --name` and `sinter mcp` use [`open`]). The context is
/// used for checks only; nothing is served from it.
pub fn open_unattended(
    store_path: &std::path::Path,
    reg: &TargetRegistry,
) -> crate::error::Result<OperateContext> {
    let boot = approve::bootstrap_policy(store_path)?;
    if !boot.operate.enabled {
        return Err(super::err(
            "--profile operate: tunnel apply is disabled ([operate] enabled = false in policy.toml)",
        ));
    }
    let acc = super::accounts::Accounts::resolve(&boot.names())?;
    let store = layout::open(store_path, &acc)?;
    open_checked(store, reg, Box::new(SshRead))
}

/// ADR 0007: the store's `[operate] profile` must equal the tunnel profile
/// that serves it. A named tunnel needs a store that names it; an unnamed
/// (legacy) tunnel is refused a store that names a profile.
pub fn check_tunnel_profile(
    ctx: &OperateContext,
    tunnel_profile: Option<&str>,
) -> crate::error::Result<()> {
    match (ctx.policy.policy.operate.profile.as_deref(), tunnel_profile) {
        (None, None) => Ok(()),
        (Some(a), Some(b)) if a == b => Ok(()),
        (None, Some(_)) => Err(super::err(
            "the store's policy.toml has no [operate] profile; a named tunnel profile serves only a store whose policy names it",
        )),
        (Some(_), None) => Err(super::err(
            "the store's policy.toml names a tunnel profile; start it with sinter serve --name <that profile>",
        )),
        (Some(_), Some(_)) => Err(super::err(
            "the store's policy.toml names another tunnel profile",
        )),
    }
}

/// The checks after the identity: policy and read profiles.
pub fn open_checked(
    store: Store,
    reg: &TargetRegistry,
    connector: Box<dyn ReadConnector>,
) -> crate::error::Result<OperateContext> {
    let policy = super::policy::Policy::parse(&store.read_config(layout::POLICY, 1024 * 1024)?)?;
    if !policy.policy.operate.enabled {
        return Err(super::err(
            "--profile operate: tunnel apply is disabled in policy.toml",
        ));
    }
    super::policy::check_read_profiles(reg, &policy.policy)?;
    Ok(OperateContext {
        store,
        policy,
        connector,
        clock: super::now,
    })
}

/// Fields of the run state and result that `sinter_get_run` never returns
/// (v1.18.0 OD-C69-DIGEST-1, Owner decision (c)). The approval digest stays
/// in the internal records (`public/state.json` for sinter-runview, the
/// runner ledger, the approval file names, the signatures and the
/// cancellation body); an MCP client tracks a run by its run id, which is
/// returned unchanged. No shortened digest field replaces it.
pub const RUN_WITHHELD_FIELDS: &[&str] = &["approval_digest"];

/// The MCP view of a run state or result: the stored JSON without the
/// withheld fields. Only the response is changed, never the stored state.
fn public_run(mut v: J) -> J {
    if let Some(o) = v.as_object_mut() {
        for k in RUN_WITHHELD_FIELDS {
            o.remove(*k);
        }
    }
    v
}

/// Tool names of the operate profile (added to the eight read-only tools).
pub const NAMES: &[&str] = &[
    "sinter_list_inventory",
    "sinter_list_recipes",
    "sinter_get_recipe",
    "sinter_request_apply",
    "sinter_get_request",
    "sinter_list_requests",
    "sinter_get_run",
    "sinter_list_runs",
    "sinter_withdraw_request",
    "sinter_request_cancel",
    "sinter_list_backups",
];

/// Tools that create a record (readOnlyHint false).
const RECORDING: &[&str] = &[
    "sinter_request_apply",
    "sinter_withdraw_request",
    "sinter_request_cancel",
];

fn obj(props: J, required: &[&str]) -> J {
    json!({"type": "object", "properties": props, "required": required, "additionalProperties": false})
}

/// Tool definitions.
pub fn definitions() -> Vec<J> {
    let id = |d: &str| json!({"type": "string", "description": d});
    let mut v = vec![
        json!({"name": "sinter_list_inventory", "description": "List the operate targets (opaque names only; never addresses, users or keys).", "inputSchema": obj(json!({}), &[])}),
        json!({"name": "sinter_list_recipes", "description": "List the administrator-published recipes and variables files that can be requested.", "inputSchema": obj(json!({}), &[])}),
        json!({"name": "sinter_get_recipe", "description": "Return the text and SHA-256 of one published recipe or variables file.", "inputSchema": obj(json!({"name": id("Published file name.")}), &["name"])}),
        json!({"name": "sinter_request_apply", "description": "Request an apply of a published recipe on named targets. Checks the operate policy, plans read-only and stores a request. Nothing is applied: the Owner reviews and signs an approval outside MCP, and a separate runner executes only what was signed. A confirmation here is not an approval.", "inputSchema": obj(json!({
            "recipe": id("Published recipe name."),
            "targets": {"type": "array", "items": {"type": "string"}, "description": "Operate target names."},
            "vars": id("Optional published variables file name."),
            "environment": id("The environment the targets' operate policy names (required for such targets, refused for others). Its files are derived from the policy, never chosen here."),
        }), &["recipe", "targets"])}),
        json!({"name": "sinter_get_request", "description": "Status, digest prefix, policy findings and planned changes (content redacted) of a request.", "inputSchema": obj(json!({"request_id": id("Request id.")}), &["request_id"])}),
        json!({"name": "sinter_list_requests", "description": "List requests and their status.", "inputSchema": obj(json!({}), &[])}),
        json!({"name": "sinter_get_run", "description": "State, progress and redacted result of a run (reconnect-safe: the run does not depend on this session).", "inputSchema": obj(json!({"run_id": id("Run id (32 hex).")}), &["run_id"])}),
        json!({"name": "sinter_list_runs", "description": "List runs with their state.", "inputSchema": obj(json!({}), &[])}),
        json!({"name": "sinter_withdraw_request", "description": "Withdraw a request that is not approved yet. An existing approval is not affected.", "inputSchema": obj(json!({"request_id": id("Request id.")}), &["request_id"])}),
        json!({"name": "sinter_request_cancel", "description": "Record a cancellation wish for a run. It has no effect until the Owner signs a cancellation outside MCP.", "inputSchema": obj(json!({"run_id": id("Run id (32 hex).")}), &["run_id"])}),
        json!({"name": "sinter_list_backups", "description": "Backup metadata recorded by runs (paths and run ids; content is never returned).", "inputSchema": obj(json!({}), &[])}),
    ];
    for t in &mut v {
        let ro = !RECORDING.contains(&t["name"].as_str().unwrap_or(""));
        t["annotations"] =
            json!({"readOnlyHint": ro, "destructiveHint": false, "openWorldHint": false});
    }
    v
}

fn only(args: &J, allowed: &[&str]) -> Result<(), OpError> {
    if let Some(o) = args.as_object() {
        for k in o.keys() {
            if !allowed.contains(&k.as_str()) {
                return Err(invalid(format!(
                    "unexpected parameter (allowed: {})",
                    allowed.join(", ")
                )));
            }
        }
    }
    Ok(())
}

fn str_arg<'a>(args: &'a J, k: &str) -> Result<&'a str, OpError> {
    args.get(k)
        .and_then(J::as_str)
        .ok_or_else(|| invalid(format!("missing or invalid string parameter \"{}\"", k)))
}

/// Dispatch one operate tool.
pub fn call(
    ctx: &OperateContext,
    reg: &TargetRegistry,
    name: &str,
    args: &J,
) -> Result<J, OpError> {
    match name {
        "sinter_list_inventory" => {
            only(args, &[])?;
            let names: Vec<J> = reg
                .names()
                .into_iter()
                .filter(|n| ctx.policy.policy.targets.contains_key(*n))
                .map(|n| json!({"name": n, "groups": [], "operate": true}))
                .collect();
            Ok(json!({"targets": names}))
        }
        "sinter_list_recipes" => {
            only(args, &[])?;
            Ok(json!({"files": list_published(ctx)}))
        }
        "sinter_get_recipe" => {
            only(args, &["name"])?;
            let n = str_arg(args, "name")?;
            if !request::file_name_ok(n) {
                return Err(invalid("invalid published file name"));
            }
            let text = published(ctx, n)?;
            if declares_sensitive(n, &text) {
                return Err(refused(format!(
                    "{n} declares sensitive values or cannot be parsed, so its text is not returned; review it on the controller"
                )));
            }
            Ok(json!({"name": n, "sha256": super::sha256_hex(text.as_bytes()), "text": text}))
        }
        "sinter_request_apply" => {
            only(args, &["recipe", "targets", "vars", "environment"])?;
            request_apply(ctx, reg, args)
        }
        "sinter_get_request" => {
            only(args, &["request_id"])?;
            get_request(ctx, str_arg(args, "request_id")?)
        }
        "sinter_list_requests" => {
            only(args, &[])?;
            let reqs = ctx.store.dir(layout::REQUESTS).map_err(at_store(ctx))?;
            let mut out = Vec::new();
            for id in request::list_ids(&reqs).map_err(at_store(ctx))? {
                if let Ok(v) = get_request(ctx, &id) {
                    out.push(json!({"request_id": id, "status": v["status"], "targets": v["targets"], "recipe": v["recipe"]}));
                }
            }
            Ok(json!({"requests": out}))
        }
        "sinter_get_run" => {
            only(args, &["run_id"])?;
            let id = str_arg(args, "run_id")?;
            if !super::is_hex(id, 32) {
                return Err(invalid("a run id is 32 lowercase hex digits"));
            }
            let runs_dir = ctx.store.dir(layout::RUNS).map_err(at_store(ctx))?;
            let (state, mut result) =
                runs::read_public(&runs_dir, &ctx.store.acc, id).map_err(at_store(ctx))?;
            // v1.18.0 R0 (OD-2 plan A): the runner writes the public result
            // with withheld fact values already; a result stored by an
            // earlier build is masked here as well.
            if let Some(hosts) = result
                .as_mut()
                .and_then(|r| r.get_mut("hosts"))
                .and_then(J::as_array_mut)
            {
                for h in hosts {
                    if let Some(fr) = h.get_mut("report").and_then(|r| r.get_mut("fact_records")) {
                        *fr = crate::mcp::withhold_fact_values(fr.take());
                    }
                }
            }
            Ok(json!({"run": public_run(state), "result": result.map(public_run)}))
        }
        "sinter_list_runs" => {
            only(args, &[])?;
            let runs_dir = ctx.store.dir(layout::RUNS).map_err(at_store(ctx))?;
            let (list, unreadable) =
                runs::list_with_unreadable(&runs_dir, &ctx.store.acc).map_err(at_store(ctx))?;
            Ok(json!({"runs": list.iter().map(|s| json!({
                "run_id": s["run_id"], "request_id": s["request_id"], "state": s["state"],
                "updated_at": s["updated_at"], "targets": s["targets"],
            })).chain(unreadable.iter().map(|id| json!({
                "run_id": id, "state": "unknown (the run record cannot be read)",
            }))).collect::<Vec<_>>()}))
        }
        "sinter_withdraw_request" => {
            only(args, &["request_id"])?;
            let id = str_arg(args, "request_id")?;
            if !super::is_hex(id, 32) {
                return Err(invalid("a request id is 32 lowercase hex digits"));
            }
            let reqs = ctx.store.dir(layout::REQUESTS).map_err(at_store(ctx))?;
            if !reqs
                .exists(&format!("{}.json", id))
                .map_err(at_store(ctx))?
            {
                return Err(invalid("unknown request"));
            }
            let created = reqs
                .create_excl(
                    &request::withdrawn_name(id),
                    b"",
                    layout::REQUEST_FILE_MODE,
                    None,
                )
                .map_err(at_store(ctx))?;
            Ok(
                json!({"request_id": id, "withdrawn": true, "already": !created,
                "note": "a request already approved is not affected; withdrawing never stops approved work"}),
            )
        }
        "sinter_request_cancel" => {
            only(args, &["run_id"])?;
            let id = str_arg(args, "run_id")?;
            if !super::is_hex(id, 32) {
                return Err(invalid("a run id is 32 lowercase hex digits"));
            }
            let reqs = ctx.store.dir(layout::REQUESTS).map_err(at_store(ctx))?;
            check_wish_quota(ctx, &reqs, id)?;
            let body = super::canonical(&json!({"run_id": id, "time": (ctx.clock)()}));
            let created = reqs
                .create_excl(
                    &request::cancel_wish_name(id),
                    body.as_bytes(),
                    layout::REQUEST_FILE_MODE,
                    None,
                )
                .map_err(at_store(ctx))?;
            Ok(json!({"run_id": id, "wish_recorded": created,
                "effect": "none until the Owner signs a cancellation outside MCP (sinter runs cancel --sign); the runner never reads wishes"}))
        }
        "sinter_list_backups" => {
            only(args, &[])?;
            let runs_dir = ctx.store.dir(layout::RUNS).map_err(at_store(ctx))?;
            let mut out = Vec::new();
            for s in runs::list(&runs_dir, &ctx.store.acc).map_err(at_store(ctx))? {
                let id = s["run_id"].as_str().unwrap_or("");
                if let Ok((_, Some(r))) = runs::read_public(&runs_dir, &ctx.store.acc, id) {
                    for h in r["hosts"].as_array().into_iter().flatten() {
                        if !h["report"]["backup"].is_null() {
                            out.push(json!({"run_id": id, "host": h["host"], "backup": h["report"]["backup"]}));
                        }
                    }
                }
            }
            Ok(json!({"backups": out}))
        }
        _ => Err(invalid("unknown tool")),
    }
}

fn list_published(ctx: &OperateContext) -> Vec<J> {
    let mut out = Vec::new();
    for root in &ctx.policy.policy.operate.recipe_roots {
        let Ok(td) = crate::plugin::protect::TrustedDir::open_root(
            std::path::Path::new(root),
            &crate::plugin::protect::Ancestors::All,
        ) else {
            continue;
        };
        let Ok(fd) = td.dup_fd() else { continue };
        let d = Dir::from_fd(fd, root.clone());
        for n in d.list().unwrap_or_default() {
            if request::file_name_ok(&n) && !out.iter().any(|x: &J| x["name"] == n.as_str()) {
                out.push(json!({"name": n}));
            }
        }
    }
    out
}

/// Pending requests per target and requests in the last hour (L-7 quota and
/// rate limit against filling the disk).
fn check_quota(ctx: &OperateContext, targets: &[String]) -> Result<(), OpError> {
    let reqs = ctx.store.dir(layout::REQUESTS).map_err(at_store(ctx))?;
    let runs_dir = ctx.store.dir(layout::RUNS).map_err(at_store(ctx))?;
    let with_run: std::collections::BTreeSet<String> = runs::list(&runs_dir, &ctx.store.acc)
        .unwrap_or_default()
        .iter()
        .filter_map(|s| s["request_id"].as_str().map(str::to_string))
        .collect();
    let now = (ctx.clock)();
    let mut recent = 0usize;
    let mut pending: std::collections::BTreeMap<&str, usize> = Default::default();
    for id in request::list_ids(&reqs).map_err(at_store(ctx))? {
        let Ok((_, r)) = request::read(&reqs, &id, ctx.store.acc.mcp_uid) else {
            continue;
        };
        if now.saturating_sub(r.created_at) < 3600 {
            recent += 1;
        }
        let withdrawn = reqs.exists(&request::withdrawn_name(&id)).unwrap_or(true);
        if !withdrawn && !with_run.contains(&id) {
            for t in targets {
                if r.targets.contains(t) {
                    *pending.entry(t.as_str()).or_default() += 1;
                }
            }
        }
    }
    let o = &ctx.policy.policy.operate;
    if recent >= o.request_rate_per_hour {
        return Err(refused(
            "too many requests in the last hour (request_rate_per_hour)",
        ));
    }
    if let Some((t, _)) = pending
        .iter()
        .find(|(_, n)| **n >= o.request_quota_per_target)
    {
        return Err(refused(format!(
            "target {} has too many pending requests (request_quota_per_target); withdraw some first",
            t
        )));
    }
    Ok(())
}

/// Cancel wishes kept for run ids that have no run record. A run that is
/// signed but not claimed yet has none, so such a wish is accepted; without a
/// limit a client could fill the disk with wishes for ids it made up.
const MAX_WISHES_WITHOUT_RUN: usize = 100;

fn check_wish_quota(ctx: &OperateContext, reqs: &Dir, id: &str) -> Result<(), OpError> {
    let runs_dir = ctx.store.dir(layout::RUNS).map_err(at_store(ctx))?;
    if runs_dir.exists(id).map_err(at_store(ctx))? {
        return Ok(());
    }
    let mut others = 0;
    for n in reqs.list().map_err(at_store(ctx))? {
        let Some(run) = n
            .strip_prefix("cancel-")
            .and_then(|r| r.strip_suffix(".wish"))
        else {
            continue;
        };
        if run != id && !runs_dir.exists(run).map_err(at_store(ctx))? {
            others += 1;
        }
    }
    if others >= MAX_WISHES_WITHOUT_RUN {
        return Err(refused(
            "too many cancellation wishes for runs that do not exist; nothing was recorded",
        ));
    }
    Ok(())
}

fn redact_profile(msg: &str, reg: &TargetRegistry, target: &str) -> String {
    let Some(p) = reg.get(target) else {
        return msg.to_string();
    };
    let mut vals = vec![
        p.spec.host.clone(),
        p.spec.user.clone(),
        p.spec.known_hosts.display().to_string(),
    ];
    vals.extend(
        p.spec
            .identity_files
            .iter()
            .map(|i| i.display().to_string()),
    );
    vals.retain(|v| !v.is_empty());
    vals.sort_by_key(|v| std::cmp::Reverse(v.len()));
    let mut out = msg.to_string();
    for v in &vals {
        out = if v.len() >= 4 {
            out.replace(v.as_str(), "[target]")
        } else {
            crate::mcp::redact_bounded(&out, v)
        };
    }
    out
}

fn request_apply(ctx: &OperateContext, reg: &TargetRegistry, args: &J) -> Result<J, OpError> {
    let policy = &ctx.policy.policy;
    let recipe = str_arg(args, "recipe")?;
    if !request::file_name_ok(recipe) {
        return Err(invalid("invalid recipe name"));
    }
    let vars = match args.get("vars") {
        None | Some(J::Null) => None,
        Some(J::String(v)) if v.starts_with("environment-") => {
            return Err(invalid(
                "an environment file cannot be the variables file: pass environment, and the policy derives its files",
            ))
        }
        Some(J::String(v)) if request::file_name_ok(v) => Some(v.clone()),
        _ => return Err(invalid("invalid vars name")),
    };
    let targets: Vec<String> = match args.get("targets").and_then(J::as_array) {
        Some(a) if !a.is_empty() && a.len() <= policy.operate.max_hosts => {
            let mut v = Vec::new();
            for t in a {
                let t = t.as_str().ok_or_else(|| invalid("targets are names"))?;
                if !TargetRegistry::name_is_wellformed(t) || v.iter().any(|x: &String| x == t) {
                    return Err(invalid("invalid or duplicate target name"));
                }
                if reg.get(t).is_none() || !policy.targets.contains_key(t) {
                    return Err(invalid(format!("unknown operate target \"{}\"", t)));
                }
                v.push(t.to_string());
            }
            v
        }
        _ => {
            return Err(invalid(format!(
                "targets: 1 to {} names",
                policy.operate.max_hosts
            )))
        }
    };
    let environment = match args.get("environment") {
        None | Some(J::Null) => None,
        Some(J::String(e)) if crate::project::valid_environment_name(e) => Some(e.clone()),
        _ => return Err(invalid("invalid environment name")),
    };
    // The environment rules before anything is read or contacted (v1.18.0
    // V1): every target's policy must name exactly this environment.
    for t in &targets {
        let tp = policy.target(t).map_err(core)?;
        match (tp.environment.as_deref(), environment.as_deref()) {
            (Some(want), None) => {
                return Err(refused(format!(
                    "environment_required_by_target: target {} takes only requests for environment {}",
                    t, want
                )))
            }
            (Some(want), Some(got)) if want != got => {
                return Err(refused(format!(
                    "environment_mismatch: target {} takes only requests for environment {}, not {}",
                    t, want, got
                )))
            }
            (None, Some(got)) => {
                return Err(refused(format!(
                    "environment_not_configured: target {} names no environment in the policy, so a request for environment {} cannot use it",
                    t, got
                )))
            }
            _ => {}
        }
    }
    check_quota(ctx, &targets)?;
    let rtext = published(ctx, recipe)?;
    let vtext = match &vars {
        Some(v) => Some(published(ctx, v)?),
        None => None,
    };
    // The environment's files, in the order the policy derives.
    let mut env_files: Vec<TextFile> = Vec::new();
    if let Some(e) = &environment {
        for stem in approve::environment_stems(policy, e) {
            let (name, bytes) = approve::published_environment_file(policy, stem).map_err(|e| {
                // The two environment refusals name only the environment.
                if e.message.contains("environment_file_") {
                    core(e)
                } else {
                    unusable_published(e)
                }
            })?;
            let text = String::from_utf8(bytes)
                .map_err(|_| refused("an environment file is not UTF-8"))?;
            env_files.push(TextFile {
                name,
                sha256: super::sha256_hex(text.as_bytes()),
                text,
            });
        }
    }
    let env_parts: Vec<(&str, &str)> = env_files
        .iter()
        .map(|f| (f.name.as_str(), f.text.as_str()))
        .collect();
    // Every host's model, and the variables files' static gate (Z-1), before
    // any host is contacted.
    let policy_targets: std::collections::BTreeSet<String> =
        policy.targets.keys().cloned().collect();
    let models = super::plan::load_for_hosts(
        recipe,
        &rtext,
        &super::plan::TunnelVars {
            environment: environment.as_deref(),
            environment_files: &env_parts,
            vars: vars.as_deref().zip(vtext.as_deref()),
        },
        &policy_targets,
        &targets,
    )
    .map_err(core)?;
    let mut hosts = Vec::new();
    let mut findings: Vec<String> = Vec::new();
    for (t, model) in targets.iter().zip(models) {
        let tp = policy.target(t).map_err(core)?;
        let r = super::policy::refusals(&model, t, tp);
        if !r.is_empty() {
            findings.extend(r);
            continue;
        }
        let opts = ctx
            .connector
            .options(reg, t)
            .map_err(|e| refused(redact_profile(&e.message, reg, t)))?;
        if opts.mode != Mode::Plan {
            return Err(refused("internal: the request tool plans read-only only"));
        }
        // v1.18.0 AB1: the plan makes the unkeyed applied digests the
        // request binds (no new side effect: nothing more is read or run).
        let engine = Engine::new(model.clone(), opts)
            .map_err(|e| refused(redact_profile(&e.message, reg, t)))?
            .with_approval_binding(crate::approved_plan::Binding::Unkeyed);
        let report = engine
            .run()
            .map_err(|e| refused(redact_profile(&e.message, reg, t)))?;
        let pr = super::policy::plan_refusals(&report);
        if !pr.is_empty() {
            findings.extend(pr.into_iter().map(|m| format!("{}: {}", t, m)));
            continue;
        }
        let rvd = super::plan::resolved_vars_digest(environment.as_deref(), recipe, t, &model)
            .map_err(core)?;
        let hp = super::plan::host_plan(t, &model, &report, &rvd).map_err(core)?;
        let hp: HostPlan =
            serde_json::from_value(hp).map_err(|_| refused("internal: plan shape"))?;
        hosts.push(hp);
    }
    if !findings.is_empty() {
        return Err(OpError {
            category: "refused",
            message: format!(
                "the operate policy refused the request: {}",
                findings.join("; ")
            ),
        });
    }
    let id = super::fsx::random_hex(16).map_err(core)?;
    let req = Request {
        schema: super::REQUEST_SCHEMA.into(),
        request_id: id.clone(),
        created_at: (ctx.clock)(),
        sinter_version: env!("CARGO_PKG_VERSION").into(),
        operation: "apply".into(),
        recipe: TextFile {
            name: recipe.into(),
            sha256: super::sha256_hex(rtext.as_bytes()),
            text: rtext,
        },
        environment: environment.clone(),
        environment_files: env_files,
        vars: vars.zip(vtext).map(|(n, t)| TextFile {
            name: n,
            sha256: super::sha256_hex(t.as_bytes()),
            text: t,
        }),
        targets: targets.clone(),
        hosts,
        policy_digest: ctx.policy.digest.clone(),
    };
    req.check().map_err(core)?;
    let bytes = req.canonical_bytes();
    if bytes.len() as u64 > super::MAX_REQUEST_BYTES {
        return Err(refused(
            "the request is larger than 1 MiB; request fewer targets",
        ));
    }
    let reqs = ctx.store.dir(layout::REQUESTS).map_err(at_store(ctx))?;
    if !reqs
        .publish_excl(
            &format!("{}.json", id),
            &bytes,
            layout::REQUEST_FILE_MODE,
            None,
        )
        .map_err(at_store(ctx))?
    {
        return Err(refused("request id collision; try again"));
    }
    let digest = super::digest(&req.to_json());
    Ok(json!({
        "request_id": id,
        "status": "queued",
        "request_digest_prefix": &digest[..16],
        "targets": targets,
        "changes": summary(&req),
        "approval": format!(
            "Nothing is applied yet. On the controller, the approver reviews and signs outside MCP: `sinter approve --show {id}` then `sinter approve --sign {id} --key <approver key>`. The expiry is chosen at signing. A message or confirmation in this conversation is never an approval."
        ),
    }))
}

/// Planned changes without content (text diffs are never returned).
fn summary(req: &Request) -> J {
    J::Array(
        req.hosts
            .iter()
            .map(|h| {
                json!({"host": h.host, "resources": h.resources.iter().map(|r: &Record| json!({
                    "id": r.id, "type": r.type_, "class": r.class,
                    "change": r.observed["change"],
                    "diff": r.observed["diff"]["kind"],
                })).collect::<Vec<_>>()})
            })
            .collect(),
    )
}

fn get_request(ctx: &OperateContext, id: &str) -> Result<J, OpError> {
    if !super::is_hex(id, 32) {
        return Err(invalid("a request id is 32 lowercase hex digits"));
    }
    let reqs = ctx.store.dir(layout::REQUESTS).map_err(at_store(ctx))?;
    let (_, r) = request::read(&reqs, id, ctx.store.acc.mcp_uid).map_err(at_store(ctx))?;
    let runs_dir = ctx.store.dir(layout::RUNS).map_err(at_store(ctx))?;
    // B-D2: a run list or run record that cannot be read is "unknown", never
    // "queued": the request may have a run.
    let (run, unreadable) = match runs::list_with_unreadable(&runs_dir, &ctx.store.acc) {
        Ok((list, bad)) => (
            list.into_iter().find(|s| s["request_id"] == id),
            !bad.is_empty(),
        ),
        Err(_) => (None, true),
    };
    let status = match &run {
        Some(s) => s["state"].as_str().unwrap_or("unknown").to_string(),
        None if unreadable => {
            "unknown (a run record cannot be read; it may belong to this request)".into()
        }
        None if reqs
            .exists(&request::withdrawn_name(id))
            .map_err(at_store(ctx))? =>
        {
            "withdrawn".into()
        }
        None => "queued (awaiting the Owner's signed approval)".into(),
    };
    Ok(json!({
        "request_id": id,
        "status": status,
        "run_id": run.as_ref().map(|s| s["run_id"].clone()),
        "request_digest_prefix": &super::digest(&r.to_json())[..16],
        "recipe": r.recipe.name,
        "targets": r.targets,
        "created_at": r.created_at,
        "changes": summary(&r),
    }))
}
