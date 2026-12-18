//! The approved plan an approval-path apply is checked against, resource by
//! resource, right before each change (v1.18.0 AB1; design
//! `vars-facts-when-register-template.md` §11.6 and `low3-approval-binding.md`
//! §3.2 S2-1 to S2-3, S2-7 to S2-10).
//!
//! Before AB1 an approval bound the whole host plan of a re-plan, and the
//! apply run (another engine) was never given the approved plan: what it
//! evaluated and changed after the re-plan was not checked against the
//! approval. Now:
//!
//! * every resource a plan dispatches gets an **applied digest**: one digest
//!   of what that resource would apply, built by [`applied_body`] (the one
//!   function used at approval, at the re-plan and at the apply): the
//!   evaluated `with` and the declared `with` in the typed canonical form of
//!   [`crate::canonical`], every frozen identifier ([`crate::model::FrozenResource`]:
//!   `path`, `program`, `creates`, `removes`, `package_name`, `service_name`,
//!   `account_name`, the controller source path, `register`, the secret
//!   reference), the condition text, dependencies and notifications, the
//!   loop position and item, the plugin origin, the facts it references,
//!   and the SHA-256 of the controller bytes it uses (template body and its
//!   rendering, `file` `source`, decrypted secret) inside the digested body;
//! * the local approval binds it keyed with the controller key
//!   ([`Binding::Keyed`], domain [`APPLIED_SCHEMA`]); the tunnel, whose
//!   approver and runner never read that key and which refuses every
//!   sensitive resource, controller file and secret, binds it unkeyed
//!   ([`Binding::Unkeyed`]);
//! * the apply of an approval path cannot be built without an
//!   [`ApprovedPlan`] (taken by value by
//!   [`crate::engine::Engine::new_approved_apply`]); before it dispatches a
//!   resource it calls [`ApprovedPlan::check_dispatch`] with the applied
//!   digest and the inputs digest it computed with the same functions, and
//!   while the resource runs the target refuses every mutation permit when
//!   the approval planned no change for it ([`Gate`]);
//! * a handler runs only if the approval listed it, or a resource approved
//!   as `possible` notified it ([`ApprovedPlan::allows_handler`]).
//!
//! Every refusal carries the reason code [`MISMATCH`], the resource id and a
//! fixed reason; never a value, a digest or a path.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value as J};
use zeroize::Zeroizing;

use crate::error::{Result, SinterError};

/// The domain (and version) of an applied digest.
pub const APPLIED_SCHEMA: &str = "sinter-applied-resource/1";

/// The schema of the per-resource plan a local request and record bind.
pub const PLAN_SCHEMA: &str = "sinter-approved-plan/1";

/// The reason code of every AB1 refusal.
pub const MISMATCH: &str = "approved_plan_mismatch";

/// How applied and inputs digests are made.
pub enum Binding {
    /// HMAC-SHA256 with the controller key (local approvals).
    Keyed(Zeroizing<Vec<u8>>),
    /// SHA-256 over the canonical JSON (tunnel approvals: no sensitive
    /// resource, no controller file and no secret can be part of the plan).
    Unkeyed,
}

impl std::fmt::Debug for Binding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Binding::Keyed(_) => "Binding::Keyed",
            Binding::Unkeyed => "Binding::Unkeyed",
        })
    }
}

/// Which [`Binding`] a run used (recorded in the run report).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingKind {
    Keyed,
    Unkeyed,
}

impl Binding {
    pub fn kind(&self) -> BindingKind {
        match self {
            Binding::Keyed(_) => BindingKind::Keyed,
            Binding::Unkeyed => BindingKind::Unkeyed,
        }
    }

    /// A copy (the key is copied into new zeroizing memory).
    pub fn duplicate(&self) -> Binding {
        match self {
            Binding::Keyed(k) => Binding::Keyed(Zeroizing::new(k.to_vec())),
            Binding::Unkeyed => Binding::Unkeyed,
        }
    }

    fn digest(&self, domain: &str, body: &J) -> String {
        match self {
            Binding::Keyed(k) => crate::canonical::keyed_digest(k, domain, body),
            Binding::Unkeyed => crate::risk::approval::sha256_hex(
                crate::canonical::canonical_json(&json!({"domain": domain, "body": body}))
                    .as_bytes(),
            ),
        }
    }

    /// The applied digest of a body made by [`applied_body`].
    pub fn applied(&self, body: &J) -> String {
        self.digest(APPLIED_SCHEMA, body)
    }

    /// The inputs digest of what a resource read of the facts (F4 §11.5):
    /// keyed, the local `inputs_digest` exactly
    /// ([`crate::facts::ResourceInputs::keyed_digest`]).
    pub fn inputs(&self, inputs: &crate::facts::ResourceInputs) -> String {
        match self {
            Binding::Keyed(k) => inputs.keyed_digest(k),
            Binding::Unkeyed => self.digest(crate::facts::INPUTS_SCHEMA, &inputs.body()),
        }
    }
}

/// SHA-256 (hex) of bytes, for use **inside** an applied body only (the
/// body is digested as a whole by [`Binding::applied`]; this hash is never
/// written, shown or logged).
pub(crate) fn inner_sha256(b: &[u8]) -> String {
    crate::risk::approval::sha256_hex(b)
}

/// Hex of the bytes of a path (a path need not be UTF-8).
pub(crate) fn path_hex(p: &std::path::Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    p.as_os_str()
        .as_bytes()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

/// The frozen, declared part of a resource's applied body (everything that
/// does not depend on the run). The engine adds the evaluated values and the
/// controller bytes ([`crate::engine::Engine`]'s `applied_body`).
pub(crate) fn frozen_part(r: &crate::model::FrozenResource) -> std::result::Result<J, String> {
    let typed = |v: &crate::value::Value| {
        crate::canonical::typed_json(v)
            .map_err(|_| "a declared value is nested too deeply".to_string())
    };
    let declared = typed(&crate::value::Value::Map(r.with.clone()))?;
    let loop_item = match &r.loop_item {
        Some(v) => typed(v)?,
        None => J::Null,
    };
    let mut body = json!({
        "id": r.id,
        "type": r.type_,
        "declared_with": declared,
        "when": r.when,
        "depends_on": r.depends_on,
        "notify": r.notify,
        "sensitive": r.sensitive,
        "derived_sensitive": r.derived_sensitive,
        "loop_index": r.loop_index,
        "loop_item": loop_item,
        "frozen": {
            "path": r.path,
            "program": r.program,
            "creates": r.creates,
            "removes": r.removes,
            "package_name": r.package_name,
            "service_name": r.service_name,
            "account_name": r.account_name,
            "register": r.register,
            "controller_source": r.controller_source.as_deref().map(path_hex),
            "secret": r.secret.as_ref().map(|s| json!({
                "reference": s.reference,
                "path": path_hex(&s.path),
            })),
        },
        "plugin_origin": r.plugin_origin.as_ref().map(|o| o.to_json()),
        "fact_refs": r.fact_refs.all(),
    });
    // v1.18.0 W1: only when present, so the bodies (and model digests) of
    // every other resource are unchanged. No approval path accepts it
    // (`facts::binding_refusals`); this only keeps the declared part whole.
    if !r.allow_skipped.is_empty() {
        body["allow_skipped"] = json!(r.allow_skipped);
    }
    if !r.resource_refs.is_empty() {
        body["resource_refs"] = json!(r.resource_refs);
    }
    // v1.20.0: the `mode` resolved at load, only when it is an expression.
    if r.mode_is_expression() {
        body["frozen"]["mode"] = match &r.mode {
            Some(v) => typed(v)?,
            None => J::Null,
        };
    }
    Ok(body)
}

/// One resource of an approved plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedResource {
    pub disposition: String,
    pub execution: String,
    pub change: String,
    pub unknown: bool,
    /// `None`: the plan did not dispatch it, or could not determine what it
    /// would apply.
    pub applied_digest: Option<String>,
    /// `None`: the plan never evaluated it.
    pub inputs_digest: Option<String>,
}

impl ApprovedResource {
    /// The plan dispatched it (its own observation ran).
    fn dispatched(&self) -> bool {
        matches!(self.disposition.as_str(), "normal" | "guard_satisfied")
    }

    /// The JSON entry a local request and record bind.
    pub fn to_json(&self, id: &str) -> J {
        json!({
            "id": id,
            "disposition": self.disposition,
            "execution": self.execution,
            "change": self.change,
            "unknown": self.unknown,
            "applied_digest": self.applied_digest,
            "inputs_digest": self.inputs_digest,
        })
    }
}

/// What the target allows while one resource of an approval-path apply runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gate {
    pub resource: String,
    /// The approval planned a change (`changed` or `possible`).
    pub allow_mutation: bool,
}

/// The approved plan of one host.
pub struct ApprovedPlan {
    binding: Binding,
    resources: BTreeMap<String, ApprovedResource>,
    handlers_pending: BTreeSet<String>,
}

impl std::fmt::Debug for ApprovedPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovedPlan")
            .field("binding", &self.binding)
            .field("resources", &self.resources.len())
            .field("handlers_pending", &self.handlers_pending.len())
            .finish()
    }
}

fn hex64_or_null(v: &J) -> std::result::Result<Option<String>, ()> {
    match v {
        J::Null => Ok(None),
        J::String(s)
            if s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) =>
        {
            Ok(Some(s.clone()))
        }
        _ => Err(()),
    }
}

const DISPOSITIONS: &[&str] = &[
    "normal",
    "skipped_by_condition",
    "guard_satisfied",
    "blocked_by_dependency",
    "blocked_by_fail_fast",
];
const EXECUTIONS: &[&str] = &["not_run", "succeeded", "failed", "indeterminate"];
const CHANGES: &[&str] = &["none", "changed", "possible"];

/// Parse one per-resource entry (`{disposition, execution, change, unknown,
/// applied_digest, inputs_digest}`); `Err` says what is wrong, without any
/// value.
pub fn parse_entry(e: &J) -> std::result::Result<ApprovedResource, String> {
    let s = |k: &str, allowed: &[&str]| -> std::result::Result<String, String> {
        match e[k].as_str() {
            Some(v) if allowed.contains(&v) => Ok(v.to_string()),
            _ => Err(format!("malformed ({})", k)),
        }
    };
    let r = ApprovedResource {
        disposition: s("disposition", DISPOSITIONS)?,
        execution: s("execution", EXECUTIONS)?,
        change: s("change", CHANGES)?,
        unknown: e["unknown"]
            .as_bool()
            .ok_or_else(|| "malformed (unknown)".to_string())?,
        applied_digest: hex64_or_null(&e["applied_digest"])
            .map_err(|_| "malformed (applied_digest)".to_string())?,
        inputs_digest: hex64_or_null(&e["inputs_digest"])
            .map_err(|_| "malformed (inputs_digest)".to_string())?,
    };
    // A resource that was not dispatched has no applied digest. A dispatched
    // one whose applied digest could not be determined carries `null` and is
    // refused at the apply (unknown at approval).
    if !r.dispatched() && r.applied_digest.is_some() {
        return Err("malformed (an applied digest for a resource that did not run)".into());
    }
    Ok(r)
}

/// The reason code of a resource that no approval can let run (AB1-M1).
pub const UNUSABLE: &str = "approval_unusable";

/// v1.18.0 AB1-M1: the one rule, shared by the local request
/// (`plan --approval-request`, before the request is written), `sinter
/// approve`, the loading of a local record (before it is marked used) and
/// the tunnel approver (before it signs), for a resource that an apply with
/// an approval would always refuse (`check_dispatch`): a resource the plan
/// ran whose result was unknown (a `command` that would run: plan never
/// runs a command; a value read from `registers.*`), whose plan failed, or
/// whose applied content could not be determined. `Some`: the message
/// (reason code, id, category, why; no value). Approving again cannot help,
/// so the message does not say so.
pub fn unusable(id: &str, e: &ApprovedResource) -> Option<String> {
    if !e.dispatched() {
        return None;
    }
    // v1.18.0 R0 (OD-10, REFUSAL-WORDING): what is needed instead is a
    // change of the recipe (unknown, undeterminable) or of the cause of the
    // failed plan; never only a new approval.
    let (category, why, instead) = if e.unknown {
        (
            "unknown_at_approval",
            "what it would do is not known when it is planned (plan never runs a command, so a command that would run is unknown unless a creates or removes guard already holds; a value read from registers.* is also unknown)",
            "the recipe has to change: keep it out of the approved run (for example in a separate recipe applied without an approval), or make what it does known in the plan (for a command, a creates or removes guard that already holds)",
        )
    } else if matches!(e.execution.as_str(), "failed" | "indeterminate") {
        (
            "plan_failed",
            "its plan failed",
            "fix why its plan failed (the plan says why), then make a new plan and approval",
        )
    } else if e.applied_digest.is_none() {
        (
            "undeterminable",
            "what it would apply cannot be determined when it is planned (an input this approval path cannot bind)",
            "the recipe has to change: keep it out of the approved run (for example in a separate recipe applied without an approval)",
        )
    } else {
        return None;
    };
    Some(format!(
        "{}: {}: {}: {}; an apply with an approval would refuse it before changing anything for it, so approving it again will not help: {}",
        UNUSABLE, id, category, why, instead
    ))
}

/// [`unusable`] over the entries of a local plan list (`content.plan` or a
/// record's `plan`); the first resource no approval can let run.
pub fn first_unusable(plan: &J) -> Option<String> {
    plan.as_array()?.iter().find_map(|e| {
        let id = e["id"].as_str()?;
        unusable(id, &parse_entry(e).ok()?)
    })
}

/// Check the per-resource plan of a local request content or record: the
/// schema, one entry per listed resource id (in order, no duplicate), and
/// `handlers_pending` (strings). `Err` carries no value.
pub fn check_plan_binding(
    plan_schema: &J,
    plan: &J,
    handlers: &J,
) -> std::result::Result<(), String> {
    if plan_schema != PLAN_SCHEMA {
        return Err(format!(
            "missing (written before the per-resource binding of the approved plan, {})",
            PLAN_SCHEMA
        ));
    }
    let Some(list) = plan.as_array() else {
        return Err("malformed (no plan list)".into());
    };
    let mut ids = BTreeSet::new();
    for e in list {
        let Some(id) = e["id"].as_str() else {
            return Err("malformed (an entry has no id)".into());
        };
        if !ids.insert(id.to_string()) {
            return Err("malformed (a resource is listed twice)".into());
        }
        parse_entry(e)?;
    }
    if !handlers
        .as_array()
        .is_some_and(|a| a.iter().all(J::is_string))
    {
        return Err("malformed (handlers_pending)".into());
    }
    Ok(())
}

/// The reason categories of an AB1 refusal (the word after the resource
/// id in every message).
pub const CATEGORIES: &[&str] = &[
    "not_in_plan",
    "disposition_differs",
    "unknown_at_approval",
    "plan_failed",
    "undeterminable",
    "content_differs",
    "inputs_changed_since_plan",
    "no_change_approved",
    "handler_not_approved",
];

/// What an operator needs after an AB1 refusal of `category` (v1.18.0 R0,
/// Owner decision OD-10, REFUSAL-WORDING): a new plan and approval when the
/// target or the recipe changed since the approval; a change of the recipe
/// when no approval can let the resource run (approving again will not
/// help); fixing the cause first when its plan failed. Never a value.
pub fn next_step(category: &str) -> &'static str {
    match category {
        // Unknown in every plan (AB1-M1).
        "unknown_at_approval" => {
            "approving it again will not help (see approval_unusable): the recipe has to change: keep it out of the approved run (for example in a separate recipe applied without an approval), or make what it does known in the plan"
        }
        // AUDIT-R0 LOW-3: at apply this category is reached only by a
        // resource whose applied content was determined when it was
        // approved (check_dispatch), so the usual cause is a value that
        // became unreadable on the host since; a value an approval path
        // cannot bind comes second.
        "undeterminable" => {
            "what it would apply could be determined when it was approved but not now: fix what became unreadable on the host since the approval (the reason says which value), then re-plan and approve again; approving it again without that will not help, and if it reads a value an approval path cannot bind (registers.*, or an input this path refuses), the recipe has to change"
        }
        "plan_failed" => {
            "approving the same plan again will not help: fix why its plan failed, then re-plan and approve again"
        }
        // not_in_plan, disposition_differs, content_differs,
        // inputs_changed_since_plan, no_change_approved,
        // handler_not_approved: the target or the recipe changed since the
        // approval.
        _ => "the target or the recipe changed since it was approved: re-plan and approve again (a new plan and approval are needed)",
    }
}

/// The message of an AB1 refusal of resource (or handler) `id`: reason
/// code, id, category and a fixed reason; never a value, digest or path.
pub fn refusal(id: &str, category: &str, why: &str) -> String {
    debug_assert!(CATEGORIES.contains(&category));
    format!(
        "{}: {}: {}: {}; nothing was changed for this resource, {}",
        MISMATCH,
        id,
        category,
        why,
        next_step(category)
    )
}

/// What an apply refused by AB1 did and did not do, from its report:
/// `None` when no resource or handler was refused. `changed`: resources
/// whose change completed before the refusal; `unchanged`: resources that
/// ran and needed no change; `not_run`: the refused resource and every
/// resource after it (blocked, skipped, never dispatched). Never shown as
/// success. Ids, categories and counts only.
pub fn mismatch_summary(report: &crate::engine::RunReport) -> Option<J> {
    use crate::result::{Change, Execution};
    let prefix = format!("{}: ", MISMATCH);
    let category_of = |reason: &str| -> Option<String> {
        let rest = reason.strip_prefix(&prefix)?;
        CATEGORIES
            .iter()
            .find(|c| rest.contains(&format!(": {}: ", c)))
            .map(|c| c.to_string())
    };
    let refused_resource = report.resources.iter().find_map(|r| {
        let reason = r.reason.as_deref()?;
        category_of(reason).map(|c| (r.id.clone(), c))
    });
    let refused_handler = report.handlers_run.iter().find_map(|h| {
        let reason = h.reason.as_deref()?;
        category_of(reason).map(|c| (h.id.clone(), c))
    });
    let (who, category, kind) = match (refused_resource, refused_handler) {
        (Some((id, c)), _) => (id, c, "resource"),
        (None, Some((id, c))) => (id, c, "handler"),
        (None, None) => return None,
    };
    let mut changed = Vec::new();
    let mut unchanged = Vec::new();
    let mut not_run = Vec::new();
    for r in &report.resources {
        if r.id == who && kind == "resource" {
            not_run.push(r.id.clone());
        } else if r.execution == Execution::Succeeded && r.change == Change::Changed {
            changed.push(r.id.clone());
        } else if r.execution == Execution::Succeeded {
            unchanged.push(r.id.clone());
        } else if matches!(r.execution, Execution::NotRun) {
            not_run.push(r.id.clone());
        } else {
            // A failure or indeterminate result other than the refusal
            // cannot follow it (fail-fast); listed as not completed.
            not_run.push(r.id.clone());
        }
    }
    Some(json!({
        "code": MISMATCH,
        kind: who,
        "category": category,
        "changed": changed,
        "unchanged": unchanged,
        "not_run": not_run,
        "handlers_pending": report.handlers_pending,
    }))
}

impl ApprovedPlan {
    /// The approved plan of a local approval record (checked by
    /// [`crate::risk::approval::Store::load`]), keyed with `key`.
    pub fn from_local_record(rec: &J, key: Zeroizing<Vec<u8>>) -> Result<ApprovedPlan> {
        check_plan_binding(&rec["plan_schema"], &rec["plan"], &rec["handlers_pending"]).map_err(
            |why| {
                SinterError::apply(format!(
                    "{}: the approval's plan binding is {}; nothing was changed",
                    MISMATCH, why
                ))
            },
        )?;
        let mut resources = BTreeMap::new();
        for e in rec["plan"].as_array().into_iter().flatten() {
            let id = e["id"].as_str().unwrap_or_default().to_string();
            resources.insert(id, parse_entry(e).map_err(SinterError::apply)?);
        }
        Ok(ApprovedPlan {
            binding: Binding::Keyed(key),
            resources,
            handlers_pending: rec["handlers_pending"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|h| h.as_str().map(str::to_string))
                .collect(),
        })
    }

    /// The approved plan of one tunnel host (the host record of the
    /// verified request the approval body binds; [`crate::operate::plan::host_plan`]
    /// form), unkeyed.
    pub fn from_host_plan(h: &J) -> Result<ApprovedPlan> {
        let bad = |why: &str| {
            SinterError::apply(format!(
                "{}: the approved host plan is {}; nothing was changed",
                MISMATCH, why
            ))
        };
        let Some(list) = h["resources"].as_array() else {
            return Err(bad("malformed (no resource list)"));
        };
        let mut resources = BTreeMap::new();
        for r in list {
            let Some(id) = r["id"].as_str() else {
                return Err(bad("malformed (a record has no id)"));
            };
            let e = parse_entry(&r["observed"]).map_err(|w| bad(&w))?;
            if resources.insert(id.to_string(), e).is_some() {
                return Err(bad("malformed (a resource is listed twice)"));
            }
        }
        let Some(handlers) = h["handlers_pending"].as_array() else {
            return Err(bad("malformed (handlers_pending)"));
        };
        Ok(ApprovedPlan {
            binding: Binding::Unkeyed,
            resources,
            handlers_pending: handlers
                .iter()
                .map(|x| x.as_str().map(str::to_string).ok_or(()))
                .collect::<std::result::Result<_, _>>()
                .map_err(|_| bad("malformed (handlers_pending)"))?,
        })
    }

    /// Tests: the approved plan a keyed re-plan report would give a local
    /// record (as `plan --approval-request` and `sinter approve` bind it).
    #[cfg(test)]
    pub(crate) fn for_tests_from_report(
        report: &crate::engine::RunReport,
        key: &[u8],
    ) -> ApprovedPlan {
        let inputs: BTreeMap<String, String> = report
            .resource_inputs
            .iter()
            .map(|(id, i)| (id.clone(), i.keyed_digest(key)))
            .collect();
        let rec = json!({
            "plan_schema": PLAN_SCHEMA,
            "plan": plan_entries(report, &inputs, BindingKind::Keyed),
            "handlers_pending": report.handlers_pending,
        });
        ApprovedPlan::from_local_record(&rec, Zeroizing::new(key.to_vec()))
            .expect("a report's own plan parses")
    }

    pub fn binding(&self) -> &Binding {
        &self.binding
    }

    /// The approved entry of a resource.
    pub fn resource(&self, id: &str) -> Option<&ApprovedResource> {
        self.resources.get(id)
    }

    /// AB1 before a resource is dispatched (after its condition evaluated
    /// to true, its dependencies were satisfied, and what it reads of the
    /// facts was recorded): the approval must have dispatched it, known what
    /// it would apply, and the applied and inputs digests computed now must
    /// equal the approved ones. `Ok`: the gate for the run of the resource.
    /// `Err`: the refusal message (reason code, id, fixed reason).
    pub fn check_dispatch(
        &self,
        id: &str,
        applied: Option<&str>,
        inputs: &str,
    ) -> std::result::Result<Gate, String> {
        let fail = |category: &str, why: &str| refusal(id, category, why);
        let Some(a) = self.resources.get(id) else {
            return Err(fail("not_in_plan", "it is not in the approved plan"));
        };
        if a.disposition == "skipped_by_condition" {
            return Err(fail(
                "disposition_differs",
                "it was skipped by its condition when approved, and its condition is true now",
            ));
        }
        if !a.dispatched() {
            return Err(fail(
                "disposition_differs",
                &format!("it was not run when approved ({})", a.disposition),
            ));
        }
        if a.unknown {
            return Err(fail(
                "unknown_at_approval",
                "what it would do was not known when it was approved",
            ));
        }
        if matches!(a.execution.as_str(), "failed" | "indeterminate") {
            return Err(fail("plan_failed", "its plan failed when approved"));
        }
        let Some(want) = a.applied_digest.as_deref() else {
            return Err(fail(
                "unknown_at_approval",
                "what it would apply could not be determined when it was approved",
            ));
        };
        let Some(now) = applied else {
            return Err(fail(
                "undeterminable",
                "what it would apply cannot be determined now (an unknown value, or an input that cannot be bound)",
            ));
        };
        if !crate::risk::approval::same_digest(want, now) {
            return Err(fail(
                "content_differs",
                "what it would apply differs from what was approved",
            ));
        }
        match a.inputs_digest.as_deref() {
            Some(w) if crate::risk::approval::same_digest(w, inputs) => {}
            _ => {
                return Err(fail(
                    "inputs_changed_since_plan",
                    "the facts it reads differ from what was approved",
                ))
            }
        }
        Ok(Gate {
            resource: id.to_string(),
            allow_mutation: a.change != "none",
        })
    }

    /// Whether handler `id` may run: the approval listed it, or one of the
    /// resources that notified it in this run was approved as `possible`
    /// (a plan never lists the handler of a possible change).
    pub fn allows_handler(&self, id: &str, notifiers: &[String]) -> bool {
        self.handlers_pending.contains(id)
            || notifiers.iter().any(|n| {
                self.resources
                    .get(n)
                    .is_some_and(|a| a.change == "possible")
            })
    }
}

/// The per-resource plan of a run report, as a local request content binds
/// it (the same entries a record keeps). `inputs` is the inputs digest per
/// resource id (the content's `inputs_digest`).
pub fn plan_entries(
    report: &crate::engine::RunReport,
    inputs: &BTreeMap<String, String>,
    kind: BindingKind,
) -> Vec<J> {
    report
        .resources
        .iter()
        .map(|r| entry_of(r, report, inputs.get(&r.id).cloned(), kind).to_json(&r.id))
        .collect()
}

/// The approved entry of one resource result of a run.
pub fn entry_of(
    r: &crate::result::ResourceResult,
    report: &crate::engine::RunReport,
    inputs: Option<String>,
    kind: BindingKind,
) -> ApprovedResource {
    let dispatched = matches!(
        r.disposition,
        crate::result::Disposition::Normal | crate::result::Disposition::GuardSatisfied
    );
    ApprovedResource {
        disposition: r.disposition.label().to_string(),
        execution: r.execution.label().to_string(),
        change: r.change.label().to_string(),
        unknown: r.unknown,
        // Digests of another kind than the approval's are never taken (the
        // resource is then refused at the apply).
        applied_digest: if dispatched && report.binding_kind == Some(kind) {
            report
                .applied_digests
                .as_ref()
                .and_then(|m| m.get(&r.id).cloned().flatten())
        } else {
            None
        },
        inputs_digest: inputs,
    }
}

impl crate::engine::Engine {
    /// The applied body of a resource about to be dispatched (after its
    /// condition evaluated to true and its dependencies were satisfied):
    /// [`frozen_part`], the evaluated `with` in the typed canonical form,
    /// and the SHA-256 of every controller input it uses (the controller
    /// file, the rendering of a template body, the decrypted secret), all
    /// taken through the same functions the resource itself uses and, on
    /// the apply of an approval path, from the re-plan's snapshot only.
    ///
    /// `None`: what it would apply cannot be determined (an unknown value,
    /// a value nested too deeply, a controller input that cannot be read),
    /// or, unkeyed, it involves a sensitive value or a controller input that
    /// an unkeyed digest must not carry. A plan records `None` (the apply
    /// then refuses the resource); the apply refuses it.
    pub(crate) fn applied_body(
        &mut self,
        res: &crate::model::FrozenResource,
        item: Option<&crate::expressions::EvalVal>,
    ) -> Option<J> {
        let unkeyed = matches!(self.binding, Some(Binding::Unkeyed));
        if unkeyed
            && (res.sensitive
                || res.derived_sensitive
                || res.secret.is_some()
                || res.controller_file.is_some())
        {
            return None;
        }
        let mut body = frozen_part(res).ok()?;
        let vals = self.eval_with(res, item).ok()?;
        let mut with = serde_json::Map::new();
        for (k, v) in &vals {
            if unkeyed && v.sensitive {
                return None;
            }
            let val = v.val.as_ref()?;
            with.insert(k.clone(), crate::canonical::typed_json(val).ok()?);
        }
        body["with"] = J::Object(with);
        if let Some(src) = res.controller_file.as_ref() {
            let sensitive = res.sensitive || res.derived_sensitive;
            let file = self
                .controller_file_of(res, src.spelled(), sensitive)
                .ok()?;
            let bytes = file.bytes().ok()?;
            let mut c = json!({"sha256": inner_sha256(bytes), "len": bytes.len()});
            if res.type_ == "template" {
                let present = crate::resources::ev_str(&vals, "state")
                    .ok()?
                    .is_none_or(|(s, _)| s == "present");
                if present {
                    let text = crate::model::controller_text(&file).ok()?;
                    let (rendered, rs) = self.template_rendered(res, item, text).ok()?;
                    c["rendered_sha256"] = json!(inner_sha256(rendered.as_bytes()));
                    c["rendered_sensitive"] = json!(rs);
                }
            }
            body["controller_file"] = c;
        }
        if res.secret.is_some() {
            let secret = self.resource_secret(res).ok()?;
            body["secret_sha256"] = json!(inner_sha256(&secret[..]));
        }
        Some(body)
    }

    /// The applied digest of a resource (see [`Engine::applied_body`]),
    /// made with this run's binding. `None` without a binding, or when the
    /// applied content cannot be determined.
    pub(crate) fn applied_digest(
        &mut self,
        res: &crate::model::FrozenResource,
        item: Option<&crate::expressions::EvalVal>,
    ) -> Option<String> {
        self.binding.as_ref()?;
        let body = self.applied_body(res, item)?;
        self.binding.as_ref().map(|b| b.applied(&body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(disposition: &str, change: &str, applied: Option<&str>) -> J {
        json!({
            "disposition": disposition, "execution": "succeeded", "change": change,
            "unknown": false, "applied_digest": applied, "inputs_digest": "b".repeat(64),
        })
    }

    fn plan(entries: &[(&str, J)], handlers: &[&str]) -> ApprovedPlan {
        let h = json!({
            "resources": entries.iter().map(|(id, o)| json!({"id": id, "observed": o})).collect::<Vec<_>>(),
            "handlers_pending": handlers,
        });
        ApprovedPlan::from_host_plan(&h).unwrap()
    }

    /// v1.18.0 R0 (Owner OD-10, REFUSAL-WORDING): a refusal says whether a
    /// new plan and approval are enough or the recipe has to change; a
    /// structural refusal never tells the operator only to approve again.
    #[test]
    fn r0_refusal_wording_tells_a_new_approval_from_a_recipe_change() {
        for c in CATEGORIES {
            let m = refusal("r1", c, "a reason");
            assert!(m.starts_with("approved_plan_mismatch: r1: "), "{m}");
            assert!(m.contains("nothing was changed for this resource"), "{m}");
            match *c {
                "unknown_at_approval" => {
                    assert!(
                        m.contains("approving it again will not help (see approval_unusable)"),
                        "{m}"
                    );
                    assert!(m.contains("the recipe has to change"), "{m}");
                    assert!(!m.contains("re-plan and approve again"), "{m}");
                }
                "undeterminable" => {
                    // AUDIT-R0 LOW-3: the host cause leads, the recipe
                    // change follows.
                    let host = m
                        .find("fix what became unreadable on the host since the approval")
                        .expect(&m);
                    let recipe = m.find("the recipe has to change").expect(&m);
                    assert!(host < recipe, "{m}");
                    assert!(m.contains("then re-plan and approve again"), "{m}");
                    assert!(
                        m.contains("approving it again without that will not help"),
                        "{m}"
                    );
                }
                "plan_failed" => {
                    assert!(
                        m.contains("approving the same plan again will not help"),
                        "{m}"
                    );
                    assert!(m.contains("fix why its plan failed"), "{m}");
                }
                _ => {
                    assert!(
                        m.contains(
                            "re-plan and approve again (a new plan and approval are needed)"
                        ),
                        "{m}"
                    );
                    assert!(!m.contains("will not help"), "{m}");
                }
            }
        }
        let unknown = ApprovedResource {
            disposition: "normal".into(),
            execution: "succeeded".into(),
            change: "unknown".into(),
            unknown: true,
            applied_digest: None,
            inputs_digest: None,
        };
        let m = unusable("c1", &unknown).unwrap();
        assert!(
            m.contains("approving it again will not help: the recipe has to change"),
            "{m}"
        );
        assert!(
            m.contains("separate recipe applied without an approval"),
            "{m}"
        );
        let failed = ApprovedResource {
            execution: "failed".into(),
            unknown: false,
            ..unknown
        };
        let m = unusable("c1", &failed).unwrap();
        assert!(m.contains("fix why its plan failed"), "{m}");
    }

    #[test]
    fn every_refusal_names_the_resource_and_no_digest() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let p = plan(
            &[
                ("ok", entry("normal", "changed", Some(&a))),
                ("none", entry("normal", "none", Some(&a))),
                ("skip", entry("skipped_by_condition", "none", None)),
                ("blocked", entry("blocked_by_dependency", "none", None)),
                ("undetermined", entry("normal", "changed", None)),
            ],
            &[],
        );
        assert_eq!(
            p.check_dispatch("ok", Some(&a), &b),
            Ok(Gate {
                resource: "ok".into(),
                allow_mutation: true
            })
        );
        assert!(
            !p.check_dispatch("none", Some(&a), &b)
                .unwrap()
                .allow_mutation
        );
        for (id, applied, inputs, want) in [
            (
                "missing",
                Some(a.as_str()),
                b.as_str(),
                "it is not in the approved plan",
            ),
            ("skip", Some(&a), &b, "skipped by its condition"),
            (
                "blocked",
                Some(&a),
                &b,
                "it was not run when approved (blocked_by_dependency)",
            ),
            ("undetermined", Some(&a), &b, ": unknown_at_approval: "),
            ("ok", Some(&b), &b, ": content_differs: "),
            ("ok", None, &b, "cannot be determined now"),
            ("ok", Some(&a), &a, ": inputs_changed_since_plan: "),
        ] {
            let e = p.check_dispatch(id, applied, inputs).unwrap_err();
            assert!(e.starts_with(&format!("{}: {}: ", MISMATCH, id)), "{e}");
            assert!(e.contains(want), "{e}");
            assert!(!e.contains(&a) && !e.contains(&b), "{e}");
        }
    }

    #[test]
    fn an_unknown_entry_never_runs_and_malformed_plans_are_refused() {
        let a = "a".repeat(64);
        let mut u = entry("normal", "changed", Some(&a));
        u["unknown"] = json!(true);
        let p = plan(&[("u", u)], &[]);
        assert!(p
            .check_dispatch("u", Some(&a), &"b".repeat(64))
            .unwrap_err()
            .contains(": unknown_at_approval: "));
        for bad in [
            json!({"resources": [{"id": "x", "observed": entry("normal", "maybe", None)}], "handlers_pending": []}),
            json!({"resources": [{"id": "x", "observed": entry("skipped_by_condition", "none", Some(&a))}], "handlers_pending": []}),
            json!({"resources": [{"id": "x", "observed": entry("normal", "none", Some("A"))}], "handlers_pending": []}),
            json!({"resources": [{"id": "x", "observed": entry("normal", "none", None)}, {"id": "x", "observed": entry("normal", "none", None)}], "handlers_pending": []}),
            json!({"resources": [], "handlers_pending": [1]}),
        ] {
            let e = ApprovedPlan::from_host_plan(&bad).unwrap_err();
            assert!(e.message.starts_with(MISMATCH), "{}", e.message);
        }
    }

    #[test]
    fn a_handler_runs_only_when_approved_or_notified_by_a_possible_change() {
        let a = "a".repeat(64);
        let p = plan(
            &[
                ("c", entry("normal", "changed", Some(&a))),
                ("p", entry("normal", "possible", Some(&a))),
            ],
            &["listed"],
        );
        assert!(p.allows_handler("listed", &[]));
        assert!(p.allows_handler("other", &["p".to_string()]));
        assert!(!p.allows_handler("other", &["c".to_string()]));
        assert!(!p.allows_handler("other", &[]));
    }

    #[test]
    fn keyed_and_unkeyed_digests_differ_and_depend_on_the_key() {
        let body = json!({"x": 1});
        let k1 = Binding::Keyed(Zeroizing::new(vec![1u8; 32]));
        let k2 = Binding::Keyed(Zeroizing::new(vec![2u8; 32]));
        let u = Binding::Unkeyed;
        assert_ne!(k1.applied(&body), k2.applied(&body));
        assert_ne!(k1.applied(&body), u.applied(&body));
        assert_eq!(u.applied(&body), Binding::Unkeyed.applied(&body));
        assert_eq!(format!("{:?}", k1), "Binding::Keyed");
    }

    // ---------------------------------------------------------------
    // The engine wiring (one approval path's re-plan and apply on
    // independent scripted targets).
    // ---------------------------------------------------------------

    use crate::engine::{Engine, Mode, RunOptions, RunReport, TargetSpec};
    use crate::executor::FakeTarget;
    use crate::result::HandlerOutcomeState;

    const KEY: &[u8] = b"approved-plan-test-key-not-secret";

    fn opts(mode: Mode, t: FakeTarget) -> RunOptions {
        RunOptions {
            mode,
            sudo: true,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(t),
        }
    }

    fn target() -> FakeTarget {
        FakeTarget::ubuntu2404()
            .with_fake_fs()
            .with_fs_dir("/etc/app")
            .with_service("nginx.service", ("loaded", "active", "enabled"))
    }

    fn model(body: &str) -> crate::model::Model {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("r.yaml");
        std::fs::write(&p, body).unwrap();
        let m = crate::model::load_model(&p).unwrap();
        std::mem::forget(d);
        m
    }

    fn replan(
        m: &crate::model::Model,
        t: FakeTarget,
        binding: Binding,
    ) -> (RunReport, crate::approval_snapshot::ApprovalSnapshot) {
        let mut rep = Engine::new_approval_replan(m.clone(), opts(Mode::Plan, t))
            .unwrap()
            .with_observation_batching(false)
            .with_approval_binding(binding)
            .run()
            .unwrap();
        let snap = rep.approval_snapshot.take().unwrap();
        (rep, snap)
    }

    fn apply(
        m: &crate::model::Model,
        t: FakeTarget,
        snap: crate::approval_snapshot::ApprovalSnapshot,
        plan: ApprovedPlan,
    ) -> RunReport {
        Engine::new_approved_apply(
            m.clone(),
            opts(Mode::Apply, t),
            std::sync::Arc::new(crate::progress::NoopSink),
            snap,
            plan,
        )
        .unwrap()
        .run()
        .unwrap()
    }

    fn written(r: &RunReport, path: &str) -> Option<Vec<u8>> {
        r.fake_fs.as_ref().and_then(|f| f.file_bytes(path))
    }

    fn reason<'a>(r: &'a RunReport, id: &str) -> &'a str {
        r.resources
            .iter()
            .find(|x| x.id == id)
            .and_then(|x| x.reason.as_deref())
            .unwrap_or("")
    }

    const ABC: &str = "version: 1\nresources:\n  - id: a\n    type: file\n    with: { path: /etc/app/a, content: \"a\\n\" }\n    notify: [h]\n  - id: b\n    type: file\n    with: { path: /etc/app/b, content: \"b\\n\" }\nhandlers:\n  - id: h\n    service: nginx\n    action: restart\n";

    /// S2-1 / S2-2 / S2-9 / S2-3 on the engine: each way the approved plan
    /// and the apply can differ refuses the first differing resource before
    /// it is dispatched; earlier resources stay done, later ones are not
    /// run, and the run is never a success. The unkeyed (tunnel) host plan
    /// is edited consistently (as a forged but well-formed plan would be).
    #[test]
    fn the_engine_refuses_each_category_before_the_resource_is_dispatched() {
        let m = model(ABC);
        type Edit = fn(&mut J);
        let cases: Vec<(&str, &str, Edit)> = vec![
            ("a", "unknown_at_approval", |h| {
                h["resources"][0]["observed"]["unknown"] = json!(true)
            }),
            ("a", "unknown_at_approval", |h| {
                h["resources"][0]["observed"]["applied_digest"] = J::Null
            }),
            ("a", "disposition_differs", |h| {
                h["resources"][0]["observed"]["disposition"] = json!("skipped_by_condition");
                h["resources"][0]["observed"]["applied_digest"] = J::Null;
            }),
            ("a", "content_differs", |h| {
                h["resources"][0]["observed"]["applied_digest"] = json!("0".repeat(64))
            }),
            ("a", "inputs_changed_since_plan", |h| {
                h["resources"][0]["observed"]["inputs_digest"] = json!("0".repeat(64))
            }),
            ("b", "not_in_plan", |h| {
                h["resources"].as_array_mut().unwrap().pop();
            }),
            ("b", "plan_failed", |h| {
                h["resources"][1]["observed"]["execution"] = json!("failed")
            }),
        ];
        for (who, category, edit) in cases {
            let (rep, snap) = replan(&m, target(), Binding::Unkeyed);
            let mut h =
                crate::operate::plan::host_plan("web01", &m, &rep, &"0".repeat(64)).unwrap();
            edit(&mut h);
            let plan = ApprovedPlan::from_host_plan(&h).unwrap();
            let r = apply(&m, target(), snap, plan);
            let why = reason(&r, who);
            assert!(
                why.starts_with(&format!("{}: {}: {}: ", MISMATCH, who, category)),
                "{category}: {why}"
            );
            assert!(
                why.contains("nothing was changed for this resource"),
                "{why}"
            );
            assert!(!why.contains(&"0".repeat(64)), "{why}");
            assert_ne!(
                r.status,
                crate::engine::AggregateStatus::Success,
                "{category}"
            );
            let s = mismatch_summary(&r).unwrap();
            assert_eq!(s["category"], category);
            if who == "a" {
                assert_eq!(written(&r, "/etc/app/a"), None, "{category}");
                assert_eq!(s["not_run"], json!(["a", "b"]), "{category}");
                assert_eq!(s["changed"], json!([]), "{category}");
            } else {
                assert_eq!(written(&r, "/etc/app/a").as_deref(), Some(&b"a\n"[..]));
                assert_eq!(s["changed"], json!(["a"]), "{category}");
                assert_eq!(s["not_run"], json!(["b"]), "{category}");
            }
            assert_eq!(written(&r, "/etc/app/b"), None, "{category}");
            assert!(
                r.handlers_run.is_empty(),
                "{category}: stopped before the handlers"
            );
        }
    }

    /// The handler gate: a handler the approval did not list (and no
    /// notifier approved as `possible`) does not run; one it listed does.
    #[test]
    fn a_handler_outside_the_approved_plan_never_runs() {
        let m = model(ABC);
        let (rep, snap) = replan(&m, target(), Binding::Keyed(Zeroizing::new(KEY.to_vec())));
        assert_eq!(rep.handlers_pending, vec!["h".to_string()]);
        let mut rec = json!({
            "plan_schema": PLAN_SCHEMA,
            "plan": plan_entries(&rep, &rep.resource_inputs.iter().map(|(k, v)| (k.clone(), v.keyed_digest(KEY))).collect(), BindingKind::Keyed),
            "handlers_pending": [],
        });
        let plan = ApprovedPlan::from_local_record(&rec, Zeroizing::new(KEY.to_vec())).unwrap();
        let r = apply(&m, target(), snap, plan);
        assert_eq!(r.handlers_run.len(), 1);
        let h = &r.handlers_run[0];
        assert_eq!(h.state, HandlerOutcomeState::Failed);
        assert!(
            h.reason
                .as_deref()
                .unwrap()
                .starts_with("approved_plan_mismatch: h: handler_not_approved: "),
            "{:?}",
            h.reason
        );
        assert!(
            !r.commands
                .iter()
                .any(|c| c.args.iter().any(|a| a.contains("nginx"))),
            "nothing was run for the refused handler"
        );
        let s = mismatch_summary(&r).unwrap();
        assert_eq!(s["handler"], "h");
        assert_eq!(s["changed"], json!(["a", "b"]));
        // Listed: it runs.
        let (rep, snap) = replan(&m, target(), Binding::Keyed(Zeroizing::new(KEY.to_vec())));
        rec["plan"] = json!(plan_entries(
            &rep,
            &rep.resource_inputs
                .iter()
                .map(|(k, v)| (k.clone(), v.keyed_digest(KEY)))
                .collect(),
            BindingKind::Keyed
        ));
        rec["handlers_pending"] = json!(["h"]);
        let plan = ApprovedPlan::from_local_record(&rec, Zeroizing::new(KEY.to_vec())).unwrap();
        let r = apply(&m, target(), snap, plan);
        let why = r.handlers_run[0].reason.clone().unwrap_or_default();
        assert!(!why.starts_with(MISMATCH), "{why}");
        let nginx = |r: &RunReport| {
            r.commands
                .iter()
                .filter(|c| c.args.iter().any(|a| a.contains("nginx")))
                .count()
        };
        assert!(nginx(&r) > 0, "the listed handler was run");
        assert!(mismatch_summary(&r).is_none());
    }

    /// Owner #71 section 9 (L11.record-gate, tunnel side): the same gate
    /// through the tunnel runner's host plan (`from_host_plan`, unkeyed):
    /// a handler the signed host plan does not list is refused before it
    /// runs; listed, it runs. (The runner's signature and claim checks
    /// before this point are not traversed here.)
    #[test]
    fn l11_tunnel_host_plan_handler_gate_refuses_unlisted_handler() {
        let m = model(ABC);
        let (rep, snap) = replan(&m, target(), Binding::Unkeyed);
        let mut h = crate::operate::plan::host_plan("web01", &m, &rep, &"0".repeat(64)).unwrap();
        h["handlers_pending"] = json!([]);
        let plan = ApprovedPlan::from_host_plan(&h).unwrap();
        let r = apply(&m, target(), snap, plan);
        assert_eq!(r.handlers_run.len(), 1);
        let hh = &r.handlers_run[0];
        assert_eq!(hh.state, HandlerOutcomeState::Failed);
        assert!(
            hh.reason
                .as_deref()
                .unwrap()
                .starts_with("approved_plan_mismatch: h: handler_not_approved: "),
            "{:?}",
            hh.reason
        );
        assert!(
            !r.commands
                .iter()
                .any(|c| c.args.iter().any(|a| a.contains("nginx"))),
            "nothing was run for the refused handler"
        );
        // Control: listed in the host plan, it runs.
        let (rep, snap) = replan(&m, target(), Binding::Unkeyed);
        let h = crate::operate::plan::host_plan("web01", &m, &rep, &"0".repeat(64)).unwrap();
        assert_eq!(h["handlers_pending"], json!(["h"]));
        let plan = ApprovedPlan::from_host_plan(&h).unwrap();
        let r = apply(&m, target(), snap, plan);
        let nginx = r
            .commands
            .iter()
            .filter(|c| c.args.iter().any(|a| a.contains("nginx")))
            .count();
        assert!(nginx > 0, "the listed handler was run");
        assert!(mismatch_summary(&r).is_none());
    }

    /// AB1-L2 (independent audit AUDIT-AB1-STAGE2, mutant MO): on the
    /// engine, a handler the approval did not list runs when the resource
    /// that notified it was approved with a `possible` change, and only
    /// that resource counts (another resource approved `possible` does not
    /// let it run).
    #[test]
    fn a_handler_runs_when_its_own_notifier_was_approved_possible() {
        let m = model(ABC);
        let nginx = |r: &RunReport| {
            r.commands
                .iter()
                .filter(|c| c.args.iter().any(|a| a.contains("nginx")))
                .count()
        };
        for (possible, runs) in [("a", true), ("b", false)] {
            let (rep, snap) = replan(&m, target(), Binding::Keyed(Zeroizing::new(KEY.to_vec())));
            let mut plan = json!(plan_entries(
                &rep,
                &rep.resource_inputs
                    .iter()
                    .map(|(k, v)| (k.clone(), v.keyed_digest(KEY)))
                    .collect(),
                BindingKind::Keyed
            ));
            for e in plan.as_array_mut().unwrap() {
                if e["id"] == possible {
                    e["change"] = json!("possible");
                }
            }
            let rec = json!({
                "plan_schema": PLAN_SCHEMA,
                "plan": plan,
                "handlers_pending": [],
            });
            let plan = ApprovedPlan::from_local_record(&rec, Zeroizing::new(KEY.to_vec())).unwrap();
            let r = apply(&m, target(), snap, plan);
            let why = r.handlers_run[0].reason.clone().unwrap_or_default();
            if runs {
                assert!(!why.starts_with(MISMATCH), "{possible}: {why}");
                assert!(nginx(&r) > 0, "{possible}: the handler was run");
            } else {
                assert!(
                    why.starts_with("approved_plan_mismatch: h: handler_not_approved: "),
                    "{possible}: {why}"
                );
                assert_eq!(nginx(&r), 0, "{possible}");
            }
        }
    }

    /// S2-1 / S2-2: the applied digest covers the evaluated values and the
    /// frozen identifiers; it is the same for the same model and run state
    /// (plan and apply), keyed or unkeyed, and differs with a value, a path,
    /// a type of value (typed canonical form) or a key.
    #[test]
    fn the_applied_digest_binds_values_paths_and_types() {
        let digest = |body: &str, b: Binding| {
            let m = model(body);
            let (rep, _) = replan(&m, target(), b);
            rep.applied_digests.unwrap()["a"].clone().unwrap()
        };
        let k = || Binding::Keyed(Zeroizing::new(KEY.to_vec()));
        let base = "version: 1\nvars:\n  v:\n    value: \"1\"\nresources:\n  - id: a\n    type: file\n    with: { path: /etc/app/a, content: \"{{ vars.v }}\", mode: \"0644\" }\n";
        let d0 = digest(base, k());
        assert_eq!(d0, digest(base, k()), "deterministic");
        assert_ne!(
            d0,
            digest(&base.replace("value: \"1\"", "value: \"2\""), k()),
            "a value"
        );
        assert_ne!(
            d0,
            digest(&base.replace("/etc/app/a", "/etc/app/z"), k()),
            "a path"
        );
        assert_ne!(
            d0,
            digest(&base.replace("0644", "0600"), k()),
            "an attribute"
        );
        assert_ne!(
            d0,
            digest(&base.replace("{{ vars.v }}", "{{vars.v}}"), k()),
            "the same evaluated content from another declared text"
        );
        assert_ne!(
            d0,
            digest(base, Binding::Keyed(Zeroizing::new(b"another".to_vec())))
        );
        assert_ne!(d0, digest(base, Binding::Unkeyed));
        // A plan without a binding makes none (an ordinary plan is unchanged).
        let m = model(base);
        let rep = Engine::new(m, opts(Mode::Plan, target()))
            .unwrap()
            .run()
            .unwrap();
        assert!(rep.applied_digests.is_none() && rep.binding_kind.is_none());
    }

    /// Owner #71 section 8.5 (L7.target, back-end defence): the applied
    /// digest binds the approved target path, so changing the path after
    /// approval is refused before dispatch and nothing is written to the
    /// unapproved path. The unchanged recipe is the control: it applies.
    #[test]
    fn a_path_changed_after_approval_is_refused_before_any_write() {
        let base = "version: 1\nresources:\n  - id: a\n    type: file\n    with: { path: /etc/app/a, content: \"a\\n\" }\n";
        let tampered =
            "version: 1\nresources:\n  - id: a\n    type: file\n    with: { path: /etc/app/z, content: \"a\\n\" }\n";
        let m = model(base);
        // Control: the approved recipe itself applies and writes its path.
        // (A second, identical re-plan below supplies the tampered case:
        // neither the snapshot nor the approved plan is cloneable.)
        let (rep, snap) = replan(&m, target(), Binding::Keyed(Zeroizing::new(KEY.to_vec())));
        let approved = ApprovedPlan::for_tests_from_report(&rep, KEY);
        let ok = apply(&m, target(), snap, approved);
        assert_eq!(
            ok.status,
            crate::engine::AggregateStatus::Success,
            "{:?}",
            reason(&ok, "a")
        );
        assert_eq!(written(&ok, "/etc/app/a").as_deref(), Some(&b"a\n"[..]));

        // The same approval over a recipe whose path changed after the
        // approval: refused before dispatch, no write anywhere.
        let (rep, snap) = replan(&m, target(), Binding::Keyed(Zeroizing::new(KEY.to_vec())));
        let approved = ApprovedPlan::for_tests_from_report(&rep, KEY);
        let m2 = model(tampered);
        let r = apply(&m2, target(), snap, approved);
        let why = reason(&r, "a");
        assert!(
            why.starts_with(&format!("{}: a: content_differs: ", MISMATCH)),
            "the path change must be the digest refusal: {why}"
        );
        assert_eq!(
            written(&r, "/etc/app/z"),
            None,
            "unapproved path never written"
        );
        assert_eq!(written(&r, "/etc/app/a"), None);
        assert_ne!(r.status, crate::engine::AggregateStatus::Success);
    }

    /// An unkeyed (tunnel) binding never digests a sensitive value, a
    /// controller file or a secret: such a resource has no applied digest
    /// (the approver refuses it; the runner would never run it).
    #[test]
    fn an_unkeyed_binding_never_digests_sensitive_or_controller_input() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("t.in"), "x\n").unwrap();
        let p = d.path().join("r.yaml");
        std::fs::write(&p, "version: 1\nvars:\n  s:\n    value: hush\n    sensitive: true\nresources:\n  - id: s\n    type: file\n    with: { path: /etc/app/s, content: \"{{ vars.s }}\" }\n  - id: c\n    type: file\n    with: { path: /etc/app/c, source: t.in }\n  - id: p\n    type: file\n    with: { path: /etc/app/p, content: plain }\n").unwrap();
        let m = crate::model::load_model(&p).unwrap();
        let (rep, _) = replan(&m, target(), Binding::Unkeyed);
        let ds = rep.applied_digests.unwrap();
        assert_eq!(ds["s"], None);
        assert_eq!(ds["c"], None);
        assert!(ds["p"].is_some());
    }
}
