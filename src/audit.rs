//! Sinter Audit: a read-only Configuration Audit.
//!
//! Audit determines whether safely observable current configuration satisfies
//! the desired configuration expressed by an existing Sinter recipe. It shares
//! resource *semantics* with Plan/Apply through a neutral observation and
//! comparison boundary, but it never inherits repair-oriented behavior and it
//! never mutates the target.
//!
//! Safety is enforced structurally, not by convention:
//!
//! * Audit drives a [`TargetFs`](crate::targetfs::TargetFs) constructed in
//!   read-only mode. No code on the Audit path constructs a
//!   [`MutationPermit`](crate::targetfs::MutationPermit) — the token has a
//!   private constructor and is not `Clone`/`Copy`, so within this control
//!   flow there is no way to name a value of the type — and every mutation
//!   method plus the raw execution channel additionally requires a borrowed
//!   permit, which a read-only target never yields: `TargetFs::mutation_permit`
//!   returns `Err` at runtime and every mutation channel fails closed.
//! * Audit never runs the [`Engine`]'s Plan/Apply dispatch; it uses its own
//!   observation-only control strategy so dependency drift never stops an
//!   independently safe observation, and `Mode` is never consulted to mean
//!   "anything other than Plan implies Apply".
//! * `command` resources are never executed; they are always
//!   [`AuditResourceStatus::NotAuditable`]. Handlers are never queued or run.
//!
//! Incomplete, truncated, malformed, or ambiguous evidence never produces
//! `Compliant`: every required observation either establishes the actual
//! state well enough to compare it, or the result is `Error`. Known
//! non-compliance is `Drift`; an observation that could not determine the
//! state is `Error`.

use crate::checks::{CheckResult, CheckStatus};
use crate::engine::Engine;
use crate::error::{Result, SinterError};
use crate::executor::CommandRecord;
use crate::model::FrozenResource;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// The compliance outcome of auditing a single resource.
///
/// This is deliberately independent of the Plan/Apply `ResourceResult`: Plan
/// answers "what would repair do", whereas Audit answers "does the safely
/// observable current state satisfy the desired state".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditResourceStatus {
    /// Observed state satisfies the desired state.
    Compliant,
    /// Observation established that the desired state is not satisfied.
    Drift,
    /// The resource cannot be audited without performing an action Audit never
    /// performs (e.g. executing a `command` resource), or a required value
    /// cannot be produced without such an action.
    NotAuditable,
    /// The resource's `when` condition evaluated to false, so it is out of
    /// scope for this Audit run.
    NotApplicable,
    /// A required observation could not be completed (e.g. content could not
    /// be read or hashed, a query failed), or an expression/evaluation error
    /// occurred. Distinct from `Drift`: an observation failure is never
    /// reported as drift.
    Error,
}

/// What PASS does not say (v1.23.0): an audit compares the configuration with
/// the recipe, it is not a health check.
const SCOPE_NOTE: &str = "note: audit compares this host with the recipe, so PASS does not promise that a service works; whether a service has loaded its present configuration, listens on its port or answers requests is checked only as far as the recipe declares it under checks:\n";

impl AuditResourceStatus {
    pub fn label(self) -> &'static str {
        match self {
            AuditResourceStatus::Compliant => "PASS",
            AuditResourceStatus::Drift => "DRIFT",
            AuditResourceStatus::NotAuditable => "NOT_AUDITABLE",
            AuditResourceStatus::NotApplicable => "NOT_APPLICABLE",
            AuditResourceStatus::Error => "ERROR",
        }
    }
}

/// A single drift facet for a resource. Raw expected/actual values are only
/// ever retained for non-sensitive resources; for sensitive resources the
/// detail is redacted at construction (RA-06), never merely at render time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditDriftDetail {
    /// The dimension that differs: e.g. "type", "content", "mode", "owner",
    /// "group", "target", "state", "enabled", "package".
    pub dimension: String,
    /// Human-readable observed value, or a redacted placeholder.
    pub observed: String,
    /// Human-readable desired value, or a redacted placeholder.
    pub desired: String,
}

impl AuditDriftDetail {
    /// Build a detail, redacting both sides when the resource is sensitive.
    fn new(dimension: &str, observed: String, desired: String, sensitive: bool) -> Self {
        if sensitive {
            AuditDriftDetail {
                dimension: dimension.to_string(),
                observed: "[redacted]".to_string(),
                desired: "[redacted]".to_string(),
            }
        } else {
            AuditDriftDetail {
                dimension: dimension.to_string(),
                observed,
                desired,
            }
        }
    }
}

/// The audit outcome for one resource. Renderer-, CLI-, and
/// transport-independent. For a sensitive resource no raw secret expected or
/// actual value is retained anywhere in this structure.
#[derive(Debug, Clone)]
pub struct AuditResourceResult {
    pub id: String,
    pub type_: String,
    pub origin: String,
    pub status: AuditResourceStatus,
    /// True when this resource is (or derives from) sensitive input. When set,
    /// `details` contain only redacted placeholders and `reason` never carries
    /// a secret.
    pub sensitive: bool,
    /// Drift facets for `Drift`; empty otherwise. Redacted when `sensitive`.
    pub details: Vec<AuditDriftDetail>,
    /// Optional explanatory text. Never carries a secret for sensitive
    /// resources.
    pub reason: Option<String>,
    pub loop_index: Option<usize>,
    /// What the resource manages (path, package, unit, account); `None` when
    /// it is sensitive or has no single name. For `--detail` only.
    pub name: Option<String>,
    /// What was observed, in short, where the audit established it. Never set
    /// for a sensitive resource. For `--detail` only.
    pub seen: Option<String>,
    /// What is declared, in the same terms as `seen`; for `--detail` only.
    pub want: Option<String>,
}

impl AuditResourceResult {
    fn base(res: &FrozenResource, status: AuditResourceStatus, sensitive: bool) -> Self {
        AuditResourceResult {
            id: res.id.clone(),
            type_: res.type_.clone(),
            origin: res.origin.clone(),
            status,
            sensitive,
            details: Vec::new(),
            reason: None,
            loop_index: res.loop_index,
            name: None,
            seen: None,
            want: None,
        }
    }

    /// Render the one-line human form, e.g. `DRIFT motd [file]`. Sensitive
    /// resources render `details: redacted` instead of any value.
    pub fn render_line(&self) -> String {
        let mut line = format!("{} {} [{}]", self.status.label(), self.id, self.type_);
        if self.sensitive && self.status == AuditResourceStatus::Drift {
            line.push_str("\n    details: redacted");
        }
        line
    }
}

/// Deterministic summary derived from per-resource results.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuditSummary {
    pub total: usize,
    pub compliant: usize,
    pub drifted: usize,
    pub not_auditable: usize,
    pub not_applicable: usize,
    pub errors: usize,
}

impl AuditSummary {
    pub fn from_results(results: &[AuditResourceResult]) -> Self {
        let mut s = AuditSummary {
            total: results.len(),
            ..Default::default()
        };
        for r in results {
            match r.status {
                AuditResourceStatus::Compliant => s.compliant += 1,
                AuditResourceStatus::Drift => s.drifted += 1,
                AuditResourceStatus::NotAuditable => s.not_auditable += 1,
                AuditResourceStatus::NotApplicable => s.not_applicable += 1,
                AuditResourceStatus::Error => s.errors += 1,
            }
        }
        s
    }

    /// True when the audit completed with no auditable drift and no errors.
    /// `NotAuditable` and `NotApplicable` alone do not constitute drift.
    pub fn no_drift(&self) -> bool {
        self.drifted == 0 && self.errors == 0
    }
}

/// An Audit report. The JSON form is built explicitly by the output layer
/// (no `Serialize` is derived here), so this structure stays free to evolve.
#[derive(Debug, Clone)]
pub struct AuditReport {
    pub resources: Vec<AuditResourceResult>,
    pub summary: AuditSummary,
    /// Full log of the raw commands dispatched (instrumentation), used by
    /// tests to prove every dispatched command is an observation.
    pub commands: Vec<CommandRecord>,
    /// The target's facts with their records (F4 §11.2). `None` only for
    /// reports built by hand.
    pub facts: Option<Box<crate::facts::Facts>>,
    /// v1.22.0 P2D-F04: the target lacks a program that observing some
    /// resources needs (at most one notice per missing program).
    pub target_notices: Vec<crate::target_deps::TargetNotice>,
    /// The declared running-state checks, then what Sinter found itself
    /// about services and their files (v1.23.0). Not resources: `summary`
    /// does not count them.
    pub checks: Vec<CheckResult>,
}

/// The width of the status column of the detail levels.
const STATUS_WIDTH: usize = 14;

impl AuditReport {
    pub fn count_checks(&self, s: CheckStatus) -> usize {
        self.checks.iter().filter(|c| c.status == s).count()
    }

    /// The report at a detail level (v1.23.0): 0 is [`Self::render_text`], 1
    /// one line per target, 2 a block with what was expected and observed.
    /// The levels show the same results; nothing is observed for them.
    pub fn render_detail(&self, level: u8) -> String {
        if level == 0 {
            return self.render_text();
        }
        let mut rows: Vec<Row> = self.resources.iter().map(Row::of_resource).collect();
        rows.extend(self.checks.iter().map(Row::of_check));
        let width = |f: fn(&Row) -> &str, max: usize| {
            rows.iter()
                .map(|r| f(r).chars().count())
                .max()
                .unwrap_or(0)
                .min(max)
        };
        let (kw, nw) = (width(|r| &r.kind, 16), width(|r| &r.name, 40));
        let mut out = String::from("== Sinter AUDIT ==\n");
        for n in &self.target_notices {
            out.push_str(&format!("note: {}\n", n.text()));
        }
        for r in &rows {
            let head = format!(
                "{:<STATUS_WIDTH$} {:<kw$} {:<nw$}",
                r.status, r.kind, r.name
            );
            if level == 1 {
                let mut text = r.short.clone();
                if let Some(why) = r.reason.as_deref().filter(|w| *w != text) {
                    if !text.is_empty() {
                        text.push_str("; ");
                    }
                    text.push_str(why);
                }
                out.push_str(format!("{head}  {}", one_line(&text)).trim_end());
                out.push('\n');
                continue;
            }
            out.push_str(head.trim_end());
            out.push('\n');
            for (k, v) in &r.block {
                out.push_str(&format!("{:<STATUS_WIDTH$} {k:<9}: {}\n", "", one_line(v)));
            }
        }
        self.closing(&mut out);
        out
    }

    fn closing(&self, out: &mut String) {
        let s = &self.summary;
        out.push_str(&format!(
            "summary: {} total, {} compliant, {} drifted, {} not_auditable, {} not_applicable, {} errors\n",
            s.total, s.compliant, s.drifted, s.not_auditable, s.not_applicable, s.errors
        ));
        if !self.checks.is_empty() {
            out.push_str(&format!(
                "checks: {} total, {} pass, {} unhealthy, {} not_confirmed, {} errors\n",
                self.checks.len(),
                self.count_checks(CheckStatus::Pass),
                self.count_checks(CheckStatus::Unhealthy),
                self.count_checks(CheckStatus::NotConfirmed),
                self.count_checks(CheckStatus::Error)
            ));
        }
        out.push_str(&format!("status: {}\n", self.aggregate_label()));
        out.push_str(SCOPE_NOTE);
    }

    /// Deterministic human renderer backing `sinter audit --format text`.
    /// Sensitive resources never print raw values.
    pub fn render_text(&self) -> String {
        let mut out = String::from("== Sinter AUDIT ==\n");
        for n in &self.target_notices {
            out.push_str(&format!("note: {}\n", n.text()));
        }
        for r in &self.resources {
            out.push_str(&r.render_line());
            out.push('\n');
            if !r.sensitive {
                for d in &r.details {
                    out.push_str(&format!(
                        "    {}: observed={} desired={}\n",
                        d.dimension, d.observed, d.desired
                    ));
                }
            }
            if let Some(reason) = &r.reason {
                out.push_str(&format!("    reason: {}\n", reason));
            }
        }
        // A check that passed is only counted (Owner decision 2026-12-24).
        for c in self.checks.iter().filter(|c| c.status != CheckStatus::Pass) {
            out.push_str(&format!("{} {} [{}]\n", c.status.label(), c.name, c.kind));
            out.push_str(&format!(
                "    {}: observed={} desired={}\n",
                c.subject, c.observed, c.expected
            ));
            if let Some(why) = &c.reason {
                out.push_str(&format!("    reason: {}\n", why));
            }
        }
        self.closing(&mut out);
        out
    }

    /// Aggregate label describing the audit outcome:
    /// `no_drift` (no drift and no errors), `drift` (drift, no errors),
    /// `unhealthy` (no drift, but a declared check found the running state
    /// not as declared; v1.23.0), or
    /// `indeterminate` (at least one observation error — a verdict computed
    /// from failed observations is untrustworthy, so errors dominate drift).
    pub fn aggregate_label(&self) -> &'static str {
        if self.errors() > 0 {
            "indeterminate"
        } else if self.summary.drifted > 0 {
            "drift"
        } else if self.count_checks(CheckStatus::Unhealthy) > 0 {
            "unhealthy"
        } else {
            "no_drift"
        }
    }

    /// CLI exit code for this audit outcome. `0` means the audit completed
    /// with no detected drift and no observation errors — NOT_AUDITABLE and
    /// NOT_APPLICABLE resources do not affect it and stay visible in output.
    /// `7` means drift, or a declared check that is `UNHEALTHY`, with a fully
    /// determined result; `6`
    /// ([`ErrorKind::Indeterminate`](crate::error::ErrorKind)) means at least
    /// one observation error, which always dominates drift. `8` without the
    /// strict policy: a handler is owed on the host, or the record of owed
    /// handlers cannot be read (DESIGN §74.5).
    pub fn exit_code(&self) -> u8 {
        if self.errors() > 0 {
            crate::error::ErrorKind::Indeterminate.exit_code() as u8
        } else if self.summary.drifted > 0 || self.count_checks(CheckStatus::Unhealthy) > 0 {
            7
        } else if self
            .checks
            .iter()
            .any(|c| crate::owed::is_open(c.kind, &c.observed))
        {
            8
        } else {
            0
        }
    }

    /// Observations of resources and checks that failed.
    pub fn errors(&self) -> usize {
        self.summary.errors + self.count_checks(CheckStatus::Error)
    }

    /// Whether anything stayed open: what strict refuses (exit 8).
    pub fn unconfirmed(&self) -> usize {
        self.summary.not_auditable + self.count_checks(CheckStatus::NotConfirmed)
    }
}

/// One result as the detail levels show it.
struct Row {
    status: &'static str,
    kind: String,
    name: String,
    /// Level 1.
    short: String,
    reason: Option<String>,
    /// Level 2.
    block: Vec<(&'static str, String)>,
}

fn one_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

impl Row {
    fn of_resource(r: &AuditResourceResult) -> Row {
        let mut block = vec![("Resource", r.id.clone())];
        let mut short = r.seen.clone().unwrap_or_default();
        if r.status == AuditResourceStatus::Drift {
            short = if r.sensitive {
                "details redacted".to_string()
            } else {
                r.details
                    .iter()
                    .map(|d| format!("{}={} (expected {})", d.dimension, d.observed, d.desired))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            for d in r.details.iter().filter(|_| !r.sensitive) {
                block.push(("Expected", format!("{}={}", d.dimension, d.desired)));
                block.push(("Observed", format!("{}={}", d.dimension, d.observed)));
            }
        }
        if let (Some(w), AuditResourceStatus::Compliant) = (&r.want, r.status) {
            block.push(("Expected", w.clone()));
        }
        if let Some(s) = &r.seen {
            block.push(("Observed", s.clone()));
        }
        if let Some(w) = &r.reason {
            block.push(("Reason", w.clone()));
        }
        if r.sensitive {
            block.push(("Note", "sensitive: values are not shown".to_string()));
        }
        // At level 1 the usual reason of a PASS only repeats the word.
        let reason = r
            .reason
            .clone()
            .filter(|_| r.status != AuditResourceStatus::Compliant || short.is_empty());
        Row {
            status: r.status.label(),
            kind: r.type_.clone(),
            name: r.name.clone().unwrap_or_else(|| r.id.clone()),
            short,
            reason,
            block,
        }
    }

    fn of_check(c: &CheckResult) -> Row {
        let mut block = vec![
            ("Expected", c.expected.clone()),
            ("Observed", c.observed.clone()),
        ];
        block.extend(c.extra.iter().cloned());
        if let Some(w) = &c.reason {
            block.push(("Reason", w.clone()));
        }
        if c.declared {
            block.insert(0, ("Check", c.name.clone()));
        }
        Row {
            status: c.status.label(),
            kind: c.kind.to_string(),
            name: c.subject.clone(),
            short: if c.status == CheckStatus::Pass {
                c.observed.clone()
            } else {
                format!("{} (expected {})", c.observed, c.expected)
            },
            reason: c.reason.clone(),
            block,
        }
    }
}

// ---------------------------------------------------------------------------
// Phase 1B: structurally read-only Audit runner
// ---------------------------------------------------------------------------

use crate::expressions::EvalVal;
use crate::progress::{ItemRef, Stage, StageOutcome, StageTracker};
use crate::resources::{ev_bool, ev_str, sha256_hex, PackageState};
use crate::targetfs::{absent_stat, ObjKind, Observed};

/// Run a read-only Configuration Audit over the model held by `engine`.
///
/// The engine's `TargetFs` must be in read-only mode (Plan/Audit construction)
/// so no mutation permit can be produced; every observation below uses only
/// the observation API surface. The Audit runner has its own control strategy
/// (RA-05): it visits resources in deterministic dependency/execution order —
/// dependencies are visited before resources that depend on them — never
/// applies Apply's fail-fast/dependency gating, and collects as much safely
/// observable drift as possible in one run.
pub fn run_audit(engine: Engine) -> Result<AuditReport> {
    // One total evaluation budget for the whole audit of this host (M-1).
    crate::expressions::with_eval_budget(|| run_audit_in_budget(engine))
}

fn run_audit_in_budget(mut engine: Engine) -> Result<AuditReport> {
    // Fail closed: Audit must never run on a mutation-enabled TargetFs. If a
    // caller built the engine with Apply authority, a MutationPermit would be
    // obtainable here — refuse before any observation runs (RA-01/RA-02).
    if engine.fs.mutation_permit().is_ok() {
        return Err(SinterError::plan(
            "audit requires a read-only target: mutation authority is present",
        ));
    }
    // Every declared register is represented as Unknown — the same shape Plan
    // uses for a command it did not run — so `registers.x.*` expressions
    // evaluate to Unknown rather than "undefined register" errors. Audit then
    // classifies those consumers truthfully as NOT_AUDITABLE (§10 register).
    // v1.18.0 R1 (design §13.3): every field is Unknown except
    // `observed.*`, which is filled in when the producer is visited (audit
    // observes; it runs nothing).
    for res in &engine.model.resources {
        if let Some(reg) = &res.register {
            engine
                .registers
                .insert(reg.clone(), crate::registers::audit_view(res, None));
        }
    }
    // v1.18.0 W1: audit runs no resource, so every `resources.<id>.*` is
    // Unknown (known only once apply runs), never a guessed status; its
    // consumers are NOT_AUDITABLE, like those of a register.
    for res in &engine.model.resources {
        let v = EvalVal::unknown_because(
            crate::expressions::UnknownReason::ApplyTimeValue,
            Some(res.id.clone()),
        );
        let fields = crate::expressions::RESOURCE_FIELDS
            .iter()
            .map(|f| (f.to_string(), v.clone()))
            .collect();
        engine.resource_views.insert(res.id.clone(), fields);
    }
    let mut results: Vec<AuditResourceResult> = Vec::new();
    // Dependency order is preserved for report ordering (§10) — the model is
    // already validated acyclic — but no dependency gates an observation:
    // every resource is visited independently (RA-05).
    let order = crate::engine::execution_order(&engine.model)?;
    // Same stage model as apply: one `resources` stage, one item per resource.
    // Audit never aborts, so the stage always runs to the end; drift is a
    // finding (`Completed`), an observation error is `Indeterminate`.
    let progress = engine.progress.clone();
    engine.prefetch_observations(&order);
    let mut stage = StageTracker::start(&*progress, Stage::Resources, Some(order.len()));
    // DESIGN §63.3: a path whose only fault is a group- or other-writable
    // direct parent is observed without following anything.
    engine.fs.set_audit_writable(true);
    for &ridx in &order {
        let res = engine.model.resources[ridx].clone();
        stage.item_started(Some(ItemRef::resource(&res.type_, &res.id)));
        engine
            .fs
            .set_stats_scope(crate::engine::scope_label(&res.type_));
        // v1.18.0 R1: a producer some resource reads is observed (the
        // read-only observation of plan and apply), so `observed.*` is
        // known to the resources after it.
        if engine.observes_register(&res) {
            let o = engine.register_observe(&res);
            if let Some(reg) = &res.register {
                engine
                    .registers
                    .insert(reg.clone(), crate::registers::audit_view(&res, Some(&o)));
            }
        }
        engine.fs.clear_identity();
        let _ = engine.fs.take_writable_used();
        engine.audit_seen = None;
        engine.audit_want = None;
        let mut r = audit_resource(&mut engine, &res);
        if !(r.sensitive || res.sensitive || res.derived_sensitive) {
            r.name = [
                &res.path,
                &res.package_name,
                &res.service_name,
                &res.account_name,
            ]
            .into_iter()
            .flatten()
            .next()
            .cloned();
            r.want = engine.audit_want.take();
            r.seen = engine.audit_seen.take().or_else(|| {
                let p = res.path.as_ref()?;
                engine.fs.audit_stats.get(p).map(seen_object)
            });
        }
        // v1.19.0 OD-4 (c): an audit result has no warning list; the same
        // fixed warning wording goes into its reason, names only when the
        // resource is not sensitive.
        let r = engine.fs.take_nss_mismatches().iter().fold(r, |r, m| {
            append_note(r, Some(crate::engine::nss_mismatch_note(&res, m)))
        });
        let note = engine.fs.take_writable_used().map(|d| {
            writable_audit_note(
                &d,
                res.accept_risk
                    .contains(&crate::allowance::RiskRule::WritableParent),
            )
        });
        let r = append_note(r, note);
        // plugin-platform §6.1.1: the result names its plugin resource.
        let r = append_note(r, res.plugin_origin.as_ref().map(|o| o.provenance_note()));
        results.push(r);
    }
    stage.end(
        if results
            .iter()
            .any(|r| r.status == AuditResourceStatus::Error)
        {
            StageOutcome::Indeterminate
        } else {
            StageOutcome::Completed
        },
    );
    let mut checks = crate::checks::run(&mut engine);
    checks.extend(crate::checks::stale_configuration(&mut engine));
    checks.extend(crate::fslabel::differences(&mut engine));
    checks.extend(engine.owed_findings());
    let summary = AuditSummary::from_results(&results);
    let commands = engine.fs.log();
    Ok(AuditReport {
        target_notices: engine.audit_target_notices(),
        resources: results,
        checks,
        summary,
        commands,
        facts: Some(Box::new(engine.facts.clone())),
    })
}

/// Audit one resource. Never panics on a recipe/observation problem; every
/// failure is folded into a typed `Error`/`NotAuditable` result so one bad
/// resource does not abort the whole audit.
fn audit_resource(engine: &mut Engine, res: &FrozenResource) -> AuditResourceResult {
    let sensitive = res.sensitive || res.derived_sensitive;
    let item = res.loop_item.as_ref().map(|v| EvalVal::known(v.clone()));

    // `when` control flow (§7). Reuse the existing expression semantics via
    // Engine::eval_condition; do not build a second evaluator.
    match engine.eval_condition_reason(res, item.as_ref()) {
        Ok((Some(false), _)) => {
            let mut r =
                AuditResourceResult::base(res, AuditResourceStatus::NotApplicable, sensitive);
            r.reason = Some("condition evaluated to false".to_string());
            return r;
        }
        // F1 (design §11.4): a fact the target did not give is a failed
        // observation, an error of this resource (never drift, never "not
        // applicable"), with the fact and the cause code. v1.18.0 F3: so is
        // a probe that could not be taken (design §10.4).
        Ok((None, Some(info)))
            if matches!(
                info.reason,
                crate::expressions::UnknownReason::FactUnavailable { .. }
                    | crate::expressions::UnknownReason::ProbeUnavailable { .. }
                    | crate::expressions::UnknownReason::ProbeStale { .. }
            ) =>
        {
            let mut r = AuditResourceResult::base(res, AuditResourceStatus::Error, sensitive);
            r.reason = Some(format!(
                "when condition is unknown{}",
                crate::engine::unknown_reason_text(Some(&info))
            ));
            return r;
        }
        // v1.18.0 W1: a resource result (`resources.<id>.*`) exists only
        // once apply runs that resource.
        Ok((None, Some(info)))
            if info.reason == crate::expressions::UnknownReason::ApplyTimeValue =>
        {
            let mut r =
                AuditResourceResult::base(res, AuditResourceStatus::NotAuditable, sensitive);
            r.reason = Some(
                "when condition is unknown: it reads a resource result, which only apply produces"
                    .to_string(),
            );
            return r;
        }
        Ok((None, _)) => {
            // Unknown in audit almost always means a required register value is
            // unavailable because its producing command was not executed.
            let mut r =
                AuditResourceResult::base(res, AuditResourceStatus::NotAuditable, sensitive);
            r.reason =
                Some("when condition is unknown without executing a command register".to_string());
            return r;
        }
        Ok((Some(true), _)) => {}
        Err(e) => {
            let mut r = AuditResourceResult::base(res, AuditResourceStatus::Error, sensitive);
            r.reason = Some(redact_reason(sensitive, &e.message));
            return r;
        }
    }
    // F1 (design §11.4, audit M-1): a value (`with`, a template body) that
    // reads a fact the target did not give, or a stale one, is a failed
    // observation: an error of this resource, before anything is observed,
    // whether or not the target exists (never not-auditable, drift or
    // no-drift). The reason names the fact and the cause, never a value.
    if let Some(why) = bound_fact_unknown(engine, res).or_else(|| bound_probe_unknown(engine, res))
    {
        let mut r = AuditResourceResult::base(res, AuditResourceStatus::Error, sensitive);
        r.reason = Some(format!("a value is unknown{}", why));
        return r;
    }
    // v1.18.0 P1 (E-6): no OS profile of the format-2 type matches this
    // target: an error of this resource, nothing observed for it.
    if let Some(why) = engine.plugin_os_refusal(res) {
        let mut r = AuditResourceResult::base(res, AuditResourceStatus::Error, sensitive);
        r.reason = Some(why);
        return r;
    }

    match res.type_.as_str() {
        "command" => {
            // Hard boundary (§6): a command resource is never executed. Guards
            // are not used to prove compliance; the resource is simply not
            // auditable. No program is dispatched.
            let mut r =
                AuditResourceResult::base(res, AuditResourceStatus::NotAuditable, sensitive);
            r.reason = Some("command resources are not executed during audit".to_string());
            r
        }
        "file" => audit_file(engine, res, item.as_ref(), sensitive),
        "template" => audit_template(engine, res, item.as_ref(), sensitive),
        "directory" => audit_directory(engine, res, item.as_ref(), sensitive),
        "link" => audit_link(engine, res, item.as_ref(), sensitive),
        "package" => audit_package(engine, res, item.as_ref(), sensitive),
        "service" => audit_service(engine, res, item.as_ref(), sensitive),
        "systemd_timer" => audit_systemd_timer(engine, res, item.as_ref(), sensitive),
        "file_merge" => {
            crate::filemerge_engine::audit_file_merge(engine, res, item.as_ref(), sensitive)
        }
        "ini_file" => crate::ini_file_engine::audit_ini_file(engine, res, item.as_ref(), sensitive),
        "nm_connection" => audit_nm_connection(engine, res, item.as_ref(), sensitive),
        "dnf_repository" => audit_dnf_repository(engine, res, item.as_ref(), sensitive),
        "dnf_module" => audit_dnf_module(engine, res, item.as_ref(), sensitive),
        "crypto_policy" => audit_crypto_policy(engine, res, item.as_ref(), sensitive),
        "sysctl" => audit_sysctl(engine, res, item.as_ref(), sensitive),
        "hostname" => audit_hostname(engine, res, item.as_ref(), sensitive),
        "timezone" => audit_timezone(engine, res, item.as_ref(), sensitive),
        "selinux_boolean" => audit_selinux_boolean(engine, res, item.as_ref(), sensitive),
        "selinux_fcontext" | "selinux_port" => {
            audit_selinux_rule(engine, res, item.as_ref(), sensitive)
        }
        "locale" => audit_locale(engine, res, item.as_ref(), sensitive),
        "kernel_module" => audit_kernel_module(engine, res, item.as_ref(), sensitive),
        "tuned" => audit_tuned(engine, res, item.as_ref(), sensitive),
        "group" => audit_group(engine, res, item.as_ref(), sensitive),
        "user" => audit_user(engine, res, item.as_ref(), sensitive),
        "postgresql_role" => audit_postgresql_role(engine, res, item.as_ref(), sensitive),
        t if crate::plugin::run::is_plugin_type(t) => {
            audit_plugin(engine, res, item.as_ref(), sensitive)
        }
        other => {
            let mut r =
                AuditResourceResult::base(res, AuditResourceStatus::NotAuditable, sensitive);
            r.reason = Some(format!("resource type {} is not auditable", other));
            r
        }
    }
}

/// Redact a free-form reason string for sensitive resources. Observation
/// helpers already redact sensitive operands, so this is a conservative
/// defense-in-depth measure (RA-06).
fn redact_reason(sensitive: bool, msg: &str) -> String {
    if sensitive {
        "observation failed (details redacted)".to_string()
    } else {
        msg.to_string()
    }
}

/// Shared outcome of a filesystem metadata comparison (owner/group/mode).
/// The desired metadata of an object that exists, for audit.
///
/// A declared `owner` or `group` that names an account which does not exist
/// on the host is a difference from the desired state, not a reason the
/// object cannot be audited: the object is certainly not owned by it. It is
/// reported as drift on that dimension and the remaining metadata is still
/// compared. This applies only when the lookup CONFIRMS the absence; a
/// lookup that fails or is incomplete leaves the original error (audit
/// error), and a value that is unknown in plan stays not auditable.
fn audit_meta(
    engine: &mut Engine,
    res: &FrozenResource,
    vals: &BTreeMap<String, EvalVal>,
    stat: &crate::targetfs::Stat,
    sensitive: bool,
    details: &mut Vec<AuditDriftDetail>,
    meta: impl Fn(&mut Engine, &BTreeMap<String, EvalVal>) -> Result<crate::resources::MetaSpec>,
) -> std::result::Result<crate::resources::MetaSpec, Box<AuditResourceResult>> {
    let first = match meta(engine, vals) {
        Ok(m) => return Ok(m),
        Err(e) if e.kind == crate::error::ErrorKind::Unknown => {
            return obs_or_error(res, sensitive, Err(e))
        }
        Err(e) => e,
    };
    let mut rest = vals.clone();
    for (field, observed) in [("owner", stat.uid), ("group", stat.gid)] {
        let Ok(Some((name, field_sensitive))) = ev_str(vals, field) else {
            continue;
        };
        // A numeric id is not looked up by name.
        if name.is_empty() || name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let s = sensitive || field_sensitive;
        let absent = if field == "owner" {
            crate::accounts::lookup_user(&mut engine.fs, &name, s)
                .map(|l| l == crate::accounts::Lookup::Absent)
        } else {
            crate::accounts::lookup_group(&mut engine.fs, &name, s)
                .map(|l| l == crate::accounts::Lookup::Absent)
        };
        if matches!(absent, Ok(true)) {
            details.push(AuditDriftDetail::new(
                field,
                observed.to_string(),
                format!(
                    "{} (no such {} on the host)",
                    name,
                    if field == "owner" { "user" } else { "group" }
                ),
                s,
            ));
            rest.remove(field);
        }
    }
    if rest.len() == vals.len() {
        return obs_or_error(res, sensitive, Err(first));
    }
    obs_or_error(res, sensitive, meta(engine, &rest))
}

fn compare_metadata(
    stat: &crate::targetfs::Stat,
    meta: &crate::resources::MetaSpec,
    sensitive: bool,
    details: &mut Vec<AuditDriftDetail>,
) {
    if meta.manage_owner {
        if let Some(uid) = meta.owner_uid {
            if stat.uid != uid {
                details.push(AuditDriftDetail::new(
                    "owner",
                    stat.uid.to_string(),
                    uid.to_string(),
                    sensitive,
                ));
            }
        }
    }
    if meta.manage_group {
        if let Some(gid) = meta.group_gid {
            if stat.gid != gid {
                details.push(AuditDriftDetail::new(
                    "group",
                    stat.gid.to_string(),
                    gid.to_string(),
                    sensitive,
                ));
            }
        }
    }
    if meta.manage_mode {
        if let Some(m) = meta.mode {
            if (stat.mode & 0o7777) != m {
                details.push(AuditDriftDetail::new(
                    "mode",
                    crate::paths::mode_to_string(stat.mode & 0o7777),
                    crate::paths::mode_to_string(m),
                    sensitive,
                ));
            }
        }
    }
}

/// The first fact (in name order) that `res` binds in a value (`with`, its
/// interpolations, a template body) and that is Unknown because the target
/// did not give it (`fact_unavailable`) or a change made it stale
/// (`fact_stale`), as ` (<code>: facts.<name>, ...)`. A name that is not a
/// fact is left to the evaluation (its error is reported as before).
fn bound_fact_unknown(engine: &Engine, res: &FrozenResource) -> Option<String> {
    use crate::expressions::UnknownReason as R;
    res.fact_refs.bound.iter().find_map(|p| {
        let ev = engine.facts.lookup(std::slice::from_ref(p)).ok()?;
        let info = ev.reason?;
        match info.reason {
            R::FactUnavailable { .. } | R::FactStale { .. } => {
                Some(crate::engine::unknown_reason_text(Some(&info)))
            }
            _ => None,
        }
    })
}

/// v1.18.0 F3: the first probe field (in name order) that `res` binds in a
/// value and that is Unknown (`probe_unavailable`, `probe_stale`), as
/// ` (<code>: probes.<name>, ...)`. Never a value.
fn bound_probe_unknown(engine: &Engine, res: &FrozenResource) -> Option<String> {
    res.fact_refs.probes_bound.iter().find_map(|r| {
        let (name, field) = r.split_once('.')?;
        let ev = engine.facts.probes.lookup(name, field).ok()?;
        ev.reason
            .map(|info| crate::engine::unknown_reason_text(Some(&info)))
    })
}

/// Fold a `Result<T>` observation into either a value or an `Error` result,
/// preserving the drift-vs-error distinction (RA-04): a failed observation is
/// an `Error`, never drift. The `Err` variant is boxed to keep the (hot, Ok)
/// path small: it carries a full result struct only on failure.
fn obs_or_error<T>(
    res: &FrozenResource,
    sensitive: bool,
    r: Result<T>,
) -> std::result::Result<T, Box<AuditResourceResult>> {
    match r {
        Ok(v) => Ok(v),
        Err(e) => {
            // A required runtime value that is Unknown almost always means a
            // command `register` was intentionally not executed; the resource
            // is not auditable rather than erroneous (§10 register).
            let status = if e.kind == crate::error::ErrorKind::Unknown {
                AuditResourceStatus::NotAuditable
            } else {
                AuditResourceStatus::Error
            };
            let mut out = AuditResourceResult::base(res, status, sensitive);
            out.reason = Some(redact_reason(sensitive, &e.message));
            Err(Box::new(out))
        }
    }
}

/// L-2. Observe a managed path only through a parent path the walk of
/// DESIGN §23 accepted, as the account inside another account's tree. A parent
/// chain that does not exist means the path is absent. A refused parent is an
/// observation failure (never drift, never guessed at): nothing behind it is
/// read, so root does not follow a path component another account controls.
/// The walk and the observation are read-only.
fn gated_obs<T>(
    engine: &mut Engine,
    path: &str,
    absent: Option<T>,
    observe: impl FnOnce(&mut crate::targetfs::TargetFs) -> Result<T>,
) -> Result<T> {
    match engine.fs.observed(path, observe)? {
        Observed::Value(v) => Ok(v),
        Observed::ParentAbsent => absent.ok_or_else(|| {
            SinterError::apply(format!(
                "a parent of {} disappeared during observation",
                path
            ))
        }),
        // Directly in a shared directory: the entry was not there when the
        // gate looked, so nothing of what appeared since is read.
        Observed::Gone => Err(SinterError::apply(format!(
            "{} changed during observation (it was not there when it was checked)",
            path
        ))),
        Observed::Refused(e) => Err(SinterError::apply(format!(
            "{} was not observed: Sinter's parent path check refuses it ({})",
            path, e.message
        ))),
    }
}

/// The declared mode, owner and group; what is not declared is left out.
fn wanted_object(m: &crate::resources::MetaSpec) -> String {
    let mut v = vec!["as declared".to_string()];
    if let (true, Some(x)) = (m.manage_mode, m.mode) {
        v.push(format!("mode={x:04o}"));
    }
    if let (true, Some(x)) = (m.manage_owner, m.owner_uid) {
        v.push(format!("owner={}", id_name(x)));
    }
    if let (true, Some(x)) = (m.manage_group, m.group_gid) {
        v.push(format!("group={}", id_name(x)));
    }
    v.join(" ")
}

fn id_name(id: u32) -> String {
    match id {
        0 => "root".to_string(),
        n => n.to_string(),
    }
}

/// `file mode=0644 root:root`: what the `lstat` showed.
fn seen_object(st: &crate::targetfs::Stat) -> String {
    if st.kind == ObjKind::Absent {
        return "absent".to_string();
    }
    format!(
        "{} mode={:04o} {}:{}",
        st.kind.describe(),
        st.mode,
        id_name(st.uid),
        id_name(st.gid)
    )
}

/// L-2 for the `lstat` of the path itself. Directly in a shared directory the
/// observation is the entry gate's own `lstat` (FS2-A1): the metadata reported
/// is that of the entry the gate judged, never of one that appeared after it.
fn gated_stat(engine: &mut Engine, path: &str) -> Result<crate::targetfs::Stat> {
    match engine.fs.observed_stat(path)? {
        Observed::Value(st) => Ok(st),
        Observed::ParentAbsent | Observed::Gone => Ok(absent_stat()),
        Observed::Refused(e) => Err(SinterError::apply(format!(
            "{} was not observed: Sinter's parent path check refuses it ({})",
            path, e.message
        ))),
    }
}

/// Read-only `lstat` and, for a symbolic link, its target text, for the
/// audit of `locale`'s Debian-family link (DESIGN §61). `(kind, uid, Some(text))`
/// for a link, `(kind, uid, None)` otherwise; an absent path or parent is
/// `ObjKind::Absent`.
pub(crate) fn audit_link_observe(
    engine: &mut Engine,
    path: &str,
) -> Result<(ObjKind, u32, Option<String>)> {
    let stat = gated_stat(engine, path)?;
    if stat.kind != ObjKind::Symlink {
        return Ok((stat.kind, stat.uid, None));
    }
    let text = gated_obs(engine, path, None, |fs| fs.readlink(path))?;
    Ok((stat.kind, stat.uid, Some(text)))
}

/// Read-only observation for the audit of a resource that manages part of a
/// text file: `Ok(None)` when the path (or a parent) is absent, the whole
/// content when it is a regular file within
/// [`crate::resources::PARTIAL_EDIT_MAX_BYTES`]. A symlink, another object
/// type, an oversized file, a refused parent or a failed read is an error
/// (the caller reports it as an audit error, never as drift or absence).
pub(crate) fn audit_partial_read(engine: &mut Engine, path: &str) -> Result<Option<Vec<u8>>> {
    let stat = gated_stat(engine, path)?;
    match stat.kind {
        ObjKind::Absent => return Ok(None),
        ObjKind::File => {}
        other => {
            return Err(SinterError::apply(format!(
                "{} exists as {}; it is not read",
                path,
                other.describe()
            )))
        }
    }
    if stat.size > crate::resources::PARTIAL_EDIT_MAX_BYTES {
        return Err(SinterError::apply(format!(
            "{} is larger than {} bytes; it is not read",
            path,
            crate::resources::PARTIAL_EDIT_MAX_BYTES
        )));
    }
    let bytes = gated_obs(engine, path, None, |fs| fs.read_file(path))?;
    if bytes.len() as u64 != stat.size {
        return Err(SinterError::apply(format!(
            "{} changed while it was observed",
            path
        )));
    }
    // What plan and apply refuse is not judged here either: the file has a
    // second name, which a partial edit would cut off.
    let links = gated_obs(engine, path, None, |fs| {
        crate::resources::partial_hard_links(fs, path)
    })?;
    if links != 1 {
        return Err(SinterError::apply(
            crate::resources::partial_hard_link_refusal(path, links),
        ));
    }
    Ok(Some(bytes))
}

/// Audit a `file` resource (and, via `audit_template`, the desired-state side
/// of a `template`). `desired` is the resolved desired content: `Some(bytes)`
/// when the recipe pins content, `None` when existing content is preserved.
fn audit_file_impl(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
    desired_override: Option<Option<Zeroizing<Vec<u8>>>>,
) -> AuditResourceResult {
    let path = match res.path.clone() {
        Some(p) => p,
        None => {
            let mut r = AuditResourceResult::base(res, AuditResourceStatus::Error, sensitive);
            r.reason = Some("file resource missing path".to_string());
            return r;
        }
    };
    let vals = match obs_or_error(res, sensitive, engine.eval_with(res, item)) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let state = match obs_or_error(res, sensitive, ev_str(&vals, "state")) {
        Ok(s) => s.map(|(s, _)| s).unwrap_or_else(|| "present".to_string()),
        Err(r) => return *r,
    };
    if state != "present" && state != "absent" {
        let mut r = AuditResourceResult::base(res, AuditResourceStatus::Error, sensitive);
        r.reason = Some("file state must be present or absent".to_string());
        return r;
    }
    let stat = match obs_or_error(res, sensitive, gated_stat(engine, &path)) {
        Ok(s) => s,
        Err(r) => return *r,
    };

    if state == "absent" {
        return match stat.kind {
            ObjKind::Absent => {
                // The path being gone from disk is the disk half only. A
                // removed unit file/drop-in can still be loaded by the manager
                // (stale until a daemon-reload), so a managed system-manager
                // input gets the same read-only manager facet as a present
                // one; audit never reloads.
                let mut details: Vec<AuditDriftDetail> = Vec::new();
                let note =
                    match audit_manager_facet(engine, res, &path, sensitive, true, &mut details) {
                        Ok(n) => n,
                        Err(r) => return *r,
                    };
                append_note(
                    finish_drift(res, sensitive, details, "path is absent as desired"),
                    note,
                )
            }
            other => {
                let mut r = AuditResourceResult::base(res, AuditResourceStatus::Drift, sensitive);
                r.details.push(AuditDriftDetail::new(
                    "state",
                    other.describe().to_string(),
                    "absent".to_string(),
                    sensitive,
                ));
                r
            }
        };
    }

    // present
    match stat.kind {
        ObjKind::Absent => {
            let mut r = AuditResourceResult::base(res, AuditResourceStatus::Drift, sensitive);
            r.details.push(AuditDriftDetail::new(
                "state",
                "absent".to_string(),
                "file".to_string(),
                sensitive,
            ));
            return r;
        }
        ObjKind::File => (),
        other => {
            // Wrong type: this is DRIFT, not a repair-feasibility error (RA-03).
            let mut r = AuditResourceResult::base(res, AuditResourceStatus::Drift, sensitive);
            r.details.push(AuditDriftDetail::new(
                "type",
                other.describe().to_string(),
                "file".to_string(),
                sensitive,
            ));
            return r;
        }
    }

    // Resolve desired content.
    let desired_sha: Option<String> = match desired_override {
        Some(d) => d.map(|b| sha256_hex(&b)),
        None => match obs_or_error(res, sensitive, engine.resolve_content(res, &vals)) {
            // Of a download only the digest is known, and it is enough.
            Ok(c) => c
                .fetch
                .map(|f| f.sha256)
                .or_else(|| c.bytes.map(|b| sha256_hex(&b))),
            Err(r) => return *r,
        },
    };

    let mut details: Vec<AuditDriftDetail> = Vec::new();

    // Content comparison. Unspecified content means existing content is
    // preserved, so arbitrary existing content is not drift (§5).
    if let Some(desired_sha) = desired_sha {
        // RA-04: distinguish "could not observe the hash" (Error) from
        // "observed hash differs" (Drift). TargetFs::sha256 collapses a
        // non-zero exit into None; treat that as an observation failure here,
        // not as a mismatch.
        match obs_or_error(
            res,
            sensitive,
            gated_obs(engine, &path, None, |fs| fs.sha256(&path)),
        ) {
            Ok(Some(remote)) => {
                if remote != desired_sha {
                    details.push(AuditDriftDetail::new(
                        "content",
                        "sha256 differs".to_string(),
                        "sha256 matches desired".to_string(),
                        true, // never echo hashes; content may be large/secret-adjacent
                    ));
                }
            }
            Ok(None) => {
                let mut r = AuditResourceResult::base(res, AuditResourceStatus::Error, sensitive);
                r.reason = Some(if sensitive {
                    "could not read or hash content (path redacted)".to_string()
                } else {
                    format!("could not read or hash content of {}", path)
                });
                return r;
            }
            Err(r) => return *r,
        }
    }

    let meta = match audit_meta(
        engine,
        res,
        &vals,
        &stat,
        sensitive,
        &mut details,
        |e, v| e.file_meta(res, v, ObjKind::File, sensitive),
    ) {
        Ok(m) => m,
        Err(r) => return *r,
    };
    compare_metadata(&stat, &meta, sensitive, &mut details);
    engine.audit_want = Some(wanted_object(&meta));

    let note = match audit_manager_facet(engine, res, &path, sensitive, false, &mut details) {
        Ok(n) => n,
        Err(r) => return *r,
    };
    let facet = match audit_selinux_facet(engine, res, &path, sensitive, &mut details) {
        Ok(f) => f,
        Err(r) => return *r,
    };
    apply_selinux_facet(
        append_note(
            finish_drift(res, sensitive, details, "file matches desired state"),
            note,
        ),
        facet,
        res,
        sensitive,
    )
}

fn finish_drift(
    res: &FrozenResource,
    sensitive: bool,
    details: Vec<AuditDriftDetail>,
    compliant_reason: &str,
) -> AuditResourceResult {
    if details.is_empty() {
        let mut r = AuditResourceResult::base(res, AuditResourceStatus::Compliant, sensitive);
        r.reason = Some(compliant_reason.to_string());
        r
    } else {
        let mut r = AuditResourceResult::base(res, AuditResourceStatus::Drift, sensitive);
        r.details = details;
        r
    }
}

fn audit_file(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    audit_file_impl(engine, res, item, sensitive, None)
}

/// Audit a `template`: render the desired bytes on the controller with the
/// exact current template/interpolation semantics, then run the neutral file
/// comparison. Application behavior represented by the template is never
/// executed.
fn audit_template(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    let source = match res.controller_source.clone() {
        Some(s) => s,
        None => {
            let mut r = AuditResourceResult::base(res, AuditResourceStatus::Error, sensitive);
            r.reason = Some("template missing source".to_string());
            return r;
        }
    };
    // The body as read once for the load (SR1), never read again here.
    let spelled = res
        .controller_file
        .as_ref()
        .map(|c| c.spelled().to_string())
        .unwrap_or_default();
    let read = engine
        .controller_file_of(res, &spelled, sensitive)
        .map_err(|e| e.message)
        .and_then(|f| {
            crate::model::controller_text(&f)
                .map(str::to_string)
                .map(zeroize::Zeroizing::new)
        });
    let template_text = match read {
        Ok(t) => t,
        Err(why) => {
            let mut r = AuditResourceResult::base(res, AuditResourceStatus::Error, sensitive);
            r.reason = Some(if sensitive {
                "cannot read template (redacted)".to_string()
            } else {
                format!("cannot read template {}: {}", source.display(), why)
            });
            return r;
        }
    };
    // The one rendering of a template (both syntaxes, v1.18.0 T1): the
    // same function plan, apply and the AB1 applied digest use.
    let rendered = match engine.render_template_body(res, item, &template_text) {
        Ok(crate::resources::TemplateOutcome::Text(s, _)) => s,
        Ok(crate::resources::TemplateOutcome::Unknown) => {
            // The template depends on a value that is Unknown. Audit
            // never executes a `command` resource, so a register it
            // references is unavailable by design — this is the same
            // distinction used for `when` and for `with` values (§10
            // register): the template is NOT_AUDITABLE, not erroneous.
            // A genuine expression/render/type error takes the `Err`
            // branch below and remains ERROR.
            let mut r =
                AuditResourceResult::base(res, AuditResourceStatus::NotAuditable, sensitive);
            r.reason = Some(
                "template depends on a register value that is unavailable \
                 because audit does not execute commands"
                    .to_string(),
            );
            return r;
        }
        Err(f) => {
            let mut r = AuditResourceResult::base(res, AuditResourceStatus::Error, sensitive);
            r.reason = Some(if sensitive { f.redacted } else { f.full });
            return r;
        }
    };
    audit_file_impl(
        engine,
        res,
        item,
        sensitive,
        Some(Some(Zeroizing::new(rendered.into_bytes()))),
    )
}

fn audit_directory(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    let path = match res.path.clone() {
        Some(p) => p,
        None => {
            let mut r = AuditResourceResult::base(res, AuditResourceStatus::Error, sensitive);
            r.reason = Some("directory resource missing path".to_string());
            return r;
        }
    };
    let vals = match obs_or_error(res, sensitive, engine.eval_with(res, item)) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let state = match obs_or_error(res, sensitive, ev_str(&vals, "state")) {
        Ok(s) => s.map(|(s, _)| s).unwrap_or_else(|| "present".to_string()),
        Err(r) => return *r,
    };
    if state != "present" && state != "absent" {
        let mut r = AuditResourceResult::base(res, AuditResourceStatus::Error, sensitive);
        r.reason = Some("directory state must be present or absent".to_string());
        return r;
    }
    let stat = match obs_or_error(res, sensitive, gated_stat(engine, &path)) {
        Ok(s) => s,
        Err(r) => return *r,
    };

    if state == "absent" {
        return match stat.kind {
            ObjKind::Absent => {
                let mut r =
                    AuditResourceResult::base(res, AuditResourceStatus::Compliant, sensitive);
                r.reason = Some("path is absent as desired".to_string());
                r
            }
            other => {
                let mut r = AuditResourceResult::base(res, AuditResourceStatus::Drift, sensitive);
                r.details.push(AuditDriftDetail::new(
                    "state",
                    other.describe().to_string(),
                    "absent".to_string(),
                    sensitive,
                ));
                r
            }
        };
    }

    match stat.kind {
        ObjKind::Absent => {
            let mut r = AuditResourceResult::base(res, AuditResourceStatus::Drift, sensitive);
            r.details.push(AuditDriftDetail::new(
                "state",
                "absent".to_string(),
                "directory".to_string(),
                sensitive,
            ));
            return r;
        }
        ObjKind::Dir => {}
        other => {
            let mut r = AuditResourceResult::base(res, AuditResourceStatus::Drift, sensitive);
            r.details.push(AuditDriftDetail::new(
                "type",
                other.describe().to_string(),
                "directory".to_string(),
                sensitive,
            ));
            return r;
        }
    }

    let mut details = Vec::new();
    match obs_or_error(res, sensitive, crate::unpack::of_values(&res.id, &vals)) {
        Ok(None) => {}
        Ok(Some(u)) => match obs_or_error(res, sensitive, engine.unpacked(res, &vals, &path, &u)) {
            Ok(crate::unpack::Found::Same) => {}
            Ok(crate::unpack::Found::Other(what)) => details.push(AuditDriftDetail::new(
                "content",
                what.to_string(),
                u.describe(),
                sensitive,
            )),
            Err(r) => return *r,
        },
        Err(r) => return *r,
    }
    let meta = match audit_meta(
        engine,
        res,
        &vals,
        &stat,
        sensitive,
        &mut details,
        |e, v| e.dir_meta(res, v, ObjKind::Dir),
    ) {
        Ok(m) => m,
        Err(r) => return *r,
    };
    compare_metadata(&stat, &meta, sensitive, &mut details);
    engine.audit_want = Some(wanted_object(&meta));
    let facet = match audit_selinux_facet(engine, res, &path, sensitive, &mut details) {
        Ok(f) => f,
        Err(r) => return *r,
    };
    apply_selinux_facet(
        finish_drift(res, sensitive, details, "directory matches desired state"),
        facet,
        res,
        sensitive,
    )
}

fn audit_link(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    let path = match res.path.clone() {
        Some(p) => p,
        None => {
            let mut r = AuditResourceResult::base(res, AuditResourceStatus::Error, sensitive);
            r.reason = Some("link resource missing path".to_string());
            return r;
        }
    };
    let vals = match obs_or_error(res, sensitive, engine.eval_with(res, item)) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let state = match obs_or_error(res, sensitive, ev_str(&vals, "state")) {
        Ok(s) => s.map(|(s, _)| s).unwrap_or_else(|| "present".to_string()),
        Err(r) => return *r,
    };
    if state != "present" && state != "absent" {
        let mut r = AuditResourceResult::base(res, AuditResourceStatus::Error, sensitive);
        r.reason = Some("link state must be present or absent".to_string());
        return r;
    }
    let target = match obs_or_error(res, sensitive, ev_str(&vals, "target")) {
        Ok(t) => t,
        Err(r) => return *r,
    };
    let stat = match obs_or_error(res, sensitive, gated_stat(engine, &path)) {
        Ok(s) => s,
        Err(r) => return *r,
    };

    if state == "absent" {
        return match stat.kind {
            ObjKind::Absent => {
                let mut r =
                    AuditResourceResult::base(res, AuditResourceStatus::Compliant, sensitive);
                r.reason = Some("path is absent as desired".to_string());
                r
            }
            other => {
                let mut r = AuditResourceResult::base(res, AuditResourceStatus::Drift, sensitive);
                r.details.push(AuditDriftDetail::new(
                    "state",
                    other.describe().to_string(),
                    "absent".to_string(),
                    sensitive,
                ));
                r
            }
        };
    }

    let (target_val, target_sens) = match target {
        Some(t) => t,
        None => {
            let mut r = AuditResourceResult::base(res, AuditResourceStatus::Error, sensitive);
            r.reason = Some("link target is required when present".to_string());
            return r;
        }
    };
    let link_sensitive = sensitive || target_sens;

    match stat.kind {
        ObjKind::Absent => {
            let mut r = AuditResourceResult::base(res, AuditResourceStatus::Drift, link_sensitive);
            r.details.push(AuditDriftDetail::new(
                "state",
                "absent".to_string(),
                format!("symlink -> {}", target_val),
                link_sensitive,
            ));
            r
        }
        ObjKind::Symlink => {
            // Read the link's target string only. A dangling link whose target
            // string matches is compliant with the link resource itself; the
            // target object's existence is not implicitly audited (§5).
            let cur = match obs_or_error(
                res,
                link_sensitive,
                gated_obs(engine, &path, None, |fs| fs.readlink(&path)),
            ) {
                Ok(c) => c,
                Err(r) => return *r,
            };
            if cur == target_val {
                let mut r =
                    AuditResourceResult::base(res, AuditResourceStatus::Compliant, link_sensitive);
                r.reason = Some("symlink points to desired target".to_string());
                r
            } else {
                let mut r =
                    AuditResourceResult::base(res, AuditResourceStatus::Drift, link_sensitive);
                r.details.push(AuditDriftDetail::new(
                    "target",
                    cur,
                    target_val,
                    link_sensitive,
                ));
                r
            }
        }
        other => {
            let mut r = AuditResourceResult::base(res, AuditResourceStatus::Drift, link_sensitive);
            r.details.push(AuditDriftDetail::new(
                "type",
                other.describe().to_string(),
                "symlink".to_string(),
                link_sensitive,
            ));
            r
        }
    }
}

fn audit_package(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    let name = match res.package_name.clone() {
        Some(n) => n,
        None => {
            let mut r = AuditResourceResult::base(res, AuditResourceStatus::Error, sensitive);
            r.reason = Some("package resource missing name".to_string());
            return r;
        }
    };
    let vals = match obs_or_error(res, sensitive, engine.eval_with(res, item)) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let state = match obs_or_error(res, sensitive, ev_str(&vals, "state")) {
        Ok(s) => s.map(|(s, _)| s),
        Err(r) => return *r,
    };
    let state = match state {
        Some(s) => s,
        None => {
            let mut r = AuditResourceResult::base(res, AuditResourceStatus::Error, sensitive);
            r.reason = Some("package state is required".to_string());
            return r;
        }
    };
    if state != "present" && state != "absent" {
        let mut r = AuditResourceResult::base(res, AuditResourceStatus::Error, sensitive);
        r.reason = Some("package state must resolve to present or absent".to_string());
        return r;
    }
    // env is a mutation-only field (it feeds the package manager at
    // install/remove time); it is not a desired-state audit dimension (§5).
    let backend = match engine.fs.pkg_backend {
        Some(b) => b,
        None => {
            let mut r = AuditResourceResult::base(res, AuditResourceStatus::Error, sensitive);
            r.reason = Some("package resources require a supported target platform".to_string());
            return r;
        }
    };
    let observed = match obs_or_error(
        res,
        sensitive,
        engine.observe_package_sensitive(backend, &name, sensitive),
    ) {
        Ok(o) => o,
        Err(r) => return *r,
    };
    let want_installed = state == "present";
    let is_installed = matches!(observed, PackageState::Installed);
    engine.audit_want = Some(state.clone());
    if engine.audit_seen.is_none() {
        engine.audit_seen = Some(if is_installed { "installed" } else { "absent" }.to_string());
    }
    if want_installed == is_installed {
        let mut r = AuditResourceResult::base(res, AuditResourceStatus::Compliant, sensitive);
        r.reason = Some("package already in desired state".to_string());
        r
    } else {
        let mut r = AuditResourceResult::base(res, AuditResourceStatus::Drift, sensitive);
        r.details.push(AuditDriftDetail::new(
            "package",
            if is_installed { "installed" } else { "absent" }.to_string(),
            if want_installed {
                "installed"
            } else {
                "absent"
            }
            .to_string(),
            sensitive,
        ));
        r
    }
}

fn audit_service(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    let name = match res.service_name.clone() {
        Some(n) => n,
        None => {
            let mut r = AuditResourceResult::base(res, AuditResourceStatus::Error, sensitive);
            r.reason = Some("service resource missing name".to_string());
            return r;
        }
    };
    let vals = match obs_or_error(res, sensitive, engine.eval_with(res, item)) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let want_state = match obs_or_error(res, sensitive, ev_str(&vals, "state")) {
        Ok(s) => s.map(|(s, _)| s),
        Err(r) => return *r,
    };
    let want_enabled = match obs_or_error(res, sensitive, ev_bool(&vals, "enabled")) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    // v1.22.0 P2A-05: audited only when declared.
    let want_masked = match obs_or_error(res, sensitive, ev_bool(&vals, "masked")) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    if let Some(state) = &want_state {
        if state != "running" && state != "stopped" {
            let mut r = AuditResourceResult::base(res, AuditResourceStatus::Error, sensitive);
            r.reason = Some("service state must resolve to running or stopped".to_string());
            return r;
        }
    }
    let obs = match obs_or_error(
        res,
        sensitive,
        engine.observe_service_sensitive(&name, sensitive),
    ) {
        Ok(o) => o,
        Err(r) => return *r,
    };

    let unit_disp = || {
        if sensitive {
            "[redacted]".to_string()
        } else {
            name.clone()
        }
    };

    engine.audit_want = Some(
        [
            want_state.clone(),
            want_enabled.map(|b| if b { "enabled" } else { "not enabled" }.to_string()),
            want_masked.map(|b| if b { "masked" } else { "not masked" }.to_string()),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(", "),
    )
    .filter(|w| !w.is_empty());
    engine.audit_seen = Some(if obs.load_state == "not-found" {
        "no such unit".to_string()
    } else if obs.unit_file_state.is_empty() {
        obs.active_state.clone()
    } else {
        format!("{}, {}", obs.active_state, obs.unit_file_state)
    });

    // Missing/static/masked units are compliance facts, not repair-feasibility
    // errors (RA-03). A declared state/enablement that cannot hold is DRIFT.
    if obs.load_state == "not-found" {
        let mut r = AuditResourceResult::base(res, AuditResourceStatus::Drift, sensitive);
        r.details.push(AuditDriftDetail::new(
            "state",
            format!("unit {} not found", unit_disp()),
            "present".to_string(),
            true, // unit_disp already encodes sensitivity; keep conservative
        ));
        r.reason = Some("service unit was not found".to_string());
        return r;
    }
    if want_state.as_deref() == Some("running") && obs.unit_file_state == "masked" {
        let mut r = AuditResourceResult::base(res, AuditResourceStatus::Drift, sensitive);
        r.details.push(AuditDriftDetail::new(
            "state",
            format!("unit {} is masked", unit_disp()),
            "running".to_string(),
            true,
        ));
        if want_masked == Some(false) {
            r.details.push(AuditDriftDetail::new(
                "masked",
                "true".to_string(),
                "false".to_string(),
                sensitive,
            ));
        }
        r.reason = Some("service is masked and cannot be running".to_string());
        return r;
    }
    if obs.unit_file_state == "static" {
        if let Some(want) = want_enabled {
            let mut r = AuditResourceResult::base(res, AuditResourceStatus::Drift, sensitive);
            r.details.push(AuditDriftDetail::new(
                "enabled",
                format!("unit {} is static", unit_disp()),
                format!("enabled={}", want),
                true,
            ));
            r.reason = Some("service is static and cannot be enabled/disabled".to_string());
            return r;
        }
    }

    let mut details: Vec<AuditDriftDetail> = Vec::new();
    if let Some(want) = &want_state {
        let running = obs.active_state == "active";
        let failed = obs.active_state == "failed";
        let matches = if want == "running" {
            running && !failed
        } else {
            obs.active_state == "inactive" && !failed
        };
        if !matches {
            details.push(AuditDriftDetail::new(
                "state",
                obs.active_state.clone(),
                want.clone(),
                sensitive,
            ));
        }
    }
    if let Some(want) = want_enabled {
        let enabled = obs.unit_file_state == "enabled";
        if enabled != want {
            details.push(AuditDriftDetail::new(
                "enabled",
                obs.unit_file_state.clone(),
                want.to_string(),
                sensitive,
            ));
        }
    }
    // v1.22.0 P2A-05: only the persistent mask counts as masked; a
    // runtime-only mask is drift either way (plan refuses it).
    if let Some(want) = want_masked {
        let is = obs.unit_file_state == "masked";
        if is != want || obs.unit_file_state == "masked-runtime" {
            details.push(AuditDriftDetail::new(
                "masked",
                if obs.unit_file_state == "masked-runtime" {
                    "masked-runtime".to_string()
                } else {
                    is.to_string()
                },
                want.to_string(),
                sensitive,
            ));
        }
    }
    // The manager reload state is an independent facet: a unit whose
    // loaded definition is stale is drift even when active/enabled match.
    // `NeedDaemonReload=yes` is reported, never treated as repaired; audit
    // never reloads. (`no` is a limited observation and claims nothing about
    // the loaded bytes.)
    if obs.need_daemon_reload {
        details.push(manager_reload_detail(sensitive));
    }
    finish_drift(res, sensitive, details, "service matches desired state")
}

/// Audit an `nm_connection` (DESIGN §45.5): drift per declared field,
/// presence and (when declared) the active state. The precheck and every
/// observation failure are errors, never drift. Read-only: the same
/// observation and comparison as plan, and nothing else.
fn audit_nm_connection(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    let (_, _, steps) = match obs_or_error(res, sensitive, engine.nm_compare(res, item)) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let details = steps
        .drift
        .into_iter()
        .map(|(f, o, d)| AuditDriftDetail::new(&f, o, d, sensitive))
        .collect();
    finish_drift(
        res,
        sensitive,
        details,
        "NetworkManager profile matches the declared fields",
    )
}

/// Audit a `dnf_repository`: drift per declared key of the repository's
/// section (`state` for a missing or unwanted section). An unsupported host
/// and every observation or parse refusal are errors, never drift.
/// Read-only: the repository file is read, nothing else.
fn audit_dnf_repository(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    let found = match obs_or_error(res, sensitive, engine.dnf_repo_audit(res, item)) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let sensitive = sensitive || found.sensitive;
    let details = found
        .drift
        .into_iter()
        .map(|(f, o, d)| AuditDriftDetail::new(&f, o, d, sensitive))
        .collect();
    let mut r = finish_drift(
        res,
        sensitive,
        details,
        "repository matches the declared keys",
    );
    if let Some(note) = found.note {
        r.reason = Some(match r.reason.take() {
            Some(reason) => format!("{}; note: {}", reason, note),
            None => format!("note: {}", note),
        });
    }
    r
}

/// Audit a `dnf_module`: the recorded module state against the declared
/// one (`state`, and `stream` when enabled). An unsupported host, an
/// unreadable or unparseable state file and a symlink are errors, never
/// drift. Read-only: DNF's state file is read, `dnf` is not run.
fn audit_dnf_module(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    let drift = match obs_or_error(res, sensitive, engine.dnf_module_audit(res, item)) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let details = drift
        .into_iter()
        .map(|(f, o, d)| AuditDriftDetail::new(&f, o, d, sensitive))
        .collect();
    finish_drift(
        res,
        sensitive,
        details,
        "module state matches the declared state",
    )
}

/// Audit a `crypto_policy`: the policy `update-crypto-policies --show`
/// reports against the declared one. Only the configured system-wide policy
/// is compared; nothing is claimed about running services. A host without
/// the tool and every observation failure are errors, never drift.
fn audit_crypto_policy(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    let drift = match obs_or_error(
        res,
        sensitive,
        engine.crypto_policy_audit(res, item, sensitive),
    ) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let details = drift
        .into_iter()
        .map(|(f, o, d)| AuditDriftDetail::new(&f, o, d, sensitive))
        .collect();
    let mut r = finish_drift(res, sensitive, details, "");
    r.reason = Some(
        if r.status == AuditResourceStatus::Compliant {
            "the configured system-wide policy matches; running services are not checked (a service started before the last policy change may still use the previous policy)"
        } else {
            "only the configured system-wide policy is compared; running services are not checked"
        }
        .to_string(),
    );
    r
}

/// Audit a `sysctl`: Sinter's file as a `file` (every difference under the
/// dimension `persistent`) and the running value (`runtime`), each only when
/// the resource manages it, and the value the boot-time configuration files
/// give (`boot`) when the persistent file is managed and that order could
/// be examined. An unknown parameter and every observation failure are
/// errors, never drift; a boot-time order that could not be examined is a
/// note.
fn audit_sysctl(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    let found = match obs_or_error(res, sensitive, engine.sysctl_audit(res, item, sensitive)) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let (file, runtime) = (found.file, found.runtime);
    let mut details = Vec::new();
    if let Some(file) = file {
        let p = audit_file(engine, &file, None, sensitive);
        match p.status {
            AuditResourceStatus::Compliant => {}
            AuditResourceStatus::Drift => details.extend(p.details.into_iter().map(|d| {
                AuditDriftDetail::new(
                    "persistent",
                    format!("{}: {}", d.dimension, d.observed),
                    format!("{}: {}", d.dimension, d.desired),
                    sensitive,
                )
            })),
            _ => {
                let mut r = AuditResourceResult::base(res, p.status, sensitive);
                r.reason = p.reason;
                return r;
            }
        }
    }
    if let Some((observed, desired)) = runtime {
        details.push(AuditDriftDetail::new(
            "runtime", observed, desired, sensitive,
        ));
    }
    if let Some((observed, desired)) = found.boot {
        details.push(AuditDriftDetail::new("boot", observed, desired, sensitive));
    }
    let mut r = finish_drift(res, sensitive, details, &found.compliant);
    if !found.notes.is_empty() {
        let notes = found.notes.join("; ");
        r.reason = Some(match r.reason.take() {
            Some(why) => format!("{}; {}", why, notes),
            None => notes,
        });
    }
    r
}

/// Audit a `hostname`: the static name `hostnamectl --static` reports
/// against the declared one (dimension `static`). A transient name that is
/// not the declared one is a note in the reason, never drift. A host without
/// the tool and every observation failure are errors, never drift.
fn audit_hostname(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    let (drift, note) =
        match obs_or_error(res, sensitive, engine.hostname_audit(res, item, sensitive)) {
            Ok(v) => v,
            Err(r) => return *r,
        };
    let details = drift
        .into_iter()
        .map(|(o, d)| AuditDriftDetail::new("static", o, d, sensitive))
        .collect();
    let mut r = finish_drift(res, sensitive, details, "the static host name matches");
    if let Some(note) = note {
        r.reason = Some(match r.reason.take() {
            Some(why) => format!("{}; {}", why, note),
            None => note,
        });
    }
    r
}

/// Audit a `selinux_boolean`: the running value (dimension `runtime`) and,
/// with `persist`, the local persistent customization (dimension
/// `persistent`). A host without SELinux or with SELinux disabled, an
/// unknown boolean and every observation failure are errors, never drift.
fn audit_selinux_boolean(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    let drift = match obs_or_error(
        res,
        sensitive,
        engine.selinux_boolean_audit(res, item, sensitive),
    ) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let details = drift
        .into_iter()
        .map(|(dim, o, d)| AuditDriftDetail::new(&dim, o, d, sensitive))
        .collect();
    finish_drift(
        res,
        sensitive,
        details,
        "the SELinux boolean matches (runtime, and the local persistent setting when persist is true; the policy default is not read)",
    )
}

/// Audit a `selinux_fcontext` or `selinux_port`: the local rule (dimension
/// `rule`) and, with `relabel`, the labels of the files (`labels`). A host
/// without SELinux, a conflict with a rule of the policy and every
/// observation failure are errors, never drift.
fn audit_selinux_rule(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    let seen = engine.selinux_rule_audit(res, item, sensitive);
    let (drift, notes) = match obs_or_error(res, sensitive, seen) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let details = drift
        .into_iter()
        .map(|(dim, o, d)| AuditDriftDetail::new(&dim, o, d, sensitive))
        .collect();
    let result = finish_drift(res, sensitive, details, "the SELinux rule matches");
    let notes = (!sensitive && !notes.is_empty()).then(|| notes.join("; "));
    append_note(result, notes)
}

/// Audit a `timezone`: the zone `/etc/localtime` names against the declared
/// one (dimension `timezone`). A copied zone file, a missing link, any other
/// link target and every observation failure are errors, never drift.
fn audit_timezone(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    let drift = match obs_or_error(res, sensitive, engine.timezone_audit(res, item, sensitive)) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let details = drift
        .into_iter()
        .map(|(o, d)| AuditDriftDetail::new("timezone", o, d, sensitive))
        .collect();
    finish_drift(
        res,
        sensitive,
        details,
        "the system time zone matches; programs started before the last change may still use the previous zone",
    )
}

/// Audit a `locale`: every declared key of the OS's locale file against
/// its declared value (one dimension per key: `LANG`, `LC_TIME`, ...). Keys
/// that are not declared are not compared. An unknown OS family, a file
/// outside the closed grammar and every observation failure are errors,
/// never drift.
fn audit_locale(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    let drift = match obs_or_error(res, sensitive, engine.locale_audit(res, item, sensitive)) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let details = drift
        .into_iter()
        .map(|(k, o, d)| AuditDriftDetail::new(&k, o, d, sensitive))
        .collect();
    finish_drift(
        res,
        sensitive,
        details,
        "the declared default locale settings match; sessions and services started before the last change may still use the previous locale",
    )
}

/// Audit a `kernel_module`: Sinter's boot-time file (dimension
/// `persistent`) and blacklist file (`blacklist`) as `file`s, each only when
/// the declared state manages it, and whether the module is loaded
/// (`loaded`, with `present` and `runtime`). Every observation failure is
/// an error, never drift. Other files in the two directories and the
/// kernel command line are not evaluated.
fn audit_kernel_module(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    let found = match obs_or_error(res, sensitive, engine.kmod_audit(res, item)) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let mut details = Vec::new();
    for (dimension, file) in [
        ("persistent", found.load_file),
        ("blacklist", found.blacklist_file),
    ] {
        let Some(file) = file else { continue };
        let p = audit_file(engine, &file, None, sensitive);
        match p.status {
            AuditResourceStatus::Compliant => {}
            AuditResourceStatus::Drift => details.extend(p.details.into_iter().map(|d| {
                AuditDriftDetail::new(
                    dimension,
                    format!("{}: {}", d.dimension, d.observed),
                    format!("{}: {}", d.dimension, d.desired),
                    sensitive,
                )
            })),
            _ => {
                let mut r = AuditResourceResult::base(res, p.status, sensitive);
                r.reason = p.reason;
                return r;
            }
        }
    }
    if let Some((observed, desired)) = found.loaded {
        details.push(AuditDriftDetail::new(
            "loaded", observed, desired, sensitive,
        ));
    }
    finish_drift(
        res,
        sensitive,
        details,
        "matches the declared state; other files in /etc/modules-load.d and /etc/modprobe.d and the kernel command line are not evaluated",
    )
}

/// Audit a `tuned`: the profile TuneD's state file names against the
/// declared one (dimension `profile`), `tuned.service` not being active
/// while a profile is declared (`service`) and, with `verify: true`, what
/// `tuned-adm verify` reports (`applied`). A host without the tool and
/// every observation failure are errors, never drift.
fn audit_tuned(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    let found = match obs_or_error(res, sensitive, engine.tuned_audit(res, item, sensitive)) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let details = found
        .drift
        .into_iter()
        .map(|(f, o, d)| AuditDriftDetail::new(&f, o, d, sensitive))
        .collect();
    finish_drift(res, sensitive, details, &found.compliant)
}

/// Audit a `systemd_timer` (DESIGN §42.5): the checks that would stop plan
/// and apply are errors here too (never "no drift"); then the unit file is
/// audited as a `file` and the activation as a `service`, and the triggered
/// unit must exist when activation is managed. Read-only throughout.
fn audit_systemd_timer(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    let vals = match obs_or_error(res, sensitive, engine.eval_with(res, item)) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let spec = match obs_or_error(
        res,
        sensitive,
        crate::timer_engine::evaluated_spec(res, &vals),
    ) {
        Ok(s) => s,
        Err(r) => return *r,
    };
    let load_state = match obs_or_error(
        res,
        sensitive,
        engine.timer_prechecks(res, &spec, sensitive),
    ) {
        Ok(crate::timer_engine::Prechecked::Ready(l)) => l,
        Ok(crate::timer_engine::Prechecked::Stale) => {
            // Nothing else can be judged from a stale loaded definition; the
            // stale state itself is drift (never repaired by audit).
            let mut r = AuditResourceResult::base(res, AuditResourceStatus::Drift, sensitive);
            r.details.push(manager_reload_detail(sensitive));
            r.reason = Some(
                "the timer's loaded definition is stale (NeedDaemonReload=yes); its unit files were not judged"
                    .to_string(),
            );
            return r;
        }
        Err(r) => return *r,
    };
    let mut parts: Vec<AuditResourceResult> = Vec::new();
    let mut extra: Vec<AuditDriftDetail> = Vec::new();
    let file = spec.file_part(res);
    parts.push(audit_file(engine, &file, None, sensitive));
    if spec.state == Some(crate::timer::TimerState::Absent) {
        if load_state != "not-found" {
            extra.push(AuditDriftDetail::new(
                "state",
                format!("unit {}", load_state),
                "absent".to_string(),
                sensitive,
            ));
        }
    } else {
        if spec.needs_trigger_unit() {
            let target = spec.triggered_unit();
            match obs_or_error(
                res,
                sensitive,
                engine.observe_service_sensitive(&target, sensitive),
            ) {
                Ok(o) if o.load_state == "not-found" => extra.push(AuditDriftDetail::new(
                    "unit",
                    format!(
                        "{} not found",
                        if sensitive {
                            "[redacted]"
                        } else {
                            target.as_str()
                        }
                    ),
                    "present".to_string(),
                    sensitive,
                )),
                Ok(_) => {}
                Err(r) => return *r,
            }
        }
        if let Some(svc) = spec.service_part(res) {
            parts.push(audit_service(engine, &svc, None, sensitive));
        }
    }
    let mut details = Vec::new();
    let mut reasons: Vec<String> = Vec::new();
    for p in parts {
        match p.status {
            AuditResourceStatus::Compliant => {}
            AuditResourceStatus::Drift => {
                details.extend(p.details);
                if let Some(why) = p.reason {
                    reasons.push(why);
                }
            }
            _ => {
                let mut r = AuditResourceResult::base(res, p.status, sensitive);
                r.reason = p.reason;
                r.details = p.details;
                return r;
            }
        }
    }
    details.extend(extra);
    let mut r = finish_drift(res, sensitive, details, "timer matches desired state");
    if r.status == AuditResourceStatus::Drift && !reasons.is_empty() && r.reason.is_none() {
        r.reason = Some(reasons.join("; "));
    }
    r
}

fn manager_reload_detail(sensitive: bool) -> AuditDriftDetail {
    AuditDriftDetail::new(
        "manager_reload",
        "daemon-reload pending (NeedDaemonReload=yes)".to_string(),
        "manager synchronized".to_string(),
        sensitive,
    )
}

/// Read-only manager-reload facet for a managed file/template that is
/// system-manager input. A unit file or direct drop-in names one unit whose
/// `NeedDaemonReload` can be observed; any other recognized manager input
/// (template, type-wide/prefix drop-in, `system.conf`) cannot be mapped to a
/// single unit, so its manager consistency is stated as not verified rather
/// than implied by a byte match.
///
/// `desired_absent`: the file is gone from disk as desired, but the manager
/// may still hold the removed unit loaded. A stale one (`Need=yes`) is drift;
/// otherwise the note states what the manager reported instead of letting
/// the disk state imply manager consistency.
/// The outcome of the SELinux label facet (Owner #72, migration design
/// §10.1) for one marked resource: nothing to add, a compliant note, or the
/// facet does not apply on this target. A mismatch is recorded directly in
/// `details` (dimension `selinux_type`); an observation failure is an
/// `Error` result, never a compliant one.
enum SelinuxFacet {
    Unmarked,
    CompliantNote(String),
    NotApplicable,
}

fn selinux_label_error(
    res: &FrozenResource,
    sensitive: bool,
    path: &str,
    what: &str,
) -> Box<AuditResourceResult> {
    let mut r = AuditResourceResult::base(res, AuditResourceStatus::Error, sensitive);
    r.reason = Some(if sensitive {
        format!("SELinux label comparison could not be made: {what} (path redacted)")
    } else {
        format!("SELinux label comparison could not be made for {path}: {what}")
    });
    Box::new(r)
}

/// Whether the SELinux type comparison applies (Owner #73, design §10.1):
/// EL families compare (mode permitting); a non-EL family does not apply;
/// anything else cannot be determined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SelinuxApplicability {
    Applicable,
    NotApplicable,
    Unknown(String),
}

pub(crate) fn selinux_applicability(
    family: &str,
    mode: crate::plugin::publish::SelinuxMode,
) -> SelinuxApplicability {
    use crate::plugin::publish::SelinuxMode;
    match family {
        "redhat" => match mode {
            SelinuxMode::Enforcing | SelinuxMode::Permissive => SelinuxApplicability::Applicable,
            SelinuxMode::Disabled => SelinuxApplicability::NotApplicable,
            SelinuxMode::Unknown => SelinuxApplicability::Unknown(
                "the SELinux mode could not be determined".to_string(),
            ),
        },
        "debian" => SelinuxApplicability::NotApplicable,
        _ => SelinuxApplicability::Unknown(
            "the OS family is unknown, so SELinux applicability cannot be determined".to_string(),
        ),
    }
}

/// The read-only SELinux **type** verdict for one path (Owner #72/#73,
/// design §10.1), shared by the audit facet and the post-relabel
/// confirmation in apply. Only the type is compared (the publish check's
/// rule): user/role/range differences alone are a match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SelinuxTypeVerdict {
    Match(String),
    Mismatch { actual: String, expected: String },
    NotApplicable,
    Unobservable(String),
}

pub(crate) fn selinux_type_verdict(
    fs: &mut crate::targetfs::TargetFs,
    family: &str,
    path: &str,
) -> SelinuxTypeVerdict {
    match selinux_applicability(family, fs.selinux_mode()) {
        SelinuxApplicability::NotApplicable => return SelinuxTypeVerdict::NotApplicable,
        SelinuxApplicability::Unknown(why) => return SelinuxTypeVerdict::Unobservable(why),
        SelinuxApplicability::Applicable => {}
    }
    let x = match fs.xattrs(path) {
        Ok(x) => x,
        Err(e) => {
            return SelinuxTypeVerdict::Unobservable(format!(
                "the label could not be read ({})",
                crate::diff::sanitize_line(&e.message)
            ))
        }
    };
    if !x.inspected {
        return SelinuxTypeVerdict::Unobservable(
            "the security metadata could not be inspected".to_string(),
        );
    }
    let Some(actual) = x
        .attrs
        .get("security.selinux")
        .and_then(|v| crate::targetfs::selinux_label_of(v))
    else {
        return SelinuxTypeVerdict::Unobservable(
            "no readable SELinux label is present".to_string(),
        );
    };
    let policy = match fs.policy_default_label(path) {
        Ok(v) => v,
        Err(e) => {
            return SelinuxTypeVerdict::Unobservable(format!(
                "the policy default could not be determined ({})",
                crate::diff::sanitize_line(&e)
            ))
        }
    };
    let (Some(actual_type), Some(policy_type)) = (
        crate::plugin::publish::label_type(&actual).map(str::to_string),
        crate::plugin::publish::label_type(&policy).map(str::to_string),
    ) else {
        return SelinuxTypeVerdict::Unobservable(
            "a label could not be parsed as a security context".to_string(),
        );
    };
    if actual_type == policy_type {
        SelinuxTypeVerdict::Match(actual_type)
    } else {
        SelinuxTypeVerdict::Mismatch {
            actual: actual_type,
            expected: policy_type,
        }
    }
}

/// Read-only SELinux **type** comparison for a `selinux_relabel`-marked
/// file/directory (design §10.1): the current label is read through the
/// existing `getfattr` probe and the policy default through
/// `matchpathcon -n -- <path>`; nothing is relabelled, and no command
/// resource runs.
fn audit_selinux_facet(
    engine: &mut Engine,
    res: &FrozenResource,
    path: &str,
    sensitive: bool,
    details: &mut Vec<AuditDriftDetail>,
) -> std::result::Result<SelinuxFacet, Box<AuditResourceResult>> {
    if !crate::model::selinux_relabel_marked(&res.with) {
        return Ok(SelinuxFacet::Unmarked);
    }
    let family = engine.facts.os_family.clone();
    let verdict = match gated_obs(engine, path, None, |fs| {
        Ok::<_, crate::error::SinterError>(selinux_type_verdict(fs, &family, path))
    }) {
        Ok(v) => v,
        Err(e) => {
            return Err(selinux_label_error(
                res,
                sensitive,
                path,
                &crate::diff::sanitize_line(&e.message),
            ))
        }
    };
    match verdict {
        SelinuxTypeVerdict::Match(t) => Ok(SelinuxFacet::CompliantNote(if sensitive {
            "SELinux type matches the policy default".to_string()
        } else {
            format!("SELinux type {t} matches the policy default")
        })),
        SelinuxTypeVerdict::Mismatch { actual, expected } => {
            details.push(AuditDriftDetail::new(
                "selinux_type",
                actual,
                expected,
                sensitive,
            ));
            Ok(SelinuxFacet::Unmarked)
        }
        SelinuxTypeVerdict::NotApplicable => Ok(SelinuxFacet::NotApplicable),
        SelinuxTypeVerdict::Unobservable(why) => {
            Err(selinux_label_error(res, sensitive, path, &why))
        }
    }
}

/// Fold the SELinux facet into a finished result (Owner #73 (a)): a
/// compliant note appends; a not-applicable facet only adds a note saying
/// the label was not compared - it never replaces the resource verdict,
/// so a compliant content/metadata audit stays Compliant and any Drift or
/// Error from other facets is preserved.
fn apply_selinux_facet(
    result: AuditResourceResult,
    facet: SelinuxFacet,
    _res: &FrozenResource,
    _sensitive: bool,
) -> AuditResourceResult {
    match facet {
        SelinuxFacet::Unmarked => result,
        SelinuxFacet::CompliantNote(note) => append_note(result, Some(note)),
        SelinuxFacet::NotApplicable => append_note(
            result,
            Some(
                "SELinux label comparison does not apply on this target                  (SELinux disabled or not used); the label was not compared"
                    .to_string(),
            ),
        ),
    }
}

fn audit_manager_facet(
    engine: &mut Engine,
    res: &FrozenResource,
    path: &str,
    sensitive: bool,
    desired_absent: bool,
    details: &mut Vec<AuditDriftDetail>,
) -> std::result::Result<Option<String>, Box<AuditResourceResult>> {
    let input = obs_or_error(
        res,
        sensitive,
        engine.classify_manager_input(res, path, false),
    )?;
    let Some(input) = input else {
        return Ok(None);
    };
    match input.unit {
        Some(unit) => {
            let obs = obs_or_error(
                res,
                sensitive,
                engine.observe_service_sensitive(&unit, sensitive),
            )?;
            if obs.need_daemon_reload {
                details.push(manager_reload_detail(sensitive));
                return Ok(None);
            }
            if !desired_absent {
                return Ok(None);
            }
            Ok(Some(if obs.load_state == "not-found" {
                "manager consistency verified: the manager reports no loaded unit definition and no pending reload (run state is not assessed by this file resource)"
                    .to_string()
            } else {
                // A removed override can legitimately leave a vendor unit
                // loaded, and NeedDaemonReload=no is a limited observation:
                // say so instead of claiming the manager matches the disk.
                "manager still reports the unit loaded (NeedDaemonReload=no); consistency with the removed file is not verified"
                    .to_string()
            }))
        }
        None => Ok(Some(
            "manager consistency not verified: no single unit can be derived for this managed systemd input"
                .to_string(),
        )),
    }
}

/// DESIGN §63.3: the note of an audit result whose path is in a directory
/// other accounts can write to. `declared`: the resource declares
/// `accept_risk: [writable-parent]` (v1.22.0; audit has no run flag).
fn writable_audit_note(dir: &str, declared: bool) -> String {
    if declared {
        format!(
            "parent {} is writable by other accounts: observed without following links; the \
             resource declares accept_risk writable-parent, so plan and apply publish there \
             when run with --accept-risk writable-parent",
            dir
        )
    } else {
        format!(
            "parent {} is writable by other accounts: observed without following links; Sinter \
             refuses to change this path unless the resource declares accept_risk: \
             [writable-parent] and the run enables it with --accept-risk writable-parent",
            dir
        )
    }
}

fn append_note(mut r: AuditResourceResult, note: Option<String>) -> AuditResourceResult {
    if let Some(n) = note {
        r.reason = Some(match r.reason.take() {
            Some(existing) => format!("{}; {}", existing, n),
            None => n,
        });
    }
    r
}

/// Turn the comparison of an account resource into an audit result. Every
/// declared dimension is its own drift detail; a refused change is not special
/// in audit (the account simply is not in the declared state).
fn account_audit_result(
    res: &FrozenResource,
    sensitive: bool,
    c: crate::accounts::Compare,
) -> AuditResourceResult {
    let details: Vec<AuditDriftDetail> = c
        .dims
        .iter()
        .map(|d| {
            AuditDriftDetail::new(
                d.dimension,
                d.observed.clone(),
                d.desired.clone(),
                sensitive,
            )
        })
        .collect();
    if details.is_empty() {
        let mut r = AuditResourceResult::base(res, AuditResourceStatus::Compliant, sensitive);
        r.reason = Some(format!("{} already matches desired state", res.type_));
        r
    } else {
        let mut r = AuditResourceResult::base(res, AuditResourceStatus::Drift, sensitive);
        r.details = details;
        r
    }
}

fn audit_group(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    let vals = match obs_or_error(res, sensitive, engine.eval_with(res, item)) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let d = match obs_or_error(
        res,
        sensitive,
        crate::accounts::group_desired(res, &vals, sensitive),
    ) {
        Ok(d) => d,
        Err(r) => return *r,
    };
    let obs = match obs_or_error(
        res,
        sensitive,
        crate::accounts::lookup_group(&mut engine.fs, &d.name, sensitive),
    ) {
        Ok(o) => o,
        Err(r) => return *r,
    };
    match obs_or_error(res, sensitive, crate::accounts::compare_group(&d, &obs)) {
        Ok(c) => account_audit_result(res, sensitive, c),
        Err(r) => *r,
    }
}

/// A Resource Plugin type (DESIGN §38.11): prechecks and observe operations
/// only, through the observe channel (no permit exists here). A failed or
/// unlisted observation is an Error, never drift; a facet whose observed
/// state differs from the wanted one is drift on that facet. The reason
/// carries the plugin provenance and the operations observed.
fn audit_plugin(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    // v1.18.0 P3: a config type compares the Sinter-owned file only.
    if engine
        .model
        .plugins
        .as_deref()
        .is_some_and(|s| s.config_type(&res.type_).is_some())
    {
        let v = match obs_or_error(res, sensitive, engine.plugin_config_view_for(res, false)) {
            Ok(v) => v,
            Err(r) => return *r,
        };
        let sensitive = sensitive || v.sensitive;
        let (ok, details, reason) = crate::plugin::config_run::audit_summary(&v);
        let mut r = AuditResourceResult::base(
            res,
            if ok {
                AuditResourceStatus::Compliant
            } else {
                AuditResourceStatus::Drift
            },
            sensitive,
        );
        r.details = details
            .into_iter()
            .map(|(n, o, w)| AuditDriftDetail::new(&n, o, w, sensitive))
            .collect();
        r.reason = Some(reason);
        return r;
    }
    let obs = match obs_or_error(res, sensitive, engine.plugin_observe_resource(res, item)) {
        Ok(o) => o,
        Err(r) => return *r,
    };
    let sensitive = sensitive || obs.sensitive;
    let mut details = Vec::new();
    for f in &obs.facets {
        if f.observed != f.want {
            details.push(AuditDriftDetail::new(
                &f.name,
                f.observed.clone(),
                f.want.clone(),
                sensitive,
            ));
        }
    }
    let status = if details.is_empty() {
        AuditResourceStatus::Compliant
    } else {
        AuditResourceStatus::Drift
    };
    let mut r = AuditResourceResult::base(res, status, sensitive);
    r.details = details;
    r.reason = Some(format!(
        "{} observed={}",
        obs.provenance,
        obs.ops_run.join(",")
    ));
    r
}

/// `postgresql_role`: observe the role read-only and compare the declared
/// attributes and verifier. A password dimension never carries a value.
fn audit_postgresql_role(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    let vals = match obs_or_error(res, sensitive, engine.eval_with(res, item)) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let d = match obs_or_error(res, sensitive, crate::pgrole::role_desired(res, &vals)) {
        Ok(d) => d,
        Err(r) => return *r,
    };
    let verifier = match obs_or_error(res, sensitive, engine.pgrole_verifier(res)) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let obs = match obs_or_error(
        res,
        sensitive,
        engine.pgrole_observe(&d, verifier.is_some(), sensitive),
    ) {
        Ok(o) => o,
        Err(r) => return *r,
    };
    let dims = crate::pgrole::compare_role(&d, &obs, verifier.as_ref());
    if dims.is_empty() {
        return AuditResourceResult::base(res, AuditResourceStatus::Compliant, sensitive);
    }
    let mut r = AuditResourceResult::base(res, AuditResourceStatus::Drift, sensitive);
    r.details = dims
        .into_iter()
        .map(|x| AuditDriftDetail::new(x.dimension, x.observed, x.desired, sensitive))
        .collect();
    r
}

fn audit_user(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    let vals = match obs_or_error(res, sensitive, engine.eval_with(res, item)) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let (d, pw) = match obs_or_error(res, sensitive, engine.desired_user(res, &vals, sensitive)) {
        Ok(d) => d,
        Err(r) => return *r,
    };
    let obs = match obs_or_error(res, sensitive, engine.observe_user(&d, sensitive)) {
        Ok(o) => o,
        Err(r) => return *r,
    };
    let compared = crate::accounts::compare_user(&d, &obs)
        .and_then(|c| engine.compare_password(&d, &obs, &pw, sensitive, c));
    match obs_or_error(res, sensitive, compared) {
        Ok(c) => account_audit_result(res, sensitive, c),
        Err(r) => *r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugin::publish::SelinuxMode as M;

    /// Owner #73 §3.3/§4.4: the applicability matrix behind both the audit
    /// facet and the post-relabel confirmation.
    #[test]
    fn selinux_applicability_matrix() {
        assert_eq!(
            selinux_applicability("redhat", M::Enforcing),
            SelinuxApplicability::Applicable
        );
        assert_eq!(
            selinux_applicability("redhat", M::Permissive),
            SelinuxApplicability::Applicable
        );
        assert_eq!(
            selinux_applicability("redhat", M::Disabled),
            SelinuxApplicability::NotApplicable
        );
        assert!(matches!(
            selinux_applicability("redhat", M::Unknown),
            SelinuxApplicability::Unknown(_)
        ));
        assert_eq!(
            selinux_applicability("debian", M::Enforcing),
            SelinuxApplicability::NotApplicable
        );
        assert_eq!(
            selinux_applicability("debian", M::Unknown),
            SelinuxApplicability::NotApplicable
        );
        assert!(matches!(
            selinux_applicability("", M::Enforcing),
            SelinuxApplicability::Unknown(_)
        ));
        assert!(matches!(
            selinux_applicability("mystery", M::Disabled),
            SelinuxApplicability::Unknown(_)
        ));
    }
}
