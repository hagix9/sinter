//! Plugin resource types in plan, apply and audit (DESIGN §38.10, §38.11).
//!
//! Plan and audit run prechecks and observe operations only, through the
//! observe channel, which needs no permit. Apply observes first, runs a
//! facet's mutate operation only when its observed state differs from the
//! wanted one (through the mutate channel, with the permit), observes that
//! facet again, and stops on the first failure. An unknown completion after
//! a mutation is Indeterminate and is never retried.

use super::exec::{
    classify_mutation, classify_observation, MutateCall, Mutated, ObserveCall, Observed,
};
use super::verify::{ResourceType, VerifiedCatalog, VerifiedOp, VerifiedPlugin, Want};
use super::PluginSet;
use crate::engine::{Engine, Mode};
use crate::error::{Result, SinterError};
use crate::expressions::EvalVal;
use crate::model::FrozenResource;
use crate::result::{Change, Diff, DiffBody, Disposition, Execution, ResourceResult, Verification};
use std::collections::BTreeMap;
use std::sync::Arc;

/// One facet as observed now.
#[derive(Debug, Clone)]
pub(crate) struct FacetState {
    pub name: String,
    pub observed: String,
    pub want: String,
    observe_op: String,
    ensure_op: Option<String>,
}

/// Everything plan, apply and audit need after observing a resource.
pub(crate) struct Observation {
    set: Arc<PluginSet>,
    pub(crate) values: BTreeMap<String, String>,
    pub sensitive: bool,
    pub facets: Vec<FacetState>,
    /// `plugin firewalld@0.1.0 (catalog firewalld@0.1.0)`, for messages.
    pub origin: String,
    /// The machine-readable provenance results carry (DESIGN §38.11):
    /// `plugin=<id>@<ver> plugin_sha256=<hex> catalog=<id>@<ver>
    /// catalog_sha256=<hex> registry=first-party`.
    pub provenance: String,
    /// Operation ids run so far, in order.
    pub ops_run: Vec<String>,
}

fn withheld(sensitive: bool, msg: String) -> String {
    if sensitive {
        "plugin operation failed (details withheld: the resource is sensitive)".to_string()
    } else {
        msg
    }
}

/// The plugin, its catalog and the type that provide `type_`.
pub(crate) fn resolve<'a>(
    set: &'a PluginSet,
    res: &FrozenResource,
) -> Result<(&'a VerifiedPlugin, &'a VerifiedCatalog, &'a ResourceType)> {
    let unknown =
        || SinterError::schema(format!("{}: unknown resource type {}", res.id, res.type_));
    let (plugin, rtype) = set.resource_type(&res.type_).ok_or_else(unknown)?;
    let catalog = plugin
        .catalog()
        .and_then(|r| set.catalog(r))
        .ok_or_else(unknown)?;
    Ok((plugin, catalog, rtype))
}

fn op<'a>(catalog: &'a VerifiedCatalog, id: &str) -> Result<&'a VerifiedOp> {
    catalog.op(id).ok_or_else(|| {
        SinterError::apply(format!(
            "internal error: plugin operation {} is not in the verified catalog",
            id
        ))
    })
}

impl Engine {
    /// Observe one operation through the observe channel. The error text
    /// never carries standard error, standard output or a value.
    fn plugin_observe_op(
        &mut self,
        op: &VerifiedOp,
        values: &BTreeMap<String, String>,
        sensitive: bool,
    ) -> std::result::Result<String, String> {
        let call = ObserveCall::new(op, values, sensitive).map_err(|e| e.message)?;
        match self.fs.plugin_observe(&call) {
            Ok(out) => match classify_observation(op, values, &out) {
                Observed::State(s) => Ok(s),
                Observed::Error(m) => Err(m),
            },
            Err(e) => Err(format!(
                "observation {} could not be run: {}",
                call.op_id(),
                e.message
            )),
        }
    }

    /// Evaluate the resource's values, run its prechecks and observe every
    /// facet. Shared by plan, apply and audit; it never mutates.
    pub(crate) fn plugin_observe_resource(
        &mut self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
    ) -> Result<Observation> {
        let set = self.model.plugins.clone().ok_or_else(|| {
            SinterError::schema(format!("{}: unknown resource type {}", res.id, res.type_))
        })?;
        let (plugin, catalog, rtype) = resolve(&set, res)?;
        let origin = format!(
            "plugin {}@{} (catalog {}@{})",
            plugin.id(),
            plugin.version(),
            catalog.id(),
            catalog.version()
        );
        let provenance = format!(
            "plugin={}@{} plugin_sha256={} catalog={}@{} catalog_sha256={} {}",
            plugin.id(),
            plugin.version(),
            plugin.sha256(),
            catalog.id(),
            catalog.version(),
            catalog.sha256(),
            catalog.registry_note()
        );
        let evaluated = self.eval_with(res, item)?;
        let mut sensitive = res.sensitive || res.derived_sensitive;
        let mut values = BTreeMap::new();
        for field in rtype.fields().keys() {
            match crate::resources::ev_str(&evaluated, field)? {
                Some((v, s)) => {
                    sensitive |= s;
                    values.insert(field.clone(), v);
                }
                None => {
                    return Err(SinterError::apply(format!(
                        "{}: with.{} is required",
                        res.id, field
                    )))
                }
            }
        }
        rtype
            .check_values(&values)
            .map_err(|e| SinterError::apply(format!("{}: {}", res.id, e.message)))?;
        let mut ops_run = Vec::new();
        for (op_id, expect) in rtype.prechecks() {
            let o = op(catalog, op_id)?;
            ops_run.push(op_id.clone());
            match self.plugin_observe_op(o, &values, sensitive) {
                Ok(state) if &state == expect => {}
                Ok(state) => {
                    return Err(SinterError::apply(withheld(
                        sensitive,
                        format!(
                            "{}: precondition {} is {}, expected {} ({})",
                            res.id, op_id, state, expect, origin
                        ),
                    )))
                }
                Err(m) => {
                    return Err(SinterError::apply(withheld(
                        sensitive,
                        format!("{}: {} ({})", res.id, m, origin),
                    )))
                }
            }
        }
        let mut facets = Vec::new();
        for f in rtype.facets() {
            let want = match f.want() {
                Want::State(s) => s.clone(),
                Want::Field(field) => values.get(field).cloned().unwrap_or_default(),
            };
            let o = op(catalog, f.observe_op())?;
            ops_run.push(f.observe_op().to_string());
            let observed = self.plugin_observe_op(o, &values, sensitive).map_err(|m| {
                SinterError::apply(withheld(
                    sensitive,
                    format!("{}: facet {}: {} ({})", res.id, f.name(), m, origin),
                ))
            })?;
            facets.push(FacetState {
                name: f.name().to_string(),
                ensure_op: f.ensure_op(&want).map(str::to_string),
                observe_op: f.observe_op().to_string(),
                observed,
                want,
            });
        }
        Ok(Observation {
            set,
            values,
            sensitive,
            facets,
            origin,
            provenance,
            ops_run,
        })
    }

    /// `dispatch_resource` for a plugin type (plan and apply).
    pub(crate) fn run_plugin(
        &mut self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
    ) -> Result<ResourceResult> {
        // v1.18.0 P3: a format-2 config type runs the publication pipeline.
        if self
            .model
            .plugins
            .as_deref()
            .is_some_and(|s| s.config_type(&res.type_).is_some())
        {
            return self.run_plugin_config(res);
        }
        // C1: the run-level gate refused this already; checked again here,
        // before anything about this resource is observed or changed.
        if let Some(set) = self.model.plugins.clone() {
            let missing = unallowed_mutations(&set, res);
            if !missing.is_empty() {
                return Err(SinterError::schema(
                    match store_permit(&set, &res.type_, &missing) {
                        None => format!(
                            "{}: resource type {} could need mutate operations the trust file does not allow: {}",
                            res.id,
                            res.type_,
                            missing.join(", ")
                        ),
                        Some(command) => format!(
                            "{}: resource type {} could need mutate operations that are not allowed: {} (allow them with {})",
                            res.id,
                            res.type_,
                            missing.join(", "),
                            command
                        ),
                    },
                ));
            }
        }
        let mut obs = self.plugin_observe_resource(res, item)?;
        let sensitive = obs.sensitive;
        let pending: Vec<FacetState> = obs
            .facets
            .iter()
            .filter(|f| f.observed != f.want)
            .cloned()
            .collect();
        // Connection-risk control (DESIGN §43): after observing, before any
        // mutation. An error refuses the resource with nothing changed.
        let facet_view: Vec<(String, String, String)> = obs
            .facets
            .iter()
            .map(|f| (f.name.clone(), f.observed.clone(), f.want.clone()))
            .collect();
        let pending_ops: Vec<String> = pending.iter().filter_map(|f| f.ensure_op.clone()).collect();
        let verdict = self.risk_check_plugin(res, &obs.values, &facet_view, &pending_ops)?;
        let risk_note = verdict.note.clone();
        let summary = |facets: &[FacetState], observed: bool| {
            facets
                .iter()
                .map(|f| {
                    format!(
                        "{}={}",
                        f.name,
                        if observed { &f.observed } else { &f.want }
                    )
                })
                .collect::<Vec<_>>()
                .join(" ")
        };
        if pending.is_empty() {
            let mut r = result(
                res,
                sensitive,
                Execution::Succeeded,
                Change::None,
                Verification::Verified,
            );
            r.reason = Some("plugin resource already matches the desired state".into());
            r.notes.push(format!(
                "{} observed={} verified=yes",
                obs.provenance,
                obs.ops_run.join(",")
            ));
            r.notes.extend(risk_note.clone());
            return Ok(r);
        }
        if self.opts.mode == Mode::Plan {
            let mut r = result(
                res,
                sensitive,
                Execution::Succeeded,
                Change::Changed,
                Verification::NotPerformed,
            );
            r.diff = Some(Diff {
                body: if sensitive {
                    DiffBody::Redacted
                } else {
                    DiffBody::Summary {
                        current: summary(&obs.facets, true),
                        desired: summary(&obs.facets, false),
                    }
                },
            });
            let would: Vec<String> = pending.iter().filter_map(|f| f.ensure_op.clone()).collect();
            r.notes.push(format!(
                "{} observed={} would_run={}",
                obs.provenance,
                obs.ops_run.join(","),
                would.join(",")
            ));
            r.notes.extend(risk_note.clone());
            return Ok(r);
        }

        // Apply.
        let permit = self.fs.mutation_permit()?;
        let set = obs.set.clone();
        let (_, catalog, rtype) = resolve(&set, res)?;
        // Runtime first (DESIGN §43.6): the runtime facet changes, a new
        // connection is tested, and only then the permanent facet changes.
        let mut pending = pending;
        if verdict.guarded {
            pending.sort_by_key(|f| if f.name == "runtime" { 0 } else { 1 });
        }
        let mut changed_any = false;
        let mut done = Vec::new();
        let mark = |e: SinterError, changed_any: bool, dispatched: bool| {
            if changed_any {
                e.changed()
            } else if dispatched {
                e.possible()
            } else {
                e
            }
        };
        for f in &pending {
            let Some(ensure) = &f.ensure_op else {
                return Err(mark(
                    SinterError::apply(format!(
                        "{}: facet {} has no operation for its wanted state",
                        res.id, f.name
                    )),
                    changed_any,
                    false,
                ));
            };
            let mop = op(catalog, ensure)?;
            let call = MutateCall::new(mop, &obs.values, sensitive)
                .map_err(|e| mark(e, changed_any, false))?;
            obs.ops_run.push(ensure.clone());
            let outcome = match self.fs.plugin_mutate(&permit, &call) {
                Ok(out) => classify_mutation(mop, &out),
                // A transport failure is treated as dispatched: Sinter never
                // claims that nothing changed when it cannot know.
                Err(e) => Mutated::Unknown(format!(
                    "operation {} could not be completed: {} (not retried)",
                    call.op_id(),
                    e.message
                )),
            };
            match outcome {
                Mutated::Ok => {}
                Mutated::Failed(m) => {
                    return Err(mark(
                        SinterError::apply(withheld(
                            sensitive,
                            format!("{}: {} ({})", res.id, m, obs.origin),
                        )),
                        changed_any,
                        true,
                    ))
                }
                Mutated::Unknown(m) => {
                    return Err(mark(
                        SinterError::indeterminate(withheld(
                            sensitive,
                            format!("{}: {} ({})", res.id, m, obs.origin),
                        )),
                        changed_any,
                        true,
                    ))
                }
            }
            // Observe the facet again: success means the wanted state.
            let oop = op(catalog, &f.observe_op)?;
            obs.ops_run.push(f.observe_op.clone());
            match self.plugin_observe_op(oop, &obs.values, sensitive) {
                Ok(state) if state == f.want => {
                    changed_any = true;
                    done.push(f.name.clone());
                    if verdict.guarded && f.name == "runtime" {
                        self.plugin_runtime_first_probe(res, f, rtype, catalog, &obs.values, sensitive, &permit)
                            .map_err(|e| {
                                if e.kind == crate::error::ErrorKind::Indeterminate {
                                    e.possible()
                                } else {
                                    e.changed()
                                }
                            })?;
                        obs.ops_run.push("probe-new-connection".into());
                    }
                }
                Ok(state) => {
                    return Err(mark(
                        SinterError::apply(withheld(
                            sensitive,
                            format!(
                                "{}: after {} facet {} is {}, not {} ({})",
                                res.id, ensure, f.name, state, f.want, obs.origin
                            ),
                        )),
                        changed_any,
                        true,
                    ))
                }
                Err(m) => {
                    return Err(mark(
                        SinterError::indeterminate(withheld(
                            sensitive,
                            format!(
                                "{}: {} reported success but facet {} could not be observed again: {} ({})",
                                res.id, ensure, f.name, m, obs.origin
                            ),
                        )),
                        changed_any,
                        true,
                    ))
                }
            }
        }
        let mut r = result(
            res,
            sensitive,
            Execution::Succeeded,
            Change::Changed,
            Verification::Verified,
        );
        r.notes.push(format!(
            "{} ran={} verified={}",
            obs.provenance,
            obs.ops_run.join(","),
            done.join(",")
        ));
        r.notes.extend(risk_note);
        Ok(r)
    }
}

impl Engine {
    /// After the runtime facet of a guarded change (DESIGN §43.6): open a new
    /// SSH connection with full host-key verification and run
    /// `/usr/bin/true`. If that fails, the previous runtime state is restored
    /// through the facet's own ensure operation for it and observed again;
    /// the resource then fails (restored) or is indeterminate (the original
    /// connection could not restore it). Nothing guarantees recovery.
    #[allow(clippy::too_many_arguments)]
    fn plugin_runtime_first_probe(
        &mut self,
        res: &FrozenResource,
        f: &FacetState,
        rtype: &ResourceType,
        catalog: &VerifiedCatalog,
        values: &BTreeMap<String, String>,
        sensitive: bool,
        permit: &crate::targetfs::MutationPermit,
    ) -> Result<()> {
        if self.fs.probe_new_connection() {
            return Ok(());
        }
        let restore = rtype
            .facets()
            .iter()
            .find(|d| d.name() == f.name)
            .and_then(|d| d.ensure_op(&f.observed))
            .map(str::to_string);
        let Some(restore) = restore else {
            return Err(SinterError::indeterminate(format!(
                "{}: a new connection failed after the runtime change, and no operation restores the previous runtime state; the host may be unreachable (recovery is not guaranteed)",
                res.id
            )));
        };
        let rop = op(catalog, &restore)?;
        let call = MutateCall::new(rop, values, sensitive)?;
        let restored = match self.fs.plugin_mutate(permit, &call) {
            Ok(out) => classify_mutation(rop, &out),
            Err(e) => Mutated::Unknown(e.message),
        };
        if restored != Mutated::Ok {
            return Err(SinterError::indeterminate(format!(
                "{}: a new connection failed after the runtime change and restoring the previous runtime state did not succeed; the result is unknown and the host may be unreachable (recovery is not guaranteed)",
                res.id
            )));
        }
        let oop = op(catalog, &f.observe_op)?;
        match self.plugin_observe_op(oop, values, sensitive) {
            Ok(state) if state == f.observed => Err(SinterError::apply(format!(
                "{}: a new connection failed after the runtime change; the previous runtime state was restored and verified, and the permanent configuration was not changed",
                res.id
            ))),
            _ => Err(SinterError::indeterminate(format!(
                "{}: a new connection failed after the runtime change; the restore ran but the previous runtime state could not be verified (recovery is not guaranteed)",
                res.id
            ))),
        }
    }
}

impl Engine {
    /// A `plugin` handler (DESIGN §44.2): its catalog handler operation on
    /// the mutate channel, after the connection-risk check. The C1 gate has
    /// already refused a run whose handler operation the trust file does not
    /// allow; `MutateCall::new` refuses it again here.
    pub(crate) fn run_plugin_handler(
        &mut self,
        h: &crate::model::FrozenHandler,
    ) -> Result<crate::result::HandlerResult> {
        use crate::result::{HandlerOutcomeState, HandlerResult};
        let (plugin_id, op_id) = h.plugin_op.clone().ok_or_else(|| {
            SinterError::schema(format!("handler {}: not a plugin handler", h.id))
        })?;
        let set = self.model.plugins.clone().ok_or_else(|| {
            SinterError::schema(format!("handler {}: no plugin is enabled", h.id))
        })?;
        let (plugin, catalog, mop) =
            super::resolve_handler(&set, &plugin_id, &op_id).ok_or_else(|| {
                SinterError::schema(format!(
                    "handler {}: plugin {} has no handler operation {}",
                    h.id, plugin_id, op_id
                ))
            })?;
        let provenance = format!(
            "plugin={}@{} plugin_sha256={} catalog={}@{} catalog_sha256={} op={} {}",
            plugin.id(),
            plugin.version(),
            plugin.sha256(),
            catalog.id(),
            catalog.version(),
            catalog.sha256(),
            op_id,
            catalog.registry_note()
        );
        let result = |state: HandlerOutcomeState, reason: Option<String>| HandlerResult {
            id: h.id.clone(),
            kind: h.kind,
            service: String::new(),
            action: "run".to_string(),
            state,
            reason,
            sensitive: h.sensitive,
            provenance: Some(provenance.clone()),
        };
        if let Err(e) = self.risk_check_handler(h, catalog, &op_id) {
            return Ok(result(HandlerOutcomeState::Failed, Some(e.message)));
        }
        let permit = self.fs.mutation_permit()?;
        let call = MutateCall::new(mop, &BTreeMap::new(), h.sensitive)?;
        // v1.18.0 P3 (OD-P5): the handler operation of a config type runs
        // inside its effect probe and succeeds only when the probe shows the
        // new configuration took effect.
        if let Some((info, spec)) =
            super::config_run::probe_spec_for_handler(&set, &plugin_id, &op_id)
        {
            let profile = match info.os.as_ref().map(|o| {
                o.select(super::osprofile::HostFacts::of(&self.facts))
            }) {
                Some(Ok(p)) => p.clone(),
                Some(Err(m)) => {
                    return Ok(result(
                        HandlerOutcomeState::Failed,
                        Some(format!("handler {}: {} (the handler was not run)", h.id, m)),
                    ))
                }
                None => {
                    return Ok(result(
                        HandlerOutcomeState::Failed,
                        Some(format!(
                            "handler {}: os_unsupported: the type has no OS profiles (the handler was not run)",
                            h.id
                        )),
                    ))
                }
            };
            let paths = match spec.paths(&profile) {
                Ok(p) => p,
                Err(m) => {
                    return Ok(result(
                        HandlerOutcomeState::Failed,
                        Some(format!("handler {}: {} (the handler was not run)", h.id, m)),
                    ))
                }
            };
            // v1.18.0 P4-R1: the operation this OS uses for the logical
            // handler (profile `ops`); it must be a handler the trust file
            // allows (the run-level gate checked every profile's variant).
            let (_, eff_handler, eff_start) = spec.ops_for(&profile);
            let mop = match catalog.op(eff_handler) {
                Some(o) if o.is_handler() && o.is_enabled() => o,
                _ => {
                    return Ok(result(
                        HandlerOutcomeState::Failed,
                        Some(format!(
                            "handler {}: operation {} (the {} handler on this OS) is not an allowed handler operation (the handler was not run)",
                            h.id, eff_handler, op_id
                        )),
                    ))
                }
            };
            let call = MutateCall::new(mop, &BTreeMap::new(), h.sensitive)?;
            let start_op = eff_start.and_then(|s| catalog.op(s));
            // OD-A1: the unit state just before the reload (condition 2) and
            // the error log offset the failure must be found after.
            let pre_reload = match (&paths.unit, profile.service.is_some()) {
                (Some(u), true) => super::apache_runtime::read_unit(&mut self.fs, u).ok(),
                _ => None,
            };
            let log0 = paths
                .error_log
                .as_ref()
                .and_then(|l| super::probe::ProbeTarget::log_stat(&mut self.fs, l));
            let safe_ctx = paths
                .unit
                .as_ref()
                .filter(|_| profile.service.is_some())
                .map(|u| SafeStartCtx {
                    unit: u.clone(),
                    before: self.service_before.get(u).cloned(),
                    before_unsure: self.service_before_unsure.get(u).cloned(),
                    pre_reload: pre_reload.clone(),
                    log0,
                    error_log: paths.error_log.clone(),
                    start_op: start_op.cloned(),
                    start_id: eff_start.map(str::to_string),
                    sensitive: h.sensitive,
                    profile: profile.clone(),
                });
            let params = super::probe::WorkerGenerationParams {
                profile_pidfile: paths.pidfile.clone(),
                rendered_pidfile: None,
                error_log: paths.error_log.clone(),
                deadline_secs: spec.deadline_secs,
                drain_secs: spec.drain_secs,
                kind: spec.probe,
                process: paths.process.clone(),
            };
            // Whether this handler asked the service to reload (AUDIT-P3 M-2:
            // the files of a handler that did not run are restored without a
            // reload only when no handler of the plugin reloaded the service).
            let invoked = std::cell::Cell::new(false);
            let reload = |fs: &mut crate::targetfs::TargetFs| -> super::probe::HandlerResult {
                invoked.set(true);
                match fs.plugin_mutate(&permit, &call) {
                    Ok(out) => match classify_mutation(mop, &out) {
                        Mutated::Ok => Ok(()),
                        Mutated::Failed(m) => Err(super::probe::Verdict::Failed(format!(
                            "the reload was refused: {}",
                            m
                        ))),
                        Mutated::Unknown(m) => Err(super::probe::Verdict::Unknown(m)),
                    },
                    Err(e) => Err(super::probe::Verdict::Unknown(format!(
                        "operation {} could not be completed: {} (not retried)",
                        call.op_id(),
                        e.message
                    ))),
                }
            };
            let (verdict, notes) =
                super::probe::run_worker_generation(&mut self.fs, &params, |fs| reload(fs));
            let verdict_id = |v: &super::probe::Verdict| match v {
                super::probe::Verdict::Effective => "effective",
                super::probe::Verdict::Pending => "pending",
                super::probe::Verdict::Failed(_) => "reload_failed",
                super::probe::Verdict::NotEffective(_) => "reload_not_effective",
                super::probe::Verdict::Unknown(_) => "reload_unknown",
            };
            let mut probe_note = format!(
                "{}probe={} verdict={}{}",
                if eff_handler != op_id {
                    format!("effective_op={} ", eff_handler)
                } else {
                    String::new()
                },
                spec.probe.id(),
                verdict_id(&verdict),
                if notes.is_empty() {
                    String::new()
                } else {
                    format!(" notes={}", notes.join("; "))
                }
            );
            let plans = self.config_restores.remove(&h.id).unwrap_or_default();
            if invoked.get() {
                self.reloaded_plugins.insert(plugin_id.clone());
            }
            if verdict == super::probe::Verdict::Effective {
                let mut r = result(HandlerOutcomeState::Succeeded, None);
                r.provenance = Some(format!("{} {}", provenance, probe_note));
                return Ok(r);
            }
            // OD-P4 (approved 2026-12-05): restore what this run published,
            // then check the real service state again. The handler result
            // stays failed (or indeterminate) whatever the restore does.
            let original = verdict
                .reason()
                .unwrap_or_else(|| "reload_unknown: undecided".into());
            let (code, restore_text, files_restored, needs_start, running, started) = self
                .restore_after_reload(
                    &plans,
                    &paths.pidfile,
                    &params,
                    &reload,
                    &mut probe_note,
                    safe_ctx.as_ref(),
                );
            // v1.18.0 P4 (Owner §5.2): the restore class, explicit for every
            // outcome. `reload`: files back and the service confirmed on them
            // by a second reload; `needs_start`: files back but the service
            // is not running (an Apache graceful restart whose parent exited,
            // WA-10); `impossible`, `failed`, `unknown`: the restore codes.
            let class = restore_class(code, needs_start, started);
            // AUDIT-P4 L-1: the service state read after the restore, for
            // every class (not only after a complete restore), so a stopped
            // service is visible whatever the restore could do.
            probe_note.push_str(&format!(
                " restore_class={} service_after_restore={}",
                class,
                service_word(running)
            ));
            for (id, _) in &plans {
                self.restore_marks.insert(
                    id.clone(),
                    resource_mark(
                        code,
                        files_restored,
                        class,
                        running,
                        probe_note.contains(" safe_start=attempted"),
                        probe_note.contains(" safe_start_log_check=unreadable"),
                    ),
                );
            }
            if invoked.get() {
                self.reloaded_plugins.insert(plugin_id.clone());
            }
            let state = if code == super::reason::ReasonCode::RestoreUnknown
                || matches!(
                    verdict,
                    super::probe::Verdict::Unknown(_) | super::probe::Verdict::Pending
                ) {
                HandlerOutcomeState::Indeterminate
            } else {
                HandlerOutcomeState::Failed
            };
            // The closing text follows what is actually true (AUDIT-P3 M-1):
            // every file back and confirmed → nothing; every file back but
            // the service not confirmed → RESTORED_NOT_CONFIRMED; otherwise
            // the files not restored stay on disk, and the running state is
            // what the first reload left (no second reload happened).
            let tail = if code == super::reason::ReasonCode::Restored || started {
                String::new()
            } else if probe_note.contains(" safe_start_files=not_confirmed") {
                // v1.18.0 R0 (OD-6): a restored file changed (or could not
                // be read again) after the restore verified it.
                format!("; {}", RESTORED_THEN_CHANGED)
            } else if files_restored {
                format!("; {}", RESTORED_NOT_CONFIRMED)
            } else {
                format!("; {}", not_restored_text(&verdict))
            };
            let mut r = result(
                state,
                Some(format!(
                    "handler {}: {}; {}{}",
                    h.id, original, restore_text, tail
                )),
            );
            r.provenance = Some(format!("{} {}", provenance, probe_note));
            return Ok(r);
        }
        let outcome = match self.fs.plugin_mutate(&permit, &call) {
            Ok(out) => classify_mutation(mop, &out),
            Err(e) => Mutated::Unknown(format!(
                "operation {} could not be completed: {} (not retried)",
                call.op_id(),
                e.message
            )),
        };
        Ok(match outcome {
            Mutated::Ok => result(HandlerOutcomeState::Succeeded, None),
            Mutated::Failed(m) => result(
                HandlerOutcomeState::Failed,
                Some(format!("handler {}: {}", h.id, m)),
            ),
            Mutated::Unknown(m) => result(
                HandlerOutcomeState::Indeterminate,
                Some(format!("handler {}: {}", h.id, m)),
            ),
        })
    }
}

impl Engine {
    /// AUDIT-P3 M-2: the files a config type published for a reload handler
    /// that never reloaded (the run stopped after a resource, an earlier
    /// handler failed, a cancellation skipped the handlers, or the handler
    /// stopped before its reload) are restored **without** a reload, under
    /// the same rules as every restore (re-check, never over a third-party
    /// change, distinct outcomes): the service never loaded them, so the
    /// previous files match it again. When a handler of the same plugin did
    /// ask the service to reload in this run, or any step ran after the
    /// publication that is not on the allow-list of
    /// [`Engine::steps_not_known_safe`] (fail closed; RECHECK-P3 R-M1,
    /// RECHECK2-P3 R2-M1), a restore without a reload could leave the
    /// service on files no longer on disk: nothing is restored and the
    /// divergence is reported. The outcome is a note on
    /// every contributing resource. Returns (a failure floor for the run,
    /// an indeterminate outcome).
    pub(crate) fn restore_unrun_handlers(
        &mut self,
        results: &mut [ResourceResult],
        ran: &[crate::result::HandlerResult],
        cause: &str,
    ) -> (bool, bool) {
        use super::publish::RestoreOutcome;
        let mut floor = false;
        let mut unknown = false;
        let left = std::mem::take(&mut self.config_restores);
        for (hid, plans) in left {
            let Some(hi) = self.model.handler_index.get(&hid).copied() else {
                continue;
            };
            let Some((plugin, _)) = self.model.handlers[hi].plugin_op.clone() else {
                continue;
            };
            let plans: Vec<(String, super::publish::RestorePlan)> = plans
                .into_iter()
                .filter(|(_, p)| !p.paths().iter().any(|x| self.restore_handled.contains(x)))
                .collect();
            if plans.is_empty() {
                continue;
            }
            let ids: Vec<String> = plans.iter().map(|(id, _)| id.clone()).collect();
            let why = if ran.iter().any(|h| h.id == hid) {
                format!("handler {} stopped before its reload", hid)
            } else {
                format!("handler {} did not run ({})", hid, cause)
            };
            floor = true;
            // RECHECK2-P3 R2-M1 (fail closed): a restore without a reload
            // is allowed only when every step that ran after the first
            // publication of these files is known to leave the service
            // alone; any other resource or handler that ran (or was
            // attempted, failed included) blocks it.
            let blockers = self.steps_not_known_safe(&ids, &plugin, ran);
            let mut mark = format!(
                "not reverted: the published file stays on disk and is not confirmed in effect (OD-P4: nothing restored, restore_class=no_reload_blocked); {}",
                why
            );
            let text = if self.reloaded_plugins.contains(&plugin) {
                format!(
                    "{}; another handler of plugin {} asked the service to reload in this run, so a restore without a reload could leave the service on files no longer on disk: nothing was restored; the published files stay on disk and whether the running service loaded them is not confirmed; a restart or reboot would load them. A later plan, apply or audit reports a file the service has not loaded as reload pending",
                    why, plugin
                )
            } else if let Some(steps) = blockers {
                format!(
                    "{}; {} ran in this run after the publication and may have started, restarted or reloaded the service (only config resources of plugin {}, `file` resources without `validate`, `directory` resources and the plugin's reload handler before its reload are known not to), so a restore without a reload could leave the service on files no longer on disk: nothing was restored; the published files stay on disk and whether the running service loaded them is not confirmed; a restart or reboot would load them. A later plan, apply or audit reports a file the service has not loaded as reload pending",
                    why, steps, plugin
                )
            } else {
                let only: Vec<super::publish::RestorePlan> =
                    plans.iter().map(|(_, p)| p.clone()).collect();
                match super::publish::RestorePlan::merge(&only) {
                    Err(e) => {
                        mark = format!(
                            "not reverted: the published file stays on disk (OD-P4 restore_impossible, restore_class=impossible); {}",
                            why
                        );
                        format!(
                            "{}; {}; nothing was restored; the published files stay on disk and are not loaded by a reload of this run; a restart or reboot would load them. A later plan, apply or audit reports them as reload pending",
                            why,
                            super::reason::ReasonCode::RestoreImpossible.msg(e)
                        )
                    }
                    Ok(merged) => {
                        self.restore_handled.extend(merged.paths());
                        let r = super::publish::restore(&mut self.fs, &merged);
                        let mut t =
                            format!("{}; resources {}: {}", why, ids.join(", "), r.reason());
                        if !r.leftovers().is_empty() {
                            t.push_str(&format!(
                                " (left on the target, the next apply refuses until it is removed: {})",
                                r.leftovers().join(", ")
                            ));
                        }
                        // RECHECK3-P3 R3-L1 (v1.18.0 P4): a fact, not a
                        // promise: Sinter cannot see a reload or restart by
                        // someone else (a timer, logrotate, an operator)
                        // between the publication and this restore.
                        match r {
                            RestoreOutcome::Restored { .. } => {
                                mark = format!(
                                    "reverted without a reload: the previous file was restored (OD-P4 restored, restore_class=no_reload); Sinter did not reload the service for it in this run; {}",
                                    why
                                );
                                t.push_str(
                                    "; Sinter did not reload or restart the service for these files in this run, so Sinter did not reload again for the previous files; a reload or restart by someone else in between is outside what Sinter observes (a later plan, apply or audit compares the files with the running generation and reports reload pending if they diverge)",
                                )
                            }
                            RestoreOutcome::Unknown(..) => {
                                unknown = true;
                                mark = format!(
                                    "not reverted: restore outcome unknown (OD-P4 restore_unknown, restore_class=unknown); {}",
                                    why
                                );
                                t.push_str("; the files not restored stay on disk and are not loaded by a reload of this run; a restart or reboot would load them. A later plan, apply or audit reports them as reload pending");
                            }
                            RestoreOutcome::Impossible(..) => {
                                // AUDIT-P4 M-1: refused before any write
                                // (a third-party change, or the previous
                                // tree no longer validates): impossible,
                                // never "failed".
                                mark = format!(
                                    "not reverted: the published file stays on disk (OD-P4 restore_impossible, restore_class=impossible); {}",
                                    why
                                );
                                t.push_str("; the files not restored stay on disk and are not loaded by a reload of this run; a restart or reboot would load them. A later plan, apply or audit reports them as reload pending");
                            }
                            RestoreOutcome::Failed(..) => {
                                mark = format!(
                                    "not reverted: the restore failed (OD-P4 {}, restore_class=failed); {}",
                                    r.code().as_str(),
                                    why
                                );
                                t.push_str("; the files not restored stay on disk and are not loaded by a reload of this run; a restart or reboot would load them. A later plan, apply or audit reports them as reload pending")
                            }
                        }
                        t
                    }
                }
            };
            for r in results.iter_mut().filter(|r| ids.contains(&r.id)) {
                r.notes.push(format!("OD-P4: {}", text));
            }
            for id in &ids {
                self.restore_marks.insert(id.clone(), mark.clone());
            }
        }
        (floor, unknown)
    }
}

impl Engine {
    /// Whether the resource at model index `i` is on the allow-list of steps
    /// known to leave the service of `plugin` alone (RECHECK2-P3 R2-M1):
    /// a `directory`, a `file` without `validate`, a config resource of
    /// `plugin`.
    fn step_known_safe(&self, i: usize, plugin: &str) -> bool {
        let res = &self.model.resources[i];
        match res.type_.as_str() {
            "directory" => true,
            "file" => !res.with.contains_key("validate"),
            t => self
                .model
                .plugins
                .as_ref()
                .and_then(|s| s.config_type(t))
                .is_some_and(|(p, _)| p.id() == plugin),
        }
    }

    /// AUDIT-P4R1 L-1: the resources dispatched in this run before the
    /// current one (the last dispatched) that did something (not
    /// succeeded-and-unchanged) and are not known to leave the service of
    /// `plugin` alone; `None` when there are none.
    pub(crate) fn earlier_steps_not_known_safe(&self, plugin: &str) -> Option<String> {
        let (_, earlier) = self.dispatched.split_last()?;
        let ids: Vec<&str> = earlier
            .iter()
            .filter(|&&i| self.acted.contains(&i) && !self.step_known_safe(i, plugin))
            .map(|&i| self.model.resources[i].id.as_str())
            .collect();
        (!ids.is_empty()).then(|| ids.join(", "))
    }

    /// RECHECK2-P3 R2-M1: the steps of this run, after the first dispatch of
    /// the resources `ids`, that are not on the allow-list of steps known to
    /// leave the service alone; `None` when there are none. Allowed: a
    /// resource not dispatched (skipped, blocked, never reached), a config
    /// resource of `plugin`, a `file` resource without `validate`, a
    /// `directory` resource; a handler that did not run, or a handler running
    /// `plugin`'s own probe handler (whether it asked for a reload is
    /// tracked by `reloaded_plugins`). Everything else blocks, whatever its
    /// outcome. Unknown positions block too (fail closed).
    fn steps_not_known_safe(
        &self,
        ids: &[String],
        plugin: &str,
        ran: &[crate::result::HandlerResult],
    ) -> Option<String> {
        let set = self.model.plugins.as_ref();
        let first = self
            .dispatched
            .iter()
            .position(|&i| ids.contains(&self.model.resources[i].id));
        let mut resources: Vec<String> = Vec::new();
        match first {
            None => resources.push("(the publication could not be located)".into()),
            Some(first) => {
                for &i in &self.dispatched[first + 1..] {
                    if !self.step_known_safe(i, plugin) {
                        resources.push(self.model.resources[i].id.clone());
                    }
                }
            }
        }
        let handlers: Vec<String> = ran
            .iter()
            .filter(|hr| hr.state != crate::result::HandlerOutcomeState::NotRun)
            .filter(|hr| {
                let own = self
                    .model
                    .handler_index
                    .get(&hr.id)
                    .and_then(|&i| self.model.handlers[i].plugin_op.as_ref())
                    .is_some_and(|(p, op)| {
                        p == plugin
                            && set.is_some_and(|s| {
                                super::config_run::probe_spec_for_handler(s, p, op).is_some()
                            })
                    });
                !own
            })
            .map(|hr| hr.id.clone())
            .collect();
        let mut parts = Vec::new();
        if !resources.is_empty() {
            parts.push(format!("resource {}", resources.join(", ")));
        }
        if !handlers.is_empty() {
            parts.push(format!("handler {}", handlers.join(", ")));
        }
        (!parts.is_empty()).then(|| parts.join(" and "))
    }
}

/// Handler text when not every published file could be restored: those
/// files stay on disk; the running state is stated only as far as the first
/// reload's verdict proves it (no second reload happens then).
pub(crate) fn not_restored_text(verdict: &super::probe::Verdict) -> String {
    let running = match verdict {
        super::probe::Verdict::NotEffective(_) => {
            "the running service keeps the configuration it had before the reload (the reload was not effective, and Sinter did not reload again)"
        }
        super::probe::Verdict::Failed(_) => {
            "the reload failed, so the running state is whatever the failure left (see the reload result; Sinter did not reload again)"
        }
        _ => "the running configuration is not confirmed (Sinter did not reload again)",
    };
    format!(
        "{} and {}; a restart or reboot would load the files on disk (or fail to start). Fix the cause, then apply again, or restore the previous files and reload by hand. A later plan, apply or audit compares the file's modification time with the running worker generation and reports a file the service has not loaded as reload pending until a reload takes effect",
        NOT_RESTORED_MARK, running
    )
}

/// The opening words of [`not_restored_text`].
pub(crate) const NOT_RESTORED_MARK: &str =
    "the published files that were not restored stay on disk";

/// Handler text when every file holds its previous state again but the
/// service did not confirm it (restore_failed / restore_unknown with all
/// files restored): the files no longer diverge, the running state does.
pub(crate) const RESTORED_NOT_CONFIRMED: &str = "the files hold their previous state again (verified), but the running service is not confirmed on it; check the service by hand (a restart would load the previous files). A later plan, apply or audit reports the change again and checks the running state";

/// v1.18.0 R0 (OD-6): the closing text when a restored file was not
/// confirmed in its restored state at the safe start (before or after it).
pub(crate) const RESTORED_THEN_CHANGED: &str = "the restore verified the previous files, but at the safe start a restored file did not hold that state any more (someone else changed it, or it could not be read again), so which configuration the service runs is not known; check the files and the service by hand. A later plan, apply or audit reports the state again";

impl Engine {
    /// After a reload that failed, was not effective or could not be
    /// decided (OD-P4): restore every plan, then, if anything was restored,
    /// reload once more and probe. Returns the restore code and its text.
    /// Never turns the original failure into success.
    fn restore_after_reload(
        &mut self,
        plans: &[(String, super::publish::RestorePlan)],
        pidfile: &str,
        params: &super::probe::WorkerGenerationParams,
        reload: &dyn Fn(&mut crate::targetfs::TargetFs) -> super::probe::HandlerResult,
        probe_note: &mut String,
        safe: Option<&SafeStartCtx>,
    ) -> (
        super::reason::ReasonCode,
        String,
        bool,
        bool,
        Option<bool>,
        bool,
    ) {
        use super::publish::RestoreOutcome;
        use super::reason::ReasonCode;
        if plans.is_empty() {
            let (running, service) = self.service_after_nothing_restored(pidfile, params);
            return (
                ReasonCode::RestoreImpossible,
                format!(
                    "{}; {}",
                    ReasonCode::RestoreImpossible.msg(
                        "no file was published for this handler in this run (an earlier run published it, and its previous version is not recorded); nothing was restored",
                    ),
                    service
                ),
                false,
                false,
                running,
                false,
            );
        }
        let mut needs_start = false;
        let mut started = false;
        let rank = |c: ReasonCode| match c {
            ReasonCode::Restored => 0,
            ReasonCode::RestoreImpossible => 1,
            ReasonCode::RestoreFailed => 2,
            _ => 3,
        };
        // Every publication of this run that notified the handler is
        // restored together (R3-M1), or none is.
        let ids: Vec<&str> = plans.iter().map(|(id, _)| id.as_str()).collect();
        let only: Vec<super::publish::RestorePlan> = plans.iter().map(|(_, p)| p.clone()).collect();
        let merged = match super::publish::RestorePlan::merge(&only) {
            Ok(m) => m,
            Err(e) => {
                let (running, service) = self.service_after_nothing_restored(pidfile, params);
                return (
                    ReasonCode::RestoreImpossible,
                    format!(
                        "{}; nothing was restored ({}); {}; the original failure stands",
                        ReasonCode::RestoreImpossible.msg(e),
                        ids.join(", "),
                        service
                    ),
                    false,
                    false,
                    running,
                    false,
                );
            }
        };
        self.restore_handled.extend(merged.paths());
        let r = super::publish::restore(&mut self.fs, &merged);
        let files_restored = matches!(r, RestoreOutcome::Restored { .. });
        let mut worst = r.code();
        let mut text0 = format!("resources {}: {}", ids.join(", "), r.reason());
        if let RestoreOutcome::Restored { notes, .. } = &r {
            for n in notes {
                text0.push_str(&format!(" ({})", n));
            }
        }
        if !r.leftovers().is_empty() {
            text0.push_str(&format!(
                " (left on the target, the next apply refuses until it is removed: {})",
                r.leftovers().join(", ")
            ));
        }
        let parts = [text0];
        let mut service = String::new();
        let mut running: Option<bool> = None;
        if matches!(r, RestoreOutcome::Failed(..) | RestoreOutcome::Unknown(..)) {
            // Not every file is back (AUDIT-P3 M-1): no second reload, which
            // could load an unvalidated mix; the master is only read.
            service = match super::probe::running_master_named(&mut self.fs, pidfile, params.process.as_deref()) {
                Ok(Some(m)) => {
                    running = Some(true);
                    format!(
                        "the service was not reloaded again because not every file is back (its master {} is running)",
                        m
                    )
                }
                Ok(None) => {
                    running = Some(false);
                    format!(
                        "the service was not reloaded again because not every file is back (it is not running and Sinter did not start it; {})",
                        START_BY_HAND
                    )
                }
                Err(e) => format!(
                    "the service was not reloaded again because not every file is back (its state cannot be read: {})",
                    e
                ),
            };
        } else if matches!(r, RestoreOutcome::Impossible(..)) {
            // AUDIT-P4 L-1: nothing was written; the master is only read so
            // that a service the failed reload stopped is visible.
            let (state, text) = self.service_after_nothing_restored(pidfile, params);
            running = state;
            service = text;
        }
        if files_restored {
            // Re-check the real service state on the previous configuration.
            match super::probe::running_master_named(
                &mut self.fs,
                pidfile,
                params.process.as_deref(),
            ) {
                Ok(None) => {
                    // v1.18.0 P4-R1 (OD-A1): one start, only when every
                    // safe-start condition holds; otherwise needs_start.
                    let outcome = match safe {
                        Some(c) => self.safe_start(c, &merged, pidfile, params, probe_note),
                        None => StartOutcome::NotStarted(
                            "this type has no safe start (no start operation for it)".into(),
                        ),
                    };
                    let failed = matches!(outcome, StartOutcome::StartFailed(_));
                    match outcome {
                        StartOutcome::Started(text) => {
                            started = true;
                            running = Some(true);
                            service = text;
                        }
                        // v1.18.0 R0 (OD-6): started and running, but not
                        // confirmed on the restored files: restore_failed
                        // (class failed, the handler stays failed), never
                        // started/restored, never a second start.
                        StartOutcome::Unconfirmed(why) => {
                            running = match super::probe::running_master_named(
                                &mut self.fs,
                                pidfile,
                                params.process.as_deref(),
                            ) {
                                Ok(Some(_)) => Some(true),
                                Ok(None) => Some(false),
                                Err(_) => None,
                            };
                            service = format!(
                                "the service is not confirmed on the restored files after the start (restore_class=failed): {}; not retried",
                                why
                            );
                            if rank(ReasonCode::RestoreFailed) > rank(worst) {
                                worst = ReasonCode::RestoreFailed;
                            }
                        }
                        StartOutcome::NotStarted(why) | StartOutcome::StartFailed(why) => {
                            needs_start = true;
                            // Not started: the state just read stands (no
                            // second read). A failed start reads it again:
                            // the start may have left a process behind.
                            running = if !failed {
                                Some(false)
                            } else {
                                match super::probe::running_master_named(
                                    &mut self.fs,
                                    pidfile,
                                    params.process.as_deref(),
                                ) {
                                    Ok(Some(_)) => Some(true),
                                    Ok(None) => Some(false),
                                    Err(_) => None,
                                }
                            };
                            // AUDIT-R0 LOW-2: when the check before the
                            // start found a restored file changed or
                            // unreadable, the files are not "back".
                            let files = if probe_note.contains(" safe_start_files=not_confirmed") {
                                "the previous files were restored and verified (but one no longer holds that state)"
                            } else {
                                "the previous files are back"
                            };
                            service = format!(
                                "the service is not running after the restore (restore_class=needs_start): {}, but a stopped service runs no configuration, so nothing is in effect, and a reload cannot bring it back; {}; {}",
                                files, why, START_BY_HAND
                            );
                            if rank(ReasonCode::RestoreFailed) > rank(worst) {
                                worst = ReasonCode::RestoreFailed;
                            }
                        }
                    }
                }
                Err(e) => {
                    service = format!("the service state after the restore cannot be read: {}", e);
                    worst = ReasonCode::RestoreUnknown;
                }
                Ok(Some(_)) => {
                    running = Some(true);
                    let (v, notes) =
                        super::probe::run_worker_generation(&mut self.fs, params, |fs| reload(fs));
                    probe_note.push_str(&format!(
                        " restore_reload_verdict={}{}",
                        match &v {
                            super::probe::Verdict::Effective => "effective",
                            super::probe::Verdict::Pending => "pending",
                            super::probe::Verdict::Failed(_) => "reload_failed",
                            super::probe::Verdict::NotEffective(_) => "reload_not_effective",
                            super::probe::Verdict::Unknown(_) => "reload_unknown",
                        },
                        if notes.is_empty() {
                            String::new()
                        } else {
                            format!(" notes={}", notes.join("; "))
                        }
                    ));
                    match &v {
                        super::probe::Verdict::Effective => {
                            service = "the service was reloaded on the previous configuration and the effect probe confirmed it".into();
                        }
                        super::probe::Verdict::Unknown(_) | super::probe::Verdict::Pending => {
                            service = format!(
                                "the reload after the restore could not be confirmed ({})",
                                v.reason().unwrap_or_default()
                            );
                            worst = ReasonCode::RestoreUnknown;
                        }
                        _ => {
                            service = format!(
                                "the service did not come back on the previous configuration ({})",
                                v.reason().unwrap_or_default()
                            );
                            if rank(ReasonCode::RestoreFailed) > rank(worst) {
                                worst = ReasonCode::RestoreFailed;
                            }
                        }
                    }
                    // RECHECK-P4 N-1: the read before the second reload no
                    // longer holds when that reload was not confirmed; read
                    // the master again (read-only) so a parent that exited
                    // on the second graceful restart is reported stopped.
                    if v != super::probe::Verdict::Effective {
                        running = match super::probe::running_master_named(
                            &mut self.fs,
                            pidfile,
                            params.process.as_deref(),
                        ) {
                            Ok(Some(_)) => Some(true),
                            Ok(None) => {
                                service.push_str(&format!(
                                    "; the service is not running after that reload and Sinter did not start it; {}",
                                    START_BY_HAND
                                ));
                                Some(false)
                            }
                            Err(_) => None,
                        };
                    }
                }
            }
        }
        let mut text = format!("{}: {}", worst.as_str(), parts.join("; "));
        if !service.is_empty() {
            text.push_str(&format!("; {}", service));
        }
        text.push_str("; the original failure stands");
        (worst, text, files_restored, needs_start, running, started)
    }

    /// AUDIT-P4 L-1: the service state when a restore wrote nothing (no
    /// second reload; the master is only read).
    fn service_after_nothing_restored(
        &mut self,
        pidfile: &str,
        params: &super::probe::WorkerGenerationParams,
    ) -> (Option<bool>, String) {
        match super::probe::running_master_named(&mut self.fs, pidfile, params.process.as_deref())
        {
            Ok(Some(m)) => (
                Some(true),
                format!(
                    "the service was not reloaded again because nothing was restored (its master {} is running)",
                    m
                ),
            ),
            Ok(None) => (
                Some(false),
                format!(
                    "the service was not reloaded again because nothing was restored (it is not running and Sinter did not start it; {})",
                    START_BY_HAND
                ),
            ),
            Err(e) => (
                None,
                format!(
                    "the service was not reloaded again because nothing was restored (its state cannot be read: {})",
                    e
                ),
            ),
        }
    }
}

/// AUDIT-P4 L-2: what a manual start needs. A start reads the whole live
/// configuration, unmanaged files included, so the cause of the failure
/// (for example a `Listen` on a port that cannot be bound) makes it fail
/// again until it is fixed.
const START_BY_HAND: &str = "a start reads the whole live configuration, unmanaged files included, so fix the cause of the failure first (for example an unmanaged Listen on a port that cannot be bound), or the start fails the same way; then start the service by hand, for example with systemctl start";

/// The `service_after_restore=` word of the handler provenance.
pub(crate) fn service_word(running: Option<bool>) -> &'static str {
    match running {
        Some(true) => "running",
        Some(false) => "stopped",
        None => "unknown",
    }
}

/// The restore class of an OD-P4 restore after a reload (v1.18.0 P4).
pub(crate) fn restore_class(
    code: super::reason::ReasonCode,
    needs_start: bool,
    started: bool,
) -> &'static str {
    use super::reason::ReasonCode;
    match code {
        _ if needs_start => "needs_start",
        // v1.18.0 P4-R1 (OD-A1): files back, the stopped service started
        // once and confirmed on them.
        _ if started => "started",
        ReasonCode::Restored => "reload",
        ReasonCode::RestoreImpossible => "impossible",
        ReasonCode::RestoreFailed => "failed",
        _ => "unknown",
    }
}

/// RECHECK-P3 R-L1 (v1.18.0 P4): the resource reason of a config resource
/// whose publication an OD-P4 restore handled. Its `change`/`verification`
/// stay what the publication step did (changed, verified: the file was
/// published and verified); this text says what became of it afterwards,
/// so the row no longer reads as a change in effect. Starts with
/// `reverted` or `not reverted` (stable prefixes).
pub(crate) fn resource_mark(
    code: super::reason::ReasonCode,
    files_restored: bool,
    class: &str,
    running: Option<bool>,
    start_attempted: bool,
    log_unchecked: bool,
) -> String {
    // AUDIT-P4 L-1: a stopped service is named in the reason whatever the
    // restore could do (the handler result says what a start needs).
    // P4-R1 real-host finding: after an OD-A1 start that did not succeed
    // the text must not say that Sinter did not start it.
    let stopped = match (running == Some(false), start_attempted) {
        (true, false) => "; the service is not running (Sinter did not start it)",
        (true, true) => {
            "; the service is not running (one start was attempted and did not succeed; not retried)"
        }
        _ => "",
    };
    let base = if class == "started" {
        format!(
            "reverted: the previous file was restored and the stopped service was started once and confirmed on it (OD-P4 {}, restore_class=started){}; this change is not in effect",
            code.as_str(),
            // v1.18.0 R0 (OD-6, AUDIT-P4R1 L-3): the resource row says it
            // too, not only the handler result and the provenance.
            if log_unchecked {
                " (the error log could not be read after the start: no emerg/alert check was made)"
            } else {
                ""
            }
        )
    } else {
        resource_mark_base(code, files_restored, class)
    };
    format!("{}{}", base, stopped)
}

fn resource_mark_base(
    code: super::reason::ReasonCode,
    files_restored: bool,
    class: &str,
) -> String {
    use super::reason::ReasonCode;
    if code == ReasonCode::Restored {
        format!(
            "reverted: the previous file was restored and the service was confirmed on it (OD-P4 {}, restore_class={}); this change is not in effect",
            code.as_str(),
            class
        )
    } else if files_restored {
        format!(
            "reverted on disk: the previous file was restored, but the service is not confirmed on it (OD-P4 {}, restore_class={}); see the handler result",
            code.as_str(),
            class
        )
    } else {
        format!(
            "not reverted: the published file stays on disk and is not confirmed in effect (OD-P4 {}, restore_class={}); see the handler result",
            code.as_str(),
            class
        )
    }
}

fn result(
    res: &FrozenResource,
    sensitive: bool,
    execution: Execution,
    change: Change,
    verification: Verification,
) -> ResourceResult {
    ResourceResult {
        id: res.id.clone(),
        type_: res.type_.clone(),
        origin: res.origin.clone(),
        execution,
        change,
        verification,
        disposition: Disposition::Normal,
        reason: None,
        unknown: false,
        sensitive,
        diff: None,
        notes: Vec::new(),
        warnings: Vec::new(),
        handler_notifications: Vec::new(),
        membership_removals: Vec::new(),
        loop_index: res.loop_index,
    }
}

/// Every ensure operation a plugin resource could run (static, as
/// [`unallowed_mutations`] counts them). `Err` when a wanted state has no
/// operation or the type is not provided.
pub(crate) fn wanted_ensure_ops(
    set: &PluginSet,
    res: &FrozenResource,
) -> std::result::Result<Vec<String>, ()> {
    let mut out = std::collections::BTreeSet::new();
    let (_, _, rtype) = resolve(set, res).map_err(|_| ())?;
    for f in rtype.facets() {
        let wanted: Vec<String> = match f.want() {
            Want::State(s) => vec![s.clone()],
            Want::Field(field) => match res.with.get(field) {
                Some(crate::value::Value::Str(v)) if !crate::expressions::has_interpolation(v) => {
                    vec![v.clone()]
                }
                _ => match rtype.fields().get(field) {
                    Some(super::verify::FieldKind::Enum(values)) => values.clone(),
                    _ => return Err(()),
                },
            },
        };
        for state in &wanted {
            out.insert(f.ensure_op(state).ok_or(())?.to_string());
        }
    }
    Ok(out.into_iter().collect())
}

/// The mutate operations a plugin resource could need that the trust file
/// does not allow (C1, DESIGN §38.4), sorted and without repetition. Static:
/// for each facet, the ensure operation of every state the resource may want.
/// A wanted state that is a literal enum value names one operation; a value
/// with `{{ }}`, or a missing one, counts as every value of the field. A type
/// no enabled plugin provides needs nothing here (it is refused elsewhere).
pub(crate) fn unallowed_mutations(set: &PluginSet, res: &FrozenResource) -> Vec<String> {
    // v1.18.0 P3: a config type needs its validator attested and its
    // handler allowed.
    if let Some(missing) = super::config_run::unattested_config_ops(set, res) {
        return missing;
    }
    let mut out = std::collections::BTreeSet::new();
    let Ok((_, catalog, rtype)) = resolve(set, res) else {
        return Vec::new();
    };
    for f in rtype.facets() {
        let wanted: Vec<String> = match f.want() {
            Want::State(s) => vec![s.clone()],
            Want::Field(field) => match res.with.get(field) {
                Some(crate::value::Value::Str(v)) if !crate::expressions::has_interpolation(v) => {
                    vec![v.clone()]
                }
                _ => match rtype.fields().get(field) {
                    Some(super::verify::FieldKind::Enum(values)) => values.clone(),
                    _ => Vec::new(),
                },
            },
        };
        for state in &wanted {
            // Verification guarantees an ensure operation for every value a
            // facet can want; one that is somehow missing counts as needed and
            // not allowed, so the resource is refused rather than run.
            match f.ensure_op(state) {
                Some(id) => {
                    if !catalog.op(id).is_some_and(|o| o.is_enabled()) {
                        out.insert(id.to_string());
                    }
                }
                None => {
                    // Names the facet, never the value (DESIGN §38.9).
                    out.insert(format!("(no operation for a state of facet {})", f.name()));
                }
            }
        }
    }
    out.into_iter().collect()
}

/// The command that allows `ops` of a third-party or development plugin: the
/// permission is in its store, not in trust.toml.
fn permit_command(plugin: &VerifiedPlugin, catalog: &VerifiedCatalog, ops: &str) -> String {
    let dev = catalog.registry() == "unsigned-dev";
    format!(
        "`sinter plugin permit {}@{} --allow-mutate {}{}`",
        plugin.id(),
        plugin.version(),
        ops,
        if dev { " --dev" } else { "" }
    )
}

/// [`permit_command`] for the plugin that provides `type_`; `None` for a
/// first-party plugin (allowed under `allowed_mutate` in trust.toml).
fn store_permit(set: &PluginSet, type_: &str, missing: &[String]) -> Option<String> {
    let (plugin, _) = set.resource_type(type_)?;
    let catalog = set.catalog(plugin.catalog()?)?;
    catalog.origin()?;
    // Without the notes about a state that has no operation.
    let ops: Vec<&str> = missing
        .iter()
        .map(String::as_str)
        .filter(|o| catalog.op(o).is_some())
        .collect();
    Some(permit_command(plugin, catalog, &ops.join(",")))
}

/// Refuse, before any target is contacted, a model that plan or apply could
/// not finish because a plugin resource could need a mutate operation the
/// trust file does not allow (C1, DESIGN §38.4, §38.11). Every resource is
/// checked, whatever it will observe, so a run never stops part-way with
/// some changes made for want of a permission. Exit 2. audit does not call
/// this: it never runs a mutate operation.
pub fn require_allowed_mutations(model: &crate::model::Model) -> Result<()> {
    let Some(set) = model.plugins.as_deref() else {
        return Ok(());
    };
    for res in &model.resources {
        if !is_plugin_type(&res.type_) {
            continue;
        }
        let missing = unallowed_mutations(set, res);
        if !missing.is_empty() {
            if let Some(command) = store_permit(set, &res.type_, &missing) {
                return Err(SinterError::schema(format!(
                    "{}: resource type {} could need mutate operations that are not allowed: {}; plan and apply refuse it before contacting any target (allow them with {}, or use audit, which runs observe operations only)",
                    res.id,
                    res.type_,
                    missing.join(", "),
                    command
                )));
            }
            return Err(SinterError::schema(format!(
                "{}: resource type {} could need mutate operations the trust file does not allow: {}; plan and apply refuse it before contacting any target (allow them under allowed_mutate, or use audit, which runs observe operations only)",
                res.id,
                res.type_,
                missing.join(", ")
            )));
        }
    }
    // Handler operations are checked too (DESIGN §44.2): a run never reaches
    // a notified handler whose operation the trust file does not allow.
    for h in &model.handlers {
        if let Some((plugin, op)) = &h.plugin_op {
            // v1.18.0 P4-R1: the handler of a config type runs the operation
            // of the target's OS profile; every supported profile's variant
            // must be allowed (the target is not known yet).
            if let Some(missing) = super::config_run::unallowed_handler_variants(set, plugin, op) {
                if !missing.is_empty() {
                    return Err(SinterError::schema(format!(
                        "handler {}: operation {} of plugin {} runs {} on the supported operating systems, which the trust file does not allow; plan and apply refuse it before contacting any target (allow them under allowed_mutate)",
                        h.id,
                        op,
                        plugin,
                        missing.join(", ")
                    )));
                }
            }
            match super::resolve_handler(set, plugin, op) {
                Some((_, _, o)) if o.is_enabled() => {}
                Some((p, c, _)) if c.origin().is_some() => {
                    return Err(SinterError::schema(format!(
                        "handler {}: operation {} of plugin {} is not allowed; plan and apply refuse it before contacting any target (allow it with {})",
                        h.id,
                        op,
                        plugin,
                        permit_command(p, c, op)
                    )))
                }
                Some(_) => {
                    return Err(SinterError::schema(format!(
                        "handler {}: operation {} of plugin {} is not allowed by the trust file; plan and apply refuse it before contacting any target (allow it under allowed_mutate)",
                        h.id, op, plugin
                    )))
                }
                None => {
                    return Err(SinterError::schema(format!(
                        "handler {}: plugin {} has no handler operation {}",
                        h.id, plugin, op
                    )))
                }
            }
        }
    }
    Ok(())
}

/// Whether a frozen type name is a plugin type (`<plugin>.<name>`). Built-in
/// type names never contain a dot (DESIGN §38.6).
pub(crate) fn is_plugin_type(type_: &str) -> bool {
    type_.contains('.')
}

/// v1.18.0 P4-R1 (OD-A1): what the safe start after a restore decides on.
pub(crate) struct SafeStartCtx {
    pub unit: String,
    /// The unit at the first view of this run, before any publication.
    pub before: Option<super::apache_runtime::UnitState>,
    /// The unit just before the reload.
    pub pre_reload: Option<super::apache_runtime::UnitState>,
    /// The error log before the reload.
    pub log0: Option<super::probe::LogStat>,
    pub error_log: Option<String>,
    /// The start operation this OS uses (enabled or not), if the type has one.
    pub start_op: Option<super::VerifiedOp>,
    pub start_id: Option<String>,
    pub sensitive: bool,
    /// AUDIT-P4R1 L-1: earlier resources of this run that acted before
    /// `before` was kept (the state is then not the state before the apply).
    pub before_unsure: Option<String>,
    /// The OS profile: the OD-A4 checks run again before the start
    /// (AUDIT-P4R1 M-2).
    pub profile: super::osprofile::OsProfile,
}

/// The outcome of [`Engine::safe_start`].
pub(crate) enum StartOutcome {
    /// Started once and confirmed (the text says so).
    Started(String),
    /// Not attempted: a condition does not hold (the text says which).
    NotStarted(String),
    /// The one start was attempted and did not bring a confirmed service.
    StartFailed(String),
    /// v1.18.0 R0 (OD-6): the one start was made and the service is
    /// confirmed running under a new invocation, but that it runs the
    /// restored files is not confirmed (the text says why). Never a restore
    /// success.
    Unconfirmed(String),
}

/// v1.18.0 R0 (OD-6): the first restored file that exists but whose
/// modification time the load check cannot use (missing or not
/// understood). A file whose time cannot be read is never confirmed loaded,
/// so the safe start is not attempted.
pub(crate) fn unusable_mtime<'a>(
    files: &'a [super::publish::RestoreFile],
    states: &[super::publish::FileState],
) -> Option<&'a str> {
    if files.len() != states.len() {
        return files.first().map(|f| f.path.as_str()).or(Some(""));
    }
    files
        .iter()
        .zip(states)
        .find(|(_, st)| st.exists && super::probe::timestamp_epoch(&st.mtime).is_none())
        .map(|(f, _)| f.path.as_str())
}

/// v1.18.0 R0 (OD-6): the text of a restored file that does not hold its
/// restored state.
fn restored_check_text(e: &super::publish::RestoredCheck) -> String {
    use super::publish::RestoredCheck;
    match e {
        RestoredCheck::Unreadable(p, m) => format!("{} cannot be observed ({})", p, m),
        RestoredCheck::StillExists(p) => format!(
            "{} exists again, but the restore removed it (someone else created it)",
            p
        ),
        RestoredCheck::Differs(p) => format!(
            "{} is missing or does not have the restored bytes, owner, group or mode (someone else changed it)",
            p
        ),
        RestoredCheck::Label(m) => m.clone(),
    }
}

/// How long the unit may stay in a transition after the failed reload
/// (`reloading` until the start timeout with `Type=notify`; measured).
const SETTLE_SECS: u64 = 120;
/// How long a started service may take to be confirmed.
const START_CONFIRM_SECS: u64 = 30;

impl Engine {
    /// v1.18.0 P4-R1 (OD-A1, `apache-p4r1.md` §4): start a service the
    /// failed reload stopped, exactly once, only when every condition
    /// holds. Called only after a complete restore (`Restored`) found no
    /// running master. Never retries; the handler stays failed.
    fn safe_start(
        &mut self,
        c: &SafeStartCtx,
        merged: &super::publish::RestorePlan,
        pidfile: &str,
        params: &super::probe::WorkerGenerationParams,
        probe_note: &mut String,
    ) -> StartOutcome {
        use super::apache_runtime::read_unit;
        use super::probe::ProbeTarget;
        let no = |m: String| {
            StartOutcome::NotStarted(format!("the safe start was not attempted: {}", m))
        };
        // The start operation, allowed by the trust file.
        let Some(op) = c.start_op.as_ref() else {
            return no("this type has no start operation on this OS".into());
        };
        if !op.is_enabled() {
            return no(format!(
                "the trust file does not allow operation {} (allowed_mutate)",
                c.start_id.as_deref().unwrap_or("start")
            ));
        }
        // 1. Running before this apply.
        let Some(before) = c.before.as_ref() else {
            return no("the unit state before this apply is not known".into());
        };
        // AUDIT-P4R1 L-1: `before` is the state at the first config view of
        // this run; a resource that acted earlier in the run (a package
        // install that started the service, a command, a service resource)
        // makes it not the state before the apply.
        if let Some(ids) = &c.before_unsure {
            return no(format!(
                "whether {} was running before this apply is not known: resource {} acted earlier in this run, before the first configuration view",
                c.unit, ids
            ));
        }
        if !before.running() {
            return no(format!(
                "{} was not running before this apply ({})",
                c.unit,
                before.describe()
            ));
        }
        // 2a. Unchanged up to the reload.
        let Some(pre) = c.pre_reload.as_ref() else {
            return no("the unit state before the reload could not be read".into());
        };
        if pre.invocation() != before.invocation()
            || pre.main_pid() != before.main_pid()
            || !pre.running()
        {
            return no(format!(
                "{} changed between the start of this apply and the reload (someone else restarted or stopped it)",
                c.unit
            ));
        }
        // 2b. Stopped by this reload: wait (bounded) until the unit leaves
        // its transition, then require the failure signature.
        let t0 = self.fs.clock_secs();
        let after = loop {
            match read_unit(&mut self.fs, &c.unit) {
                Ok(u) if u.settled() => break u,
                Ok(_) if self.fs.clock_secs().saturating_sub(t0) < SETTLE_SECS => {
                    self.fs.wait(super::probe::POLL_SECS);
                }
                Ok(u) => {
                    return no(format!(
                        "{} did not leave its transition within {} s ({})",
                        c.unit,
                        SETTLE_SECS,
                        u.describe()
                    ))
                }
                Err(e) => return no(format!("the unit state cannot be read: {}", e)),
            }
        };
        probe_note.push_str(&format!(
            " unit_after_reload={}",
            after.describe().replace(' ', ",")
        ));
        let signature = after.active() == "failed"
            && after.get("Result") == "exit-code"
            && after.get("ExecMainCode") == "1"
            && after.exec_main_pid() == before.main_pid()
            && after.invocation() == before.invocation()
            && after.get("NRestarts") == before.get("NRestarts");
        if !signature {
            return no(format!(
                "{} is not in the state this reload's failure leaves (failed, exit-code, same invocation and main process); it may have been stopped or restarted by someone else ({})",
                c.unit,
                after.describe()
            ));
        }
        match (&c.error_log, &c.log0) {
            (Some(log), Some(l0)) => {
                let now = self.fs.log_stat(log);
                if now.is_none_or(|n| n.dev != l0.dev || n.ino != l0.ino || n.size < l0.size) {
                    return no("the error log was rotated or replaced during the reload".into());
                }
                let Some(cmd) = super::probe::ProbeCommand::tail_from(l0.size + 1, log) else {
                    return no("the error log path is not usable".into());
                };
                let found = match self.fs.probe(&cmd) {
                    Ok(o) if o.completion == crate::executor::Completion::Exited(0) => {
                        let t = String::from_utf8_lossy(&o.stdout);
                        t.contains(":emerg]") || t.contains(":alert]")
                    }
                    _ => false,
                };
                if !found {
                    return no("no emerg or alert line after the reload in the error log".into());
                }
            }
            _ => return no("the error log is not known".into()),
        }
        // 4. The whole live configuration validates now.
        if let Err(m) = super::publish::validate_live(&mut self.fs, merged) {
            return no(m);
        }
        // 5. Nothing else acted since: same failed unit, no master, and
        // the OD-A4 checks still hold (AUDIT-P4R1 M-2: a drop-in, an
        // environment file, a link or the manager environment changed
        // during the apply would make the start read something else).
        match read_unit(&mut self.fs, &c.unit) {
            Ok(u) if u.active() == "failed" && u.invocation() == before.invocation() => {
                if let Err(m) = super::apache_runtime::check_runtime_state(
                    &mut self.fs,
                    &c.profile,
                    &c.unit,
                    pidfile,
                    &u,
                ) {
                    return no(format!(
                        "the runtime check before the start does not hold: {}",
                        m
                    ));
                }
            }
            Ok(u) => {
                return no(format!(
                    "{} changed after the restore ({})",
                    c.unit,
                    u.describe()
                ))
            }
            Err(e) => return no(format!("the unit state cannot be read: {}", e)),
        }
        match super::probe::running_master_named(&mut self.fs, pidfile, params.process.as_deref()) {
            Ok(None) => {}
            Ok(Some(m)) => return no(format!("a master ({}) is running", m)),
            Err(e) => return no(format!("the master cannot be read: {}", e)),
        }
        // 5b. v1.18.0 R0 (OD-6): every restored file holds its restored
        // state now (a removed file is absent; a replaced file has its
        // previous bytes, owner, group, mode and label; observed through
        // the held-descriptor reader, so a symbolic link or a non-regular
        // file is refused, never followed), and every existing one has a
        // modification time the load check can use. This observation is
        // compared with the one after the start.
        let before_start = match super::publish::check_restored(&mut self.fs, merged) {
            Ok((states, _)) => states,
            Err(e) => {
                probe_note.push_str(" safe_start_files=not_confirmed");
                return no(format!(
                    "the restored files do not hold their restored state before the start: {}",
                    restored_check_text(&e)
                ));
            }
        };
        if let Some(path) = unusable_mtime(&merged.files, &before_start) {
            probe_note.push_str(" safe_start_files=not_confirmed");
            return no(format!(
                "the modification time of {} cannot be read, so a start could not be confirmed on it",
                path
            ));
        }
        // 6. Exactly one start.
        let permit = match self.fs.mutation_permit() {
            Ok(p) => p,
            Err(e) => return no(e.message),
        };
        let call = match MutateCall::new(op, &BTreeMap::new(), c.sensitive) {
            Ok(call) => call,
            Err(e) => return no(e.message),
        };
        let log1 = c.error_log.as_ref().and_then(|l| self.fs.log_stat(l));
        probe_note.push_str(" safe_start=attempted");
        match self.fs.plugin_mutate(&permit, &call) {
            Ok(out) => match classify_mutation(op, &out) {
                Mutated::Ok => {}
                Mutated::Failed(m) | Mutated::Unknown(m) => {
                    // P4-R1 real-host finding: the mutation text may already
                    // say "(not retried)"; say it once.
                    let tail = if m.contains("(not retried)") {
                        ""
                    } else {
                        " (not retried)"
                    };
                    return StartOutcome::StartFailed(format!(
                        "one start ({}) was attempted and did not succeed: {}{}",
                        call.op_id(),
                        m,
                        tail
                    ));
                }
            },
            Err(e) => {
                return StartOutcome::StartFailed(format!(
                    "one start ({}) was attempted and could not be completed: {} (not retried)",
                    call.op_id(),
                    e.message
                ))
            }
        }
        // 7. Confirm, three things kept apart (v1.18.0 R0, OD-6):
        //  - the service: running under a new invocation, and the pidfile
        //    names its main process (a process of the service's name);
        //  - the load: the configuration generation of that process started
        //    at or after every restored file's modification time (the
        //    times observed before the start, none skipped);
        //  - the files: after the start, every restored file still holds
        //    its restored state and is the same object, unchanged, as
        //    before the start (identity, times and bytes). A fresh start
        //    reads the configuration when it starts, so the configuration
        //    it read is the restored one.
        // Never confirmed on an empty set by skipping what cannot be read.
        let mtimes: Vec<(&str, &str)> = merged
            .files
            .iter()
            .zip(&before_start)
            .filter(|(_, st)| st.exists)
            .map(|(f, st)| (f.path.as_str(), st.mtime.as_str()))
            .collect();
        let t1 = self.fs.clock_secs();
        let mut last = String::new();
        loop {
            // The service was confirmed in this poll (only the load was not).
            let mut service_seen = false;
            let ok = match read_unit(&mut self.fs, &c.unit) {
                Ok(u) if u.running() && u.invocation() != before.invocation() => {
                    let master = super::probe::running_master_named(
                        &mut self.fs,
                        pidfile,
                        params.process.as_deref(),
                    );
                    if master != Ok(Some(u.main_pid())) {
                        last = "the pidfile does not name the new main process yet".into();
                        false
                    } else {
                        service_seen = true;
                        if let Some(bad) = mtimes.iter().find_map(|(path, m)| {
                            match super::probe::load_state_for(
                                &mut self.fs,
                                pidfile,
                                m,
                                params.kind,
                                params.process.as_deref(),
                            ) {
                                super::probe::LoadState::Loaded => None,
                                other => Some(format!("{}: {}", path, other.describe())),
                            }
                        }) {
                            last = bad;
                            false
                        } else {
                            true
                        }
                    }
                }
                Ok(u) => {
                    last = u.describe();
                    false
                }
                Err(e) => {
                    last = e;
                    false
                }
            };
            if ok {
                break;
            }
            if self.fs.clock_secs().saturating_sub(t1) >= START_CONFIRM_SECS {
                if service_seen {
                    probe_note
                        .push_str(" safe_start_service=confirmed safe_start_load=not_confirmed");
                    return StartOutcome::Unconfirmed(format!(
                            "one start ({}) was made and the service is running under a new invocation, but that it loaded the restored files was not confirmed within {} s ({})",
                            call.op_id(),
                            START_CONFIRM_SECS,
                            last
                        ));
                }
                probe_note.push_str(" safe_start_service=not_confirmed");
                return StartOutcome::StartFailed(format!(
                    "one start ({}) was made, but the service was not confirmed within {} s ({}); not retried",
                    call.op_id(),
                    START_CONFIRM_SECS,
                    last
                ));
            }
            self.fs.wait(super::probe::POLL_SECS);
        }
        // The files after the start: the restored state, and unchanged
        // since the observation before the start.
        let files_after = match super::publish::check_restored(&mut self.fs, merged) {
            Ok((after, _)) => merged
                .files
                .iter()
                .zip(after.iter().zip(&before_start))
                .find(|(_, (a, b))| !a.unchanged_since(b))
                .map(|(f, _)| {
                    format!(
                        "{} changed during the start (someone else wrote, replaced or removed it)",
                        f.path
                    )
                }),
            Err(e) => Some(restored_check_text(&e)),
        };
        if let Some(why) = files_after {
            probe_note.push_str(
                " safe_start_service=confirmed safe_start_files=not_confirmed safe_start_load=not_confirmed",
            );
            return StartOutcome::Unconfirmed(format!(
                    "one start ({}) was made and the service is running under a new invocation, but the restored files are not confirmed unchanged across the start, so which configuration it read is not known: {}",
                    call.op_id(),
                    why
                ));
        }
        // AUDIT-P4R1 L-3: a log that cannot be read after the start is
        // recorded (provenance and reason), never skipped silently.
        let mut log_checked = false;
        if let (Some(log), Some(l1)) = (&c.error_log, &log1) {
            if let Some(cmd) = super::probe::ProbeCommand::tail_from(l1.size + 1, log) {
                if let Ok(o) = self.fs.probe(&cmd) {
                    let t = String::from_utf8_lossy(&o.stdout);
                    if t.contains(":emerg]") || t.contains(":alert]") {
                        return StartOutcome::StartFailed(format!(
                            "one start ({}) was made, but the error log has an emerg or alert line after it; not retried",
                            call.op_id()
                        ));
                    }
                    log_checked = o.completion == crate::executor::Completion::Exited(0)
                        && !o.stdout_truncated;
                }
            }
        }
        // AUDIT-R0 LOW-1: when the restore removed every file (a plan of
        // files this run created), no modification time exists to compare
        // the generation with; the load then rests on the files' absence
        // before and after the start and the new invocation, and says so
        // (`by_bracket`) instead of claiming a comparison that was not made.
        // The success decision is unchanged.
        let by_bracket = mtimes.is_empty();
        probe_note.push_str(if by_bracket {
            " safe_start_files=confirmed safe_start_service=confirmed safe_start_load=by_bracket safe_start=confirmed"
        } else {
            " safe_start_files=confirmed safe_start_service=confirmed safe_start_load=confirmed safe_start=confirmed"
        });
        if !log_checked {
            probe_note.push_str(" safe_start_log_check=unreadable");
        }
        StartOutcome::Started(format!(
            "the service was stopped by this reload (restore_class=started): every safe-start condition held (running before the apply, stopped by this reload, files restored, the whole live configuration validated, no other operation seen), so Sinter started it once with {} and confirmed it running on the restored files (the files: restored and unchanged across the start; the service: a new invocation whose pidfile names its main process; the load: {}){}",
            call.op_id(),
            if by_bracket {
                "every restored file was removed, so there is no file time to compare; the new invocation started after their absence was verified and they were still absent after it"
            } else {
                "its configuration generation started after the files were restored"
            },
            if log_checked {
                ""
            } else {
                " (the error log could not be read after the start: no emerg/alert check was made)"
            }
        ))
    }
}
