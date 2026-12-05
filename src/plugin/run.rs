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
            "plugin={}@{} plugin_sha256={} catalog={}@{} catalog_sha256={} registry=first-party",
            plugin.id(),
            plugin.version(),
            plugin.sha256(),
            catalog.id(),
            catalog.version(),
            catalog.sha256()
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
                return Err(SinterError::schema(format!(
                    "{}: resource type {} could need mutate operations the trust file does not allow: {}",
                    res.id,
                    res.type_,
                    missing.join(", ")
                )));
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
            "plugin={}@{} plugin_sha256={} catalog={}@{} catalog_sha256={} op={} registry=first-party",
            plugin.id(),
            plugin.version(),
            plugin.sha256(),
            catalog.id(),
            catalog.version(),
            catalog.sha256(),
            op_id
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
            let params = super::probe::WorkerGenerationParams {
                profile_pidfile: paths.pidfile.clone(),
                rendered_pidfile: None,
                error_log: paths.error_log.clone(),
                deadline_secs: spec.deadline_secs,
                drain_secs: spec.drain_secs,
                kind: spec.probe,
                process: spec.process.clone(),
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
                "probe={} verdict={}{}",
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
            let (code, restore_text, files_restored, needs_start, running) = self
                .restore_after_reload(&plans, &paths.pidfile, &params, &reload, &mut probe_note);
            // v1.18.0 P4 (Owner §5.2): the restore class, explicit for every
            // outcome. `reload`: files back and the service confirmed on them
            // by a second reload; `needs_start`: files back but the service
            // is not running (an Apache graceful restart whose parent exited,
            // WA-10); `impossible`, `failed`, `unknown`: the restore codes.
            let class = restore_class(code, needs_start);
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
                    resource_mark(code, files_restored, class, running),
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
            let tail = if code == super::reason::ReasonCode::Restored {
                String::new()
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
                    let res = &self.model.resources[i];
                    let safe = match res.type_.as_str() {
                        "directory" => true,
                        "file" => !res.with.contains_key("validate"),
                        t => set
                            .and_then(|s| s.config_type(t))
                            .is_some_and(|(p, _)| p.id() == plugin),
                    };
                    if !safe {
                        resources.push(res.id.clone());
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
    ) -> (super::reason::ReasonCode, String, bool, bool, Option<bool>) {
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
            );
        }
        let mut needs_start = false;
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
                        "the service was not reloaded again because not every file is back (it is not running; {})",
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
                    needs_start = true;
                    running = Some(false);
                    service = format!(
                        "the service is not running after the restore (restore_class=needs_start): the previous files are back, but a stopped service runs no configuration, so nothing is in effect; a reload cannot bring it back and Sinter has no start operation for it, so it was not started; {}",
                        START_BY_HAND
                    );
                    if rank(ReasonCode::RestoreFailed) > rank(worst) {
                        worst = ReasonCode::RestoreFailed;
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
                                    "; the service is not running after that reload; {}",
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
        (worst, text, files_restored, needs_start, running)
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
                    "the service was not reloaded again because nothing was restored (it is not running; {})",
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
const START_BY_HAND: &str = "Sinter does not start it; a start reads the whole live configuration, unmanaged files included, so fix the cause of the failure first (for example an unmanaged Listen on a port that cannot be bound), or the start fails the same way; then start the service by hand, for example with systemctl start";

/// The `service_after_restore=` word of the handler provenance.
pub(crate) fn service_word(running: Option<bool>) -> &'static str {
    match running {
        Some(true) => "running",
        Some(false) => "stopped",
        None => "unknown",
    }
}

/// The restore class of an OD-P4 restore after a reload (v1.18.0 P4).
pub(crate) fn restore_class(code: super::reason::ReasonCode, needs_start: bool) -> &'static str {
    use super::reason::ReasonCode;
    match code {
        _ if needs_start => "needs_start",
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
) -> String {
    // AUDIT-P4 L-1: a stopped service is named in the reason whatever the
    // restore could do (the handler result says what a start needs).
    let stopped = if running == Some(false) {
        "; the service is not running (Sinter does not start it)"
    } else {
        ""
    };
    let base = resource_mark_base(code, files_restored, class);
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
        handler_notifications: Vec::new(),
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
            match super::resolve_handler(set, plugin, op) {
                Some((_, _, o)) if o.is_enabled() => {}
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
