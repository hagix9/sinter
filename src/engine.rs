use crate::error::{MutationState, Result, SinterError};
use crate::executor::{
    Completion, ExecRequest, Executor, LocalExecutor, Output, SshConfig, SshExecutor,
};
use crate::expressions::{eval_boolean, eval_value_interpolated, parse_expr, EvalVal, Scope};
use crate::facts::Facts;
use crate::model::{FrozenResource, Model};
use crate::progress::{
    ItemRef, NoopSink, ProgressEvent, ProgressSink, Stage, StageOutcome, StageTracker,
};

use crate::result::*;
use crate::targetfs::{ObjKind, TargetFs};
use crate::value::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Plan,
    Apply,
}

#[derive(Debug, Clone)]
pub struct TargetSpec {
    /// None means localhost.
    pub ssh: Option<SshSpec>,
}

#[derive(Debug, Clone, Default)]
pub struct SshSpec {
    /// Network address to connect to (after any OpenSSH `HostName` mapping).
    pub host: String,
    pub port: u16,
    pub user: String,
    pub known_hosts: PathBuf,
    /// Private key files, tried in order after the agent. Empty means the
    /// built-in defaults (`~/.ssh/id_ed25519`, `id_ecdsa`, `id_rsa`).
    pub identity_files: Vec<PathBuf>,
    /// known_hosts lookup name instead of `host` (OpenSSH `HostKeyAlias`).
    pub host_key_alias: Option<String>,
    /// Which ssh-agent to consult.
    pub agent: AgentSource,
    /// OpenSSH `IdentitiesOnly`: offer only agent keys whose public half
    /// matches one of `identity_files` (`<file>.pub`).
    pub identities_only: bool,
}

/// ssh-agent selection (OpenSSH `IdentityAgent`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AgentSource {
    /// `SSH_AUTH_SOCK` from the environment (default).
    #[default]
    Env,
    /// Do not use an agent (`IdentityAgent none`).
    Disabled,
    /// An explicit agent socket path.
    Socket(PathBuf),
}

#[derive(Debug, Clone)]
pub struct RunOptions {
    pub mode: Mode,
    pub sudo: bool,
    pub target: TargetSpec,
    pub verbose: bool,
    /// Test-only controlled failure-injection point around publication.
    pub fault: Option<String>,
    /// Test-only scripted target used instead of a real connection. The CLI
    /// never sets this; it exists so platform-detection and package/service
    /// behavior can be tested deterministically without a target host.
    pub fake_target: Option<crate::executor::FakeTarget>,
}

pub struct RunReport {
    /// The lock of this run on the target host; `None` for a run without one
    /// (every plan).
    pub host_lock: Option<crate::applylock::HostLockReport>,
    /// Handlers that earlier runs owe this host, and what this run did about
    /// them; `None` for a run that does not look.
    pub handlers_owed: Option<crate::owed::Report>,
    pub resources: Vec<ResourceResult>,
    pub handlers_run: Vec<HandlerResult>,
    pub handlers_pending: Vec<String>,
    pub facts: Facts,
    /// The facts as collected when the run connected, before any
    /// invalidation (F4, design §11.8: the snapshot SR1 hands on).
    pub fact_snapshot: crate::facts::FactSnapshot,
    /// What each evaluated resource read of the facts (F4 §11.5), by
    /// resource id. A resource that was never evaluated has no entry.
    pub resource_inputs: BTreeMap<String, crate::facts::ResourceInputs>,
    /// The record of each evaluated `when`, by resource id (v1.18.0 W1,
    /// design §12.3).
    pub conditions: BTreeMap<String, crate::result::ConditionRecord>,
    /// The re-plan of an approval path only ([`Engine::new_approval_replan`]):
    /// what its apply must reuse (SR1). `None` for every other run.
    pub approval_snapshot: Option<crate::approval_snapshot::ApprovalSnapshot>,
    /// v1.18.0 AB1: the applied digest of every resource this run dispatched
    /// (`None` for one whose applied content could not be determined), when
    /// the run made applied digests ([`Engine::with_approval_binding`], or
    /// the apply of an approval path). `None`: none were made.
    pub applied_digests: Option<BTreeMap<String, Option<String>>>,
    /// How those digests were made.
    pub binding_kind: Option<crate::approved_plan::BindingKind>,
    pub status: AggregateStatus,
    /// Full audit log of raw command invocations (instrumentation).
    pub commands: Vec<crate::executor::CommandRecord>,
    /// v1.22.0 P2A-01, P2A-07: per package resource id, what its
    /// install-resolution options did. Only resources that have one.
    pub install_options: BTreeMap<String, crate::result::PackageInstallOptions>,
    /// v1.22.0 Phase 2-D (OD-V0-1): per package install, keyed by resource id
    /// and loop index, what it also changes (plan: what plan established;
    /// apply: the preview and the actual changes). Only package resources
    /// that install; never part of an applied or inputs digest.
    pub package_effects:
        BTreeMap<(String, Option<usize>), crate::package_effects::PackageSideEffects>,
    /// v1.22.0 P2A-01: `--install-weak-deps` of this run (`None`: not given).
    pub install_weak_deps_cli: Option<bool>,
    /// Pre-apply backup outcome; `None` when the recipe declares no backup.
    pub backup: Option<crate::backup::BackupReport>,
    /// systemd manager maintenance operations (`daemon-reload`): neither
    /// resources nor handlers. Apply: what ran. Plan: what apply would do.
    pub manager_reloads: Vec<crate::manager::ManagerReloadResult>,
    /// The scripted filesystem at the end of the run (test support). `None`
    /// on a real target.
    pub fake_fs: Option<crate::fakesys::FakeFs>,
    /// The scripted PostgreSQL server at the end of the run (test support).
    /// `None` on a real target.
    pub fake_pg: Option<crate::fakesys::FakePostgres>,
    /// Plan only: what this plan (and the earlier recipes it was seeded
    /// with) may change on the host, for the next recipe of a bundle.
    pub plan_carry: Option<PlanCarry>,
    /// v1.22.0 (DESIGN §1.6): every administrator allowance this run used,
    /// per resource and rule, with the reason the rule would otherwise have
    /// refused. Empty when none was used (the documents keep their shape).
    pub allowances: Vec<crate::allowance::AllowanceUse>,
    /// v1.22.0: half-present allowances (declared but not enabled, enabled
    /// but not declared). Empty when there are none.
    pub allowance_notes: Vec<String>,
    /// v1.22.0 P2C-F01: a program some resources of this run need is
    /// missing on the target (decided when the run connected, before any
    /// resource ran). Empty when nothing is missing or nothing needs it.
    pub target_notices: Vec<crate::target_deps::TargetNotice>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AggregateStatus {
    Success,
    PlanError,
    ApplyFailed,
    Indeterminate,
}

/// What the resources planned so far may change before apply reaches the
/// next one (plan only).
///
/// Plan observes the target as it is now, but apply reaches a resource after
/// the changes of every resource before it. A plan-time refusal of the parent
/// path check (DESIGN §23) is therefore decisive only when none of those
/// changes can alter what plan observed (see `Engine::plan_parent_check`).
#[derive(Debug, Default, Clone)]
pub(crate) struct PlannedEffects {
    /// Path and resource ID of each earlier `file`, `directory`, `link` and
    /// `template` that is planned to change or is unknown. Such a change
    /// touches exactly its own path.
    pub(crate) paths: Vec<(String, String)>,
    /// The first earlier resource of any other kind (package, command,
    /// service, user) that is planned to change or is unknown. Plan cannot
    /// know which paths it creates or changes. A group changes no path.
    pub(crate) opaque: Option<String>,
    /// Accounts an earlier resource is planned to create: a `user` or
    /// `group` resource planned to change towards `present`, or a `package`
    /// planned to be installed that declares the account in `creates_accounts`
    /// (DESIGN §49.2). Name -> the resource that creates it.
    pub(crate) users: BTreeMap<String, String>,
    pub(crate) groups: BTreeMap<String, String>,
    /// Type, name and fields of each `user` and `group` planned to change or
    /// unknown: what plan observes of the administrators may not hold then
    /// (v1.25.0, `Engine::last_administrator`).
    pub(crate) accounts: Vec<(String, String, BTreeMap<String, Value>)>,
    /// The first `package` an EARLIER RECIPE of the bundle plans to install
    /// on this host (DESIGN §49.1). Never set by a resource of the recipe
    /// being planned: inside one recipe a service is deferred only through
    /// its direct `depends_on` (DESIGN §29).
    pub(crate) prior_package_install: Option<String>,
    /// Managed systemd input an EARLIER RECIPE of the bundle plans to
    /// change on this host: the manager's answer about a unit is not
    /// meaningful for plan until apply has synchronized it.
    pub(crate) prior_manager_input: Option<String>,
    /// v1.22.0 P2D-F04: on a target without `/usr/bin/getfattr`, the first
    /// earlier `package` resource after which apply looks for it again and
    /// may find it ([`Engine::plan_attr_install`]).
    pub(crate) attr_install: Option<crate::target_deps::AttrInstaller>,
}

/// Whether a resource's `state` is literally `present` (or unset, which is
/// `present` for the types this is asked about). An expression is not
/// evaluated here and counts as "not known to be present".
fn literally_present(res: &FrozenResource) -> bool {
    match res.with.get("state") {
        None | Some(Value::Null) => true,
        Some(Value::Str(s)) => s == "present",
        _ => false,
    }
}

impl PlannedEffects {
    fn record(&mut self, res: &FrozenResource, r: &ResourceResult) {
        if r.change == Change::None && !r.unknown {
            return;
        }
        if let ("user" | "group", Some(name)) = (res.type_.as_str(), &res.account_name) {
            self.accounts
                .push((res.type_.clone(), name.clone(), res.with.clone()));
        }
        if literally_present(res) {
            match res.type_.as_str() {
                "user" | "group" => {
                    if let Some(name) = &res.account_name {
                        let map = if res.type_ == "user" {
                            &mut self.users
                        } else {
                            &mut self.groups
                        };
                        map.entry(name.clone()).or_insert_with(|| res.id.clone());
                    }
                }
                // Only a package that plan OBSERVED as absent and plans to
                // install: one whose result is unknown (its `when` or a
                // dependency cannot be decided) was not observed and may
                // well be installed already, so it creates nothing plan can
                // count on (DESIGN §49.2 (b)).
                "package" if r.change != Change::None && !r.unknown => {
                    // Checked at load; a value that does not parse declares
                    // nothing.
                    let p = crate::model::package_accounts(&res.with, &res.id).unwrap_or_default();
                    for u in p.users {
                        self.users.entry(u).or_insert_with(|| res.id.clone());
                    }
                    for g in p.groups {
                        self.groups.entry(g).or_insert_with(|| res.id.clone());
                    }
                }
                _ => {}
            }
        }
        match (res.type_.as_str(), &res.path) {
            (
                "file" | "directory" | "link" | "template" | "file_merge" | "dnf_repository"
                | "ini_file",
                Some(p),
            ) => self.paths.push((p.clone(), res.id.clone())),
            // Neither a group nor a database role changes any path.
            ("group" | "postgresql_role", _) => {}
            _ => {
                if self.opaque.is_none() {
                    self.opaque = Some(res.id.clone());
                }
            }
        }
    }

    /// A command whose `creates`/`removes` guard holds now but whose guard
    /// path an earlier planned change can alter: apply may run it, and plan
    /// cannot know which paths it then changes.
    pub(crate) fn guarded_command_may_run(&mut self, command_id: &str, guard_path: &str) {
        if self.affecting(guard_path).is_some() && self.opaque.is_none() {
            self.opaque = Some(command_id.to_string());
        }
    }

    /// Why an earlier planned change may alter `path`, one of its ancestors
    /// or anything below it, or `None` when none can.
    pub(crate) fn affecting_subtree(&self, path: &str) -> Option<String> {
        if let Some(why) = self.affecting(path) {
            return Some(why);
        }
        self.paths
            .iter()
            .find(|(p, _)| {
                path == "/"
                    || p.strip_prefix(path)
                        .is_some_and(|rest| rest.starts_with('/'))
            })
            .map(|(p, id)| format!("{} changes {} earlier in this run", id, p))
    }

    /// Why an earlier planned change may alter `path` or one of its
    /// ancestors, or `None` when none can.
    pub(crate) fn affecting(&self, path: &str) -> Option<String> {
        if let Some(id) = &self.opaque {
            return Some(format!(
                "{} runs earlier and plan cannot know which paths it changes",
                id
            ));
        }
        self.paths
            .iter()
            .find(|(p, _)| {
                p == path
                    || p == "/"
                    || path
                        .strip_prefix(p.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            })
            .map(|(p, id)| format!("{} changes {} earlier in this run", id, p))
    }
}

/// What the recipes of a bundle planned so far for ONE host may change
/// before apply reaches the next recipe on that host (plan only, DESIGN
/// §49.1). It is produced by a plan ([`RunReport::plan_carry`]) and handed to
/// the plan of the next recipe for the same host
/// ([`Engine::with_plan_carry`]). It only ever turns a plan-time refusal that
/// an earlier planned change can invalidate into a deferral to apply, with one
/// exception that refuses more: an administrator an earlier recipe ends does
/// not count as remaining ([`PlannedEffects::accounts`]). Apply and audit never
/// see it and observe the host for themselves.
#[derive(Debug, Default, Clone)]
pub struct PlanCarry {
    effects: PlannedEffects,
}

impl PlanCarry {
    /// The plan of the recipe `label` did not complete for this host, so
    /// what it would change is not known: any path may change.
    pub fn after_incomplete_plan(mut self, label: &str) -> Self {
        if self.effects.opaque.is_none() {
            self.effects.opaque = Some(format!(
                "recipe {} (its plan did not complete, so its changes are not known)",
                label
            ));
        }
        self
    }

    /// Whether nothing is carried (no earlier recipe planned a change).
    pub fn is_empty(&self) -> bool {
        let e = &self.effects;
        e.paths.is_empty()
            && e.opaque.is_none()
            && e.users.is_empty()
            && e.groups.is_empty()
            && e.accounts.is_empty()
            && e.prior_package_install.is_none()
            && e.prior_manager_input.is_none()
            && e.attr_install.is_none()
    }
}

pub struct Engine {
    pub(crate) model: Model,
    pub(crate) fs: TargetFs,
    pub(crate) facts: Facts,
    /// The facts as collected when this run connected (F4; SR1 hands it to
    /// the apply run of an approval path).
    pub(crate) fact_snapshot: crate::facts::FactSnapshot,
    /// What each evaluated resource read of the facts (F4 §11.5), by id.
    pub(crate) resource_inputs: BTreeMap<String, crate::facts::ResourceInputs>,
    /// How this run got its facts and controller files (SR1).
    pub(crate) snapshot_use: SnapshotUse,
    /// v1.18.0 AB1: how this run makes applied digests (a plan that writes
    /// or re-checks an approval, or the apply of an approval path). `None`:
    /// it makes none.
    pub(crate) binding: Option<crate::approved_plan::Binding>,
    /// v1.18.0 AB1: the approved plan the apply of an approval path is
    /// checked against before each resource. `None` on every other run.
    pub(crate) approved: Option<crate::approved_plan::ApprovedPlan>,
    /// v1.18.0 AB1: the applied digest of each dispatched resource.
    pub(crate) applied_digests: BTreeMap<String, Option<String>>,
    /// The decrypted secrets this run opened, by resource id (each opened
    /// once per run). The apply of an approval path holds its re-plan's and
    /// opens none (AB1, SR1 LOW-2).
    pub(crate) controller_secrets: BTreeMap<String, crate::approval_snapshot::SecretBytes>,
    pub(crate) vars: BTreeMap<String, EvalVal>,
    /// The model's Absent optional variables (v1.18.0 V2).
    pub(crate) absent_vars: BTreeSet<String>,
    /// What `registers.<name>.<field>` reads (v1.18.0 R1, design §13.2):
    /// the view of each producer processed so far in this run.
    pub(crate) registers: crate::expressions::RegisterViews,
    /// The structured result Core built for a `command` producer (DESIGN
    /// §10.5), by register name; turned into its view after the resource.
    pub(crate) command_registers: BTreeMap<String, EvalVal>,
    /// The register names some resource reads (v1.18.0 R1): only their
    /// producers are observed.
    pub(crate) registers_read: BTreeSet<String>,
    /// The observation before each observed producer (`None`: the plan's
    /// would be stale, an earlier planned change may alter it).
    pub(crate) register_observed: BTreeMap<String, Option<crate::registers::Observation>>,
    /// The observation after each observed producer (apply).
    pub(crate) register_result: BTreeMap<String, crate::registers::Observation>,
    /// What `resources.<id>.<field>` reads (v1.18.0 W1): the result of each
    /// resource processed so far in this run.
    pub(crate) resource_views: crate::expressions::ResourceViews,
    /// Audit only: what the resource being audited showed, for `--detail`.
    /// Taken from observations made anyway; never filled for a sensitive one.
    pub(crate) audit_seen: Option<String>,
    pub(crate) audit_want: Option<String>,
    /// The four-way result of each evaluated `when` (v1.18.0 W1, design
    /// §12.3), by resource id.
    pub(crate) conditions: BTreeMap<String, crate::result::ConditionRecord>,
    pub(crate) opts: RunOptions,
    /// Backup run id shared across one invocation's targets; generated on
    /// demand when unset.
    pub(crate) backup_run_id: Option<String>,
    /// The backup store of the project file;
    /// `None` is the default store. DESIGN §40.6.
    pub(crate) backup_store: Option<String>,
    /// The project file's `backup.timestamp`.
    pub(crate) backup_timestamp: Option<bool>,
    /// The target's name, for a backup directory per host (DESIGN §40.12).
    pub(crate) backup_host: Option<String>,
    /// Target-local systemd manager synchronization state.
    pub(crate) manager: crate::manager::ManagerState,
    /// Where `content: { secret: … }` is opened. `None` (the default) means
    /// no secret can be opened: such a resource fails, closed.
    pub(crate) secrets: Option<crate::secret_source::SharedSecrets>,
    /// Observation-only progress sink (`NoopSink` unless the engine was built
    /// with `new_with_progress`). Nothing reads anything back from it.
    pub(crate) progress: Arc<dyn ProgressSink>,
    /// Plan only: what the resources planned so far may change.
    pub(crate) planned: PlannedEffects,
    /// Apply only: the administrators' groups this run removed, as they were.
    pub(crate) removed_admin_groups: Vec<crate::accounts::GroupRec>,
    /// Connection-risk control state (DESIGN §43).
    pub(crate) risk: crate::risk::engine::RiskState,
    /// Plan only: what earlier recipes of the bundle planned for this host,
    /// and the label of the recipe being planned (DESIGN §49.1).
    pub(crate) carry: Option<(PlanCarry, String)>,
    /// Apply only: a cancellation the operate runner may raise (ADR 0005
    /// §4.5). `None` everywhere else.
    pub(crate) stop: Option<Arc<StopControl>>,
    /// Apply only (v1.18.0 P3, OD-P4): per handler id, the restore plans of
    /// the config resources that published in this run and notify it.
    /// Controller memory only; a failed or undecided reload restores them.
    pub(crate) config_restores:
        BTreeMap<String, Vec<(String, crate::plugin::publish::RestorePlan)>>,
    /// Plugins whose handler asked the service to reload in this run.
    pub(crate) reloaded_plugins: std::collections::BTreeSet<String>,
    /// Paths a restore of this run already handled (never restored twice).
    pub(crate) restore_handled: std::collections::BTreeSet<String>,
    /// RECHECK-P3 R-L1 (v1.18.0 P4): per resource id, what an OD-P4
    /// restore did with its publication; becomes the resource reason after
    /// the handler phase.
    pub(crate) restore_marks: BTreeMap<String, String>,
    /// Apply only (v1.18.0 P4-R1, OD-A1): per service unit, its state at the
    /// first view of a config resource of this run, before anything was
    /// published (safe-start condition 1). Controller memory only.
    pub(crate) service_before: BTreeMap<String, crate::plugin::apache_runtime::UnitState>,
    /// Apply only: the model index of every resource dispatched in this run,
    /// in order (RECHECK2-P3 R2-M1: a restore without a reload is allowed
    /// only when every step after the publication is known to leave the
    /// service alone).
    pub(crate) dispatched: Vec<usize>,
    /// Apply only (AUDIT-P4R1 L-1): the dispatched resources whose result
    /// was anything but succeeded-and-unchanged (they may have acted on a
    /// service before the first config view of this run).
    pub(crate) acted: BTreeSet<usize>,
    /// Apply only (AUDIT-P4R1 L-1): per service unit, the earlier steps of
    /// this run that may have changed it before its state was kept in
    /// `service_before`; safe-start condition 1 is then not known.
    pub(crate) service_before_unsure: BTreeMap<String, String>,
    /// v1.22.0 P2A-01: `--install-weak-deps` of `plan` / `apply` (`None`:
    /// not given). Only the CLI sets it ([`Engine::with_install_weak_deps`]);
    /// MCP and the tunnel have no such argument.
    pub(crate) install_weak_deps_cli: Option<bool>,
    /// v1.22.0 P2A-01, P2A-07: per package resource id, what its
    /// install-resolution options did (only resources that have one).
    pub(crate) install_options: BTreeMap<String, crate::result::PackageInstallOptions>,
    /// v1.22.0 Phase 2-D: see [`RunReport::package_effects`].
    pub(crate) package_effects:
        BTreeMap<(String, Option<usize>), crate::package_effects::PackageSideEffects>,
    /// v1.22.0 Phase 2-D: whether a plan may run the read-only APT install
    /// simulation. Only the terminal CLI turns it on
    /// ([`Engine::with_plan_package_simulation`]); MCP, the tunnel and the
    /// operate runner keep their observation-only command set (no package
    /// manager is run from a remote or AI path) and report the preview as not
    /// determined.
    pub(crate) plan_package_simulation: bool,
    /// The side effects of the package resource being run (moved into
    /// `package_effects` when it ends).
    pub(crate) pending_package_effects: Option<crate::package_effects::PackageSideEffects>,
    /// What the DNF transaction resolved for the running install also
    /// changes (set by the metadata snapshot, taken by the install).
    pub(crate) dnf_install_effects: Option<crate::package_effects::EffectSet>,
    /// v1.22.0 (DESIGN §1.6): the rules this run enables (`--accept-risk`).
    /// Only the terminal CLI sets them ([`Engine::with_accept_risk`]); every
    /// other engine (MCP, the operate runner, `sinter serve`, audit) runs
    /// with none.
    pub(crate) accept_risk: BTreeSet<crate::allowance::RiskRule>,
    /// v1.22.0: the allowances this run used, in order.
    pub(crate) allowances_used: Vec<crate::allowance::AllowanceUse>,
    /// v1.22.0 P2C-F01: see [`RunReport::target_notices`].
    pub(crate) target_notices: Vec<crate::target_deps::TargetNotice>,
    /// v1.22.0 P2D-F04: `sinter apply --require-target-tools`.
    require_target_tools: bool,
    /// Apply only: the lock of this run on the target. `None`: the engine
    /// was built without one.
    host_lock: Option<crate::applylock::HostLockReport>,
    /// The record of handlers that are owed (`crate::owed`).
    pub(crate) owed: Option<crate::owed::Ledger>,
}

/// How a run got its facts and controller files (v1.18.0 SR1, design §11.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SnapshotUse {
    /// Collected when it connected (every run that is not an approval path).
    Collected,
    /// The re-plan of an approval path: collected, `boot.id` always, and the
    /// report carries the snapshot for the apply.
    ApprovalReplan,
    /// The apply of an approval path: the re-plan's snapshot, nothing
    /// collected again and no controller file read again.
    Reused,
}

/// What `connect` does for the facts (SR1).
enum Collect {
    Fresh,
    ForApproval,
    Reuse(Box<crate::approval_snapshot::ApprovalSnapshot>),
}

/// Whether a raised stop is a cancellation, and the reason shown.
fn stop_cause(st: &StopControl) -> (bool, &'static str) {
    if st.record_failure.load(std::sync::atomic::Ordering::SeqCst) {
        (
            false,
            "stopped before this resource: the run's progress could not be recorded",
        )
    } else {
        (true, "cancelled by the Owner before this resource")
    }
}

/// A cancellation of an apply (ADR 0005 §4.5): when `requested` is set, the
/// run stops before the next resource (never inside one); the remaining
/// resources are reported blocked. The handlers of changes already applied
/// and the systemd manager synchronization still run unless
/// `skip_handlers` is set.
#[derive(Debug, Default)]
pub struct StopControl {
    pub requested: std::sync::atomic::AtomicBool,
    pub skip_handlers: std::sync::atomic::AtomicBool,
    /// The stop is not a cancellation: the runner could not record progress.
    /// The run stops like a failure (no handlers, no manager synchronization).
    pub record_failure: std::sync::atomic::AtomicBool,
}

impl Engine {
    /// Plan only. Apply creates the backup store chain before the first
    /// resource (see `backup::perform`); plan creates nothing, so the first
    /// directory of that chain that does not exist now counts as an earlier
    /// planned change. Everything below it is covered by that one entry. A
    /// directory that exists, or is not a directory, is not created by apply
    /// and is left alone; one that cannot be observed is assumed created.
    fn record_backup_store_change(&mut self) {
        let fallback = match &self.backup_store {
            Some(dir) => vec![dir.clone()],
            None => crate::backup::store_chain(self.fs.sudo(), &self.fs.home_env()),
        };
        let mut chains: Vec<Vec<String>> = Vec::new();
        for p in &self.model.backups {
            let chain = match self.model.backup_stores.get(p) {
                Some(dir) => vec![dir.clone()],
                None => fallback.clone(),
            };
            if !chains.contains(&chain) {
                chains.push(chain);
            }
        }
        self.fs.set_stats_scope("backup");
        for chain in chains {
            for dir in chain {
                let creates = match self.fs.inspect(&dir) {
                    Ok(st) if st.kind == ObjKind::Dir => continue,
                    Ok(st) => st.kind == ObjKind::Absent,
                    Err(_) => true,
                };
                if creates {
                    self.planned
                        .paths
                        .push((dir, "the backup stage".to_string()));
                }
                break;
            }
        }
    }

    pub fn new(model: Model, opts: RunOptions) -> Result<Self> {
        Self::new_with_progress(model, opts, Arc::new(NoopSink))
    }

    /// The read-only re-plan of an approval path (v1.18.0 SR1, design
    /// §11.8): every controller file of the model is read before contact (a
    /// file an approval path cannot use refuses, `refused_controller_file`),
    /// `boot.id` is read whatever the recipe references and must be known
    /// (`snapshot_host_unproven` otherwise), and the report carries the
    /// [`crate::approval_snapshot::ApprovalSnapshot`] its apply must reuse.
    pub fn new_approval_replan(model: Model, opts: RunOptions) -> Result<Self> {
        if opts.mode != Mode::Plan {
            return Err(SinterError::schema(
                "the re-plan of an approval path is a read-only plan",
            ));
        }
        model.prefetch_controller_files();
        let refused = model.controller_file_refusals();
        if !refused.is_empty() {
            return Err(SinterError::schema(format!(
                "{}; nothing was changed and no host was contacted",
                refused.join("; ")
            )));
        }
        Self::connect_reporting(model, opts, Arc::new(NoopSink), Collect::ForApproval, None)
    }

    /// The apply of an approval path (v1.18.0 SR1, design §11.8): it takes
    /// the re-plan's snapshot by value, reads only `hostname` and `boot.id`
    /// after it connects (either differing stops before any change,
    /// `snapshot_host_changed`), uses the snapshot's facts instead of
    /// collecting them, and runs only with the very controller files the
    /// re-plan read (`snapshot_mismatch`). An apply with an approval context
    /// built any other way refuses to run (`snapshot_required`).
    ///
    /// v1.18.0 AB1: it also takes the approved plan by value; before each
    /// resource is dispatched, what it would apply and what it read of the
    /// facts are checked against that plan, and while it runs no mutation is
    /// permitted when the approval planned no change for it
    /// ([`crate::approved_plan`]).
    pub fn new_approved_apply(
        model: Model,
        opts: RunOptions,
        progress: Arc<dyn ProgressSink>,
        snapshot: crate::approval_snapshot::ApprovalSnapshot,
        approved: crate::approved_plan::ApprovedPlan,
    ) -> Result<Self> {
        Self::approved_apply(model, opts, progress, snapshot, approved, None)
    }

    /// [`Self::new_approved_apply`] under the lock on the target host
    /// ([`crate::applylock`]). The CLI and the runner use this one.
    pub fn new_approved_apply_locked(
        model: Model,
        opts: RunOptions,
        progress: Arc<dyn ProgressSink>,
        snapshot: crate::approval_snapshot::ApprovalSnapshot,
        approved: crate::approved_plan::ApprovedPlan,
        lock: crate::applylock::Request,
    ) -> Result<Self> {
        Self::approved_apply(model, opts, progress, snapshot, approved, Some(lock))
    }

    fn approved_apply(
        model: Model,
        opts: RunOptions,
        progress: Arc<dyn ProgressSink>,
        snapshot: crate::approval_snapshot::ApprovalSnapshot,
        approved: crate::approved_plan::ApprovedPlan,
        lock: Option<crate::applylock::Request>,
    ) -> Result<Self> {
        if opts.mode != Mode::Apply {
            return Err(SinterError::schema(
                "a reused approval snapshot is for the apply of an approval path",
            ));
        }
        snapshot.check_model(&model)?;
        let mut e = Self::connect_reporting(
            model,
            opts,
            progress,
            Collect::Reuse(Box::new(snapshot)),
            lock,
        )?;
        e.binding = Some(approved.binding().duplicate());
        e.approved = Some(approved);
        Ok(e)
    }

    /// v1.18.0 AB1: make an applied digest of every resource this plan
    /// dispatches ([`RunReport::applied_digests`]): a plan that writes an
    /// approval request, or the re-plan of an approval path. A plan only;
    /// nothing changes what the run does.
    /// v1.22.0 P2A-01: `--install-weak-deps=<true|false>` of `plan` /
    /// `apply`. It applies to every core `package` resource of this run that
    /// installs on a DNF target, before the recipe's own `install_weak_deps`;
    /// on an APT target and for packages of plugin types it is not applied
    /// (the output says so). With a binding it is part of each core package
    /// resource's applied body, so an approval taken with one value never
    /// applies with another. `None` (the default) changes nothing.
    pub fn with_install_weak_deps(mut self, value: Option<bool>) -> Self {
        self.install_weak_deps_cli = value;
        self
    }

    /// v1.22.0 Phase 2-D (OD-V0-1): let this plan run the read-only APT
    /// install simulation (`apt-get -s install`, the exact argv of
    /// [`crate::platform::PackageBackend::apt_install_simulation_args`]) to
    /// show what an install would also change. Only `sinter plan` and the
    /// re-plan of `sinter apply --approval` of the terminal CLI call this;
    /// without it plan sends no package-manager command. Apply is not
    /// affected (its simulation runs beside the install it already runs).
    pub fn with_plan_package_simulation(mut self, on: bool) -> Self {
        self.plan_package_simulation = on;
        self
    }

    pub fn with_approval_binding(mut self, binding: crate::approved_plan::Binding) -> Self {
        if self.opts.mode == Mode::Plan {
            self.binding = Some(binding);
        }
        self
    }

    /// `new`, reporting the `connect` stage and keeping `progress` for
    /// `run` / `run_audit`. Connecting happens here, so the sink must arrive
    /// at construction: a failed connection emits `StageStarted(connect)` and
    /// `StageEnded(connect, Failed)` before the unchanged error is returned.
    /// The sink only observes; see [`crate::progress`].
    pub fn new_with_progress(
        model: Model,
        opts: RunOptions,
        progress: Arc<dyn ProgressSink>,
    ) -> Result<Self> {
        Self::connect_reporting(model, opts, progress, Collect::Fresh, None)
    }

    /// [`Self::new_with_progress`] for an apply under the lock on the target
    /// host ([`crate::applylock`]): refused, before any change, when another
    /// apply is active there or one was cut off and may still be running.
    /// The lock is taken before the facts are read and held until the end of
    /// [`Self::run`], or until the engine is dropped. A plan takes none.
    pub fn new_locked(
        model: Model,
        opts: RunOptions,
        progress: Arc<dyn ProgressSink>,
        lock: crate::applylock::Request,
    ) -> Result<Self> {
        Self::connect_reporting(model, opts, progress, Collect::Fresh, Some(lock))
    }

    /// What there is to say about the lock before the first change.
    pub fn host_lock_notes(&self) -> Vec<String> {
        self.host_lock
            .as_ref()
            .map(|l| l.notes_before())
            .unwrap_or_default()
    }

    fn connect_reporting(
        model: Model,
        opts: RunOptions,
        progress: Arc<dyn ProgressSink>,
        collect: Collect,
        lock: Option<crate::applylock::Request>,
    ) -> Result<Self> {
        // v1.18.0 MIG-BACKUP-SAFETY (audit A-06): refused before the
        // connection and the facts, so nothing is observed either. Checked
        // again first thing in `run_in_budget`.
        crate::backup::check_backup_secrets(&model.backups, &model.backup_encryption())?;
        progress.emit(&ProgressEvent::StageStarted {
            stage: Stage::Connect,
            total: None,
        });
        let built = Self::connect(model, opts, progress.clone(), collect, lock);
        let outcome = match &built {
            Ok(_) => StageOutcome::Completed,
            Err(e) if e.kind == crate::error::ErrorKind::Indeterminate => {
                StageOutcome::Indeterminate
            }
            Err(_) => StageOutcome::Failed,
        };
        progress.emit(&ProgressEvent::StageEnded {
            stage: Stage::Connect,
            outcome,
            done: 0,
        });
        built
    }

    fn connect(
        model: Model,
        opts: RunOptions,
        progress: Arc<dyn ProgressSink>,
        collect: Collect,
        lock: Option<crate::applylock::Request>,
    ) -> Result<Self> {
        // v1.18.0 F3 (design §11.7, Owner instruction 2026-12-06 #2 §4.3
        // option B): probe values are not bound to an approval, so the
        // re-plan and the apply of an approval path refuse a recipe that
        // declares probes before anything is contacted (the callers refuse it
        // earlier still; this keeps every caller equally safe).
        // v1.18.0 W1: and the same for what reads resource results or lists
        // an allow_skipped dependency (`facts::binding_refusals`).
        if !matches!(collect, Collect::Fresh) {
            let refused = crate::facts::binding_refusals(&model);
            if !refused.is_empty() {
                return Err(SinterError::schema(format!(
                    "{}; nothing was contacted or changed",
                    refused.join("; ")
                )));
            }
        }
        let mut ex = build_executor(&opts)?;
        ex = connect_and_prepare(ex, opts.sudo)?;
        let lock = lock.filter(|_| opts.mode == Mode::Apply);
        let mut host_lock = None;
        // An approval path first shows, below, that this is the host of its
        // re-plan; every other run takes the lock before it reads anything.
        if !matches!(collect, Collect::Reuse(_)) {
            if let Some(r) = &lock {
                host_lock = Some(take_host_lock(&mut ex, r)?);
            }
        }
        let has_getfattr = command_present(&mut ex, "/usr/bin/getfattr")?;
        let has_getfacl = command_present(&mut ex, "/usr/bin/getfacl")?;
        let collect_start = std::time::Instant::now();
        let mut reused_secrets = BTreeMap::new();
        let (snapshot_use, reused) = match collect {
            Collect::Fresh => (SnapshotUse::Collected, None),
            Collect::ForApproval => (SnapshotUse::ApprovalReplan, None),
            Collect::Reuse(s) => (SnapshotUse::Reused, Some(s)),
        };
        // SR1: the apply of an approval path reads only `hostname` and
        // `boot.id` and uses the re-plan's facts; every other run collects.
        let (mut facts, target_uid, target_gid, home) = match &reused {
            None => gather_target_info(&mut ex, opts.sudo, collect_start)?,
            Some(snap) => {
                let (boot, hostname) = read_host_identity(&mut ex)?;
                snap.check_host(boot.as_deref(), &hostname)?;
                if let Some(r) = &lock {
                    host_lock = Some(take_host_lock(&mut ex, r)?);
                }
                reused_secrets = snap.secrets().clone();
                let (uid, gid, home) = ex.target_identity()?;
                (snap.facts().facts().clone(), uid, gid, home)
            }
        };
        // v1.18.0 P3: resolve the expand@2 OS-profile references of
        // resources expanded from a plugin for this target, before anything
        // reads them.
        let mut model = model;
        crate::plugin::expand::resolve_host(
            model.plugins.clone().as_deref(),
            &mut model.resources,
            crate::plugin::osprofile::HostFacts::of(&facts),
        )?;
        // Platform capability detection (DESIGN §8 phase F): the package
        // backend is selected from the detected OS identity, never guessed.
        // A recipe containing package resources on a platform without a
        // supported package manager is a hard capability error before any
        // resource runs; a recipe without package resources is unaffected.
        let needs_pkg = model.resources.iter().any(|r| r.type_ == "package");
        let pkg_backend = match crate::platform::PackageBackend::for_os_family(&facts.os_family) {
            Some(b) => {
                if needs_pkg {
                    for tool in [b.query_program(), b.manager_program()] {
                        if !command_present(&mut ex, tool)? {
                            return Err(SinterError::connect(format!(
                                "target {} (family {}) has no usable {} for package resources",
                                facts.os_name, facts.os_family, tool
                            )));
                        }
                    }
                }
                Some(b)
            }
            None => {
                if needs_pkg {
                    return Err(SinterError::connect(format!(
                        "target operating system '{}' (family '{}') has no supported package manager",
                        facts.os_name, facts.os_family
                    )));
                }
                None
            }
        };
        // A notified `ca_trust` handler needs a target OS family with a known
        // trust-store tool. Like a package resource on an unsupported OS, that
        // is a capability error before any resource runs, not a handler that
        // fails after the change it was notified for. The tool itself is
        // checked when the handler runs: an earlier resource may install it.
        let ca_handlers: BTreeSet<&str> = model
            .handlers
            .iter()
            .filter(|h| h.kind == crate::ir::HandlerKind::CaTrust)
            .map(|h| h.id.as_str())
            .collect();
        if !ca_handlers.is_empty()
            && model
                .resources
                .iter()
                .any(|r| r.notify.iter().any(|n| ca_handlers.contains(n.as_str())))
            && crate::platform::CaTrustTool::for_os_family(&facts.os_family).is_none()
        {
            return Err(SinterError::connect(format!(
                "target operating system '{}' (family '{}') has no supported CA trust store tool for a ca_trust handler",
                facts.os_name, facts.os_family
            )));
        }
        let absent_vars = model.absent_vars.clone();
        let mut vars = BTreeMap::new();
        for (name, v) in &model.vars {
            vars.insert(
                name.clone(),
                if v.sensitive {
                    EvalVal::known_sensitive(v.value.clone())
                } else {
                    EvalVal::known(v.value.clone())
                },
            );
        }
        let mut fs = TargetFs::new_for(
            ex,
            opts.sudo,
            target_uid,
            target_gid,
            home,
            pkg_backend,
            has_getfattr,
            has_getfacl,
            opts.mode == Mode::Apply,
            opts.fault.clone(),
        );
        // DESIGN §69: read-only runs batch their observations over SSH.
        fs.enable_observation_batching(opts.mode == Mode::Plan && observation_batching_allowed());
        // F1: the facts beyond the required ones that the recipe references,
        // read-only, one batch when the run batches; a failure makes that
        // fact unavailable only. A recipe that references none runs no
        // query (the command counts of earlier versions are unchanged).
        match snapshot_use {
            SnapshotUse::Reused => {}
            SnapshotUse::Collected | SnapshotUse::ApprovalReplan => {
                let mut queries = crate::facts::queries_for(&model);
                // SR1 (AUDIT-F1F4 D-2): an approval re-plan always reads
                // `boot.id`, so that its apply can show it runs on the host
                // and boot the re-plan saw; unknown, it cannot be used.
                if snapshot_use == SnapshotUse::ApprovalReplan
                    && !queries.contains(&crate::facts::FactQuery::BootId)
                {
                    queries.push(crate::facts::FactQuery::BootId);
                    queries.sort();
                    // Read for the host proof only: not listed in the
                    // documents (SR1 audit LOW-1).
                    facts.unlisted.insert(crate::facts::FactName::BootId);
                }
                gather_extended_facts(&mut fs, &mut facts, &queries, collect_start);
                if snapshot_use == SnapshotUse::ApprovalReplan
                    && facts.snapshot().host_identity().0.is_none()
                {
                    return Err(SinterError::apply(format!(
                        "{}: the target's boot.id could not be read, so an apply cannot be shown to run on the host and boot this re-plan saw; an approval cannot be used on it; nothing was changed",
                        crate::approval_snapshot::HOST_UNPROVEN
                    )));
                }
            }
        }
        let fact_snapshot = facts.snapshot();
        let registers_read: BTreeSet<String> = model
            .resources
            .iter()
            .flat_map(|r| r.register_refs.iter().cloned())
            .collect();
        let mut engine = Engine {
            model,
            fs,
            facts,
            fact_snapshot,
            resource_inputs: BTreeMap::new(),
            snapshot_use,
            binding: None,
            approved: None,
            applied_digests: BTreeMap::new(),
            controller_secrets: reused_secrets,
            absent_vars,
            vars,
            registers: BTreeMap::new(),
            command_registers: BTreeMap::new(),
            registers_read,
            register_observed: BTreeMap::new(),
            register_result: BTreeMap::new(),
            resource_views: BTreeMap::new(),
            audit_seen: None,
            audit_want: None,
            conditions: BTreeMap::new(),
            opts,
            backup_run_id: None,
            backup_store: None,
            backup_timestamp: None,
            backup_host: None,
            manager: crate::manager::ManagerState::default(),
            secrets: None,
            progress,
            planned: PlannedEffects::default(),
            removed_admin_groups: Vec::new(),
            risk: Default::default(),
            carry: None,
            stop: None,
            config_restores: BTreeMap::new(),
            restore_marks: BTreeMap::new(),
            service_before: BTreeMap::new(),
            reloaded_plugins: std::collections::BTreeSet::new(),
            restore_handled: std::collections::BTreeSet::new(),
            dispatched: Vec::new(),
            acted: BTreeSet::new(),
            service_before_unsure: BTreeMap::new(),
            install_weak_deps_cli: None,
            install_options: BTreeMap::new(),
            package_effects: BTreeMap::new(),
            plan_package_simulation: false,
            pending_package_effects: None,
            dnf_install_effects: None,
            accept_risk: BTreeSet::new(),
            allowances_used: Vec::new(),
            target_notices: Vec::new(),
            require_target_tools: false,
            owed: host_lock.as_ref().zip(lock.as_ref()).map(|(l, r)| {
                match l.unavailable {
                    None => crate::owed::Ledger::writing(&r.run_id, r.allow_unavailable),
                    Some(_) => crate::owed::Ledger::not_recorded(
                        "this run has no lock on the host, so a handler it loses is not made up for later",
                    ),
                }
            }),
            host_lock,
        };
        // v1.18.0 F3 (design §10.5): the probes are taken with the facts
        // (phase G), read-only, before any resource; the snapshot holds them.
        if engine.snapshot_use == SnapshotUse::Collected {
            engine.collect_probes();
            engine.fact_snapshot = engine.facts.snapshot();
        }
        // v1.22.0 P2C-F01: decided here, before any resource runs, from the
        // capability detected above; it changes no refusal.
        engine.decide_target_notices();
        Ok(engine)
    }

    /// Test support (SR1): an engine with risk context `ctx`, built the
    /// way an approval path builds it when `ctx` makes it one (an apply with
    /// an approval or a pinned host key): a read-only approval re-plan on
    /// the same scripted target first, then the apply with its snapshot.
    /// Every other engine is [`Engine::new`] with `ctx`.
    #[cfg(test)]
    pub(crate) fn for_tests_with_risk(
        model: Model,
        opts: RunOptions,
        ctx: crate::risk::engine::RiskContext,
    ) -> Result<Self> {
        let approval_path = ctx.approval.is_some() || ctx.expect_host_key.is_some();
        if opts.mode != Mode::Apply || !approval_path {
            return Ok(Engine::new(model, opts)?.with_risk(ctx));
        }
        let mut plan = opts.clone();
        plan.mode = Mode::Plan;
        // The re-plan reads the same scripted state, through copies, so that
        // what a test observes of its scripted services is the apply's.
        if let Some(t) = plan.fake_target.as_mut() {
            if let Some(fw) = &t.firewalld {
                let copy = fw.lock().unwrap_or_else(|e| e.into_inner()).clone();
                t.firewalld = Some(Arc::new(std::sync::Mutex::new(copy)));
            }
            if let Some(nm) = &t.nm {
                let copy = nm.lock().unwrap_or_else(|e| e.into_inner()).clone();
                t.nm = Some(Arc::new(std::sync::Mutex::new(copy)));
            }
        }
        // AB1: the re-plan's own keyed plan is the approved plan (what a
        // local request and record would bind).
        const TEST_KEY: &[u8] = b"for-tests-with-risk-approval-key";
        let replan = Engine::new_approval_replan(model.clone(), plan)?
            .with_observation_batching(false)
            .with_approval_binding(crate::approved_plan::Binding::Keyed(
                zeroize::Zeroizing::new(TEST_KEY.to_vec()),
            ))
            .with_risk(crate::risk::engine::RiskContext {
                approval: None,
                ..ctx.clone()
            });
        let mut rep = replan.run()?;
        let snap = rep
            .approval_snapshot
            .take()
            .expect("an approval re-plan leaves a snapshot");
        let approved = crate::approved_plan::ApprovedPlan::for_tests_from_report(&rep, TEST_KEY);
        Ok(
            Engine::new_approved_apply(model, opts, Arc::new(NoopSink), snap, approved)?
                .with_risk(ctx),
        )
    }

    /// v1.22.0 P2C-F01: the target-level notices of this run, known before
    /// [`Engine::run`] changes anything (the CLI says them on stderr before
    /// an apply starts).
    pub fn target_notices(&self) -> &[crate::target_deps::TargetNotice] {
        &self.target_notices
    }

    /// v1.22.0 P2D-F04: let this apply stop before its backup and its first
    /// change when a program it needs is missing on the target and nothing
    /// is sure to install it in time ([`Engine::required_tools`]). Only
    /// `sinter apply` of the terminal CLI calls this; plan and audit ignore
    /// it.
    pub fn with_require_target_tools(mut self, on: bool) -> Self {
        self.require_target_tools = on;
        self
    }

    /// What earlier recipes of the bundle plan for `attr` on this host.
    pub(crate) fn carried_attr_install(&self) -> Option<&crate::target_deps::AttrInstaller> {
        self.carry
            .as_ref()
            .and_then(|(c, _)| c.effects.attr_install.as_ref())
    }

    /// v1.22.0 (DESIGN §1.6): enable these rules for this run
    /// (`--accept-risk`). Only `sinter plan` and `sinter apply` of the
    /// terminal CLI call this; an allowance takes effect for a resource only
    /// when it also declares the rule (`accept_risk`). Ignored for audit,
    /// which never changes anything.
    pub fn with_accept_risk(mut self, rules: BTreeSet<crate::allowance::RiskRule>) -> Self {
        self.accept_risk = rules;
        self
    }

    /// How `rule` stands for `res` in this run.
    pub(crate) fn allowance_state(
        &self,
        res: &FrozenResource,
        rule: crate::allowance::RiskRule,
    ) -> crate::allowance::AllowState {
        crate::allowance::AllowState::of(&res.accept_risk, &self.accept_risk, rule)
    }

    /// Whether the allowance `rule` takes effect for `res`; when it does, the
    /// use is recorded with `reason` (what the rule would otherwise refuse:
    /// files, sections, keys and rules, never a value).
    pub(crate) fn use_allowance(
        &mut self,
        res: &FrozenResource,
        rule: crate::allowance::RiskRule,
        reason: &str,
    ) -> bool {
        if self.allowance_state(res, rule) != crate::allowance::AllowState::Enabled {
            return false;
        }
        let u = crate::allowance::AllowanceUse {
            rule,
            resource: res.id.clone(),
            reason: reason.to_string(),
        };
        if !self.allowances_used.contains(&u) {
            self.allowances_used.push(u);
        }
        true
    }

    /// The sentence that ends a refusal of `rule` for `res`: how to allow it,
    /// naming the half that is missing.
    pub(crate) fn allowance_hint(
        &self,
        res: &FrozenResource,
        rule: crate::allowance::RiskRule,
    ) -> String {
        crate::allowance::refusal_hint(rule, self.allowance_state(res, rule))
    }

    /// Let the operate runner cancel this apply between resources.
    pub fn with_stop(mut self, stop: Arc<StopControl>) -> Self {
        self.stop = Some(stop);
        self
    }

    /// Open `content: { secret: … }` through `source`. Without one, a
    /// resource that names a secret cannot be planned, applied or audited.
    pub fn with_secrets(mut self, source: crate::secret_source::SharedSecrets) -> Self {
        self.secrets = Some(source);
        self
    }

    /// Plan this recipe (`label`) as one that runs after the earlier recipes
    /// of a bundle on the same host: `carry` is what those recipes planned
    /// (DESIGN §49.1). Ignored outside plan mode.
    pub fn with_plan_carry(mut self, carry: PlanCarry, label: String) -> Self {
        if self.opts.mode == Mode::Plan {
            self.carry = Some((carry, label));
            self.decide_target_notices();
        }
        self
    }

    /// Use `id` as the backup run id (one id per CLI invocation, so every
    /// target's backup directory carries the same name).
    pub fn with_backup_run_id(mut self, id: String) -> Self {
        self.backup_run_id = Some(id);
        self
    }

    /// Keep this run's backups in `dir` on the target instead of the default
    /// store (DESIGN §40.6). Checked with the same rules, in plan and in apply.
    pub fn with_backup_store(mut self, dir: Option<String>) -> Self {
        self.backup_store = dir;
        self
    }

    /// The project file's `backup.timestamp`; a recipe's own wins.
    pub fn with_backup_timestamp(mut self, timestamp: Option<bool>) -> Self {
        self.backup_timestamp = timestamp;
        self
    }

    /// The name of this target in the inventory (else its `--host` name),
    /// which names its backup directory (DESIGN §40.12). Without it: the SSH
    /// host name, or `localhost`.
    pub fn with_backup_host(mut self, name: String) -> Self {
        self.backup_host = Some(name);
        self
    }

    /// A handle to the target-command statistics of this engine's executor
    /// (count, program, scope, elapsed time and outcome per command; never
    /// argv, environment, input or output). Take it before `run`, which
    /// consumes the engine, and read it afterwards. Diagnostic only: nothing
    /// in Sinter reads it to decide anything.
    pub fn exec_stats(&self) -> crate::executor::ExecStatsHandle {
        self.fs.exec_stats()
    }

    /// Internal execution audit log for acceptance/instrumentation tests.
    pub fn execution_log(&self) -> Vec<crate::executor::CommandRecord> {
        self.fs.log()
    }

    /// Turn observation batching (DESIGN §69) off for this run, or back on
    /// where it applies (a read-only run over a target that takes part).
    pub fn with_observation_batching(mut self, on: bool) -> Self {
        self.fs
            .enable_observation_batching(on && self.opts.mode == Mode::Plan);
        self
    }

    /// Whether this run batches its observations (DESIGN §69).
    pub fn observation_batching(&self) -> bool {
        self.fs.observation_batching()
    }

    /// DESIGN §69: before the first resource of a read-only run, batch the
    /// first observation of every resource whose observation is one fixed
    /// read-only query (package, service, user, group, sysctl), and register
    /// the paths of the path resources so their `lstat` is batched once the
    /// walk of their directory opened it. Each request is built by the very
    /// wrapper the resource's own observation calls; a resource that is
    /// sensitive, has a condition, or whose name is not a static literal is
    /// left to its ordinary observation. Nothing here decides anything: an
    /// answer is used only by the identical request, once.
    pub(crate) fn prefetch_observations(&mut self, order: &[usize]) {
        if !self.fs.observation_batching() {
            return;
        }
        let mut reqs = Vec::new();
        let mut paths = Vec::new();
        for &i in order {
            let res = &self.model.resources[i];
            if res.sensitive || res.derived_sensitive || res.when.is_some() {
                continue;
            }
            // v1.18.0 P1: nothing is observed for a resource no OS profile
            // of its format-2 type supports on this target (E-6).
            if self.plugin_os_refusal(res).is_some() {
                continue;
            }
            let literal = |key: &str| match res.with.get(key) {
                Some(Value::Str(s)) if !crate::expressions::has_interpolation(s) => Some(s.clone()),
                _ => None,
            };
            let fs = &mut self.fs;
            let req = match res.type_.as_str() {
                "package" => res
                    .package_name
                    .clone()
                    .filter(|_| literal("name").is_some())
                    .and_then(|n| fs.capture_request(|fs| fs.package_query_sensitive(&n, false))),
                "service" => res
                    .service_name
                    .clone()
                    .filter(|_| literal("name").is_some())
                    .and_then(|n| fs.capture_request(|fs| fs.systemctl_show_sensitive(&n, false))),
                "user" | "group" => {
                    let db = if res.type_ == "user" {
                        "passwd"
                    } else {
                        "group"
                    };
                    literal("name").and_then(|n| {
                        fs.capture_request(|fs| fs.account_getent(true, db, Some(&n), false))
                    })
                }
                "sysctl" => {
                    literal("name").and_then(|n| fs.capture_request(|fs| fs.sysctl_read(&n, false)))
                }
                "file" | "template" | "directory" | "link" => {
                    if let Some(p) = res.path.clone().filter(|_| literal("path").is_some()) {
                        paths.push(p);
                    }
                    None
                }
                _ => None,
            };
            reqs.extend(req);
        }
        self.fs.register_observation_paths(&paths);
        self.fs.set_stats_scope("batch");
        self.fs.prefetch(reqs);
    }

    pub fn run(mut self) -> Result<RunReport> {
        // One total evaluation budget for the whole run on this host (M-1).
        let mut out = crate::expressions::with_eval_budget(|| self.run_in_budget());
        // A run that ends with an error has no report: the error says what
        // the lock leaves on the host.
        if let (Err(e), Some(mut l)) = (&mut out, self.host_lock.take()) {
            l.end = self.fs.release_apply_lock().unwrap_or_default();
            if e.code != Some(crate::applylock::LOST) {
                for note in l.notes_after() {
                    e.message = format!("{}; {note}", e.message);
                }
            }
        }
        out
    }

    fn run_in_budget(&mut self) -> Result<RunReport> {
        // v1.18.0 MIG-BACKUP-SAFETY: a declared backup that covers a file a
        // resource of the recipe writes as a secret is refused before
        // anything else (no backup store, copy, secret read, observation or
        // change). Every caller of `run` (CLI, approval re-plan, MCP) passes
        // here; the CLI also checks the recipes of a bundle together before
        // contacting a host. Plan and apply alike, so plan shows the refusal.
        crate::backup::check_backup_secrets(&self.model.backups, &self.model.backup_encryption())?;
        // SR1 (design §11.8): the apply of an approval path (a local
        // approval or the operate runner) runs only with the snapshot of its
        // re-plan. Built any other way, it refuses before anything else.
        if self.opts.mode == Mode::Apply
            && self.snapshot_use != SnapshotUse::Reused
            && self
                .risk
                .ctx
                .as_ref()
                .is_some_and(|c| c.approval.is_some() || c.expect_host_key.is_some())
        {
            return Err(SinterError::apply(format!(
                "{}: the apply of an approval path must reuse the snapshot of its re-plan (design §11.8); nothing was changed",
                crate::approval_snapshot::REQUIRED
            )));
        }
        // v1.18.0 F3: a run that writes or checks an approval binding (a plan
        // writing an approval request, an approval path) never uses probes
        // (design §11.7, option B). Before any resource.
        // v1.18.0 W1: and resource results / allow_skipped
        // (`facts::binding_refusals`, the same rule).
        if self.approval_path() {
            let refused = crate::facts::binding_refusals(&self.model);
            if !refused.is_empty() {
                return Err(SinterError::schema(format!(
                    "{}; nothing was changed",
                    refused.join("; ")
                )));
            }
        }
        // plan and apply: a plugin resource that could need a mutate operation
        // the trust file does not allow is refused before any backup,
        // observation or change (C1, DESIGN §38.4). The CLI checks every
        // execution of the run before contacting a target; this keeps every
        // other caller of `run` equally safe. audit does not come here.
        crate::plugin::require_allowed_mutations(&self.model)?;
        // v1.22.0 P2A-01, P2A-07: a DNF option on an APT target, or an APT
        // option on a DNF target, is refused before any backup, observation
        // or change (exit 2). A resource with `when` is checked when it
        // runs (its condition may leave it out on this target).
        self.check_install_options_for_backend()?;
        // v1.22.0 P2D-F04 (`--require-target-tools`): a target capability
        // error (exit 3), like a missing package manager.
        if self.require_target_tools && self.opts.mode == Mode::Apply {
            if let Some(why) = self.required_tools(false)?.refusal {
                return Err(SinterError::connect(why));
            }
        }
        // Connection-risk control (DESIGN §43): the static gate, then the
        // management path when the run has enforced connection-risk
        // resources. Before any backup, observation or change.
        self.risk_begin()?;
        let order = execution_order(&self.model)?;
        // Cloned so the stage trackers borrow this handle, not `self`, which
        // the traversal needs mutably. Observation only: nothing below reads
        // anything back from it.
        let progress = self.progress.clone();
        let backup_host = self.backup_host.clone().unwrap_or_else(|| {
            self.opts
                .target
                .ssh
                .as_ref()
                .map_or_else(|| "localhost".to_string(), |s| s.host.clone())
        });
        self.owed_start()?;
        // Declared backups run before any resource. Plan only lists them;
        // apply copies them and aborts on any backup failure.
        let backup = if self.model.backups.is_empty() {
            None
        } else if self.opts.mode == Mode::Apply {
            let id = self
                .backup_run_id
                .clone()
                .unwrap_or_else(crate::backup::new_run_id);
            let paths = self.model.backups.clone();
            self.fs.set_stats_scope("backup");
            // A failure leaves through `?`; the tracker then ends the stage
            // as `Failed` with the items attempted so far.
            let mut stage = StageTracker::start(&*progress, Stage::Backup, Some(paths.len()));
            let report = crate::backup::perform(
                &mut self.fs,
                &paths,
                &crate::backup::Settings {
                    stores: &self.model.backup_stores,
                    timestamps: &self.model.backup_timestamps,
                    named_store: self.backup_store.as_deref(),
                    timestamp: self.backup_timestamp,
                    host: &backup_host,
                    encryption: self.model.backup_encryption(),
                },
                &id,
                &mut stage,
            )
            .map_err(crate::target_deps::explain_backup_refusal)?;
            stage.end(StageOutcome::Completed);
            Some(report)
        } else {
            // Plan reports what apply would refuse about a store that was named,
            // and where each path would go; it creates nothing.
            self.fs.set_stats_scope("backup");
            let settings = crate::backup::Settings {
                stores: &self.model.backup_stores,
                timestamps: &self.model.backup_timestamps,
                named_store: self.backup_store.as_deref(),
                timestamp: self.backup_timestamp,
                host: &backup_host,
                encryption: self.model.backup_encryption(),
            };
            let encrypted =
                crate::backup::check_planned_stores(&mut self.fs, &self.model.backups, &settings)
                    .map_err(|e| {
                    SinterError::plan(crate::target_deps::explain_backup_refusal(e).message)
                })?;
            let default = crate::backup::store_root(self.fs.sudo(), &self.fs.home_env());
            Some(crate::backup::planned_for(
                &self.model.backups,
                &settings,
                &default,
                &encrypted,
            ))
        };
        let backup = crate::backup::with_skipped(backup, &self.model.backups_skipped);
        let mut results: BTreeMap<String, usize> = BTreeMap::new();
        let mut out_results: Vec<ResourceResult> = Vec::new();
        // Handlers queued for the handler phase. The bool records whether the
        // queueing change was sensitive, so handler presentation can be
        // conservatively redacted.
        let mut notified: BTreeMap<String, bool> = BTreeMap::new();
        // AB1: the resources that queued each handler in this run.
        let mut notifiers: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut stopped = false;
        let mut stop_reason: Option<String> = None;
        // The resource that stopped the run was sensitive: its reason is never
        // copied into the (possibly non-sensitive) resources it blocks.
        let mut stop_sensitive = false;
        // How the resource stage ends if `stopped` (a plan error leaves
        // through `return Err`, where the tracker ends the stage as `Failed`).
        let mut stop_outcome = StageOutcome::Failed;
        // The run was stopped by a cancellation alone (no failure).
        let mut cancelled = false;

        if self.opts.mode == Mode::Plan {
            self.prefetch_observations(&order);
        }
        let mut stage = StageTracker::start(&*progress, Stage::Resources, Some(order.len()));
        self.planned = match &self.carry {
            Some((carry, _)) => carry.effects.clone(),
            None => PlannedEffects::default(),
        };
        let seed = self.planned.clone();
        if self.opts.mode == Mode::Plan && !self.model.backups.is_empty() {
            self.record_backup_store_change();
        }
        // v1.18.0 W1: how many results `resource_views` holds.
        let mut viewed = 0usize;
        // v1.18.0 W1 (OD-W2): a `when` error recorded in plan; the stage then
        // ends Failed although the plan went on.
        let mut plan_error_recorded = false;
        for (pos, ridx) in order.iter().enumerate() {
            let res = self.model.resources[*ridx].clone();
            // Every iteration pushes exactly one result: record what the
            // previous resource is planned to do before this one is planned.
            if self.opts.mode == Mode::Plan && pos > 0 {
                if let Some(prev) = out_results.last() {
                    let prev_res = &self.model.resources[order[pos - 1]];
                    self.planned.record(prev_res, prev);
                    let prev_res = prev_res.clone();
                    self.note_planned_attr_install(&prev_res, prev);
                }
            }
            // v1.18.0 W1 (design §12.2): what `resources.<id>` reads of the
            // resources before this one (result `i` is of `order[i]`).
            while viewed < out_results.len() {
                let view = resource_view(
                    &out_results[viewed],
                    &self.model.resources[order[viewed]],
                    self.opts.mode == Mode::Plan,
                );
                self.resource_views
                    .insert(out_results[viewed].id.clone(), view);
                // v1.18.0 R1: and what `registers.<name>` reads of it.
                let pres = &self.model.resources[order[viewed]];
                if let Some(reg) = pres.register.clone() {
                    let rv = self.register_view(&out_results[viewed], pres);
                    self.registers.insert(reg, rv);
                }
                viewed += 1;
            }
            if !stopped && self.opts.mode == Mode::Apply {
                if let Some(st) = &self.stop {
                    if st.requested.load(std::sync::atomic::Ordering::SeqCst) {
                        let (c, why) = stop_cause(st);
                        stopped = true;
                        cancelled = c;
                        stop_reason = Some(why.to_string());
                    }
                }
            }
            if stopped {
                // Fast-forwarded, never visited: not announced, not counted.
                let mut r = blocked_fail_fast(&res);
                r.reason = if stop_sensitive {
                    Some(WITHHELD_SENSITIVE_STOP.to_string())
                } else {
                    stop_reason.clone()
                };
                results.insert(res.id.clone(), out_results.len());
                out_results.push(r);
                continue;
            }
            // The previous item is terminal now; this one is in flight.
            stage.item_started(Some(ItemRef::resource(&res.type_, &res.id)));
            // ADR 0005: a stop raised while this resource was announced (a
            // cancellation, or the operate runner could not record the
            // announcement) still keeps it from running.
            if self.opts.mode == Mode::Apply
                && self
                    .stop
                    .as_ref()
                    .is_some_and(|st| st.requested.load(std::sync::atomic::Ordering::SeqCst))
            {
                let (c, why) = stop_cause(self.stop.as_deref().expect("checked"));
                stopped = true;
                cancelled = c;
                stop_reason = Some(why.to_string());
                let mut r = blocked_fail_fast(&res);
                r.reason = stop_reason.clone();
                results.insert(res.id.clone(), out_results.len());
                out_results.push(r);
                continue;
            }

            // Evaluate the resource's own condition BEFORE dependency gating.
            // A false condition makes the resource skipped_by_condition
            // regardless of its dependencies (DESIGN §9, §14). This also means
            // a false condition short-circuits an Unknown dependency: the
            // outcome is resolved by the condition.
            let item = res.loop_item.as_ref().map(|v| EvalVal::known(v.clone()));
            // v1.18.0 F3 (design §10.5): `refresh: on_use` probes this
            // resource reads are read again right before it, in apply only.
            if self.opts.mode == Mode::Apply {
                self.refresh_probes_for(&res);
            }
            // F4 §11.5: what this resource reads of the facts, as it is
            // evaluated (after the invalidations of the resources before it).
            let inputs = self.facts.inputs(&res.fact_refs.all());
            self.resource_inputs.insert(res.id.clone(), inputs);
            let (evaluated, record) = self.eval_condition_recorded(&res, item.as_ref());
            if let Some(rec) = record {
                self.conditions.insert(res.id.clone(), rec);
            }
            let (when_result, when_unknown) = match evaluated {
                Ok(w) => w,
                Err(e) => {
                    // v1.18.0 W1 (design §12.4, OD-W2): in plan, a `when`
                    // that cannot be evaluated is this resource's error
                    // (recorded, `condition.result = error`); the resources
                    // that depend on it are blocked and the others are
                    // still planned; the plan ends `plan_error` (exit 4).
                    // No approval path accepts a plan with an error.
                    // The run-wide evaluation budget (E0) is not one
                    // expression's error: once it is used up the plan stops
                    // as before.
                    if self.opts.mode == Mode::Plan && crate::expressions::total_budget_exhausted()
                    {
                        return Err(SinterError::plan(e.message));
                    }
                    if self.opts.mode == Mode::Plan {
                        let r = failed_result_from_error(&res, &e);
                        plan_error_recorded = true;
                        results.insert(res.id.clone(), out_results.len());
                        out_results.push(r);
                        continue;
                    }
                    let r = failed_result_from_error(&res, &e);
                    stopped = true;
                    stop_sensitive = res.sensitive || res.derived_sensitive;
                    stop_reason = Some(r.reason.clone().unwrap_or_default());
                    results.insert(res.id.clone(), out_results.len());
                    out_results.push(r);
                    continue;
                }
            };
            match when_result {
                Some(false) => {
                    results.insert(res.id.clone(), out_results.len());
                    out_results.push(ResourceResult::skipped(&res.id, &res.type_, &res.origin));
                    continue;
                }
                None => {
                    // The recorded reason (fact_unavailable, fact_stale, ...)
                    // names a fact and a code, never a value.
                    let why = unknown_reason_text(when_unknown.as_ref());
                    if self.opts.mode == Mode::Apply {
                        let mut r = failed_result_from_error(
                            &res,
                            &SinterError::apply(format!(
                                "{}: when evaluated to Unknown in apply{}; refusing to mutate",
                                res.id, why
                            )),
                        );
                        r.execution = Execution::Failed;
                        r.reason = Some(format!(
                            "{}: when evaluated to Unknown in apply{}; refusing to mutate",
                            res.id, why
                        ));
                        stopped = true;
                        stop_sensitive = res.sensitive || res.derived_sensitive;
                        stop_reason = r.reason.clone();
                        results.insert(res.id.clone(), out_results.len());
                        out_results.push(r);
                        continue;
                    }
                    let mut r = unknown_result(&res);
                    r.reason = Some(format!("condition is Unknown in plan{}", why));
                    results.insert(res.id.clone(), out_results.len());
                    out_results.push(r);
                    continue;
                }
                Some(true) => {}
            }

            // Check dependencies (after the condition resolved true).
            let mut dep_failure: Option<String> = None;
            let mut dep_unknown = false;
            for dep in &res.depends_on {
                match results.get(dep).and_then(|i| out_results.get(*i)) {
                    Some(dr) if dr.satisfies_dependency() => {}
                    // v1.18.0 W1 (design §12.2, §12.5, OD-W1): a skip by
                    // the dependency's own `when` satisfies an allow_skipped
                    // entry; nothing else does (failed, indeterminate,
                    // blocked and unknown stay as they were).
                    Some(dr)
                        if res.allow_skipped.contains(dep)
                            && dr.disposition == Disposition::SkippedByCondition =>
                    {
                        let _ = dr;
                    }
                    Some(dr) if dr.is_unknown_dependency() => {
                        dep_unknown = true;
                        dep_failure = Some(format!(
                            "dependency {} is unknown ({})",
                            dep,
                            dep_reason_text(dr)
                        ));
                        break;
                    }
                    Some(dr) => {
                        dep_failure = Some(format!(
                            "dependency {} is {} ({})",
                            dep,
                            dr.disposition.label(),
                            dep_reason_text(dr)
                        ));
                        break;
                    }
                    None => {
                        dep_failure = Some(format!("dependency {} was not processed", dep));
                        break;
                    }
                }
            }
            if let Some(reason) = dep_failure {
                let mut r = blocked_by_dependency(&res, &reason);
                if dep_unknown {
                    r.unknown = true;
                    r.disposition = Disposition::Normal;
                    r.reason = Some(reason);
                }
                results.insert(res.id.clone(), out_results.len());
                out_results.push(r);
                continue;
            }

            // v1.18.0 AB1 (design §11.6, S2-1 to S2-3, S2-7 to S2-10): right
            // before the dispatch, the applied digest of what this resource
            // would apply, made with the same function at approval, at the
            // re-plan and here. The apply of an approval path checks it and
            // what the resource read of the facts against the approved plan;
            // a difference refuses this resource before anything is done for
            // it and stops the run (fail-fast).
            let mut ab1_gate: Option<crate::approved_plan::Gate> = None;
            if self.binding.is_some() {
                let applied = self.applied_digest(&res, item.as_ref());
                self.applied_digests.insert(res.id.clone(), applied.clone());
                if let Some(approved) = &self.approved {
                    // No recorded inputs is no match (never an empty digest
                    // that could equal one).
                    let inputs_digest =
                        match (self.binding.as_ref(), self.resource_inputs.get(&res.id)) {
                            (Some(b), Some(i)) => b.inputs(i),
                            _ => String::new(),
                        };
                    let check =
                        approved.check_dispatch(&res.id, applied.as_deref(), &inputs_digest);
                    match check {
                        Ok(g) => ab1_gate = Some(g),
                        Err(msg) => {
                            let mut r = failed_result_from_error(&res, &SinterError::apply(msg));
                            r.change = Change::None;
                            r.execution = Execution::Failed;
                            stopped = true;
                            stop_sensitive = false;
                            stop_reason = r.reason.clone();
                            results.insert(res.id.clone(), out_results.len());
                            out_results.push(r);
                            continue;
                        }
                    }
                }
            }
            // v1.18.0 R1 (design §13.3): a producer some resource reads is
            // observed right before it (read-only). In plan the observation
            // is left Unknown when an earlier planned change may alter it.
            let observe_register = self.observes_register(&res);
            if observe_register {
                let stale = self.opts.mode == Mode::Plan
                    && out_results.iter().enumerate().any(|(i, pr)| {
                        (pr.change != Change::None
                            || pr.is_unknown_dependency()
                            || pr.execution == Execution::Failed)
                            && crate::registers::stale_by(&self.model.resources[order[i]], &res)
                    });
                let o = if stale {
                    None
                } else {
                    Some(self.register_observe(&res))
                };
                self.register_observed.insert(res.id.clone(), o);
            }
            self.fs.set_stats_scope(scope_label(&res.type_));
            let _ = self.fs.take_writable_used();
            if self.opts.mode == Mode::Apply {
                self.dispatched.push(*ridx);
            }
            let expect_change = ab1_gate.as_ref().map(|g| g.allow_mutation);
            self.fs.set_approval_gate(ab1_gate);
            self.owed_before(&res);
            let dispatched = self.dispatch_resource(&res, item.as_ref());
            let dispatched = self.defer_missing_getfattr(&res, dispatched);
            let tripped = self.fs.approval_gate_tripped();
            self.fs.set_approval_gate(None);
            let mut rr = match dispatched {
                Ok(r) => r,
                Err(e) => {
                    if self.opts.mode == Mode::Plan {
                        // Any failure to complete observation safely in plan is
                        // a plan error (exit 4).
                        return Err(SinterError::plan(e.message));
                    }
                    failed_result_from_error(&res, &e)
                }
            };
            // AB1: the approval planned no change for this resource and the
            // target refused the mutation it asked for; nothing was changed
            // for it (the gate refuses the first permit).
            if tripped {
                let msg = crate::approved_plan::refusal(
                    &res.id,
                    "no_change_approved",
                    "no change was approved for it, but the apply would change it",
                );
                rr = failed_result_from_error(&res, &SinterError::apply(msg));
                rr.change = Change::None;
                rr.execution = Execution::Failed;
            } else if expect_change == Some(true)
                && rr.change == Change::None
                && rr.execution != Execution::Failed
            {
                rr.notes.push(
                    "the approval planned a change for this resource; none was needed at apply"
                        .to_string(),
                );
            }
            // DESIGN §63.2: a result that relied on the allowance
            // writable-parent says so, in plan and apply, text and JSON, and
            // the run lists the allowance (v1.22.0).
            if let Some(d) = self.fs.take_writable_used() {
                rr.notes.push(crate::targetfs::writable_parent_note(&d));
                let reason = if res.sensitive || res.derived_sensitive {
                    "the parent directory is writable by other accounts".to_string()
                } else {
                    format!("parent {} is writable by other accounts", d)
                };
                self.use_allowance(&res, crate::allowance::RiskRule::WritableParent, &reason);
            }
            // v1.18.0 R1: and observed again right after it, in apply.
            if observe_register
                && self.opts.mode == Mode::Apply
                && !rr.is_failure()
                && !rr.is_indeterminate()
            {
                let o = self.register_observe(&res);
                self.register_result.insert(res.id.clone(), o);
            }
            self.redetect_after_attr_package(&res, &mut rr);
            let is_stop = rr.is_failure() || rr.is_indeterminate();
            if is_stop {
                stopped = true;
                if rr.is_indeterminate() {
                    stop_outcome = StageOutcome::Indeterminate;
                }
                stop_sensitive = rr.sensitive || res.sensitive || res.derived_sensitive;
                stop_reason = Some(rr.reason.clone().unwrap_or_else(|| {
                    if rr.is_indeterminate() {
                        "resource became indeterminate".into()
                    } else {
                        "resource failed".into()
                    }
                }));
            }
            if !is_stop && rr.change == Change::Changed && rr.execution == Execution::Succeeded {
                self.manager.changed_ids.insert(res.id.clone());
            }
            // Queue handler notifications for definitely-changed verified resources.
            let queue = !is_stop
                && rr.change == Change::Changed
                && rr.execution == Execution::Succeeded
                && rr.verification != Verification::Failed
                && rr.verification != Verification::Unknown;
            self.owed_after(&res, &rr, queue, &order[pos + 1..]);
            if queue {
                for h in &res.notify {
                    let entry = notified.entry(h.clone()).or_insert(false);
                    *entry = *entry || res.sensitive;
                    notifiers.entry(h.clone()).or_default().push(res.id.clone());
                }
            }
            // F4 §11.3: a change (made, or planned) of a resource that the
            // invalidation table names makes those facts stale for the rest
            // of the run.
            if matches!(rr.change, Change::Changed | Change::Possible) {
                for name in crate::facts::invalidated_by(&res.type_) {
                    self.facts.mark_stale(*name, &res.id);
                }
                // v1.18.0 F3 (§11.3): and the probes it may affect.
                self.facts
                    .probes
                    .invalidate(&res.type_, res.path.as_deref(), &res.id);
            }
            if self.opts.mode == Mode::Apply
                && !(rr.execution == Execution::Succeeded && rr.change == Change::None)
            {
                self.acted.insert(*ridx);
            }
            results.insert(res.id.clone(), out_results.len());
            out_results.push(rr);
            let _ = pos;
        }
        stage.end(if stopped {
            stop_outcome
        } else if plan_error_recorded {
            StageOutcome::Failed
        } else {
            StageOutcome::Completed
        });
        // plugin-platform §6.1.1: every result of a resource expanded from a
        // plugin names its plugin resource.
        for r in out_results.iter_mut() {
            if let Some(o) = self
                .model
                .resources
                .iter()
                .find(|m| m.id == r.id)
                .and_then(|m| m.plugin_origin.as_ref())
            {
                r.notes.push(o.provenance_note());
            }
        }

        // O-1: the end of the resource stage is recorded too. When that
        // record (or any earlier one) failed, the run stops like a failure:
        // no handlers, no manager synchronization (`StopControl`).
        if self.opts.mode == Mode::Apply
            && self
                .stop
                .as_ref()
                .is_some_and(|st| st.record_failure.load(std::sync::atomic::Ordering::SeqCst))
        {
            stopped = true;
            cancelled = false;
        }
        // A cancellation alone does not stop the handlers of applied changes
        // or the manager synchronization, unless it says so (ADR 0005 §4.5).
        let skip = self
            .stop
            .as_ref()
            .map(|s| s.skip_handlers.load(std::sync::atomic::Ordering::SeqCst))
            .unwrap_or(true);
        let stopped = stopped && !(cancelled && !skip);
        let mut handlers_run = Vec::new();
        let mut handlers_pending = Vec::new();
        self.fs.set_stats_scope("handler");
        self.owed_made(&[]);
        // Handlers an earlier run lost join those of this run.
        for (id, sensitive) in self.owed_due(stopped, &notified, &notifiers) {
            *notified.entry(id).or_insert(false) |= sensitive;
        }
        if self.opts.mode == Mode::Plan {
            // Plan never executes handlers; every notified handler is reported
            // as pending (would-run) without touching the target.
            for id in notified.keys() {
                handlers_pending.push(id.clone());
            }
        } else if !stopped {
            // Handler phase in declaration order.
            let mut ids: Vec<&String> = notified.keys().collect();
            ids.sort_by_key(|id| {
                self.model
                    .handler_index
                    .get(*id)
                    .copied()
                    .unwrap_or(usize::MAX)
            });
            let mut hstopped = false;
            let mut hstop_reason: Option<String> = None;
            let mut hstop_outcome = StageOutcome::Failed;
            // No handler queued means no handler stage.
            let mut hstage = (!ids.is_empty())
                .then(|| StageTracker::start(&*progress, Stage::Handlers, Some(ids.len())));
            for id in ids {
                let hi = self.model.handler_index[id];
                let mut h = self.model.handlers[hi].clone();
                // A handler queued by a sensitive resource is treated as
                // sensitive for presentation purposes.
                if *notified.get(id).unwrap_or(&false) {
                    h.sensitive = true;
                }
                if hstopped {
                    handlers_pending.push(id.clone());
                    let _ = hstop_reason.take();
                    continue;
                }
                if let Some(s) = hstage.as_mut() {
                    s.item_started(Some(ItemRef::handler(&h.id)));
                }
                let action = h.action_label();
                // AB1: a handler the approval neither listed nor could have
                // listed (a notifier approved as `possible`) does not run.
                if let Some(ap) = self.approved.as_ref() {
                    let by = notifiers.get(id).map(Vec::as_slice).unwrap_or(&[]);
                    if !ap.allows_handler(id, by) {
                        let hr = HandlerResult {
                            id: h.id.clone(),
                            kind: h.kind,
                            service: h.service.clone(),
                            action: action.to_string(),
                            state: HandlerOutcomeState::Failed,
                            reason: Some(crate::approved_plan::refusal(
                                &h.id,
                                "handler_not_approved",
                                "this handler is not in the approved plan and nothing approved as a possible change notified it",
                            )),
                            sensitive: h.sensitive,
                            provenance: None,
                        };
                        hstopped = true;
                        hstop_reason = hr.reason.clone();
                        handlers_run.push(hr);
                        continue;
                    }
                }
                // Outer errors must not discard already-processed resources or
                // pending handler information. Convert them into a handler
                // outcome and continue building the report.
                let hr = match self.run_handler(&h) {
                    Ok(hr) => hr,
                    Err(e) => {
                        let state = if e.kind == crate::error::ErrorKind::Indeterminate {
                            HandlerOutcomeState::Indeterminate
                        } else {
                            HandlerOutcomeState::Failed
                        };
                        HandlerResult {
                            id: h.id.clone(),
                            kind: h.kind,
                            service: h.service.clone(),
                            action: action.to_string(),
                            state,
                            reason: Some(e.message.clone()),
                            sensitive: h.sensitive,
                            provenance: None,
                        }
                    }
                };
                let stop = matches!(
                    hr.state,
                    HandlerOutcomeState::Failed | HandlerOutcomeState::Indeterminate
                );
                if stop {
                    hstopped = true;
                    if hr.state == HandlerOutcomeState::Indeterminate {
                        hstop_outcome = StageOutcome::Indeterminate;
                    }
                    hstop_reason = hr.reason.clone();
                }
                self.owed_handler_ran(&hr);
                handlers_run.push(hr);
            }
            if let Some(s) = hstage {
                s.end(if hstopped {
                    hstop_outcome
                } else {
                    StageOutcome::Completed
                });
            }
        } else {
            for id in notified.keys() {
                handlers_pending.push(id.clone());
            }
        }

        // AUDIT-P3 M-2: publications whose reload handler never reloaded.
        let (restore_floor, restore_unknown) = if self.opts.mode == Mode::Apply {
            let cause = if stopped && cancelled {
                "the run was cancelled and the handlers were skipped"
            } else if stopped {
                "the run stopped before the handlers"
            } else {
                "an earlier handler failed"
            };
            self.restore_unrun_handlers(&mut out_results, &handlers_run, cause)
        } else {
            (false, false)
        };
        // RECHECK-P3 R-L1 (v1.18.0 P4): a published-then-restored config
        // resource keeps change/verification of its publication step, and
        // its reason says it was reverted (or not), in the existing optional
        // `reason` key (no JSON key or enum value changes).
        for r in out_results.iter_mut() {
            if let Some(m) = self.restore_marks.remove(&r.id) {
                r.reason = Some(match r.reason.take() {
                    Some(old) if !old.is_empty() => format!("{}; {}", m, old),
                    _ => m,
                });
            }
        }

        // Manager synchronization at the end of the run (apply), or the
        // projection of it (plan). Skipped after any stop: a failed run never
        // starts new work, it reports what was left unsynchronized.
        let run_stopped = stopped
            || handlers_run.iter().any(|h| {
                matches!(
                    h.state,
                    HandlerOutcomeState::Failed | HandlerOutcomeState::Indeterminate
                )
            });
        self.fs.set_stats_scope("manager");
        let plan_carry = (self.opts.mode == Mode::Plan)
            .then(|| self.export_plan_carry(seed, &order, &out_results));
        self.manager_finish(run_stopped);
        let manager_failed =
            self.opts.mode == Mode::Apply && self.manager.reloads.iter().any(|m| m.is_failure());
        let manager_indeterminate = self.opts.mode == Mode::Apply
            && self.manager.reloads.iter().any(|m| m.is_indeterminate());

        let handler_failed = handlers_run
            .iter()
            .any(|h| h.state == HandlerOutcomeState::Failed);
        let handler_indeterminate = handlers_run
            .iter()
            .any(|h| h.state == HandlerOutcomeState::Indeterminate);

        let status = if self.opts.mode == Mode::Plan {
            if out_results
                .iter()
                .any(|r| r.is_failure() || r.is_indeterminate())
            {
                AggregateStatus::PlanError
            } else {
                AggregateStatus::Success
            }
        } else if handler_indeterminate
            || manager_indeterminate
            || restore_unknown
            || out_results.iter().any(|r| r.is_indeterminate())
        {
            AggregateStatus::Indeterminate
        } else if handler_failed
            || manager_failed
            || restore_floor
            || self.owed_left()
            || out_results.iter().any(|r| r.is_failure())
        {
            AggregateStatus::ApplyFailed
        } else {
            AggregateStatus::Success
        };

        let handlers_owed = self.owed_report();
        // The last command of the run has been sent. A lock that was lost, or
        // whose release was not confirmed, leaves the result open.
        let mut status = status;
        if let Some(l) = self.host_lock.as_mut() {
            if let Some(end) = self.fs.release_apply_lock() {
                l.end = end;
            }
            if l.end == crate::applylock::LockEnd::Lost {
                status = AggregateStatus::Indeterminate;
            }
        }
        let commands = self.fs.log();
        let fake_fs = self.fs.fake_fs();
        let fake_pg = self.fs.fake_pg();
        let manager_reloads = std::mem::take(&mut self.manager.reloads);
        let approval_snapshot = match self.snapshot_use {
            SnapshotUse::ApprovalReplan => {
                Some(crate::approval_snapshot::ApprovalSnapshot::from_replan(
                    self.fact_snapshot.clone(),
                    &self.model,
                    self.controller_secrets.clone(),
                )?)
            }
            _ => None,
        };
        let binding_kind = self.binding.as_ref().map(|b| b.kind());
        let applied_digests = binding_kind.map(|_| std::mem::take(&mut self.applied_digests));
        let allowance_notes = crate::allowance::run_notes(
            self.model
                .resources
                .iter()
                .map(|r| (r.id.split('[').next().unwrap_or(&r.id), &r.accept_risk)),
            &self.accept_risk,
        );
        Ok(RunReport {
            host_lock: self.host_lock.take(),
            handlers_owed,
            allowances: std::mem::take(&mut self.allowances_used),
            allowance_notes,
            target_notices: std::mem::take(&mut self.target_notices),
            approval_snapshot,
            applied_digests,
            binding_kind,
            resources: out_results,
            handlers_run,
            handlers_pending,
            facts: self.facts.clone(),
            fact_snapshot: self.fact_snapshot.clone(),
            resource_inputs: std::mem::take(&mut self.resource_inputs),
            conditions: std::mem::take(&mut self.conditions),
            status,
            commands,
            backup,
            manager_reloads,
            fake_fs,
            fake_pg,
            plan_carry,
            install_options: std::mem::take(&mut self.install_options),
            package_effects: std::mem::take(&mut self.package_effects),
            install_weak_deps_cli: self.install_weak_deps_cli,
        })
    }

    /// What this plan and the recipes before it may change on this host, for
    /// the plan of the next recipe of the bundle (DESIGN §49.1). `seed` is
    /// what the earlier recipes carried in. Every resource of this recipe is
    /// recorded, named with its recipe so a later message can say where the
    /// change comes from.
    fn export_plan_carry(
        &self,
        seed: PlannedEffects,
        order: &[usize],
        results: &[ResourceResult],
    ) -> PlanCarry {
        let label = self.carry.as_ref().map(|(_, l)| l.as_str());
        let named = |id: &str| match label {
            Some(l) => format!("{} (recipe {})", id, l),
            None => id.to_string(),
        };
        let mut out = seed;
        for (pos, r) in results.iter().enumerate() {
            let Some(res) = order.get(pos).map(|i| &self.model.resources[*i]) else {
                continue;
            };
            let mut res = res.clone();
            res.id = named(&res.id);
            // v1.22.0 P2D-F04.
            if out.attr_install.is_none() {
                out.attr_install = self.plan_attr_install(&res, r, out.opaque.is_some());
            }
            out.record(&res, r);
            // As for accounts: only an installation plan observed the need
            // for, never a package whose result is unknown.
            if res.type_ == "package"
                && literally_present(&res)
                && r.change != Change::None
                && !r.unknown
                && out.prior_package_install.is_none()
            {
                out.prior_package_install = Some(res.id.clone());
            }
        }
        // Paths the plan itself added (the parents a `directory` with
        // `parents: true` creates, DESIGN §49.3) are changes of this recipe
        // too.
        for (path, id) in &self.planned.paths {
            if !out.paths.iter().any(|(p, _)| p == path) {
                out.paths.push((path.clone(), named(id)));
            }
        }
        // A guarded command that may run after all (`guarded_command_may_run`)
        // is opaque without a result that says so.
        if out.opaque.is_none() {
            if let Some(id) = &self.planned.opaque {
                out.opaque = Some(named(id));
            }
        }
        if out.prior_manager_input.is_none() && !self.manager.pending.is_empty() {
            out.prior_manager_input = Some(match label {
                Some(l) => format!("recipe {}", l),
                None => "an earlier recipe".to_string(),
            });
        }
        PlanCarry { effects: out }
    }

    /// Evaluate a resource's `when` condition. Returns:
    /// Some(true)  -> proceed
    /// Some(false) -> skipped_by_condition
    /// None        -> Unknown
    pub(crate) fn eval_condition(
        &self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
    ) -> Result<Option<bool>> {
        self.eval_condition_reason(res, item).map(|(v, _)| v)
    }

    /// [`Self::eval_condition`] and, for Unknown, the recorded reason (for
    /// example `fact_unavailable`, F1). The reason never changes the result.
    pub(crate) fn eval_condition_reason(
        &self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
    ) -> Result<(Option<bool>, Option<crate::expressions::UnknownInfo>)> {
        self.eval_condition_recorded(res, item).0
    }

    /// [`Self::eval_condition_reason`] and the record of the condition
    /// (v1.18.0 W1, design §12.3; `None` without a `when`): its four-way
    /// result, the reason code of an unknown or error result, and the names
    /// it reads (withheld when the resource or a value it read is
    /// sensitive).
    #[allow(clippy::type_complexity)]
    pub(crate) fn eval_condition_recorded(
        &self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
    ) -> (
        Result<(Option<bool>, Option<crate::expressions::UnknownInfo>)>,
        Option<crate::result::ConditionRecord>,
    ) {
        use crate::result::{ConditionRecord, ConditionResult};
        let Some(w) = &res.when else {
            return (Ok((Some(true), None)), None);
        };
        let mut sensitive = res.sensitive || res.derived_sensitive;
        let mut inputs = BTreeSet::new();
        if let Ok(e) = parse_expr(w) {
            e.input_names(&mut inputs);
        }
        let mut value_sensitive = false;
        let outcome = self.eval_condition_inner(res, item, &mut value_sensitive);
        sensitive = sensitive || value_sensitive;
        let (result, reason) = match &outcome {
            Ok((Some(true), _)) => (ConditionResult::True, None),
            Ok((Some(false), _)) => (ConditionResult::False, None),
            Ok((None, info)) => (
                ConditionResult::Unknown,
                Some(
                    info.as_ref()
                        .map(|i| i.reason.code())
                        .unwrap_or("unknown_value")
                        .to_string(),
                ),
            ),
            Err((_, code)) => (ConditionResult::Error, Some(code.clone())),
        };
        let record = ConditionRecord {
            result,
            reason,
            inputs: inputs.into_iter().collect(),
            sensitive,
        };
        (outcome.map_err(|(e, _)| e), Some(record))
    }

    /// The evaluation of a resource's `when`; an error carries its reason
    /// code (the safe category of the expression error).
    #[allow(clippy::type_complexity)]
    fn eval_condition_inner(
        &self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
        value_sensitive: &mut bool,
    ) -> std::result::Result<
        (Option<bool>, Option<crate::expressions::UnknownInfo>),
        (SinterError, String),
    > {
        let code = |e: &crate::expressions::ExprError| e.category().replace(' ', "_");
        let scope = self.scope(item, None, None);
        match &res.when {
            None => Ok((Some(true), None)),
            Some(w) => {
                // Sensitive conditions keep expression contents out of
                // diagnostics: parser/eval errors reduce to safe categories.
                let sensitive = res.sensitive || res.derived_sensitive;
                let expr = parse_expr(w).map_err(|e| {
                    let c = code(&e);
                    if sensitive {
                        (
                            SinterError::plan(format!(
                                "{}: invalid when expression (value redacted): {}",
                                res.id,
                                e.category()
                            )),
                            c,
                        )
                    } else {
                        (
                            SinterError::plan(format!(
                                "{}: invalid when expression: {}",
                                res.id, e
                            )),
                            c,
                        )
                    }
                })?;
                match eval_boolean(&expr, &scope) {
                    Ok(v) => {
                        *value_sensitive = v.sensitive;
                        match v.val {
                            None => Ok((None, v.reason)),
                            Some(Value::Bool(b)) => Ok((Some(b), None)),
                            Some(_) => Err((
                                SinterError::plan(format!(
                                    "{}: when did not produce a boolean",
                                    res.id
                                )),
                                "type_error".to_string(),
                            )),
                        }
                    }
                    Err(e) => {
                        let c = code(&e);
                        if sensitive {
                            Err((
                                SinterError::plan(format!(
                                    "{}: when evaluation error (value redacted): {}",
                                    res.id,
                                    e.category()
                                )),
                                c,
                            ))
                        } else {
                            Err((
                                SinterError::plan(format!(
                                    "{}: when evaluation error: {}",
                                    res.id, e
                                )),
                                c,
                            ))
                        }
                    }
                }
            }
        }
    }

    /// Dispatch a resource whose condition is true. The condition must already
    /// have been evaluated by the caller.
    pub(crate) fn dispatch_resource(
        &mut self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
    ) -> Result<ResourceResult> {
        // v1.18.0 P1 (plugin-platform §2, discover-enroll E-6): a resource of
        // a format-2 type, or expanded from one, runs only on a target one of
        // the type's OS profiles matches. Otherwise it fails here like any
        // failed resource (fail-fast applies), with no change and nothing run
        // for it; the plugin itself is not refused.
        if let Some(why) = self.plugin_os_refusal(res) {
            return Ok(failed_result_from_error(res, &SinterError::apply(why)));
        }
        // FS-3: a resource starts as the invocation's own identity; a path in
        // another account's tree makes its walk switch (and only its walk).
        self.fs.clear_identity();
        self.fs.set_redact(res.sensitive || res.derived_sensitive);
        // DESIGN §63.2: only these types publish or remove a whole file
        // through the staging script; any other type is refused in a listed
        // directory others can write to, with its name in the reason.
        self.fs.set_writable_use(writable_use_for(&res.type_));
        // v1.22.0 P2A-01: `--install-weak-deps` never reaches a plugin type
        // (its operations have their own validated argv); recorded so the
        // output can say so.
        if self.install_weak_deps_cli.is_some() && crate::plugin::run::is_plugin_type(&res.type_) {
            self.note_install_weak_deps_not_applied(
                res,
                crate::result::InstallOptionStatus::NotAppliedPluginType,
            );
        }
        // v1.22.0 (DESIGN §1.6): the exception of §63 only for a resource that
        // declares writable-parent in a run that enables it.
        self.fs.set_writable_allowance(
            self.allowance_state(res, crate::allowance::RiskRule::WritableParent),
        );
        let outcome = match res.type_.as_str() {
            "file" => self.run_file(res, item),
            "directory" => self.run_directory(res, item),
            "link" => self.run_link(res, item),
            "template" => self.run_template(res, item),
            "command" => self.run_command(res, item),
            "package" => self.run_package(res, item),
            "service" => self.run_service(res, item),
            "systemd_timer" => self.run_systemd_timer(res, item),
            "file_merge" => self.run_file_merge(res, item),
            "ini_file" => self.run_ini_file(res, item),
            "nm_connection" => self.run_nm_connection(res, item),
            "dnf_repository" => self.run_dnf_repository(res, item),
            "dnf_module" => self.run_dnf_module(res, item),
            "crypto_policy" => self.run_crypto_policy(res, item),
            "sysctl" => self.run_sysctl(res, item),
            "hostname" => self.run_hostname(res, item),
            "timezone" => self.run_timezone(res, item),
            "selinux_boolean" => self.run_selinux_boolean(res, item),
            "selinux_fcontext" | "selinux_port" => self.run_selinux_rule(res, item),
            "locale" => self.run_locale(res, item),
            "kernel_module" => self.run_kernel_module(res, item),
            "tuned" => self.run_tuned(res, item),
            "group" => self.run_group(res, item),
            "user" => self.run_user(res, item),
            "postgresql_role" => self.run_postgresql_role(res, item),
            // Resource Plugin types (DESIGN §38): only types an enabled,
            // verified plugin provides were frozen.
            t if crate::plugin::run::is_plugin_type(t) => self.run_plugin(res, item),
            other => Err(SinterError::schema(format!(
                "{}: unknown resource type {}",
                res.id, other
            ))),
        };
        // v1.19.0 OD-4 (c): name-service answers under another name, drained
        // before `clear_identity` drops them.
        let nss = self.fs.take_nss_mismatches();
        let labels = self.fs.take_label_notes();
        self.fs.clear_identity();
        self.fs.set_redact(false);
        self.fs
            .set_writable_use(crate::targetfs::WritableUse::Refuse(
                crate::targetfs::DEFAULT_WRITABLE_OPERATION,
            ));
        self.fs
            .set_writable_allowance(crate::allowance::AllowState::Neither);
        match outcome {
            Ok(mut r) => {
                // V19-MIG-20 F-13: plan and apply repeat the privileged
                // entries of a restore recipe (design §8.4), for any recipe.
                if r.change != Change::None {
                    r.warnings.extend(privileged_warnings(res));
                }
                let (w, n) = nss_mismatch_output(res, &nss);
                r.warnings.extend(w);
                r.notes.extend(n);
                r.notes.extend(labels);
                // FS-0d: packages, users and groups can only be changed by
                // root. Say so in plan when the target user is not root and
                // `--sudo` was not given. A note only: plan neither runs sudo
                // nor probes for it, and no status or exit code changes.
                if self.opts.mode == Mode::Plan
                    && r.change == Change::Changed
                    && matches!(
                        res.type_.as_str(),
                        "package"
                            | "user"
                            | "group"
                            | "systemd_timer"
                            | "nm_connection"
                            | "dnf_module"
                            | "crypto_policy"
                            | "sysctl"
                            | "hostname"
                            | "timezone"
                            | "selinux_boolean"
                            | "locale"
                            | "kernel_module"
                            | "tuned"
                    )
                    && !self.fs.runs_as_root()
                {
                    r.notes.push(format!(
                        "needs root: changing a {} requires root privilege; the target user is uid {} and --sudo was not given, so apply will fail unless the connection is root or --sudo is used",
                        res.type_,
                        self.fs.target_uid()
                    ));
                }
                Ok(r)
            }
            Err(e) if e.kind == crate::error::ErrorKind::Unknown => {
                if self.opts.mode == Mode::Plan {
                    let mut r = unknown_result(res);
                    r.reason = Some(e.message);
                    Ok(r)
                } else {
                    Err(SinterError::apply(format!(
                        "{}: a required runtime value is Unknown during apply: {}",
                        res.id, e.message
                    )))
                }
            }
            Err(e) => Err(e),
        }
    }

    /// `os_unsupported: …` when the resource is subject to a format-2 type's
    /// OS profiles and none matches this target's facts (pure lookup, E-2).
    /// A resource expanded from a plugin whose OS support cannot be resolved
    /// (the plugin, the type or its profiles missing from the model) is
    /// refused too: never "no OS restriction" (fail closed).
    pub(crate) fn plugin_os_refusal(&self, res: &FrozenResource) -> Option<String> {
        let facts = crate::plugin::osprofile::HostFacts::of(&self.facts);
        if let Some(origin) = &res.plugin_origin {
            let support = self
                .model
                .plugins
                .as_deref()
                .and_then(|set| set.os_support(&res.type_, Some(origin)));
            return match support {
                Some(s) => s.select(facts).err(),
                None => Some(crate::plugin::reason::ReasonCode::OsUnsupported.msg(format!(
                    "the OS support of plugin type {} ({}@{}) this resource was expanded from cannot be resolved",
                    origin.plugin_type, origin.plugin_id, origin.plugin_version
                ))),
            };
        }
        if !crate::plugin::run::is_plugin_type(&res.type_) {
            return None;
        }
        let set = self.model.plugins.as_deref()?;
        let support = set.os_support(&res.type_, None)?;
        let profile = match support.select(facts) {
            Ok(p) => p,
            Err(e) => return Some(e),
        };
        // v1.18.0 P3: a `path_under` value must be below the root of the
        // profile this target selected (fields.rs, per-host root).
        let info = set.plugins().iter().find_map(|p| p.type_info(&res.type_))?;
        if !info.has_path_fields() {
            return None;
        }
        match info.check_values(&res.with, &res.id) {
            Ok(values) => info.check_host_paths(&values, profile).err(),
            Err(e) => Some(e.message),
        }
    }

    /// Whether this run writes or checks an approval binding: a plan that
    /// writes an approval request, an approval path's re-plan, or its apply
    /// (v1.18.0 F3, W1).
    pub(crate) fn approval_path(&self) -> bool {
        self.binding.is_some()
            || self
                .risk
                .ctx
                .as_ref()
                .is_some_and(|c| c.approval.is_some() || c.expect_host_key.is_some())
    }

    /// Whether this producer's register is read and its type has observed
    /// fields (v1.18.0 R1): only then is it observed.
    pub(crate) fn observes_register(&self, res: &FrozenResource) -> bool {
        res.register
            .as_ref()
            .is_some_and(|r| self.registers_read.contains(r))
            && !crate::registers::observed_fields(&res.type_).is_empty()
    }

    /// The `registers.<name>` view of a processed producer (v1.18.0 R1).
    pub(crate) fn register_view(
        &self,
        r: &ResourceResult,
        res: &FrozenResource,
    ) -> BTreeMap<String, EvalVal> {
        use crate::expressions::UnknownReason as U;
        use crate::registers::Part;
        let plan = self.opts.mode == Mode::Plan;
        let ran = r.disposition == Disposition::Normal;
        let observed = match self.register_observed.get(&res.id) {
            Some(Some(o)) => Part::Taken(o),
            Some(None) => Part::Unknown(U::ApplyTimeValue),
            None if !ran => Part::NotRun,
            None if plan => Part::Unknown(U::ApplyTimeValue),
            None => Part::Unknown(U::RegisterFieldUnavailable),
        };
        let result = match self.register_result.get(&res.id) {
            _ if !ran => Part::NotRun,
            _ if plan => Part::Unknown(U::ApplyTimeValue),
            Some(o) => Part::Taken(o),
            None => Part::Unknown(U::RegisterFieldUnavailable),
        };
        let command = res
            .register
            .as_ref()
            .and_then(|n| self.command_registers.get(n));
        crate::registers::view(r, res, plan, observed, result, command)
    }

    pub(crate) fn scope<'a>(
        &'a self,
        item: Option<&'a EvalVal>,
        result: Option<&'a BTreeMap<String, EvalVal>>,
        template: Option<&'a BTreeMap<String, EvalVal>>,
    ) -> Scope<'a> {
        Scope {
            vars: Some(&self.vars),
            absent_vars: Some(&self.absent_vars),
            facts: Some(&self.facts),
            // v1.18.0 R1: like resource results, never on an approval path.
            registers: (!self.approval_path()).then_some(&self.registers),
            // v1.18.0 W1: never on an approval path (refused before contact;
            // a reference that got this far is an error, never a value).
            resources: (!self.approval_path()).then_some(&self.resource_views),
            item,
            result,
            template,
            unresolved: None,
        }
    }

    pub(crate) fn eval_with<'a>(
        &'a self,
        res: &FrozenResource,
        item: Option<&'a EvalVal>,
    ) -> Result<BTreeMap<String, EvalVal>> {
        let scope = self.scope(item, None, None);
        let mut out = BTreeMap::new();
        // Sensitive resources (or values derived from sensitive sources)
        // never leak raw expression contents through evaluation errors.
        let sensitive = res.sensitive || res.derived_sensitive;
        for (k, v) in &res.with {
            let ev = eval_value_interpolated(v, &scope).map_err(|e| {
                if sensitive {
                    SinterError::apply(format!(
                        "{}: cannot evaluate with.{} (value redacted): {}",
                        res.id,
                        k,
                        e.category()
                    ))
                } else {
                    SinterError::apply(format!("{}: cannot evaluate with.{}: {}", res.id, k, e))
                }
            })?;
            out.insert(k.clone(), ev);
        }
        // v1.20.0: a `mode` written as an expression was resolved and checked
        // when the recipe was loaded; only that value is ever applied.
        if res.mode_is_expression()
            && !matches!((&res.mode, out.get("mode").and_then(|v| v.val.as_ref())),
                (Some(a), Some(b)) if a == b)
        {
            return Err(SinterError::apply(format!(
                "{}: mode differs from the one resolved when the recipe was loaded",
                res.id
            )));
        }
        Ok(out)
    }

    /// Run one notified handler. The type decides how, and the match has no
    /// default arm: a new handler type does not compile until it says how it
    /// runs. The three types share one executor, one mutation permit and one
    /// result shape; none of them runs through a shell.
    fn run_handler(&mut self, h: &crate::model::FrozenHandler) -> Result<HandlerResult> {
        match h.kind {
            crate::ir::HandlerKind::Service => self.run_service_handler(h),
            crate::ir::HandlerKind::CaTrust => {
                let (state, why) = self.handler_ca_trust(h)?;
                Ok(program_handler_result(h, state, why))
            }
            crate::ir::HandlerKind::Command => {
                let (state, why) = self.handler_command(h)?;
                Ok(program_handler_result(h, state, why))
            }
            crate::ir::HandlerKind::Plugin => self.run_plugin_handler(h),
        }
    }

    fn run_service_handler(&mut self, h: &crate::model::FrozenHandler) -> Result<HandlerResult> {
        let action = h.action_label();
        self.manager.last_handler_failure = None;
        let outcome = self.handler_service(h, action)?;
        let detail = self
            .manager
            .last_handler_failure
            .take()
            .map(|m| format!(": {}", m))
            .unwrap_or_default();
        let reason = match outcome {
            HandlerOutcomeState::Failed => Some(format!(
                "handler {} for service {} {}{}",
                h.id, h.service, "failed", detail
            )),
            HandlerOutcomeState::Indeterminate => Some(format!(
                "handler {} for service {} became indeterminate{}",
                h.id, h.service, detail
            )),
            _ => None,
        };
        Ok(HandlerResult {
            id: h.id.clone(),
            kind: h.kind,
            service: h.service.clone(),
            action: action.to_string(),
            state: outcome,
            reason,
            sensitive: h.sensitive,
            provenance: None,
        })
    }
}

/// The result of a handler that runs a program (`ca_trust`, `command`): its
/// outcome is the program's exit status, so the report says only that, with
/// the plain reason when it was not a success. There is no service to name.
fn program_handler_result(
    h: &crate::model::FrozenHandler,
    state: HandlerOutcomeState,
    why: Option<String>,
) -> HandlerResult {
    let why = why.unwrap_or_default();
    let reason = match state {
        HandlerOutcomeState::Failed => Some(format!(
            "handler {} ({}) failed: {}",
            h.id,
            h.kind.label(),
            why
        )),
        HandlerOutcomeState::Indeterminate => Some(format!(
            "handler {} ({}) became indeterminate: {}",
            h.id,
            h.kind.label(),
            why
        )),
        _ => None,
    };
    HandlerResult {
        id: h.id.clone(),
        kind: h.kind,
        service: h.service.clone(),
        action: h.action_label().to_string(),
        state,
        reason,
        sensitive: h.sensitive,
        provenance: None,
    }
}

/// DESIGN §63.2: what a resource of `type_` may do in a directory other
/// accounts can write to when the resource has the allowance writable-parent.
/// Only the types that publish or remove a whole regular file through the
/// staging script (`file`, `template`, `file_merge`) may; every other type is
/// refused there, named in the reason.
pub(crate) fn writable_use_for(type_: &str) -> crate::targetfs::WritableUse {
    use crate::targetfs::WritableUse;
    match type_ {
        "file" | "template" | "file_merge" => WritableUse::Publish,
        "directory" => WritableUse::Refuse("a directory"),
        "link" => WritableUse::Refuse("a link"),
        _ => WritableUse::Refuse("a resource of this type"),
    }
}

/// A fixed, non-sensitive label for the command statistics: the resource
/// type, never a name, path or any other recipe text.
pub(crate) fn scope_label(type_: &str) -> &'static str {
    match type_ {
        "file" => "file",
        "directory" => "directory",
        "link" => "link",
        "template" => "template",
        "command" => "command",
        "package" => "package",
        "service" => "service",
        "group" => "group",
        "user" => "user",
        _ => "other",
    }
}

/// Fixed text for a resource blocked by a failed sensitive resource: the
/// failing resource's own reason can name paths or values and is not copied.
const WITHHELD_SENSITIVE_STOP: &str =
    "an earlier sensitive resource failed (details withheld because they could name sensitive values)";

/// A dependency's reason as it may appear in a dependent's reason: withheld
/// when the dependency is sensitive.
fn dep_reason_text(dr: &ResourceResult) -> String {
    if dr.sensitive {
        "details withheld: the dependency is sensitive".to_string()
    } else {
        dr.reason.clone().unwrap_or_default()
    }
}

pub(crate) fn blocked_fail_fast(res: &FrozenResource) -> ResourceResult {
    ResourceResult {
        id: res.id.clone(),
        type_: res.type_.clone(),
        origin: res.origin.clone(),
        execution: Execution::NotRun,
        change: Change::None,
        verification: Verification::NotPerformed,
        disposition: Disposition::BlockedByFailFast,
        reason: None,
        unknown: false,
        sensitive: res.sensitive,
        diff: None,
        notes: Vec::new(),
        warnings: Vec::new(),
        handler_notifications: Vec::new(),
        membership_removals: Vec::new(),
        loop_index: res.loop_index,
    }
}

pub(crate) fn blocked_by_dependency(res: &FrozenResource, reason: &str) -> ResourceResult {
    ResourceResult {
        id: res.id.clone(),
        type_: res.type_.clone(),
        origin: res.origin.clone(),
        execution: Execution::NotRun,
        change: Change::None,
        verification: Verification::NotPerformed,
        disposition: Disposition::BlockedByDependency,
        reason: Some(reason.to_string()),
        unknown: false,
        sensitive: res.sensitive,
        diff: None,
        notes: Vec::new(),
        warnings: Vec::new(),
        handler_notifications: Vec::new(),
        membership_removals: Vec::new(),
        loop_index: res.loop_index,
    }
}

pub(crate) fn unknown_result(res: &FrozenResource) -> ResourceResult {
    ResourceResult {
        id: res.id.clone(),
        type_: res.type_.clone(),
        origin: res.origin.clone(),
        execution: Execution::NotRun,
        change: Change::None,
        verification: Verification::NotPerformed,
        disposition: Disposition::Normal,
        reason: None,
        unknown: true,
        sensitive: res.sensitive,
        diff: None,
        notes: Vec::new(),
        warnings: Vec::new(),
        handler_notifications: Vec::new(),
        membership_removals: Vec::new(),
        loop_index: res.loop_index,
    }
}

/// The `SINTER_OBSERVATION_BATCH` switch (DESIGN §69): `0`, `off`, `false`
/// or `no` turns observation batching off (a diagnostic and safety valve);
/// anything else, or nothing, leaves it on where it applies.
pub fn observation_batching_allowed() -> bool {
    !matches!(
        std::env::var("SINTER_OBSERVATION_BATCH").ok().as_deref(),
        Some("0" | "off" | "false" | "no")
    )
}

fn build_executor(opts: &RunOptions) -> Result<Executor> {
    if let Some(fake) = &opts.fake_target {
        return Ok(Executor::Fake(Box::new(
            crate::executor::FakeExecutor::new(fake.clone(), opts.sudo),
        )));
    }
    match &opts.target.ssh {
        None => Ok(Executor::Local(LocalExecutor::new(opts.sudo)?)),
        Some(s) => {
            let cfg = SshConfig::from(s);
            Ok(Executor::Ssh(SshExecutor::connect(&cfg, opts.sudo)?))
        }
    }
}

/// Take the lock on the target. `Ok` with a reason: this run has none, and
/// was allowed to go on without it.
pub(crate) fn take_host_lock(
    ex: &mut Executor,
    r: &crate::applylock::Request,
) -> Result<crate::applylock::HostLockReport> {
    let mut report = crate::applylock::HostLockReport::default();
    match ex.take_apply_lock(r) {
        Ok(previous) => report.previous = previous,
        Err(e) if r.allow_unavailable && e.code == Some(crate::applylock::UNAVAILABLE) => {
            report.unavailable = Some(crate::applylock::reason_of(&e));
        }
        Err(e) => return Err(e),
    }
    Ok(report)
}

/// Connect and do a trivial capability probe before we build TargetFs.
fn connect_and_prepare(mut ex: Executor, _sudo: bool) -> Result<Executor> {
    // argv-only probe: no shell is involved and no recipe data is present.
    let mut req = ExecRequest::new("/usr/bin/test");
    req.args = vec!["-r".to_string(), "/etc/os-release".to_string()];
    let home = match &ex {
        Executor::Local(l) => l.home.clone(),
        Executor::Ssh(s) => s.home.clone(),
        Executor::Fake(f) => f.home.clone(),
    };
    req.env = crate::resources::baseline_env(home);
    let out = ex.run(&req)?;
    if !out.is_success() {
        // A failure of the `sudo -n` wrapper is not a statement about the
        // target's operating system, and a silent `test` failure looks like a
        // silent wrapper failure: settle which it was before saying anything
        // (see `diagnose_sudo_probe_failure`).
        if ex.wraps_sudo() {
            return Err(crate::executor::diagnose_sudo_probe_failure(
                &mut ex, &req, &out,
            )?);
        }
        return Err(SinterError::connect(format!(
            "target does not appear to be a supported Linux system (/etc/os-release unreadable; exit={:?}, stderr={})",
            out.exit_code(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(ex)
}

/// ` (<code>: facts.<name>)` for an Unknown whose reason names a fact (F1,
/// F4); empty otherwise, so messages without such a reason are unchanged.
pub(crate) fn unknown_reason_text(info: Option<&crate::expressions::UnknownInfo>) -> String {
    use crate::expressions::UnknownReason as R;
    match info.map(|i| &i.reason) {
        Some(r @ R::FactUnavailable { fact, cause }) => {
            format!(" ({}: facts.{}, {})", r.code(), fact, cause)
        }
        Some(r @ R::FactStale { fact, by }) => {
            format!(" ({}: facts.{} after {} changed)", r.code(), fact, by)
        }
        // v1.18.0 F3: a probe that could not be taken, or that a change made
        // stale (`known after apply` in plan).
        Some(r @ R::ProbeUnavailable { probe, cause }) => {
            format!(" ({}: probes.{}, {})", r.code(), probe, cause)
        }
        Some(r @ R::ProbeStale { probe }) => match info.and_then(|i| i.known_after.as_deref()) {
            Some(by) => format!(
                " ({}: probes.{} after {} changed; known after apply)",
                r.code(),
                probe,
                by
            ),
            None => format!(" ({}: probes.{})", r.code(), probe),
        },
        _ => String::new(),
    }
}

fn gather_target_info(
    ex: &mut Executor,
    sudo: bool,
    start: std::time::Instant,
) -> Result<(Facts, u32, u32, String)> {
    let hostname = run_text(ex, "/bin/hostname", &[])?;
    let os_release = run_text(ex, "/bin/cat", &["/etc/os-release"])?;
    let arch_raw = run_text(ex, "/usr/bin/uname", &["-m"])?;
    let at = crate::facts::CollectedAt::since(start);
    let facts = Facts::from_required(&hostname, &os_release, &arch_raw, at)?;
    let (uid, gid, home) = ex.target_identity()?;
    let _ = sudo;
    Ok((facts, uid, gid, home))
}

/// The facts F1 adds (design §8.2): each query in `qs` once, batched when
/// the run batches its observations. Never an error: a query that cannot be
/// run or answers anything unexpected makes its facts unavailable (design
/// §8.2, §11.4), and the run goes on.
fn gather_extended_facts(
    fs: &mut TargetFs,
    facts: &mut Facts,
    qs: &[crate::facts::FactQuery],
    start: std::time::Instant,
) {
    fs.prefetch_facts(qs);
    for &q in qs {
        let answer = fs.fact_observe(q);
        let at = crate::facts::CollectedAt::since(start);
        facts.record_query(q, answer.as_ref(), at);
    }
}

/// What the apply of an approval path reads of the target before it uses
/// the re-plan's snapshot (SR1, design §11.8): `boot.id` (the F1 query; any
/// answer that is not a well-formed boot id is `None`) and the hostname
/// (the required fact, same command and bound as the collection).
fn read_host_identity(ex: &mut Executor) -> Result<(Option<String>, String)> {
    let hostname = run_text(ex, "/bin/hostname", &[])?;
    if hostname.len() > crate::facts::MAX_FACT_READ {
        return Err(SinterError::connect(format!(
            "target hostname is longer than {} bytes; facts cannot be collected",
            crate::facts::MAX_FACT_READ
        )));
    }
    let q = crate::facts::FactQuery::BootId;
    let (program, args) = q.argv();
    let mut req = ExecRequest::new(program);
    req.args = args;
    let boot = match ex.run(&req) {
        Ok(out) => crate::facts::interpret(q, &out)
            .into_iter()
            .find_map(|(n, st)| match (n, st) {
                (crate::facts::FactName::BootId, crate::facts::FactStatus::Ok(Value::Str(s))) => {
                    Some(s)
                }
                _ => None,
            }),
        Err(_) => None,
    };
    Ok((boot, hostname.trim().to_string()))
}

fn run_text(ex: &mut Executor, program: &str, args: &[&str]) -> Result<String> {
    let mut req = ExecRequest::new(program);
    req.args = args.iter().map(|s| s.to_string()).collect();
    let out = ex.run(&req)?;
    match out.completion {
        Completion::Exited(0) => Ok(String::from_utf8_lossy(&out.stdout).to_string()),
        _ => Err(SinterError::connect(format!(
            "target command {} failed during capability/fact collection",
            program
        ))),
    }
}

/// Deterministic execution order: dependencies first, ties broken by
/// declaration order (Kahn's algorithm with a min-heap on declaration index).
/// Also used by the Audit runner to preserve dependency ordering in reports
/// without inheriting Apply's gating.
pub(crate) fn execution_order(model: &Model) -> Result<Vec<usize>> {
    let index: BTreeMap<&str, usize> = model
        .resources
        .iter()
        .enumerate()
        .map(|(i, r)| (r.id.as_str(), i))
        .collect();
    let n = model.resources.len();
    let mut indegree = vec![0usize; n];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, r) in model.resources.iter().enumerate() {
        let mut seen = BTreeSet::new();
        for d in &r.depends_on {
            let di = *index.get(d.as_str()).ok_or_else(|| {
                SinterError::schema(format!("{}: unknown dependency {}", r.id, d))
            })?;
            if seen.insert(di) {
                indegree[i] += 1;
                dependents[di].push(i);
            }
        }
    }
    let mut ready: Vec<usize> = (0..n).filter(|i| indegree[*i] == 0).collect();
    ready.sort();
    let mut order = Vec::with_capacity(n);
    while let Some(&i) = ready.first() {
        ready.remove(0);
        order.push(i);
        for &d in &dependents[i] {
            indegree[d] -= 1;
            if indegree[d] == 0 {
                ready.push(d);
            }
        }
        ready.sort();
    }
    if order.len() != n {
        return Err(SinterError::schema("dependency graph contains a cycle"));
    }
    Ok(order)
}

// Allow targetfs construction with a pre-probed capability flag.
pub(crate) fn command_present(ex: &mut Executor, path: &str) -> Result<bool> {
    let mut req = ExecRequest::new("/usr/bin/test");
    req.args = vec!["-x".to_string(), path.to_string()];
    req.env = crate::resources::baseline_env(match ex {
        Executor::Local(l) => l.home.clone(),
        Executor::Ssh(s) => s.home.clone(),
        Executor::Fake(f) => f.home.clone(),
    });
    match ex.run(&req)?.completion {
        Completion::Exited(0) => Ok(true),
        Completion::Exited(_) => Ok(false),
        _ => Err(SinterError::connect(
            "could not determine target command availability",
        )),
    }
}

/// Build a truthful failure/indeterminate result for a resource-level error.
fn failed_result_from_error(res: &FrozenResource, e: &SinterError) -> ResourceResult {
    let indeterminate = e.kind == crate::error::ErrorKind::Indeterminate;
    ResourceResult {
        id: res.id.clone(),
        type_: res.type_.clone(),
        origin: res.origin.clone(),
        execution: if indeterminate {
            Execution::Indeterminate
        } else {
            Execution::Failed
        },
        change: match e.mutation {
            MutationState::None => {
                if indeterminate {
                    Change::Possible
                } else {
                    Change::None
                }
            }
            MutationState::Changed => Change::Changed,
            MutationState::Possible => Change::Possible,
        },
        verification: if indeterminate {
            Verification::Unknown
        } else {
            Verification::NotPerformed
        },
        disposition: Disposition::Normal,
        reason: Some(e.message.clone()),
        unknown: false,
        sensitive: res.sensitive || res.derived_sensitive,
        diff: None,
        notes: Vec::new(),
        warnings: Vec::new(),
        handler_notifications: Vec::new(),
        membership_removals: Vec::new(),
        loop_index: res.loop_index,
    }
}

/// What `resources.<id>` reads of one processed resource (v1.18.0 W1,
/// design §12.2): `status`, `changed` and `skipped_reason`. A result the run
/// cannot know yet (an unknown plan result, a change only apply decides) is
/// Unknown with the reason `apply_time_value` (known after the resource),
/// never a guess. In plan, whether a resource that runs succeeds is only
/// known after apply ran it, so its `status` is Unknown (a skip, a block and
/// a satisfied guard are decided in plan); its `changed` is the plan's
/// prediction where plan has one. Sensitive when the resource or its result
/// is.
pub(crate) fn resource_view(
    r: &ResourceResult,
    res: &FrozenResource,
    plan: bool,
) -> BTreeMap<String, EvalVal> {
    let sensitive = r.sensitive || res.sensitive || res.derived_sensitive;
    let unknown = || {
        let v = EvalVal::unknown_because(
            crate::expressions::UnknownReason::ApplyTimeValue,
            Some(r.id.clone()),
        );
        if sensitive {
            v.mark_sensitive()
        } else {
            v
        }
    };
    let known = |v: Value| {
        if sensitive {
            EvalVal::known_sensitive(v)
        } else {
            EvalVal::known(v)
        }
    };
    let mut m = BTreeMap::new();
    if r.is_unknown_dependency() {
        for f in crate::expressions::RESOURCE_FIELDS {
            m.insert(f.to_string(), unknown());
        }
        return m;
    }
    let status = match r.disposition {
        Disposition::SkippedByCondition => Some("skipped"),
        Disposition::BlockedByDependency | Disposition::BlockedByFailFast => Some("blocked"),
        Disposition::GuardSatisfied => Some("guard_satisfied"),
        Disposition::Normal if plan => None,
        Disposition::Normal => match r.execution {
            Execution::Succeeded => Some("succeeded"),
            Execution::Failed => Some("failed"),
            Execution::Indeterminate => Some("indeterminate"),
            Execution::NotRun => None,
        },
    };
    m.insert(
        "status".to_string(),
        match status {
            Some(s) => known(Value::Str(s.to_string())),
            None => unknown(),
        },
    );
    m.insert(
        "changed".to_string(),
        match r.change {
            // A plan that could not plan the resource predicts nothing.
            _ if plan
                && r.disposition == Disposition::Normal
                && r.execution != Execution::Succeeded =>
            {
                unknown()
            }
            Change::Changed => known(Value::Bool(true)),
            Change::None => known(Value::Bool(false)),
            Change::Possible => unknown(),
        },
    );
    m.insert(
        "skipped_reason".to_string(),
        if r.disposition == Disposition::SkippedByCondition {
            known(Value::Str("when_false".to_string()))
        } else {
            known(Value::Null)
        },
    );
    m
}

/// Build a register result map for a command resource.
pub fn command_register_map(
    executed: bool,
    completion: Option<&Completion>,
    output: Option<&Output>,
    changed: Option<bool>,
    execution: &str,
    // v1.18.0 R1 (design §13.4): the bytes of each stream a register keeps
    // (`register_limit_bytes`); longer output is null and incomplete.
    limit: usize,
) -> BTreeMap<String, Value> {
    let mut m = BTreeMap::new();
    m.insert("executed".to_string(), Value::Bool(executed));
    if !executed {
        m.insert("exit_code".to_string(), Value::Null);
        m.insert("stdout".to_string(), Value::Null);
        m.insert("stderr".to_string(), Value::Null);
        m.insert("stdout_complete".to_string(), Value::Bool(true));
        m.insert("stderr_complete".to_string(), Value::Bool(true));
        m.insert("changed".to_string(), Value::Bool(false));
        m.insert("execution".to_string(), Value::Str(execution.to_string()));
        return m;
    }
    let exit_code = completion.and_then(|c| match c {
        Completion::Exited(i) => Some(Value::Int(*i as i64)),
        _ => None,
    });
    m.insert("exit_code".to_string(), exit_code.unwrap_or(Value::Null));
    let (stdout, stdout_complete) = match output {
        Some(o) => {
            let usable = !o.stdout_truncated
                && o.stdout.len() <= limit
                && std::str::from_utf8(&o.stdout).is_ok();
            (
                if usable {
                    Value::Str(String::from_utf8_lossy(&o.stdout).to_string())
                } else {
                    Value::Null
                },
                Value::Bool(usable),
            )
        }
        None => (Value::Null, Value::Bool(false)),
    };
    let (stderr, stderr_complete) = match output {
        Some(o) => {
            let usable = !o.stderr_truncated
                && o.stderr.len() <= limit
                && std::str::from_utf8(&o.stderr).is_ok();
            (
                if usable {
                    Value::Str(String::from_utf8_lossy(&o.stderr).to_string())
                } else {
                    Value::Null
                },
                Value::Bool(usable),
            )
        }
        None => (Value::Null, Value::Bool(false)),
    };
    m.insert("stdout".to_string(), stdout);
    m.insert("stderr".to_string(), stderr);
    m.insert("stdout_complete".to_string(), stdout_complete);
    m.insert("stderr_complete".to_string(), stderr_complete);
    m.insert("changed".to_string(), changefield(changed));
    m.insert("execution".to_string(), Value::Str(execution.to_string()));
    m
}

fn changefield(c: Option<bool>) -> Value {
    match c {
        Some(b) => Value::Bool(b),
        None => Value::Null,
    }
}

/// v1.19.0 OD-4 (c): the warning (fixed wording, no name) and the note (the
/// two names; withheld for a sensitive resource) for each name-service answer
/// whose record name differs from the name asked for. The id was already used
/// unchanged; nothing here changes status, change or exit code.
pub(crate) fn nss_mismatch_output(
    res: &FrozenResource,
    found: &[crate::targetfs::NssNameMismatch],
) -> (Vec<crate::result::PublicWarning>, Vec<String>) {
    use crate::result::PublicWarning;
    let mut warnings: Vec<PublicWarning> = Vec::new();
    let mut notes = Vec::new();
    for m in found {
        let w = PublicWarning::AccountNameMismatch {
            kind: m.kind,
            case_only: m.case_only,
        };
        if !warnings.contains(&w) {
            warnings.push(w);
        }
        notes.push(nss_mismatch_note(res, m));
    }
    (warnings, notes)
}

/// The note text of one [`crate::targetfs::NssNameMismatch`].
pub(crate) fn nss_mismatch_note(
    res: &FrozenResource,
    m: &crate::targetfs::NssNameMismatch,
) -> String {
    if m.sensitive || res.sensitive || res.derived_sensitive {
        format!(
            "account name mismatch: the name service answered a {} name with a record \
             under another name{} (names withheld: sensitive resource); its id was used unchanged",
            m.kind,
            if m.case_only {
                " (letter case only)"
            } else {
                ""
            }
        )
    } else {
        format!(
            "account name mismatch: the name service answered the {} {:?} with the record {:?}{}; \
             its id was used unchanged",
            m.kind,
            m.specified,
            m.returned,
            if m.case_only {
                " (letter case only)"
            } else {
                ""
            }
        )
    }
}

/// The typed privileged-entry warnings of one resource that changes
/// (V19-MIG-20 F-13, design §8.4): a `file`, `directory` or `link` below a
/// privileged location, or a `user` whose literal `group` / `groups` name a
/// membership-relevant group, or whose literal `groups_absent` names one
/// (v1.19.0 C, removal). Built only from fixed labels.
fn privileged_warnings(res: &FrozenResource) -> Vec<crate::result::PublicWarning> {
    use crate::result::PublicWarning;
    let mut out = Vec::new();
    match res.type_.as_str() {
        "file" | "directory" | "link" => {
            if let Some(root) = res
                .path
                .as_deref()
                .and_then(crate::restore_recipe::privileged_root)
            {
                out.push(PublicWarning::PrivilegedPath { root });
            }
        }
        "user" => {
            let mut names: Vec<&str> = Vec::new();
            if let Some(Value::Str(g)) = res.with.get("group") {
                names.push(g);
            }
            if let Some(Value::List(l)) = res.with.get("groups") {
                for v in l {
                    if let Value::Str(g) = v {
                        names.push(g);
                    }
                }
            }
            for n in names {
                if let Some(group) = crate::operate::policy::PRIVILEGED_GROUPS
                    .iter()
                    .copied()
                    .find(|g| *g == n)
                {
                    let w = PublicWarning::PrivilegedAccount { group };
                    if !out.contains(&w) {
                        out.push(w);
                    }
                }
            }
            // v1.19.0 C: a literal `groups_absent` entry that is a privileged
            // group (byte-exact, like the additions above).
            if let Some(Value::List(l)) = res.with.get("groups_absent") {
                for v in l {
                    let Value::Str(n) = v else { continue };
                    if let Some(group) = crate::operate::policy::PRIVILEGED_GROUPS
                        .iter()
                        .copied()
                        .find(|g| *g == n.as_str())
                    {
                        let w = PublicWarning::PrivilegedMembershipRemoved { group };
                        if !out.contains(&w) {
                            out.push(w);
                        }
                    }
                }
            }
        }
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dependency_reason_is_withheld_when_the_dependency_is_sensitive() {
        let mut dep = ResourceResult::skipped("d", "file", "r.yaml");
        dep.reason = Some("cannot read /etc/topsecret-name.conf".to_string());
        assert_eq!(
            dep_reason_text(&dep),
            "cannot read /etc/topsecret-name.conf",
            "an ordinary dependency explains itself"
        );
        dep.sensitive = true;
        let shown = dep_reason_text(&dep);
        assert!(!shown.contains("topsecret-name"), "{shown}");
        assert!(shown.contains("withheld"), "{shown}");
    }
}
