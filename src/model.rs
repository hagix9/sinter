use crate::document::{parse_document, Document, TargetSelector};
use crate::error::{Result, SinterError};
use crate::expressions::{
    check_static_types, collect_register_refs, eval_value_interpolated, parse_expr, EvalVal, Expr,
    Scope,
};
use crate::ir::{HandlerAction, HandlerKind, ResourceDecl};
use crate::paths::{parse_mode, validate_path};
use crate::value::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

mod file_merge;
mod ini_file;
mod loop_deps;
mod owned;
mod static_values;

#[derive(Debug, Clone)]
pub struct VarDef {
    pub name: String,
    pub value: Value,
    pub sensitive: bool,
    /// A variables file must give it a value (DESIGN §40.5).
    pub required: bool,
    pub origin: String,
    /// Where the value came from when it is not the recipe's own default
    /// (v1.18.0 V1, DESIGN §19.6): a bundle, a variables or environment
    /// file layer, the command line or `--env`. `None`: the recipe default.
    /// For provenance and the resolved-variables digest only; it never
    /// changes sensitivity or a value.
    pub source: Option<crate::varsresolve::VarSource>,
}

/// A declared variable before freezing (v1.18.0 V2): like [`VarDef`], but a
/// typed declaration may have no value yet (`required`: a later layer must
/// give one; `optional`: without one it is Absent).
#[derive(Debug, Clone)]
pub struct DeclVar {
    pub name: String,
    pub value: Option<Value>,
    pub sensitive: bool,
    pub required: bool,
    pub optional: bool,
    pub schema: Option<std::sync::Arc<crate::varschema::Schema>>,
    pub origin: String,
    pub source: Option<crate::varsresolve::VarSource>,
}

impl DeclVar {
    /// The declared type as a [`Value::type_name`]: the schema's `type`, else
    /// the type of the default. A declaration without a schema always has a
    /// default (the parser refuses it otherwise).
    pub fn type_name(&self) -> &'static str {
        match (&self.schema, &self.value) {
            (Some(s), _) => s.ty.value_type_name(),
            (None, Some(v)) => v.type_name(),
            (None, None) => unreachable!("an untyped declaration always has a value"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FrozenResource {
    pub id: String,
    pub type_: String,
    pub with: BTreeMap<String, Value>,
    pub when: Option<String>,
    pub depends_on: Vec<String>,
    /// The dependencies a `when: false` skip satisfies (v1.18.0 W1, design
    /// §12.2, `{ id, allow_skipped: true }`); each is also in `depends_on`.
    pub allow_skipped: BTreeSet<String>,
    /// The resource ids this resource reads through `resources.<id>.*`
    /// anywhere an expression is written (`when`, a `with` value,
    /// `changed_when`, a template body; v1.18.0 W1). Each is a direct
    /// dependency (checked at load).
    pub resource_refs: BTreeSet<String>,
    pub notify: Vec<String>,
    pub sensitive: bool,
    /// Conservative static sensitivity: true when `sensitive: true` is set, or
    /// when any interpolated field or the template body references a sensitive
    /// variable. Used to redact early diagnostics that occur before runtime
    /// evaluation.
    pub derived_sensitive: bool,
    pub origin: String,
    pub loop_index: Option<usize>,
    pub loop_item: Option<Value>,

    // Resolved static identifiers.
    pub path: Option<String>,
    pub program: Option<String>,
    pub creates: Option<String>,
    pub removes: Option<String>,
    pub package_name: Option<String>,
    pub service_name: Option<String>,
    /// Static `name` of a `user` or `group` resource.
    pub account_name: Option<String>,
    pub controller_source: Option<PathBuf>,
    /// The controller file this resource reads (v1.18.0 SR1): the body of a
    /// `template` (read when the model is frozen) or the `source` of a
    /// `file` (read when a run first needs it). Read at most once per load,
    /// bounded, the last component not followed, a change while reading
    /// refused ([`crate::ctlfile`]); every run of this model and of its
    /// clones uses the same bytes, never a second read.
    pub controller_file: Option<std::sync::Arc<crate::ctlfile::ControllerSource>>,
    /// The encrypted secret named by `content: { secret: <path> }`, resolved
    /// against the recipe that names it. Such a resource is always sensitive.
    pub secret: Option<crate::secret_source::SecretRef>,
    pub register: Option<String>,
    /// The value of a `mode` written as an expression (v1.20.0): a string
    /// checked as a mode, or null. `None` when `mode` is not an expression,
    /// or when its value could not be settled before a run (a `when` that is
    /// false, or that only a run decides together with a missing value).
    pub mode: Option<Value>,
    /// The register names this resource reads through `registers.<name>.*`
    /// anywhere an expression is written (`when`, a `with` value, a
    /// template body; v1.18.0 R1). Each producer is a direct dependency
    /// and each field one its type has (checked at load).
    pub register_refs: BTreeSet<String>,
    /// Set by Core only, for a built-in resource expanded from a format-2
    /// plugin resource (plugin-platform §6.1.1). No recipe key maps to it.
    pub plugin_origin: Option<crate::plugin::expand::PluginOrigin>,
    /// The facts this resource references, by where (F4; computed when the
    /// model is frozen). Bound per resource by a local approval
    /// (`inputs_digest`) and checked on approval paths (design §11.7).
    pub fact_refs: crate::facts::FactRefs,
    /// `accept_risk` as declared (v1.22.0, DESIGN §1.6), copied to every
    /// loop item. Empty when absent; bound into the declared part of the
    /// applied body only when present.
    pub accept_risk: BTreeSet<crate::allowance::RiskRule>,
}

impl FrozenResource {
    /// Whether the `mode` of a built-in type is written as an expression
    /// (v1.20.0). A plugin's own type judges a field of that name itself.
    pub(crate) fn mode_is_expression(&self) -> bool {
        mode_is_expression(&self.with) && !crate::plugin::run::is_plugin_type(&self.type_)
    }
}

#[derive(Debug, Clone)]
pub struct FrozenHandler {
    pub id: String,
    /// The handler type. Only `service` can be frozen in this version.
    pub kind: HandlerKind,
    /// The unit of a `service` handler (unused by every other type).
    pub service: String,
    /// The action of a `service` handler (unused by every other type).
    pub action: HandlerAction,
    /// The program of a `command` handler (present exactly for that type).
    pub command: Option<crate::ir::CommandHandlerSpec>,
    pub sensitive: bool,
    pub origin: String,
    /// The plugin id and handler operation of a `plugin` handler.
    pub plugin_op: Option<(String, String)>,
}

impl FrozenHandler {
    /// The action word reported in output: the service handler's action as
    /// written in the recipe, or the one verb of another type.
    pub fn action_label(&self) -> &'static str {
        match self.kind {
            HandlerKind::Service => match self.action {
                HandlerAction::Restart => "restart",
                HandlerAction::Reload => "reload",
            },
            HandlerKind::CaTrust => "refresh",
            HandlerKind::Command => "run",
            HandlerKind::Plugin => "run",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Model {
    pub vars: BTreeMap<String, VarDef>,
    /// Declared `optional` variables no layer gave a value (v1.18.0 V2):
    /// Absent, so only `defined()` and `??` may read them. Not in `vars`.
    pub absent_vars: BTreeSet<String>,
    /// The schema of every typed variable (v1.18.0 V2), whether it has a
    /// value (`vars`) or is Absent (`absent_vars`). Bound by a local approval
    /// with the value (design §6.8 I-4); never changes what a run does.
    pub var_schemas: BTreeMap<String, std::sync::Arc<crate::varschema::Schema>>,
    pub resources: Vec<FrozenResource>,
    pub handlers: Vec<FrozenHandler>,
    pub handler_index: BTreeMap<String, usize>,
    pub register_producers: BTreeMap<String, String>,
    /// Paths to back up on the target before apply mutates anything
    /// (`backup.paths`, include-expanded in document order, unique).
    pub backups: Vec<String>,
    /// The store a recipe names for a path of `backups` (DESIGN §40.6). A path not
    /// here goes to the project file's store, else the default one.
    pub backup_stores: BTreeMap<String, String>,
    /// `backup.timestamp` of the recipe that declares a path (DESIGN §40.12);
    /// a path not here follows the project file, else `false`.
    pub backup_timestamps: BTreeMap<String, bool>,
    /// `backup.recipients` per path: the recipe that declares it, else the
    /// project file ([`Model::use_backup_recipients`], DESIGN §40.13).
    pub backup_recipients: BTreeMap<String, Vec<String>>,
    /// The paths declared with `encrypt: true`.
    pub backup_encrypt: BTreeSet<String>,
    /// The resources a path of `backups` is declared for (`resources` of a
    /// `backup.paths` entry, DESIGN §49.6). A path not here belongs to the
    /// recipe as a whole.
    pub backup_resources: BTreeMap<String, Vec<String>>,
    /// Declared backups a partial run leaves out because nothing that runs
    /// needs them (DESIGN §49.6). Never copied, checked or prepared for;
    /// reported as skipped. Empty in a run without exclusions.
    pub backups_skipped: Vec<String>,
    /// The files the recipe's resources write as secrets, whatever their
    /// `when` (v1.18.0 MIG-BACKUP-SAFETY, [`crate::backup::SecretWrite`]).
    /// Static; a partial run keeps it whole: a backup that covers one of them
    /// is refused before anything is copied, even when the resource that
    /// writes it is left out of the run (an earlier run may have written it).
    pub secret_writes: Vec<crate::backup::SecretWrite>,
    /// Explicit execution targets (`targets`), from the entry recipe only.
    pub targets: Option<TargetSelector>,
    /// Load-time warnings: likely mistakes that are still valid recipes
    /// (shown by `validate`; they never change what a run does).
    pub warnings: Vec<String>,
    /// The Resource Plugins the entry recipe enables, verified (DESIGN §38).
    /// `None` when it enables none: then no plugin type exists.
    pub plugins: Option<std::sync::Arc<crate::plugin::PluginSet>>,
    /// The variables and environment files consulted for this execution,
    /// lowest precedence first, with the SHA-256 of the bytes read (v1.18.0
    /// LOW-3 stage 1). Empty without any file. Bound, as digests only, by a
    /// local approval (DESIGN §43.4), so a file the approval was made with
    /// cannot be swapped even where no variable of this recipe takes a value
    /// from it. Never changes what a run does.
    pub var_files: Vec<crate::varsfile::FileRef>,
    /// The probes the entry recipe declares (v1.18.0 F3), resolved. Empty
    /// without `probes:`.
    pub probes: Vec<crate::probes::ProbeSpec>,
    /// The checks the entry recipe declares for audit (v1.23.0), resolved.
    /// Plan and apply never read them.
    pub checks: Vec<crate::checks::CheckSpec>,
}

#[derive(Debug, Clone)]
pub struct RawResource {
    pub id: String,
    pub type_: String,
    pub with: BTreeMap<String, Value>,
    pub when: Option<String>,
    pub depends_on: Vec<String>,
    /// See [`FrozenResource::allow_skipped`] (v1.18.0 W1).
    pub allow_skipped: BTreeSet<String>,
    pub notify: Vec<String>,
    pub sensitive: bool,
    pub origin: String,
    pub loop_index: Option<usize>,
    pub loop_item: Option<Value>,
    /// Register names referenced by this resource's `when` and interpolated
    /// `with` values. Collected at load time so validation is independent of
    /// whether a static loop expanded to zero instances.
    pub register_refs: BTreeSet<String>,
    /// Set by Core only, when the resource was expanded from a format-2
    /// plugin resource (plugin-platform §6.1.1).
    pub plugin_origin: Option<crate::plugin::expand::PluginOrigin>,
    /// See [`FrozenResource::accept_risk`] (v1.22.0).
    pub accept_risk: BTreeSet<crate::allowance::RiskRule>,
}

impl Model {
    /// The model an audit runs: the same model without its `backup.paths`.
    /// An audit takes no backup (DESIGN §4.12), so the secret backup
    /// boundary that `Engine` construction enforces (re-audit N-01) has
    /// nothing to refuse; plan and apply keep the backups and the refusal.
    pub fn for_audit(mut self) -> Self {
        self.backups.clear();
        self
    }

    /// `recipients` of the project file for the backups of a recipe that names
    /// none (DESIGN §40.13). Before anything that checks or takes a backup.
    pub fn use_backup_recipients(&mut self, recipients: &[String]) {
        if !recipients.is_empty() {
            for p in &self.backups {
                self.backup_recipients
                    .entry(p.clone())
                    .or_insert_with(|| recipients.to_vec());
            }
        }
    }

    /// What decides which backups are encrypted.
    pub fn backup_encryption(&self) -> crate::backup::Encryption<'_> {
        crate::backup::Encryption {
            recipients: &self.backup_recipients,
            declared: &self.backup_encrypt,
            secrets: &self.secret_writes,
        }
    }

    /// A model of nothing: no resource, handler or variable, only the
    /// recipe's `targets`. It stands in for a recipe that is parsed and
    /// checked but never frozen because no host runs it (`--limit` left every
    /// host of its `targets` out, DESIGN §19.2), so that display code has a
    /// `Model` to read. It must never be executed: the recipe's unit is marked
    /// [`crate::bundle::RecipeUnit::unfrozen`] and no execution may name it.
    pub fn unfrozen_stub(targets: Option<TargetSelector>) -> Model {
        Model {
            vars: BTreeMap::new(),
            absent_vars: BTreeSet::new(),
            var_schemas: BTreeMap::new(),
            resources: Vec::new(),
            handlers: Vec::new(),
            handler_index: BTreeMap::new(),
            register_producers: BTreeMap::new(),
            backups: Vec::new(),
            backup_stores: BTreeMap::new(),
            backup_timestamps: BTreeMap::new(),
            backup_recipients: BTreeMap::new(),
            backup_encrypt: BTreeSet::new(),
            backup_resources: BTreeMap::new(),
            backups_skipped: Vec::new(),
            secret_writes: Vec::new(),
            targets,
            warnings: Vec::new(),
            plugins: None,
            var_files: Vec::new(),
            probes: Vec::new(),
            checks: Vec::new(),
        }
    }

    /// Read now every controller file of this model that no run read yet
    /// (v1.18.0 SR1): a local approval path does this before any contact,
    /// so that the re-plan and the apply of the run use the same bytes and a
    /// file an approval path cannot use is refused before anything happens
    /// ([`Model::controller_file_refusals`]). Each file is still read at
    /// most once per load.
    pub fn prefetch_controller_files(&self) {
        for r in &self.resources {
            if let Some(cf) = &r.controller_file {
                let _ = cf.load();
            }
        }
    }

    /// Why an approval path cannot use the controller files of this model
    /// (design S2-4, S2-11): one message per resource whose file could not
    /// be read completely (missing, not a regular file, over a limit,
    /// changed while read) or is a symbolic link. Reads what was not read
    /// yet. Never names the path or shows a byte of the file.
    pub fn controller_file_refusals(&self) -> Vec<String> {
        let mut out = Vec::new();
        for r in &self.resources {
            if let Some(cf) = &r.controller_file {
                if let Some(why) = cf.load().approval_refusal() {
                    out.push(format!(
                        "refused_controller_file: {}: the {} file {}",
                        r.id,
                        if r.type_ == "template" {
                            "template"
                        } else {
                            "source"
                        },
                        why
                    ));
                }
            }
        }
        out
    }

    pub fn resource_index(&self) -> BTreeMap<String, usize> {
        let mut m = BTreeMap::new();
        for (i, r) in self.resources.iter().enumerate() {
            m.insert(r.id.clone(), i);
        }
        m
    }
}

/// Load and expand the recipe starting at `entry`.
pub fn load_model(entry: &Path) -> Result<Model> {
    load_model_with(entry, crate::secret_source::ReferenceCheck::Strict)
}

/// [`load_model`] with an explicit secret-reference mode. Every caller except
/// `secrets list --recipe` uses the strict one through [`load_model`].
pub(crate) fn load_model_with(
    entry: &Path,
    refs: crate::secret_source::ReferenceCheck,
) -> Result<Model> {
    // One total evaluation budget for the whole load (M-1).
    crate::expressions::with_eval_budget(|| prepare_with(entry, refs)?.freeze_default())
}

/// Parse the recipe at `entry` and expand its include graph without freezing
/// it: no variable value is used yet (DESIGN §19.5). [`Prepared::freeze_default`]
/// then gives exactly what [`load_model`] gives.
pub fn prepare(entry: &Path) -> Result<Prepared> {
    prepare_with(entry, crate::secret_source::ReferenceCheck::Strict)
}

pub(crate) fn prepare_with(
    entry: &Path,
    refs: crate::secret_source::ReferenceCheck,
) -> Result<Prepared> {
    prepare_with_plugins(entry, refs, &crate::plugin::PluginContext::default())
}

/// [`load_model`] with the controller's plugin context (the CLI). Every other
/// loader uses a disabled context, so a recipe that enables plugins is
/// refused there (DESIGN §38.7).
pub fn load_model_with_plugins(
    entry: &Path,
    plugins: &crate::plugin::PluginContext,
) -> Result<Model> {
    crate::expressions::with_eval_budget(|| {
        prepare_with_plugins(entry, crate::secret_source::ReferenceCheck::Strict, plugins)?
            .freeze_default()
    })
}

pub(crate) fn prepare_with_plugins(
    entry: &Path,
    refs: crate::secret_source::ReferenceCheck,
    plugin_ctx: &crate::plugin::PluginContext,
) -> Result<Prepared> {
    // Shares the budget of an enclosing load, or opens its own (M-1).
    crate::expressions::with_eval_budget(|| prepare_in_budget(entry, refs, plugin_ctx))
}

fn prepare_in_budget(
    entry: &Path,
    refs: crate::secret_source::ReferenceCheck,
    plugin_ctx: &crate::plugin::PluginContext,
) -> Result<Prepared> {
    // Pre-pass: collect every sensitive variable name across the whole
    // include graph before any resource is expanded. Sensitivity of an
    // expression must not depend on include ordering — a resource in an
    // included file may reference a sensitive variable declared by the
    // including parent, and includes are expanded before the parent's own
    // variables become visible. Using the complete, order-independent set
    // everywhere keeps diagnostics redacted on every path (DESIGN §31).
    let mut global_sensitive_vars: BTreeSet<String> = BTreeSet::new();
    let mut pre_seen: HashSet<PathBuf> = HashSet::new();
    collect_sensitive_vars(entry, &mut pre_seen, &mut global_sensitive_vars)?;
    let mut state = LoadState {
        check_decls: Vec::new(),
        seen: HashSet::new(),
        vars: Vec::new(),
        resources: Vec::new(),
        handlers: Vec::new(),
        var_names: HashSet::new(),
        declarations: Vec::new(),
        global_sensitive_vars,
        backups: Vec::new(),
        backup_stores: BTreeMap::new(),
        backup_timestamps: BTreeMap::new(),
        backup_recipients: BTreeMap::new(),
        backup_encrypt: BTreeSet::new(),
        backup_resources: BTreeMap::new(),
        entry: None,
        targets: None,
        recipe_env: None,
        probe_decls: Vec::new(),
        refs,
        plugin_ctx: plugin_ctx.clone(),
        plugins: None,
        expanded: BTreeMap::new(),
        loops: BTreeMap::new(),
        loop_expanded_bytes: 0,
        controller_files: crate::ctlfile::Registry::default(),
    };
    state.load(entry)?;
    Ok(Prepared {
        state,
        entry: entry.to_path_buf(),
    })
}

/// A loaded recipe whose variable values are not applied yet. Freezing a
/// copy never changes it, so one prepared recipe yields independent models
/// for any number of hosts.
#[derive(Clone)]
pub struct Prepared {
    state: LoadState,
    entry: PathBuf,
}

/// The variable values a variables file gives one execution (DESIGN §19.5):
/// name -> (value, layer). The layer (`vars`, `groups.<g>`, `hosts.<h>`) is
/// for diagnostics only; it never changes sensitivity.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct VarOverrides {
    entries: BTreeMap<String, (Value, String)>,
    /// Provenance of an entry (v1.18.0 V1): its file and the layers it
    /// overrides. Display and digest only.
    sources: BTreeMap<String, crate::varsresolve::VarSource>,
    /// Only [`Prepared::check_structure`] sets it: a field whose static check
    /// fails *because of what a variable holds* is left out of the check
    /// instead of failing it, and the resource's other checks go on (see
    /// [`Tolerance`]); every other failure still fails.
    structure_only: bool,
}

impl VarOverrides {
    pub fn insert(&mut self, name: &str, value: Value, layer: &str) {
        self.entries
            .insert(name.to_string(), (value, layer.to_string()));
    }

    /// [`VarOverrides::insert`] with the value's provenance (v1.18.0 V1).
    pub fn insert_with_source(
        &mut self,
        name: &str,
        value: Value,
        source: crate::varsresolve::VarSource,
    ) {
        self.entries
            .insert(name.to_string(), (value, source.layer.clone()));
        self.sources.insert(name.to_string(), source);
    }

    /// Names of the overridden variables.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// The layer an overridden variable came from.
    pub fn layer(&self, name: &str) -> Option<&str> {
        self.entries.get(name).map(|(_, l)| l.as_str())
    }

    pub fn value(&self, name: &str) -> Option<&Value> {
        self.entries.get(name).map(|(v, _)| v)
    }
}

impl Prepared {
    /// `targets` of the entry recipe.
    pub fn targets(&self) -> Option<&TargetSelector> {
        self.state.targets.as_ref()
    }

    /// Declared variables, include graph included: (name, declared type as a
    /// [`Value::type_name`], sensitive).
    pub fn declared(&self) -> impl Iterator<Item = (&str, &'static str, bool)> {
        self.state
            .vars
            .iter()
            .map(|v| (v.name.as_str(), v.type_name(), v.sensitive))
    }

    /// The declared variables themselves (default, schema and provenance).
    pub fn var_defs(&self) -> &[DeclVar] {
        &self.state.vars
    }

    /// Whether the recipe declares `name`.
    pub fn declares(&self, name: &str) -> bool {
        self.state.vars.iter().any(|v| v.name == name)
    }

    /// Replace the default of a declared variable with a bundle's value
    /// (v1.18.0 V1, DESIGN §19.3): the bundle's `vars` are defaults, below
    /// every variables file. The variable must be declared, not sensitive,
    /// not reserved, and the value of the declared type. Errors name the
    /// variable and the types, never a value.
    pub fn set_bundle_default(
        &mut self,
        name: &str,
        value: &Value,
        bundle_label: &str,
    ) -> std::result::Result<(), String> {
        let Some(v) = self.state.vars.iter_mut().find(|v| v.name == name) else {
            return Err(format!("variable {name} is not declared by the recipe"));
        };
        if v.sensitive {
            return Err(format!(
                "variable {name} is declared sensitive; a bundle cannot give it a value"
            ));
        }
        if v.type_name() != value.type_name() {
            return Err(format!(
                "variable {name}: the recipe declares {} {}, the bundle gives {} {}",
                crate::varsresolve::article(v.type_name()),
                v.type_name(),
                crate::varsresolve::article(value.type_name()),
                value.type_name()
            ));
        }
        let layer = format!("bundle {bundle_label}");
        // A typed `required` / `optional` declaration without `value` has no
        // recipe default to override (provenance only; AUDIT-V2 LOW-1).
        let mut overridden = match &v.source {
            None if v.value.is_none() => Vec::new(),
            None => vec![crate::varsresolve::LAYER_DEFAULT.to_string()],
            Some(s) => {
                let mut o = s.overridden.clone();
                o.push(s.shown());
                o
            }
        };
        overridden.dedup();
        v.value = Some(value.clone());
        v.source = Some(crate::varsresolve::VarSource {
            layer,
            file: None,
            file_sha256: None,
            overridden,
        });
        Ok(())
    }

    /// Declare the built-in variable `environment` (OD-V2, OD-V9): the name
    /// of `--env`, a string that no file, bundle or `--var` can change.
    /// Refused when the recipe declares a variable of that name itself.
    pub fn inject_environment(&mut self, env: &str) -> std::result::Result<(), String> {
        if self.declares(crate::varsresolve::RESERVED_ENVIRONMENT) {
            return Err(format!(
                "variable {} is reserved (it holds the name given to --env); rename the recipe's variable",
                crate::varsresolve::RESERVED_ENVIRONMENT
            ));
        }
        self.state
            .var_names
            .insert(crate::varsresolve::RESERVED_ENVIRONMENT.to_string());
        self.state.vars.push(DeclVar {
            name: crate::varsresolve::RESERVED_ENVIRONMENT.to_string(),
            value: Some(Value::Str(env.to_string())),
            sensitive: false,
            required: false,
            optional: false,
            schema: None,
            origin: "--env".to_string(),
            source: Some(crate::varsresolve::VarSource {
                layer: crate::varsresolve::LAYER_ENVIRONMENT.to_string(),
                file: None,
                file_sha256: None,
                overridden: Vec::new(),
            }),
        });
        Ok(())
    }

    /// The checks that do not depend on what a variable holds: the recipe's
    /// resources are frozen with the recipe's own defaults, and a field that
    /// references a variable and fails its static check with them is left
    /// out (its value is not this recipe's to judge here) unless it fails
    /// whatever the variables hold (an undeclared variable, a fact, a
    /// sensitive value, a variable of another type). The resource's other
    /// checks go on, and so do those of the other resources. Everything else
    /// fails as it would when the recipe runs: unknown resource types and
    /// fields, duplicate ids, `depends_on`/`notify` references and cycles,
    /// secret references, declarations, literal fields, ownership conflicts
    /// no variable takes part in, and a check on a field that references no
    /// variable. Not judged: a failure that depends on a variable's value, a
    /// conflict over a path or a name that a variable decides, and a template
    /// file a variable chooses. This is what a recipe no host runs is held to
    /// (DESIGN §19.2): it is neither frozen nor given any variable value.
    pub fn check_structure(&self) -> Result<()> {
        let mut overrides = VarOverrides {
            structure_only: true,
            ..VarOverrides::default()
        };
        for v in self.state.vars.iter().filter(|v| !v.sensitive) {
            // A typed declaration without a default (v1.18.0 V2): a required
            // one is probed with a neutral value of its type (never frozen
            // into a model that runs); an optional one stays Absent.
            let value = match (&v.value, &v.schema) {
                (Some(val), _) => val.clone(),
                (None, Some(sch)) if v.required => crate::varschema::neutral(sch),
                (None, _) => continue,
            };
            overrides.insert(&v.name, value, "recipe default");
        }
        freeze(self.state.clone(), &self.entry, &overrides).map(|_| ())
    }

    /// Freeze with the recipe's own values: the established path.
    pub fn freeze_default(self) -> Result<Model> {
        freeze(self.state, &self.entry, &VarOverrides::default())
    }

    /// Freeze a copy with `overrides` applied. Every override must name a
    /// declared, non-sensitive variable and keep the declared type; errors
    /// name the variable and the types, never a value. A static check that
    /// fails on a field depending on an override reports the field and the
    /// variables instead of its own message (DESIGN §19.5).
    pub fn freeze_with(&self, overrides: &VarOverrides) -> Result<Model> {
        let mut state = self.state.clone();
        for (name, (value, layer)) in &overrides.entries {
            let Some(v) = state.vars.iter_mut().find(|v| &v.name == name) else {
                return Err(SinterError::schema(format!(
                    "{}: variable {} is not declared by the recipe",
                    layer, name
                )));
            };
            if v.sensitive {
                return Err(SinterError::schema(format!(
                    "{}: variable {} is sensitive and cannot be overridden",
                    layer, name
                )));
            }
            if v.source.as_ref().is_some_and(|s| s.is_environment()) {
                return Err(SinterError::schema(format!(
                    "{}: variable {} is the built-in name of --env and cannot be overridden",
                    layer, name
                )));
            }
            if v.type_name() != value.type_name() {
                return Err(SinterError::schema(format!(
                    "{}: variable {} must be {}, not {}",
                    layer,
                    name,
                    v.type_name(),
                    value.type_name()
                )));
            }
            // A typed `required` / `optional` declaration without `value` has
            // no recipe default to override (provenance only; AUDIT-V2 LOW-1).
            let had_default = v.value.is_some();
            v.value = Some(value.clone());
            let below = match &v.source {
                None if !had_default => Vec::new(),
                None => vec![crate::varsresolve::LAYER_DEFAULT.to_string()],
                Some(s) => {
                    let mut o = s.overridden.clone();
                    o.push(s.shown());
                    o
                }
            };
            let mut src = overrides.sources.get(name).cloned().unwrap_or_else(|| {
                crate::varsresolve::VarSource {
                    layer: layer.clone(),
                    ..Default::default()
                }
            });
            let mut chain = below;
            chain.append(&mut src.overridden);
            src.overridden = chain;
            v.source = Some(src);
        }
        freeze(state, &self.entry, overrides)
    }
}

/// The static check a resource is in, for value-free diagnostics (DESIGN
/// §19.5). Anything not marked is `Unattributed`, which withholds whenever
/// the resource references an overridden variable anywhere.
#[derive(Debug, Clone)]
enum Stage {
    Unattributed,
    /// Evaluates no variable value: its message is kept.
    ValueFree,
    /// Evaluates this `with` field (and checks the result).
    Field(&'static str),
    /// Ownership of this field's value conflicts with resource `peer`.
    Ownership {
        field: &'static str,
        peer: String,
    },
}

/// Run `check` in stage `at`. On success the stage returns to
/// `Unattributed`, so a check added later without a stage of its own is
/// treated conservatively; on failure `at` stays for the boundary.
fn staged<T>(stage: &mut Stage, at: Stage, check: impl FnOnce() -> Result<T>) -> Result<T> {
    *stage = at;
    let out = check()?;
    *stage = Stage::Unattributed;
    Ok(out)
}

/// What a structure-only check (DESIGN §19.2) may leave unjudged, so that a
/// field it cannot judge does not stop the resource's other checks. Off for
/// every freeze that runs a recipe: there a failure of any check fails.
struct Tolerance<'a> {
    on: bool,
    /// Field -> declared variables its value references (this resource).
    refs: &'a BTreeMap<String, BTreeSet<String>>,
    /// The variables of a probe: every declared variable holds a neutral
    /// value of its declared type, so only what holds for any value is left
    /// to judge.
    probe_vars: &'a BTreeMap<String, EvalVal>,
    /// The Absent optional variables of the probe (v1.18.0 V2).
    absent: &'a BTreeSet<String>,
    item: Option<&'a EvalVal>,
    with: &'a BTreeMap<String, Value>,
    ctx: &'a str,
}

/// The most boolean variables one field may name for [`Tolerance`] to try every
/// combination of them; a field naming more is left undecided.
const MAX_PROBED_BOOLS: usize = 8;

impl Tolerance<'_> {
    /// Whether a failure of the static check of `field` may depend on what a
    /// variable holds. It does not when the field cannot be evaluated to a
    /// string whatever the variables hold: an undeclared variable, a fact or
    /// register, a sensitive value, a variable of another type. Evaluating
    /// with neutral values is the same evaluation the check starts with, so
    /// the answer never rests on a message. A boolean variable can decide
    /// which side of `||` or `&&` is evaluated at all, so every combination of
    /// the booleans the field names is tried: the failure holds whatever the
    /// variables hold only if it holds for each of them.
    fn may_depend_on_values(&self, field: &str) -> bool {
        let Some(named) = self.refs.get(field).filter(|_| self.on) else {
            return false;
        };
        let bools: Vec<&String> = named
            .iter()
            .filter(|n| {
                matches!(
                    self.probe_vars.get(*n).and_then(|v| v.val.as_ref()),
                    Some(Value::Bool(_))
                ) && self.probe_vars.get(*n).is_some_and(|v| !v.sensitive)
            })
            .collect();
        if bools.len() > MAX_PROBED_BOOLS {
            return true;
        }
        let mut vars = self.probe_vars.clone();
        (0..1u32 << bools.len()).any(|combo| {
            for (i, n) in bools.iter().enumerate() {
                vars.insert(
                    (*n).clone(),
                    EvalVal::known(Value::Bool(combo >> i & 1 == 1)),
                );
            }
            let scope = Scope::static_scope(&vars, self.item).with_absent(self.absent);
            static_string(self.with, field, &scope, self.ctx, true, true).is_ok()
        })
    }
}

/// [`staged`] for a check of one `with` field. The judgement rests on
/// `static_string` alone: a check of the field that is not a failure of
/// `static_string` and does not depend on a variable's value would be left
/// undecided too, so such a check belongs outside the closure given here.
/// A structure-only check goes on
/// past a failure that may depend on what a variable holds, and the field has
/// no value (`None`); every other failure fails.
fn staged_field<T>(
    stage: &mut Stage,
    tol: &Tolerance,
    field: &'static str,
    check: impl FnOnce() -> Result<T>,
) -> Result<Option<T>> {
    match staged(stage, Stage::Field(field), check) {
        Ok(v) => Ok(Some(v)),
        Err(_) if tol.may_depend_on_values(field) => {
            *stage = Stage::Unattributed;
            Ok(None)
        }
        Err(e) => {
            // It fails whatever the variables hold: the boundary keeps it.
            if tol.on {
                *stage = Stage::ValueFree;
            }
            Err(e)
        }
    }
}

/// Whether an ownership conflict over `field` with resource `peer` may depend
/// on what a variable holds: the field of either side references one.
fn ownership_may_depend_on_values(
    tol: &Tolerance,
    peer_refs: &BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
    field: &str,
    peer: &str,
) -> bool {
    tol.on
        && (tol.refs.contains_key(field)
            || peer_refs.get(peer).is_some_and(|m| m.contains_key(field)))
}

/// The neutral value of a declared type, for a [`Tolerance`] probe.
fn neutral_value(v: &Value) -> Value {
    match v {
        Value::Null => Value::Null,
        Value::Bool(_) => Value::Bool(false),
        Value::Int(_) => Value::Int(0),
        Value::Float(_) => Value::Float(0.0),
        Value::Str(_) => Value::Str(String::new()),
        Value::List(_) => Value::List(Vec::new()),
        Value::Map(_) => Value::Map(BTreeMap::new()),
    }
}

/// Field -> overridden variables its value references. Conservative: the
/// same structural-or-textual test sensitive redaction uses.
fn override_refs(
    with: &BTreeMap<String, Value>,
    overrides: &VarOverrides,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut out = BTreeMap::new();
    for (k, v) in with {
        let names: BTreeSet<String> = overrides
            .entries
            .keys()
            .filter(|n| value_may_be_sensitive(v, &BTreeSet::from([(*n).clone()])))
            .cloned()
            .collect();
        if !names.is_empty() {
            out.insert(k.clone(), names);
        }
    }
    out
}

/// The single boundary every failure of a resource's static checks passes.
/// The original error is kept unless the failing stage reads a field that
/// references an overridden variable; then a diagnostic is built from the
/// resource id, the check and the variable names. The original message is
/// never inspected.
fn withhold_override_values(
    r: &RawResource,
    stage: &Stage,
    refs: &BTreeMap<String, BTreeSet<String>>,
    peer_refs: &BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
    overrides: &VarOverrides,
    e: SinterError,
) -> SinterError {
    let mut names: BTreeSet<&String> = BTreeSet::new();
    let check = match stage {
        Stage::ValueFree => return e,
        Stage::Unattributed => {
            names.extend(refs.values().flatten());
            "check not attributed to one field".to_string()
        }
        Stage::Field(f) => {
            names.extend(refs.get(*f).into_iter().flatten());
            format!("field {f}")
        }
        Stage::Ownership { field, peer } => {
            names.extend(refs.get(*field).into_iter().flatten());
            names.extend(
                peer_refs
                    .get(peer)
                    .and_then(|m| m.get(*field))
                    .into_iter()
                    .flatten(),
            );
            format!("ownership of field {field} (conflicts with resource {peer})")
        }
    };
    if names.is_empty() {
        return e;
    }
    let vars: Vec<String> = names
        .iter()
        .map(|n| format!("{} ({})", n, overrides.layer(n).unwrap_or("variables file")))
        .collect();
    SinterError {
        message: format!(
            "{}: {} static check failed: {}; it depends on variables from the variables file: {}; the value is withheld",
            r.id,
            r.type_,
            check,
            vars.join(", ")
        ),
        ..e
    }
}

/// Recursively collect every sensitive variable name in the include graph.
/// This runs before expansion so sensitivity decisions are independent of
/// include ordering.
fn collect_sensitive_vars(
    path: &Path,
    seen: &mut HashSet<PathBuf>,
    names: &mut BTreeSet<String>,
) -> Result<()> {
    let canon = canonicalize(path)?;
    if !seen.insert(canon.clone()) {
        return Err(SinterError::schema(format!(
            "recipe {} is included more than once (include cycle or duplicate include)",
            canon.display()
        )));
    }
    let doc = parse_document(&canon)?;
    for v in &doc.vars {
        if v.sensitive {
            names.insert(v.name.clone());
        }
    }
    let base_dir = canon.parent().unwrap_or_else(|| Path::new("."));
    for inc in &doc.includes {
        let inc_path = if Path::new(&inc.path).is_absolute() {
            PathBuf::from(&inc.path)
        } else {
            base_dir.join(&inc.path)
        };
        collect_sensitive_vars(&inc_path, seen, names)?;
    }
    Ok(())
}

#[derive(Clone)]
struct LoadState {
    seen: HashSet<PathBuf>,
    vars: Vec<DeclVar>,
    resources: Vec<RawResource>,
    handlers: Vec<FrozenHandler>,
    var_names: HashSet<String>,
    /// Every resource declaration, recorded independently of loop expansion so
    /// invalid declarations are rejected even when their loop is empty.
    declarations: Vec<Declaration>,
    /// Sensitive variable names across the entire include graph, collected in
    /// a pre-pass. Sensitivity decisions use this set so they never depend on
    /// the order in which documents happen to be expanded.
    global_sensitive_vars: BTreeSet<String>,
    /// `backup.paths` across the include graph: (path, declaring origin).
    backups: Vec<(String, String)>,
    /// The stores the documents name for those paths.
    backup_stores: BTreeMap<String, String>,
    backup_timestamps: BTreeMap<String, bool>,
    backup_recipients: BTreeMap<String, Vec<String>>,
    backup_encrypt: BTreeSet<String>,
    backup_resources: BTreeMap<String, Vec<String>>,
    /// Canonical path of the entry recipe (the first document loaded).
    entry: Option<PathBuf>,
    /// `targets` of the entry recipe.
    targets: Option<TargetSelector>,
    /// Recipe-wide default `env` of the entry recipe (DESIGN §27.1).
    recipe_env: Option<Value>,
    /// `probes` of the entry recipe (v1.18.0 F3), resolved when frozen.
    probe_decls: Vec<crate::probes::ProbeDecl>,
    /// `checks` of the entry recipe (v1.23.0), resolved when frozen.
    check_decls: Vec<crate::checks::CheckDecl>,
    /// How strictly secret references are checked (strict unless listing).
    refs: crate::secret_source::ReferenceCheck,
    /// Where plugins may come from for this load (DESIGN §38.7).
    plugin_ctx: crate::plugin::PluginContext,
    /// The plugins the entry recipe enables, loaded once before any of its
    /// resources is expanded.
    plugins: Option<std::sync::Arc<crate::plugin::PluginSet>>,
    /// Plugin resource id (and loop instance id) -> the ids of the built-in
    /// resources it expanded into (plugin-platform §6.1.1).
    expanded: BTreeMap<String, Vec<String>>,
    /// Loop id -> its instances (the parts of every instance for a plugin
    /// resource), for `depends_on` only (v1.20.0, [`loop_deps`]).
    loops: BTreeMap<String, loop_deps::LoopIds>,
    /// Size of every loop instance expanded so far ([`loop_instance_bytes`]),
    /// bounded by [`MAX_LOOP_EXPANSION_BYTES`] (RECHECK R-3).
    loop_expanded_bytes: usize,
    /// The controller files (template bodies, `file` sources) of this load
    /// (v1.18.0 SR1): shared by every model frozen from it, each file read
    /// at most once ([`crate::ctlfile`]).
    controller_files: crate::ctlfile::Registry,
}

/// Most warnings of one recipe `validate --vars-file` and the MCP validate
/// tool list; the rest are counted (`warnings_omitted`).
pub const MAX_VALIDATE_WARNINGS: usize = 50;

pub use loop_deps::{MAX_LOOP_DEPENDENCIES, MAX_LOOP_DEPENDENCY_BYTES};

/// Most total size of the resources one load may expand from loops: each
/// loop instance copies the declaration's `with` and its item, so a large
/// `with` looped over many items would otherwise use memory far beyond the
/// size of the recipe. Each instance counts [`LOOP_INSTANCE_OVERHEAD_BYTES`]
/// plus the size of its `with` and item ([`loop_instance_bytes`]); more is
/// the load error `loop_expansion_limit` (RECHECK R-3).
pub const MAX_LOOP_EXPANSION_BYTES: usize = 16 * 1024 * 1024;

/// The fixed share of one loop instance: at most 16,384 instances of a tiny
/// body fit in [`MAX_LOOP_EXPANSION_BYTES`].
pub const LOOP_INSTANCE_OVERHEAD_BYTES: usize = 1024;

/// The approximate size of a value for the loop expansion bound: string
/// bytes, 8 per scalar and per container, plus map key bytes.
pub fn value_bytes(v: &Value) -> usize {
    match v {
        Value::Str(s) => s.len(),
        Value::List(l) => l
            .iter()
            .fold(8usize, |a, x| a.saturating_add(value_bytes(x))),
        Value::Map(m) => m.iter().fold(8usize, |a, (k, x)| {
            a.saturating_add(k.len()).saturating_add(value_bytes(x))
        }),
        Value::Null | Value::Bool(_) | Value::Int(_) | Value::Float(_) => 8,
    }
}

/// The size one loop instance counts against [`MAX_LOOP_EXPANSION_BYTES`].
pub fn loop_instance_bytes(with: &BTreeMap<String, Value>, item: &Value) -> usize {
    let with_bytes = with.iter().fold(8usize, |a, (k, x)| {
        a.saturating_add(k.len()).saturating_add(value_bytes(x))
    });
    LOOP_INSTANCE_OVERHEAD_BYTES
        .saturating_add(with_bytes)
        .saturating_add(value_bytes(item))
}

/// Count the loop instances of `id` before any of them is copied; refuse the
/// load when the total passes [`MAX_LOOP_EXPANSION_BYTES`].
fn charge_loop_expansion(
    state: &mut LoadState,
    id: &str,
    with: &BTreeMap<String, Value>,
    items: &[Value],
) -> Result<()> {
    let with_bytes = loop_instance_bytes(with, &Value::Null) - 8;
    let mut total = state.loop_expanded_bytes;
    for item in items {
        total = total
            .saturating_add(with_bytes)
            .saturating_add(value_bytes(item));
        if total > MAX_LOOP_EXPANSION_BYTES {
            return Err(SinterError::schema(format!(
                "{}: loop_expansion_limit: the loops of this recipe expand to more than {} bytes \
                 (each instance copies its `with` and item, plus {} bytes); use fewer items or \
                 move large content into a template file",
                id, MAX_LOOP_EXPANSION_BYTES, LOOP_INSTANCE_OVERHEAD_BYTES
            )));
        }
    }
    state.loop_expanded_bytes = total;
    Ok(())
}

/// A resource declaration as written, retained for declaration-level
/// validation that must not be erased by static loop expansion.
#[derive(Clone)]
struct Declaration {
    id: String,
    type_: String,
    with: BTreeMap<String, Value>,
    depends_on: Vec<String>,
    is_loop: bool,
    /// Number of concrete resource instances this declaration produced.
    instances: usize,
    register_refs: BTreeSet<String>,
    /// `resources.<id>` read by `when` and the `with` values (v1.18.0 W1).
    resource_refs: BTreeSet<String>,
    sensitive: bool,
    /// `accept_risk` as declared (v1.22.0).
    accept_risk: BTreeSet<crate::allowance::RiskRule>,
}

impl LoadState {
    fn load(&mut self, path: &Path) -> Result<()> {
        let canon = canonicalize(path)?;
        if !self.seen.insert(canon.clone()) {
            return Err(SinterError::schema(format!(
                "recipe {} is included more than once (include cycle or duplicate include)",
                canon.display()
            )));
        }
        let doc = parse_document(&canon)?;
        if self.entry.is_none() {
            self.entry = Some(canon.clone());
            self.targets = doc.targets.clone();
            self.recipe_env = doc.env.clone();
            self.probe_decls = doc.probes.clone();
            self.check_decls = doc.checks.clone();
            // Only a recipe that enables plugins reads the plugin root.
            if !doc.plugins.is_empty() {
                self.plugins = Some(std::sync::Arc::new(self.plugin_ctx.load(&doc.plugins)?));
            }
        } else if !doc.plugins.is_empty() {
            // Which plugins a run may use belongs to the recipe that is run.
            return Err(SinterError::schema(format!(
                "{}: plugins may only be declared in the top-level recipe, not in an included file",
                canon.display()
            )));
        } else if doc.targets.is_some() {
            // Execution targets belong to the recipe that is run, never to a
            // fragment pulled in by `include` (no implicit merging).
            return Err(SinterError::schema(format!(
                "{}: targets may only be declared in the top-level recipe, not in an included file",
                canon.display()
            )));
        } else if !doc.checks.is_empty() {
            return Err(SinterError::schema(format!(
                "{}: checks may only be declared in the top-level recipe, not in an included file",
                canon.display()
            )));
        } else if !doc.probes.is_empty() {
            // What a run observes is declared by the recipe that is run,
            // never by a fragment (v1.18.0 F3).
            return Err(SinterError::schema(format!(
                "{}: probes may only be declared in the top-level recipe, not in an included file",
                canon.display()
            )));
        } else if doc.env.is_some() {
            // The recipe-wide default environment belongs to the recipe that
            // is run; an included fragment may not add or override it.
            return Err(SinterError::schema(format!(
                "{}: env may only be declared in the top-level recipe, not in an included file",
                canon.display()
            )));
        }
        expand_document(&canon, doc, self)
    }
}

/// The files the frozen resources write as secrets (see
/// [`crate::backup::SecretWrite`]). A resource is secret when it is
/// `sensitive`, derives sensitivity from a sensitive variable, reads an
/// encrypted `secret`, or reads the register or result of a secret resource
/// (transitively); a `user` with `password_hash` and a `postgresql_role`
/// with `password_verifier` always are. Its `when` and
/// `state` do not matter: a later run, or the state `absent` (the backup runs
/// before the removal), can leave the secret where a backup would copy it.
fn secret_writes_of(
    frozen: &[FrozenResource],
    kmod_files: &BTreeMap<String, Vec<String>>,
) -> Vec<crate::backup::SecretWrite> {
    // Runtime sensitivity, conservatively and transitively (audit A-01): a
    // resource is secret when it is sensitive itself or reads, through
    // `registers.<name>` or `resources.<id>` anywhere it writes an
    // expression (a template body included), a resource that is. The engine
    // treats such values as secrets when it writes them.
    let mut secret: Vec<bool> = frozen
        .iter()
        .map(|fr| fr.sensitive || fr.derived_sensitive || fr.secret.is_some())
        .collect();
    loop {
        let mut grew = false;
        for i in 0..frozen.len() {
            if secret[i] {
                continue;
            }
            let fr = &frozen[i];
            let reads_secret = frozen.iter().zip(&secret).any(|(p, &s)| {
                s && (fr.resource_refs.contains(&p.id)
                    || p.register
                        .as_ref()
                        .is_some_and(|r| fr.register_refs.contains(r)))
            });
            if reads_secret {
                secret[i] = true;
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    let mut out = Vec::new();
    for (fr, &secret) in frozen.iter().zip(&secret) {
        let push = |out: &mut Vec<crate::backup::SecretWrite>, path: Option<String>| {
            out.push(crate::backup::SecretWrite {
                resource: fr.id.clone(),
                path,
                area: crate::backup::Area::of_type(&fr.type_),
            })
        };
        match fr.type_.as_str() {
            "file" | "template" | "file_merge" | "ini_file" | "systemd_timer" | "sysctl"
            | "dnf_repository"
                if secret =>
            {
                push(&mut out, fr.path.clone())
            }
            "kernel_module" if secret => match kmod_files.get(&fr.id) {
                Some(paths) => {
                    for p in paths {
                        push(&mut out, Some(p.clone()));
                    }
                }
                None => push(&mut out, None),
            },
            "user" if fr.with.contains_key("password_hash") => {
                for p in crate::backup::SHADOW_FILES {
                    push(&mut out, Some((*p).to_string()));
                }
            }
            // The verifier is stored in the cluster's data directory, whose
            // location Sinter does not know (psql connects to the server):
            // unresolved (`backup::Area::PostgresData`).
            "postgresql_role" if fr.with.contains_key("password_verifier") => push(&mut out, None),
            // System configuration types write files whose paths the model
            // does not track; when one is secret, its files are unresolved
            // within the area of the type (audit A-04, `backup::Area`).
            "hostname" | "locale" | "timezone" | "tuned" | "crypto_policy" | "nm_connection"
            | "dnf_module" | "selinux_boolean" | "selinux_fcontext" | "selinux_port"
                if secret =>
            {
                push(&mut out, None)
            }
            _ => {}
        }
    }
    out
}

fn canonicalize(path: &Path) -> Result<PathBuf> {
    std::fs::canonicalize(path)
        .map_err(|e| SinterError::schema(format!("cannot resolve {}: {}", path.display(), e)))
}

fn expand_document(canon: &Path, doc: Document, state: &mut LoadState) -> Result<()> {
    let base_dir = canon.parent().unwrap_or_else(|| Path::new("."));
    // Includes first, depth-first in declaration order.
    for inc in &doc.includes {
        let inc_path = if Path::new(&inc.path).is_absolute() {
            PathBuf::from(&inc.path)
        } else {
            base_dir.join(&inc.path)
        };
        state.load(&inc_path)?;
    }
    // Then the declaring document's own backups, variables, resources,
    // handlers.
    for p in &doc.backup_paths {
        if let Some((_, first)) = state.backups.iter().find(|(q, _)| q == p) {
            return Err(SinterError::schema(format!(
                "duplicate backup path {} (declared in {} and {})",
                p,
                first,
                canon.display()
            )));
        }
        state.backups.push((p.clone(), canon.display().to_string()));
    }
    state.backup_stores.extend(
        doc.backup_stores
            .iter()
            .map(|(p, d)| (p.clone(), d.clone())),
    );
    if let Some(t) = doc.backup_timestamp {
        let own = doc.backup_paths.iter().map(|p| (p.clone(), t));
        state.backup_timestamps.extend(own);
    }
    if !doc.backup_recipients.is_empty() {
        let own = doc.backup_paths.iter();
        state
            .backup_recipients
            .extend(own.map(|p| (p.clone(), doc.backup_recipients.clone())));
    }
    state
        .backup_encrypt
        .extend(doc.backup_encrypt.iter().cloned());
    state.backup_resources.extend(
        doc.backup_resources
            .iter()
            .map(|(p, ids)| (p.clone(), ids.clone())),
    );
    for v in &doc.vars {
        // v1.18.0 V1 (OD-V9): `environment` is the built-in variable that
        // holds the name given to `--env`; no recipe declares it, with or
        // without environments.
        if v.name == crate::varsresolve::RESERVED_ENVIRONMENT {
            return Err(SinterError::schema(format!(
                "reserved_variable_name: variable {} (declared at {}) is reserved: it holds the name given to --env (vars.environment); rename the variable",
                v.name, v.origin
            )));
        }
        if !state.var_names.insert(v.name.clone()) {
            return Err(SinterError::schema(format!(
                "duplicate variable name {} (declared at {})",
                v.name, v.origin
            )));
        }
        state.vars.push(DeclVar {
            name: v.name.clone(),
            value: v.value.clone(),
            sensitive: v.sensitive,
            required: v.required,
            optional: v.optional,
            schema: v.schema.clone(),
            origin: v.origin.clone(),
            source: None,
        });
    }
    for r in &doc.resources {
        expand_resource(canon, r, state)?;
    }
    for h in &doc.handlers {
        state.handlers.push(FrozenHandler {
            id: h.id.clone(),
            kind: h.kind,
            service: h.service.clone(),
            action: h.action,
            command: h.command.clone(),
            sensitive: h.sensitive,
            origin: h.origin.clone(),
            plugin_op: h.plugin_op.clone(),
        });
    }
    Ok(())
}

/// The internal marker a `{{ staged }}` placeholder of `validate.args` is
/// lowered to (COM-07). NUL can never occur in a recipe-supplied argument —
/// one is rejected before lowering, and NUL cannot cross an exec boundary —
/// so a NUL in a lowered argument is always, and only, this placeholder.
pub(crate) const STAGED_PLACEHOLDER_MARK: char = '\0';

/// The length of a `{{ staged }}` placeholder (`{{`, optional blanks,
/// `staged`, optional blanks, `}}`) starting at `chars[i]`, if one does.
fn staged_placeholder_len(chars: &[char], i: usize) -> Option<usize> {
    if chars.get(i) != Some(&'{') || chars.get(i + 1) != Some(&'{') {
        return None;
    }
    let mut j = i + 2;
    while matches!(chars.get(j), Some(' ' | '\t')) {
        j += 1;
    }
    for c in "staged".chars() {
        if chars.get(j) != Some(&c) {
            return None;
        }
        j += 1;
    }
    while matches!(chars.get(j), Some(' ' | '\t')) {
        j += 1;
    }
    if chars.get(j) != Some(&'}') || chars.get(j + 1) != Some(&'}') {
        return None;
    }
    Some(j + 2 - i)
}

/// Replace every `{{ staged }}` placeholder in `s` with
/// [`STAGED_PLACEHOLDER_MARK`]. An escaped `\{{` is copied unchanged (it stays
/// literal text for the interpolation that follows). Returns the lowered
/// string and the number of placeholders.
fn lower_staged_placeholders(s: &str) -> (String, usize) {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut n = 0;
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && chars.get(i + 1) == Some(&'{') && chars.get(i + 2) == Some(&'{') {
            out.push_str("\\{{");
            i += 3;
            continue;
        }
        if let Some(len) = staged_placeholder_len(&chars, i) {
            out.push(STAGED_PLACEHOLDER_MARK);
            n += 1;
            i += len;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    (out, n)
}

/// COM-07: lower the `{{ staged }}` placeholders of a `file`/`template`/`file_merge`
/// `validate.args` list to the internal marker, so the argument that carries
/// the staged path is fixed at load time and every later interpolation scan
/// sees only ordinary expressions. A NUL already present in an argument is
/// rejected first (it would otherwise be indistinguishable from the marker),
/// and a placeholder anywhere else in the `validate` map is rejected: only an
/// argument can name the staged file.
fn lower_validate_placeholders(
    type_: &str,
    with: &BTreeMap<String, Value>,
    ctx: &str,
) -> Result<BTreeMap<String, Value>> {
    if !matches!(type_, "file" | "template" | "file_merge") {
        return Ok(with.clone());
    }
    let Some(Value::Map(spec)) = with.get("validate") else {
        return Ok(with.clone());
    };
    let mut spec = spec.clone();
    for (k, v) in spec.iter() {
        if k == "args" {
            continue;
        }
        if let Value::Str(s) = v {
            if lower_staged_placeholders(s).1 > 0 {
                return Err(SinterError::schema(format!(
                    "{}: validate.{} may not contain the {{{{ staged }}}} placeholder; only \
                     validate.args can name the staged file",
                    ctx, k
                )));
            }
        }
    }
    if let Some(Value::List(items)) = spec.get("args") {
        let mut lowered = Vec::with_capacity(items.len());
        for item in items {
            match item {
                Value::Str(s) => {
                    if crate::value::has_nul(s) {
                        return Err(SinterError::schema(format!(
                            "{}: validate.args may not contain NUL",
                            ctx
                        )));
                    }
                    lowered.push(Value::Str(lower_staged_placeholders(s).0));
                }
                other => lowered.push(other.clone()),
            }
        }
        spec.insert("args".to_string(), Value::List(lowered));
    }
    let mut out = with.clone();
    out.insert("validate".to_string(), Value::Map(spec));
    Ok(out)
}

fn expand_resource(canon: &Path, decl: &ResourceDecl, state: &mut LoadState) -> Result<()> {
    let _ = canon;
    // A format-2 expansion type is replaced by the built-in resources its
    // type lists, each with a Core-set origin record (plugin-platform
    // §6.1.1). Their own rules then apply unchanged.
    if crate::plugin::run::is_plugin_type(&decl.type_) {
        if let Some(set) = state.plugins.clone() {
            if set.expansion_type(&decl.type_).is_some() {
                return expand_plugin_resource(decl, state, &set);
            }
        }
    }
    // COM-07: `{{ staged }}` in validate.args is lowered before anything scans
    // the declaration's interpolations.
    let lowered_with = lower_validate_placeholders(&decl.type_, &decl.with, &decl.id)?;
    let decl_with = &lowered_with;
    // Collect register references from `when` and interpolated `with` values at
    // declaration time. This runs even when the loop is empty, so a forbidden
    // reference can never escape validation merely because no instance exists.
    // Sensitivity uses the global pre-pass set so redaction does not depend on
    // include ordering.
    let sensitive_var_names: BTreeSet<String> = state.global_sensitive_vars.clone();
    let mut register_refs: BTreeSet<String> = BTreeSet::new();
    if let Some(w) = &decl.when {
        let when_sensitive =
            decl.sensitive || value_may_be_sensitive(&Value::Str(w.clone()), &sensitive_var_names);
        let expr = parse_expr(w).map_err(|e| {
            if when_sensitive {
                SinterError::schema(format!(
                    "{}: invalid when expression (value redacted): {}",
                    decl.id,
                    e.category()
                ))
            } else {
                SinterError::schema(format!("{}: invalid when expression: {}", decl.id, e))
            }
        })?;
        let mut names = BTreeSet::new();
        collect_register_refs(&expr, &mut register_refs, &mut names);
    }
    for v in decl_with.values() {
        collect_value_register_refs(v, &mut register_refs, decl.sensitive, &sensitive_var_names)?;
    }
    // v1.18.0 W1: the `resources.<id>` it reads, for the same direct
    // dependency rule, also for an empty loop.
    let resource_refs = declared_resource_refs(decl.when.as_deref(), decl_with);
    let allow_skipped: BTreeSet<String> = decl.allow_skipped.iter().cloned().collect();

    match &decl.loop_values {
        None => {
            state.resources.push(RawResource {
                id: decl.id.clone(),
                type_: decl.type_.clone(),
                with: decl_with.clone(),
                when: decl.when.clone(),
                depends_on: decl.depends_on.clone(),
                allow_skipped: allow_skipped.clone(),
                notify: decl.notify.clone(),
                sensitive: decl.sensitive,
                origin: decl.origin.clone(),
                loop_index: None,
                loop_item: None,
                register_refs: register_refs.clone(),
                plugin_origin: None,
                accept_risk: decl.accept_risk.clone(),
            });
            state.declarations.push(Declaration {
                id: decl.id.clone(),
                type_: decl.type_.clone(),
                with: decl_with.clone(),
                depends_on: decl.depends_on.clone(),
                is_loop: false,
                instances: 1,
                register_refs,
                resource_refs,
                sensitive: decl.sensitive,
                accept_risk: decl.accept_risk.clone(),
            });
        }
        Some(items) => {
            charge_loop_expansion(state, &decl.id, decl_with, items)?;
            state
                .loops
                .entry(decl.id.clone())
                .or_default()
                .add((0..items.len()).map(|i| format!("{}[{}]", decl.id, i)));
            for (i, item) in items.iter().enumerate() {
                state.resources.push(RawResource {
                    id: format!("{}[{}]", decl.id, i),
                    type_: decl.type_.clone(),
                    with: decl_with.clone(),
                    when: decl.when.clone(),
                    depends_on: decl.depends_on.clone(),
                    allow_skipped: allow_skipped.clone(),
                    notify: decl.notify.clone(),
                    sensitive: decl.sensitive,
                    origin: decl.origin.clone(),
                    loop_index: Some(i),
                    loop_item: Some(item.clone()),
                    register_refs: register_refs.clone(),
                    plugin_origin: None,
                    accept_risk: decl.accept_risk.clone(),
                });
            }
            state.declarations.push(Declaration {
                id: decl.id.clone(),
                type_: decl.type_.clone(),
                with: decl_with.clone(),
                depends_on: decl.depends_on.clone(),
                is_loop: true,
                instances: items.len(),
                register_refs,
                resource_refs,
                sensitive: decl.sensitive,
                accept_risk: decl.accept_risk.clone(),
            });
        }
    }
    Ok(())
}

/// The unit systemctl acts on for a name: a name without a unit type
/// suffix means `<name>.service` (`nginx` and `nginx.service` are one
/// unit).
pub(crate) fn canonical_unit(name: &str) -> String {
    const UNIT_TYPES: &[&str] = &[
        "service",
        "socket",
        "target",
        "device",
        "mount",
        "automount",
        "swap",
        "timer",
        "path",
        "slice",
        "scope",
    ];
    match name.rsplit_once('.') {
        Some((stem, suffix)) if !stem.is_empty() && UNIT_TYPES.contains(&suffix) => {
            name.to_string()
        }
        _ => format!("{}.service", name),
    }
}

/// v1.22.0 P2A-05: the persistent mask of a unit, the link `systemctl mask`
/// creates (to `/dev/null`) and `systemctl unmask` removes.
pub(crate) fn mask_link_path(unit: &str) -> String {
    format!("/etc/systemd/system/{}", unit)
}

/// v1.22.0 P2A-05: a canonical unit name that can be masked: one file name
/// of systemd's unit name alphabet (`[A-Za-z0-9:_.@\-]`), at most 255
/// bytes, not starting with `.` or `-`, so the mask link is always a direct
/// entry of `/etc/systemd/system` and the name can never be read as an
/// option.
pub(crate) fn valid_mask_unit(unit: &str) -> bool {
    let b = unit.as_bytes();
    !b.is_empty()
        && b.len() <= 255
        && b[0] != b'.'
        && b[0] != b'-'
        && b.iter().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, b':' | b'_' | b'.' | b'@' | b'\\' | b'-')
        })
}

/// v1.22.0 P2A-05: the OpenSSH server units of the supported families
/// (`sshd` on the EL family, `ssh` on Ubuntu; service, socket, and the
/// per-connection templates). `masked: true` on one of them is refused at
/// load: it would stop remote management at the next restart or boot.
pub(crate) fn is_ssh_unit(unit: &str) -> bool {
    let (stem, suffix) = unit.rsplit_once('.').unwrap_or((unit, ""));
    let stem = stem.split_once('@').map(|(s, _)| s).unwrap_or(stem);
    matches!(stem, "ssh" | "sshd") && matches!(suffix, "service" | "socket")
}

/// The shape of a `service` `with` map (load time, both the declaration
/// check and the freeze): at least one of `state`, `enabled` and `masked`;
/// `state` running or stopped; `enabled` a boolean (or an interpolation);
/// `masked` (v1.22.0 P2A-05) the literal `true` or `false`. `masked: true`
/// with a literal `state: running` or `enabled: true` is a contradiction (a
/// masked unit cannot be started or enabled); interpolated values are held
/// to the same rule when they are evaluated.
fn check_service_with(with: &BTreeMap<String, Value>, ctx: &str) -> Result<()> {
    let state = with.get("state");
    let enabled = with.get("enabled");
    let masked = with.get("masked");
    if state.is_none() && enabled.is_none() && masked.is_none() {
        return Err(SinterError::schema(format!(
            "{}: service requires at least one of state, enabled or masked",
            ctx
        )));
    }
    if state.is_some() {
        validate_desired_enum(
            with,
            "state",
            &["running", "stopped"],
            ctx,
            "service state must be running or stopped",
        )?;
    }
    if let Some(e) = enabled {
        if e.as_bool().is_none()
            && !matches!(e, Value::Str(s) if crate::expressions::has_interpolation(s))
        {
            return Err(SinterError::schema(format!(
                "{}: service enabled must be a boolean",
                ctx
            )));
        }
    }
    if let Some(m) = masked {
        let Value::Bool(m) = m else {
            return Err(SinterError::schema(format!(
                "{}: service masked must be the literal true or false",
                ctx
            )));
        };
        if *m {
            if matches!(state, Some(Value::Str(s)) if s == "running") {
                return Err(SinterError::schema(format!(
                    "{}: service masked: true cannot be combined with state: running (a masked unit cannot be started; use state: stopped or leave state out)",
                    ctx
                )));
            }
            if matches!(enabled, Some(Value::Bool(true))) {
                return Err(SinterError::schema(format!(
                    "{}: service masked: true cannot be combined with enabled: true (a masked unit cannot be enabled; use enabled: false or leave enabled out)",
                    ctx
                )));
            }
        }
    }
    Ok(())
}

/// A resource expanded from a plugin may not manage what another resource
/// of the recipe manages (plugin-platform §6.1.1; no silent co-management).
/// Compared on the static object a part manages: the package name, or the
/// unit name after systemctl's `.service` completion. Recipes without plugin
/// resources are unaffected.
fn check_expanded_collisions(frozen: &[FrozenResource]) -> Result<()> {
    /// The objects a resource can manage: one name, or for an expand@2 part
    /// the entry of every OS profile it can run on (v1.18.0 P3).
    fn objects(r: &FrozenResource) -> Vec<(&'static str, String)> {
        let lit = |k: &str| match r.with.get(k) {
            Some(Value::Str(s)) if !crate::expressions::has_interpolation(s) => Some(s.clone()),
            _ => None,
        };
        let names = |own: Option<String>| -> Vec<String> {
            match r
                .plugin_origin
                .as_ref()
                .and_then(|o| o.alternatives("name"))
            {
                Some(all) => all.to_vec(),
                None => own.or_else(|| lit("name")).into_iter().collect(),
            }
        };
        match r.type_.as_str() {
            "package" => names(r.package_name.clone())
                .into_iter()
                .map(|n| ("package", n))
                .collect(),
            "service" => names(r.service_name.clone())
                .into_iter()
                .map(|n| ("service", canonical_unit(&n)))
                .collect(),
            _ => Vec::new(),
        }
    }
    for (i, a) in frozen.iter().enumerate() {
        let Some(origin) = &a.plugin_origin else {
            continue;
        };
        for key in objects(a) {
            for (j, b) in frozen.iter().enumerate() {
                if i == j || !objects(b).contains(&key) {
                    continue;
                }
                // Two loop instances of the same plugin resource declaration
                // naming the same object are one collision too.
                return Err(crate::plugin::reason::ReasonCode::SchemaRefused.schema_error(format!(
                    "{}: {} {} is also managed by {}; a resource expanded from plugin resource {} may not manage what another resource manages",
                    a.id, key.0, key.1, b.id, origin.plugin_resource_id
                )));
            }
        }
    }
    Ok(())
}

/// Expand one resource of a format-2 expansion type (plugin-platform §6.1,
/// §6.1.1). The plugin resource stays a declaration (so its fields are
/// validated and `depends_on` may name it); its instances are replaced by
/// the parts, which carry the origin record. Values must be literals, so a
/// loop over such a type is refused unless every value is literal.
fn expand_plugin_resource(
    decl: &ResourceDecl,
    state: &mut LoadState,
    set: &crate::plugin::PluginSet,
) -> Result<()> {
    if let Some(items) = &decl.loop_values {
        charge_loop_expansion(state, &decl.id, &decl.with, items)?;
    }
    let instances: Vec<(String, Option<usize>, Option<Value>)> = match &decl.loop_values {
        None => vec![(decl.id.clone(), None, None)],
        Some(items) => items
            .iter()
            .enumerate()
            .map(|(i, item)| (format!("{}[{}]", decl.id, i), Some(i), Some(item.clone())))
            .collect(),
    };
    // The plugin resource id joins the resource id namespace before it is
    // expanded (a later resource with the same id is refused in `freeze`).
    let taken = |id: &str| {
        state.resources.iter().any(|r| r.id == id)
            || state.declarations.iter().any(|d| d.id == id)
            || state.expanded.contains_key(id)
    };
    if let Some(id) = std::iter::once(&decl.id)
        .chain(instances.iter().map(|(i, _, _)| i))
        .find(|id| taken(id))
    {
        return Err(plugin_id_collision(id));
    }
    let mut part_decls: Vec<Declaration> = Vec::new();
    for (inst_id, loop_index, loop_item) in &instances {
        let parts = crate::plugin::expand::expand(set, inst_id, &decl.type_, &decl.with, inst_id)?
            .expect("checked: an expansion type");
        let mut ids = Vec::with_capacity(parts.len());
        let mut previous: Option<String> = None;
        for part in parts {
            let mut depends_on = decl.depends_on.clone();
            if let Some(prev) = &previous {
                depends_on.push(prev.clone());
            }
            state.resources.push(RawResource {
                id: part.id.clone(),
                type_: part.type_.clone(),
                with: part.with.clone(),
                when: decl.when.clone(),
                depends_on: depends_on.clone(),
                allow_skipped: decl.allow_skipped.iter().cloned().collect(),
                notify: decl.notify.clone(),
                sensitive: decl.sensitive,
                origin: decl.origin.clone(),
                loop_index: *loop_index,
                loop_item: loop_item.clone(),
                register_refs: BTreeSet::new(),
                plugin_origin: Some(part.origin.clone()),
                accept_risk: BTreeSet::new(),
            });
            if loop_index.is_none() || *loop_index == Some(0) {
                part_decls.push(Declaration {
                    id: part.id.clone(),
                    type_: part.type_.clone(),
                    with: part.with.clone(),
                    depends_on,
                    is_loop: false,
                    instances: 1,
                    register_refs: BTreeSet::new(),
                    resource_refs: BTreeSet::new(),
                    sensitive: decl.sensitive,
                    accept_risk: BTreeSet::new(),
                });
            }
            previous = Some(part.id.clone());
            ids.push(part.id);
        }
        state.expanded.insert(inst_id.clone(), ids);
    }
    if let Some(items) = &decl.loop_values {
        // `depends_on: [<loop id>]` names every instance's parts.
        let all: Vec<String> = instances
            .iter()
            .flat_map(|(i, _, _)| state.expanded.get(i).cloned().unwrap_or_default())
            .collect();
        let _ = items;
        state
            .loops
            .entry(decl.id.clone())
            .or_default()
            .add(all.iter().cloned());
        state.expanded.insert(decl.id.clone(), all);
    }
    state.declarations.push(Declaration {
        id: decl.id.clone(),
        type_: decl.type_.clone(),
        with: decl.with.clone(),
        depends_on: decl.depends_on.clone(),
        is_loop: decl.loop_values.is_some(),
        instances: instances.len(),
        register_refs: BTreeSet::new(),
        resource_refs: declared_resource_refs(decl.when.as_deref(), &decl.with),
        sensitive: decl.sensitive,
        accept_risk: decl.accept_risk.clone(),
    });
    state.declarations.extend(part_decls);
    Ok(())
}

/// Validate resource declarations as written, independent of static loop
/// expansion. This guarantees that a declaration is rejected for an invalid
/// shape or reference even when its loop expands to zero instances.
fn validate_declarations(
    declarations: &[Declaration],
    _handlers: &[FrozenHandler],
    sensitive_var_names: &BTreeSet<String>,
    plugins: Option<&crate::plugin::PluginSet>,
) -> Result<()> {
    // Register producers: declared by non-loop command resources.
    let mut register_producers: BTreeSet<String> = BTreeSet::new();
    let mut hidden_loop_register = false;
    for d in declarations {
        if let Some(reg) = d.with.get("register").and_then(|v| v.as_str()) {
            if reg.is_empty() {
                return Err(SinterError::schema(format!(
                    "{}: register must be a non-empty identifier",
                    d.id
                )));
            }
            if d.is_loop {
                hidden_loop_register = true;
            } else {
                register_producers.insert(reg.to_string());
            }
        }
    }
    if hidden_loop_register {
        for d in declarations {
            if d.is_loop && d.with.contains_key("register") {
                return Err(SinterError::schema(format!(
                    "{}: register is forbidden inside a loop",
                    d.id
                )));
            }
        }
    }

    // Duplicate register names across non-loop declarations.
    {
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for d in declarations {
            if d.is_loop {
                continue;
            }
            if let Some(reg) = d.with.get("register").and_then(|v| v.as_str()) {
                if !seen.insert(reg.to_string()) {
                    return Err(SinterError::schema(format!(
                        "duplicate register name {} (declared by {})",
                        reg, d.id
                    )));
                }
            }
        }
    }

    // A dependency names a resource, a loop instance or a whole loop (which
    // `loop_deps` has replaced by its instances in the resources), and
    // register references require a direct dependency on the producer.
    let all_resource_ids: BTreeSet<String> = declarations
        .iter()
        .flat_map(|d| {
            if d.is_loop {
                (0..d.instances)
                    .map(|i| format!("{}[{}]", d.id, i))
                    .collect::<Vec<_>>()
            } else {
                vec![d.id.clone()]
            }
        })
        .collect();
    let loop_parent_ids: BTreeSet<String> = declarations
        .iter()
        .filter(|d| d.is_loop)
        .map(|d| d.id.clone())
        .collect();

    for d in declarations {
        for dep in &d.depends_on {
            if loop_parent_ids.contains(dep) {
                continue;
            }
            if !all_resource_ids.contains(dep) {
                return Err(SinterError::schema(format!(
                    "{}: depends_on references unknown resource {}",
                    d.id, dep
                )));
            }
        }
    }

    // Shape validation per declaration type. This uses the literal IR values
    // only; facts/registers are rejected as static identifiers by construction.
    for d in declarations {
        validate_declaration_shape(d, sensitive_var_names, plugins)?;
    }

    // Register reference validation must not be skipped for empty loops.
    let producer_for: BTreeMap<String, String> = declarations
        .iter()
        .filter(|d| !d.is_loop)
        .filter_map(|d| {
            d.with
                .get("register")
                .and_then(|v| v.as_str())
                .map(|r| (r.to_string(), d.id.clone()))
        })
        .collect();
    for d in declarations {
        for reg in &d.register_refs {
            let producer = producer_for.get(reg).ok_or_else(|| {
                SinterError::schema(format!("{}: references unknown register {}", d.id, reg))
            })?;
            if !d.depends_on.contains(producer) {
                return Err(SinterError::schema(format!(
                    "{}: register {} must be listed directly in depends_on",
                    d.id, reg
                )));
            }
        }
        // v1.18.0 W1 (design §12.2): `resources.<id>` reads only a direct
        // dependency, also in an empty loop.
        for id in &d.resource_refs {
            if loop_parent_ids.contains(id) {
                return Err(SinterError::schema(format!(
                    "{}: resources.{} names a loop; a loop has no result of its own",
                    d.id,
                    crate::diff::sanitize_line(id)
                )));
            }
            if !d.depends_on.contains(id) {
                return Err(resource_ref_not_direct(&d.id, id));
            }
        }
    }

    Ok(())
}

/// v1.18.0 W1: `resources.<id>` names a resource that is not listed
/// directly in `depends_on` (the same rule as a register, design §12.2).
fn resource_ref_not_direct(id: &str, target: &str) -> SinterError {
    SinterError::schema(format!(
        "{}: resources.{} reads a resource that must be listed directly in depends_on",
        id,
        crate::diff::sanitize_line(target)
    ))
}

/// The `resources.<id>` read by a `when` and by the `{{ }}` of the `with`
/// values, including a bare `changed_when` (v1.18.0 W1). Text that does not
/// parse is reported by the checks that parse it; nothing here fails.
fn declared_resource_refs(when: Option<&str>, with: &BTreeMap<String, Value>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if let Some(w) = when {
        if let Ok(e) = parse_expr(w) {
            e.resource_refs(&mut out);
        }
    }
    for (k, v) in with {
        match (k.as_str(), v) {
            ("changed_when", Value::Str(cw)) => {
                if let Ok(e) = parse_expr(cw) {
                    e.resource_refs(&mut out);
                }
            }
            _ => value_resource_refs(v, &mut out),
        }
    }
    out
}

/// The `resources.<id>` of every `{{ }}` in a value (strings at any depth).
fn value_resource_refs(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::Str(s) => text_resource_refs(s, out),
        Value::List(l) => l.iter().for_each(|x| value_resource_refs(x, out)),
        Value::Map(m) => m.values().for_each(|x| value_resource_refs(x, out)),
        _ => {}
    }
}

/// The `resources.<id>` of every `{{ }}` in a text.
fn text_resource_refs(s: &str, out: &mut BTreeSet<String>) {
    if !s.contains("{{") {
        return;
    }
    for tok in extract_interpolation_exprs(s) {
        if let Ok(e) = parse_expr(&tok) {
            e.resource_refs(out);
        }
    }
}

/// The `registers.<name>.<field>` read by a `when` and by the `{{ }}` of
/// the `with` values, including a bare `changed_when` (v1.18.0 R1).
fn declared_register_fields(
    when: Option<&str>,
    with: &BTreeMap<String, Value>,
    out: &mut BTreeSet<(String, String)>,
) {
    if let Some(w) = when {
        if let Ok(e) = parse_expr(w) {
            e.register_field_refs(out);
        }
    }
    fn value(v: &Value, out: &mut BTreeSet<(String, String)>) {
        match v {
            Value::Str(s) => text_register_fields(s, out),
            Value::List(l) => l.iter().for_each(|x| value(x, out)),
            Value::Map(m) => m.values().for_each(|x| value(x, out)),
            _ => {}
        }
    }
    for (k, v) in with {
        match (k.as_str(), v) {
            ("changed_when", Value::Str(cw)) => {
                if let Ok(e) = parse_expr(cw) {
                    e.register_field_refs(out);
                }
            }
            _ => value(v, out),
        }
    }
}

/// The `registers.<name>.<field>` of every `{{ }}` in a text.
fn text_register_fields(s: &str, out: &mut BTreeSet<(String, String)>) {
    if !s.contains("{{") {
        return;
    }
    for tok in extract_interpolation_exprs(s) {
        if let Ok(e) = parse_expr(&tok) {
            e.register_field_refs(out);
        }
    }
}

/// Validate a single declaration's field types and static identifiers without
/// evaluating loops. Mirrors the per-instance validation so the same errors are
/// reported whether or not the loop is empty.
fn validate_declaration_shape(
    d: &Declaration,
    sensitive_var_names: &BTreeSet<String>,
    plugins: Option<&crate::plugin::PluginSet>,
) -> Result<()> {
    // v1.18.0 R1: a Core type other than `command` checks its fields
    // without `register` (see `lift_register`).
    if let Some(with) = lift_register(d.type_.as_str(), &d.with, &d.id)? {
        let mut c = d.clone();
        c.with = with;
        return validate_declaration_shape_inner(&c, sensitive_var_names, plugins);
    }
    validate_declaration_shape_inner(d, sensitive_var_names, plugins)
}

/// v1.18.0 R1 (design §13.2): `with` without `register` for a Core type
/// other than `command` that writes one (`None`: nothing to take out; a
/// plugin type keeps it, and its own field check refuses it). The name must
/// be a non-empty string.
fn lift_register(
    type_: &str,
    with: &BTreeMap<String, Value>,
    ctx: &str,
) -> Result<Option<BTreeMap<String, Value>>> {
    if type_ == "command" || !crate::registers::CORE_TYPES.contains(&type_) {
        return Ok(None);
    }
    let Some(v) = with.get("register") else {
        return Ok(None);
    };
    if !matches!(v, Value::Str(s) if !s.is_empty()) {
        return Err(SinterError::schema(format!(
            "{}: register must be a non-empty identifier",
            ctx
        )));
    }
    let mut w = with.clone();
    w.remove("register");
    Ok(Some(w))
}

fn validate_declaration_shape_inner(
    d: &Declaration,
    sensitive_var_names: &BTreeSet<String>,
    plugins: Option<&crate::plugin::PluginSet>,
) -> Result<()> {
    let ctx = &d.id;
    // Whether diagnostics about a `with` field must be redacted: sensitive
    // resources redact everything; otherwise a field that references (or
    // textually names, in unparseable form) a sensitive variable is treated
    // as sensitive so its contents never reach diagnostics.
    let field_sensitive = |key: &str| {
        d.sensitive
            || d.with
                .get(key)
                .is_some_and(|v| value_may_be_sensitive(v, sensitive_var_names))
    };
    match d.type_.as_str() {
        "file" => {
            validate_with_fields(&d.with, FILE_FIELDS, ctx)?;
            validate_on_conflict(&d.with, ctx)?;
            validate_selinux_relabel(&d.with, ctx)?;
            crate::restore_recipe::validate_source_host(&d.with, ctx)?;
            validate_path_state(&d.with, "file", ctx)?;
            require_static_string_field(&d.with, "path", ctx, field_sensitive("path"))?;
            require_optional_static_string(&d.with, "source", ctx, field_sensitive("source"))?;
            require_optional_mode(
                &d.with,
                ctx,
                d.sensitive
                    || d.with
                        .get("mode")
                        .is_some_and(|v| value_references_sensitive_var(v, sensitive_var_names)),
            )?;
            require_content_type(&d.with, ctx)?;
            crate::fetch::check_declaration(&d.with, ctx)?;
            if field_sensitive("url") && !d.sensitive {
                return Err(SinterError::schema(format!(
                    "{}: {}",
                    ctx,
                    crate::fetch::SENSITIVE_URL
                )));
            }
            if let Some(v) = d.with.get("validate") {
                validate_validate_spec(v, ctx)?;
            }
        }
        "directory" => {
            validate_with_fields(&d.with, DIR_FIELDS, ctx)?;
            crate::unpack::check_declaration(&d.with, ctx)?;
            validate_on_conflict(&d.with, ctx)?;
            validate_selinux_relabel(&d.with, ctx)?;
            validate_path_state(&d.with, "directory", ctx)?;
            // A literal: whether missing parents may be created is decided
            // by the recipe text, never by a value computed at run time.
            if !matches!(
                d.with.get("parents"),
                None | Some(Value::Null) | Some(Value::Bool(_))
            ) {
                return Err(SinterError::schema(format!(
                    "{}: directory parents must be true or false",
                    ctx
                )));
            }
            require_static_string_field(&d.with, "path", ctx, field_sensitive("path"))?;
            require_optional_mode(
                &d.with,
                ctx,
                d.sensitive
                    || d.with
                        .get("mode")
                        .is_some_and(|v| value_references_sensitive_var(v, sensitive_var_names)),
            )?;
        }
        "link" => {
            validate_with_fields(&d.with, LINK_FIELDS, ctx)?;
            validate_on_conflict(&d.with, ctx)?;
            require_static_string_field(&d.with, "path", ctx, field_sensitive("path"))?;
            require_optional_static_string(&d.with, "target", ctx, field_sensitive("target"))?;
            validate_path_state(&d.with, "link", ctx)?;
            // Execution requires `target` unless `state` is `absent`
            // (`run_link`). Enforce it here whenever the state is statically
            // known; an interpolated state is still checked when evaluated.
            let state_present = match d.with.get("state") {
                None | Some(Value::Null) => true,
                Some(Value::Str(s)) if !crate::expressions::has_interpolation(s) => s != "absent",
                Some(_) => false,
            };
            if state_present && matches!(d.with.get("target"), None | Some(Value::Null)) {
                return Err(SinterError::schema(format!(
                    "{}: link target is required when present",
                    ctx
                )));
            }
        }
        "template" => {
            if d.with.contains_key("content") {
                return Err(SinterError::schema(format!(
                    "{}: template does not support content; use source",
                    ctx
                )));
            }
            validate_with_fields(&d.with, TEMPLATE_FIELDS, ctx)?;
            check_template_syntax2_with(&d.with, ctx, d.sensitive)?;
            validate_path_state(&d.with, "template", ctx)?;
            require_static_string_field(&d.with, "path", ctx, field_sensitive("path"))?;
            require_static_string_field(&d.with, "source", ctx, field_sensitive("source"))?;
            require_optional_mode(
                &d.with,
                ctx,
                d.sensitive
                    || d.with
                        .get("mode")
                        .is_some_and(|v| value_references_sensitive_var(v, sensitive_var_names)),
            )?;
            if let Some(v) = d.with.get("validate") {
                validate_validate_spec(v, ctx)?;
            }
        }
        "command" => {
            validate_with_fields(&d.with, COMMAND_FIELDS, ctx)?;
            crate::registers::check_register_limit(&d.with, ctx).map_err(SinterError::schema)?;
            require_static_string_field(&d.with, "program", ctx, field_sensitive("program"))?;
            if let Some(Value::Str(p)) = d.with.get("program") {
                if !p.starts_with('/') {
                    return Err(SinterError::schema(format!(
                        "{}: program must be an absolute path",
                        ctx
                    )));
                }
            }
            if let Some(v) = d.with.get("args") {
                match v {
                    Value::List(items) => {
                        for i in items {
                            if !matches!(i, Value::Str(_)) {
                                return Err(SinterError::schema(format!(
                                    "{}: command args must be strings",
                                    ctx
                                )));
                            }
                            if let Value::Str(s) = i {
                                if s.contains('\0') {
                                    return Err(SinterError::schema(format!(
                                        "{}: command args may not contain NUL",
                                        ctx
                                    )));
                                }
                            }
                        }
                    }
                    Value::Null => {}
                    _ => {
                        return Err(SinterError::schema(format!(
                            "{}: command args must be a list of strings",
                            ctx
                        )))
                    }
                }
            }
            if let Some(v) = d.with.get("timeout_seconds") {
                match v.as_int() {
                    Some(n) if (1..=86400).contains(&n) => {}
                    _ => {
                        return Err(SinterError::schema(format!(
                            "{}: timeout_seconds must be an integer in 1..86400",
                            ctx
                        )))
                    }
                }
            }
            if let Some(v) = d.with.get("env") {
                match v {
                    Value::Map(m) => {
                        for (k, val) in m {
                            if crate::model::RESERVED_ENV.contains(&k.as_str()) {
                                return Err(SinterError::schema(format!(
                                    "{}: env name {} is reserved by the command baseline",
                                    ctx, k
                                )));
                            }
                            if !matches!(val, Value::Str(_)) {
                                return Err(SinterError::schema(format!(
                                    "{}: env values must be strings",
                                    ctx
                                )));
                            }
                        }
                    }
                    Value::Null => {}
                    _ => {
                        return Err(SinterError::schema(format!(
                            "{}: env must be a map of strings",
                            ctx
                        )))
                    }
                }
            }
        }
        "package" => {
            validate_with_fields(&d.with, PACKAGE_FIELDS, ctx)?;
            if let Some(v) = d.with.get("env") {
                validate_env_map(v, ctx)?;
            }
            validate_package_timeout(&d.with, ctx)?;
            package_accounts(&d.with, ctx)?;
            validate_package_install_options(&d.with, ctx)?;
            require_static_string_field(&d.with, "name", ctx, field_sensitive("name"))?;
            if let Some(Value::Str(s)) = d.with.get("name") {
                // Literal names are validated here; interpolated names are
                // resolved and validated again at freeze time. A rejected
                // name never appears raw when the resource is sensitive or
                // the name derives from a sensitive variable.
                if !crate::expressions::has_interpolation(s) {
                    validate_package_name(s, ctx, field_sensitive("name"))?;
                }
            }
            validate_desired_enum(
                &d.with,
                "state",
                &["present", "absent"],
                ctx,
                "package state is required and must be present or absent",
            )?;
        }
        "service" => {
            validate_with_fields(&d.with, SERVICE_FIELDS, ctx)?;
            require_static_string_field(&d.with, "name", ctx, field_sensitive("name"))?;
            check_service_with(&d.with, ctx)?;
        }
        "nm_connection" => {
            validate_with_fields(&d.with, crate::nm::NM_FIELDS, ctx)?;
            require_static_string_field(&d.with, "name", ctx, field_sensitive("name"))?;
            crate::nm::NmSpec::check(&d.with, ctx, true)?;
        }
        "file_merge" => file_merge::check_shape(d, sensitive_var_names)?,
        "ini_file" => ini_file::check_shape(d, sensitive_var_names)?,
        "dnf_repository" => {
            validate_with_fields(&d.with, crate::dnf_repository::FIELDS, ctx)?;
            require_static_string_field(&d.with, "name", ctx, field_sensitive("name"))?;
            require_optional_static_string(&d.with, "file", ctx, field_sensitive("file"))?;
            crate::dnf_repository::RepoSpec::check(&d.with, ctx, true)?;
            crate::dnf_repository::check_trust_declaration(
                &d.with,
                ctx,
                d.accept_risk
                    .contains(&crate::allowance::RiskRule::PackageTrust),
            )?;
        }
        "dnf_module" => {
            validate_with_fields(&d.with, crate::dnfmod::FIELDS, ctx)?;
            if let Some(v) = d.with.get("env") {
                validate_env_map(v, ctx)?;
            }
            crate::dnfmod::ModuleSpec::check_literals(&d.with, ctx)?;
            for key in ["name", "state"] {
                require_static_string_field(&d.with, key, ctx, field_sensitive(key))?;
            }
            require_optional_static_string(&d.with, "stream", ctx, field_sensitive("stream"))?;
        }
        "crypto_policy" => {
            crate::cryptopol::PolicySpec::check_removed_fields(&d.with, ctx)?;
            validate_with_fields(&d.with, crate::cryptopol::FIELDS, ctx)?;
            crate::cryptopol::PolicySpec::check_literals(
                &d.with,
                ctx,
                field_sensitive("policy"),
                d.accept_risk
                    .contains(&crate::allowance::RiskRule::CryptoPolicyWeaker),
            )?;
            require_static_string_field(&d.with, "policy", ctx, field_sensitive("policy"))?;
        }
        "tuned" => {
            validate_with_fields(&d.with, crate::tuned::FIELDS, ctx)?;
            crate::tuned::TunedSpec::check_literals(&d.with, ctx, field_sensitive("profile"))?;
            require_optional_static_string(&d.with, "profile", ctx, field_sensitive("profile"))?;
        }
        "hostname" => {
            validate_with_fields(&d.with, crate::hostname::FIELDS, ctx)?;
            crate::hostname::check_literals(&d.with, ctx, field_sensitive("name"))?;
            require_static_string_field(&d.with, "name", ctx, field_sensitive("name"))?;
        }
        "selinux_boolean" => {
            validate_with_fields(&d.with, crate::selinux_boolean::FIELDS, ctx)?;
            crate::selinux_boolean::SeboolSpec::check_literals(
                &d.with,
                ctx,
                field_sensitive("name"),
            )?;
            require_static_string_field(&d.with, "name", ctx, field_sensitive("name"))?;
        }
        "selinux_fcontext" => {
            validate_with_fields(&d.with, crate::selinux_rules::FCONTEXT_FIELDS, ctx)?;
            let redact = field_sensitive("target") || field_sensitive("setype");
            crate::selinux_rules::FcontextSpec::check_literals(&d.with, ctx, redact)?;
            require_static_string_field(&d.with, "target", ctx, redact)?;
        }
        "selinux_port" => {
            validate_with_fields(&d.with, crate::selinux_rules::PORT_FIELDS, ctx)?;
            let redact = field_sensitive("port") || field_sensitive("setype");
            crate::selinux_rules::PortSpec::check_literals(&d.with, ctx, redact)?;
            if let Some(Value::Str(s)) = d.with.get("port") {
                require_static_identifier_string(s, "port", ctx, redact)?;
            }
        }
        "timezone" => {
            validate_with_fields(&d.with, crate::timezone::FIELDS, ctx)?;
            crate::timezone::check_literals(&d.with, ctx, field_sensitive("name"))?;
            require_static_string_field(&d.with, "name", ctx, field_sensitive("name"))?;
        }
        "locale" => {
            validate_with_fields(&d.with, crate::locale::FIELDS, ctx)?;
            let redact = field_sensitive("lang") || field_sensitive("lc");
            crate::locale::LocaleSpec::check_literals(&d.with, ctx, redact)?;
            require_optional_static_string(&d.with, "lang", ctx, field_sensitive("lang"))?;
        }
        "kernel_module" => {
            validate_with_fields(&d.with, crate::kmod::FIELDS, ctx)?;
            crate::kmod::ModuleSpec::check_literals(&d.with, ctx)?;
            require_static_string_field(&d.with, "name", ctx, field_sensitive("name"))?;
        }
        "sysctl" => {
            validate_with_fields(&d.with, crate::sysctl::FIELDS, ctx)?;
            crate::sysctl::SysctlSpec::check_literals(&d.with, ctx, field_sensitive("value"))?;
            require_static_string_field(&d.with, "name", ctx, field_sensitive("name"))?;
        }
        "systemd_timer" => {
            validate_with_fields(&d.with, SYSTEMD_TIMER_FIELDS, ctx)?;
            require_static_string_field(&d.with, "name", ctx, field_sensitive("name"))?;
            require_optional_static_string(&d.with, "unit", ctx, field_sensitive("unit"))?;
            crate::timer::TimerSpec::check(&d.with, ctx, true)?;
        }
        "postgresql_role" => {
            validate_with_fields(&d.with, crate::pgrole::PGROLE_FIELDS, ctx)?;
            require_static_string_field(&d.with, "name", ctx, field_sensitive("name"))?;
            if let Some(Value::Str(s)) = d.with.get("name") {
                if !crate::expressions::has_interpolation(s) && !crate::pgrole::valid_role_name(s) {
                    return Err(SinterError::schema(format!(
                        "{}: postgresql_role name {} is not a valid role name ([a-z_][a-z0-9_]*, \
                         at most 63 bytes, not pg_*)",
                        ctx,
                        if field_sensitive("name") {
                            "(value redacted)".to_string()
                        } else {
                            format!("{:?}", s)
                        }
                    )));
                }
            }
            crate::pgrole::validate_literals(&d.with, ctx)?;
        }
        "group" | "user" => {
            let kind = d.type_.as_str();
            validate_with_fields(
                &d.with,
                if kind == "group" {
                    GROUP_FIELDS
                } else {
                    USER_FIELDS
                },
                ctx,
            )?;
            require_static_string_field(&d.with, "name", ctx, field_sensitive("name"))?;
            if let Some(Value::Str(s)) = d.with.get("name") {
                if !crate::expressions::has_interpolation(s)
                    && !crate::accounts::valid_account_name(s)
                {
                    return Err(SinterError::schema(format!(
                        "{}: {} name {} is not a valid account name",
                        ctx,
                        kind,
                        if field_sensitive("name") {
                            "(value redacted)".to_string()
                        } else {
                            format!("{:?}", s)
                        }
                    )));
                }
            }
            if d.with.contains_key("state") {
                validate_desired_enum(
                    &d.with,
                    "state",
                    &["present", "absent"],
                    ctx,
                    &format!("{} state must be present or absent", kind),
                )?;
            }
            crate::accounts::validate_account_literals(
                kind,
                &d.with,
                ctx,
                d.sensitive || field_sensitive("name"),
            )?;
        }
        t if crate::plugin::run::is_plugin_type(t) => {
            crate::plugin::check_declaration(plugins, t, &d.with, ctx)?;
        }
        other => {
            return Err(SinterError::schema(format!(
                "{}: unknown resource type {}",
                ctx, other
            )));
        }
    }
    Ok(())
}

fn require_static_string_field(
    with: &BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
    sensitive: bool,
) -> Result<()> {
    match with.get(key) {
        Some(Value::Str(s)) => {
            if s.is_empty() {
                return Err(SinterError::schema(format!(
                    "{}: {} must not be empty",
                    ctx, key
                )));
            }
            require_static_identifier_string(s, key, ctx, sensitive)
        }
        Some(Value::Null) => Err(SinterError::schema(format!("{}: {} is required", ctx, key))),
        Some(_) => Err(SinterError::schema(format!(
            "{}: {} must be a string",
            ctx, key
        ))),
        None => Err(SinterError::schema(format!(
            "{}: missing required field {}",
            ctx, key
        ))),
    }
}

/// Validate a resolved package name. Names are passed verbatim as argv to
/// the platform package manager. Exact argv means no shell injection is
/// possible, but a name that begins with '-' is still option injection and
/// rpm treats '*', '?', and '[' as glob metacharacters. The accepted charset
/// is a conservative superset of real Debian/RPM package names. When the
/// resource (or the name itself) is sensitive the rejected value is never
/// echoed into diagnostics.
fn validate_package_name(name: &str, ctx: &str, sensitive: bool) -> Result<()> {
    let valid = name
        .chars()
        .next()
        .map(|c| c.is_ascii_alphanumeric())
        .unwrap_or(false)
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-' | '~'));
    if !valid {
        return Err(SinterError::schema(if sensitive {
            format!("{}: invalid package name (value redacted)", ctx)
        } else {
            format!("{}: invalid package name {:?}", ctx, name)
        }));
    }
    Ok(())
}

/// `state` of file, directory, link and template: omitted or null means
/// present; an interpolated value is checked against the same domain when
/// the resource runs.
fn validate_path_state(with: &BTreeMap<String, Value>, kind: &str, ctx: &str) -> Result<()> {
    match with.get("state") {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Str(s))
            if crate::expressions::has_interpolation(s) || s == "present" || s == "absent" =>
        {
            Ok(())
        }
        Some(_) => Err(SinterError::schema(format!(
            "{}: {} state must be present or absent",
            ctx, kind
        ))),
    }
}

fn validate_desired_enum(
    with: &BTreeMap<String, Value>,
    key: &str,
    allowed: &[&str],
    ctx: &str,
    message: &str,
) -> Result<()> {
    match with.get(key) {
        Some(Value::Str(s)) if crate::expressions::has_interpolation(s) => Ok(()),
        Some(Value::Str(s)) if allowed.contains(&s.as_str()) => Ok(()),
        _ => Err(SinterError::schema(format!("{}: {}", ctx, message))),
    }
}

fn require_optional_static_string(
    with: &BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
    sensitive: bool,
) -> Result<()> {
    match with.get(key) {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Str(s)) => {
            if s.is_empty() {
                return Err(SinterError::schema(format!(
                    "{}: {} must not be empty",
                    ctx, key
                )));
            }
            require_static_identifier_string(s, key, ctx, sensitive)
        }
        Some(_) => Err(SinterError::schema(format!(
            "{}: {} must be a string",
            ctx, key
        ))),
    }
}

/// A static-identifier string may interpolate only statically-known values
/// (`vars.<name>` and, inside a loop, `item`). Facts, registers, and command
/// results may not form target identifiers.
fn require_static_identifier_string(s: &str, key: &str, ctx: &str, sensitive: bool) -> Result<()> {
    if s.contains('\0') {
        return Err(SinterError::schema(format!(
            "{}: {} may not contain NUL",
            ctx, key
        )));
    }
    if !crate::expressions::has_interpolation(s) {
        return Ok(());
    }
    for tok in extract_interpolation_exprs(s) {
        let expr = parse_expr(&tok).map_err(|e| {
            if sensitive {
                SinterError::schema(format!(
                    "{}: {} has invalid interpolation (value redacted): {}",
                    ctx,
                    key,
                    e.category()
                ))
            } else {
                SinterError::schema(format!("{}: {} has invalid interpolation: {}", ctx, key, e))
            }
        })?;
        let mut regs = BTreeSet::new();
        let mut dynamic_names = BTreeSet::new();
        collect_dynamic_refs(&expr, &mut regs, &mut dynamic_names);
        if !regs.is_empty() {
            return Err(SinterError::schema(format!(
                "{}: {} may not reference registers",
                ctx, key
            )));
        }
        if !dynamic_names.is_empty() {
            return Err(SinterError::schema(format!(
                "{}: {} may not be built from facts or command results",
                ctx, key
            )));
        }
    }
    Ok(())
}

/// Conservative sensitivity check for diagnostics: true when the value
/// structurally references a sensitive variable OR its raw text names one
/// (`vars.<name>`). The textual fallback covers interpolations that fail to
/// parse — their token contents still name a sensitive source and must not
/// be echoed into diagnostics.
pub(crate) fn value_may_be_sensitive(v: &Value, sensitive_vars: &BTreeSet<String>) -> bool {
    match v {
        Value::Str(s) => {
            sensitive_vars
                .iter()
                .any(|n| s.contains(&format!("vars.{n}")))
                || value_references_sensitive_var(v, sensitive_vars)
        }
        Value::List(items) => items
            .iter()
            .any(|i| value_may_be_sensitive(i, sensitive_vars)),
        Value::Map(m) => m
            .values()
            .any(|i| value_may_be_sensitive(i, sensitive_vars)),
        _ => false,
    }
}

pub(crate) fn value_references_sensitive_var(v: &Value, sensitive_vars: &BTreeSet<String>) -> bool {
    match v {
        Value::Str(s) => {
            for tok in extract_interpolation_exprs(s) {
                if let Ok(expr) = parse_expr(&tok) {
                    if expr_references_sensitive_var(&expr, sensitive_vars) {
                        return true;
                    }
                }
            }
            false
        }
        Value::List(items) => items
            .iter()
            .any(|i| value_references_sensitive_var(i, sensitive_vars)),
        Value::Map(m) => m
            .values()
            .any(|i| value_references_sensitive_var(i, sensitive_vars)),
        _ => false,
    }
}

fn expr_references_sensitive_var(e: &Expr, sensitive_vars: &BTreeSet<String>) -> bool {
    collect_var_refs(e, sensitive_vars)
}

fn collect_var_refs(e: &Expr, sensitive_vars: &BTreeSet<String>) -> bool {
    match e {
        Expr::Or(items) | Expr::And(items) => {
            items.iter().any(|i| collect_var_refs(i, sensitive_vars))
        }
        Expr::Cmp(a, _, b) | Expr::In(a, b, _) => {
            collect_var_refs(a, sensitive_vars) || collect_var_refs(b, sensitive_vars)
        }
        Expr::Coalesce(items) | Expr::Call(_, items) => {
            items.iter().any(|i| collect_var_refs(i, sensitive_vars))
        }
        Expr::Not(a) | Expr::IsNull(a, _) | Expr::Path(a, _) => collect_var_refs(a, sensitive_vars),
        Expr::Var(name) => sensitive_vars.contains(name),
        Expr::Fact(_)
        | Expr::Probe(..)
        | Expr::Resource(..)
        | Expr::Register(_, _)
        | Expr::Item
        | Expr::ResultField(_)
        | Expr::TemplateVar(_)
        | Expr::Str(_)
        | Expr::Int(_)
        | Expr::Float(_)
        | Expr::Bool(_)
        | Expr::Null => false,
    }
}

fn collect_dynamic_refs(
    e: &Expr,
    registers: &mut BTreeSet<String>,
    dynamic_names: &mut BTreeSet<String>,
) {
    match e {
        Expr::Or(items) | Expr::And(items) => {
            for i in items {
                collect_dynamic_refs(i, registers, dynamic_names);
            }
        }
        Expr::Cmp(a, _, b) | Expr::In(a, b, _) => {
            collect_dynamic_refs(a, registers, dynamic_names);
            collect_dynamic_refs(b, registers, dynamic_names);
        }
        Expr::Coalesce(items) | Expr::Call(_, items) => {
            for i in items {
                collect_dynamic_refs(i, registers, dynamic_names);
            }
        }
        Expr::Not(a) | Expr::IsNull(a, _) | Expr::Path(a, _) => {
            collect_dynamic_refs(a, registers, dynamic_names)
        }
        Expr::Register(name, _) => {
            registers.insert(name.clone());
        }
        Expr::Fact(path) => {
            dynamic_names.insert(format!("facts.{}", path.join(".")));
        }
        Expr::Probe(name, field) => {
            dynamic_names.insert(format!("probes.{}.{}", name, field));
        }
        Expr::Resource(id, field) => {
            dynamic_names.insert(format!("resources.{}.{}", id, field));
        }
        Expr::ResultField(name) => {
            dynamic_names.insert(format!("result.{}", name));
        }
        Expr::Var(_)
        | Expr::Item
        | Expr::Str(_)
        | Expr::Int(_)
        | Expr::Float(_)
        | Expr::Bool(_)
        | Expr::Null
        | Expr::TemplateVar(_) => {}
    }
}

/// Whether `mode` is written as an expression (v1.20.0).
fn mode_is_expression(with: &BTreeMap<String, Value>) -> bool {
    matches!(with.get("mode"), Some(Value::Str(s)) if crate::expressions::has_interpolation(s))
}

/// What holds for a `mode` expression whatever its value is and whatever the
/// `when` says: it is not built from a sensitive variable, and a resource a
/// plugin expanded into writes its mode literally, as before.
fn mode_expression_rules(fr: &FrozenResource, sensitive_vars: &BTreeSet<String>) -> Result<()> {
    if !fr.mode_is_expression() {
        return Ok(());
    }
    if value_may_be_sensitive(&fr.with["mode"], sensitive_vars) {
        return Err(SinterError::schema(format!(
            "{}: mode may not be built from sensitive values",
            fr.id
        )));
    }
    if fr.plugin_origin.is_some() {
        return Err(SinterError::schema(format!(
            "{}: mode must be a quoted four-digit octal string",
            fr.id
        )));
    }
    Ok(())
}

fn require_optional_mode(with: &BTreeMap<String, Value>, ctx: &str, sensitive: bool) -> Result<()> {
    match with.get("mode") {
        None | Some(Value::Null) => Ok(()),
        // v1.20.0: an expression of variables and the loop item; its value
        // is checked by `static_values` once the variables are known.
        Some(Value::Str(s)) if crate::expressions::has_interpolation(s) => {
            require_static_identifier_string(s, "mode", ctx, sensitive)
        }
        Some(Value::Str(s)) => crate::paths::parse_mode(s).map(|_| ()).map_err(|e| {
            if sensitive {
                SinterError::schema(format!("{}: invalid mode", ctx))
            } else {
                SinterError::schema(format!("{}: {}", ctx, e.message))
            }
        }),
        Some(_) => Err(SinterError::schema(format!(
            "{}: mode must be a quoted four-digit octal string",
            ctx
        ))),
    }
}

fn require_content_type(with: &BTreeMap<String, Value>, ctx: &str) -> Result<()> {
    match with.get("content") {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Str(_)) => Ok(()),
        // `{ secret: <path> }`: only the shape is checked here; the reference
        // itself is resolved when the model is frozen.
        Some(Value::Map(_)) => crate::secret_source::content_shape(&with["content"])
            .map(|_| ())
            .map_err(|what| SinterError::schema(format!("{}: {}", ctx, what))),
        Some(_) => Err(SinterError::schema(format!(
            "{}: content must be a string or {{ secret: <path> }}",
            ctx
        ))),
    }
}

/// Apply the recipe-wide default `env` to a resource's `with`.
///
/// Only `package`, `command` and `dnf_module` resources run an external
/// process Sinter gives a recipe environment to, so only they inherit it
/// (DESIGN §27.1; `dnf_module` runs dnf like `package`). A name the
/// resource sets explicitly overrides the recipe default; the default is never
/// merged into an unrelated resource type, and never passed to a service,
/// package query, or connection step. The merged map is an ordinary `env`
/// value, so interpolation and sensitivity behave exactly as if the resource
/// had written it.
fn merge_recipe_env(
    type_: &str,
    with: &BTreeMap<String, Value>,
    recipe: &Value,
) -> BTreeMap<String, Value> {
    if type_ != "package" && type_ != "command" && type_ != "dnf_module" {
        return with.clone();
    }
    let Some(defaults) = recipe.as_map() else {
        return with.clone();
    };
    if defaults.is_empty() {
        return with.clone();
    }
    let mut merged: BTreeMap<String, Value> = defaults.clone();
    if let Some(Value::Map(own)) = with.get("env") {
        for (k, v) in own {
            merged.insert(k.clone(), v.clone());
        }
    }
    let mut out = with.clone();
    out.insert("env".to_string(), Value::Map(merged));
    out
}

/// The refusal of an id that a plugin resource shares with another
/// resource, plugin resource, expanded part or handler.
fn plugin_id_collision(id: &str) -> SinterError {
    crate::plugin::reason::ReasonCode::SchemaRefused.schema_error(format!(
        "duplicate resource id: {} (a plugin resource shares this id with another resource, plugin resource, expanded part or handler; these ids are one namespace)",
        id
    ))
}

/// Resource ids, plugin resource ids (and their loop instance ids) and the
/// ids of expanded parts are one namespace (plugin-platform §6.1.1): a
/// `depends_on` naming an id must resolve to exactly one thing. Checked on
/// the complete recipe (every include loaded), before a dependency on a
/// plugin resource is rewritten to its parts. Recipes without plugin
/// resources are unaffected.
fn check_plugin_id_namespace(state: &LoadState) -> Result<()> {
    for key in state.expanded.keys() {
        if state.resources.iter().any(|r| &r.id == key)
            || state.declarations.iter().filter(|d| &d.id == key).count() > 1
            || state.handlers.iter().any(|h| &h.id == key)
        {
            return Err(plugin_id_collision(key));
        }
    }
    Ok(())
}

fn freeze(state: LoadState, entry: &Path, overrides: &VarOverrides) -> Result<Model> {
    // Shares the budget of an enclosing load, or opens its own (M-1).
    crate::expressions::with_eval_budget(|| freeze_in_budget(state, entry, overrides))
}

fn freeze_in_budget(mut state: LoadState, entry: &Path, overrides: &VarOverrides) -> Result<Model> {
    check_plugin_id_namespace(&state)?;
    let loop_notes = loop_deps::expand(&mut state)?;
    // A dependency on a plugin resource that was expanded is a dependency on
    // every part it expanded into (plugin-platform §6.1.1).
    if !state.expanded.is_empty() {
        let map = state.expanded.clone();
        let rewrite = |deps: &mut Vec<String>| {
            let mut out: Vec<String> = Vec::with_capacity(deps.len());
            for d in deps.iter() {
                match map.get(d) {
                    Some(parts) => {
                        for p in parts {
                            if !out.contains(p) {
                                out.push(p.clone());
                            }
                        }
                    }
                    None => {
                        if !out.contains(d) {
                            out.push(d.clone());
                        }
                    }
                }
            }
            *deps = out;
        };
        for r in state.resources.iter_mut() {
            rewrite(&mut r.depends_on);
            // v1.18.0 W1: an allow_skipped plugin resource is every part it
            // expanded into (they share its `when`, so they skip together).
            let mut allow: Vec<String> = r.allow_skipped.iter().cloned().collect();
            rewrite(&mut allow);
            r.allow_skipped = allow.into_iter().collect();
        }
        for ids in state.backup_resources.values_mut() {
            rewrite(ids);
        }
    }
    // Duplicate resource and handler ID detection.
    let mut resource_ids: BTreeSet<String> = BTreeSet::new();
    for r in &state.resources {
        if !resource_ids.insert(r.id.clone()) {
            return Err(SinterError::schema(match &r.plugin_origin {
                Some(o) => crate::plugin::reason::ReasonCode::SchemaRefused.msg(format!(
                    "duplicate resource id: {} (expanded from plugin resource {}; another resource has this id)",
                    r.id, o.plugin_resource_id
                )),
                None => format!("duplicate resource id: {}", r.id),
            }));
        }
    }
    let mut handler_ids: BTreeSet<String> = BTreeSet::new();
    for h in &state.handlers {
        if !handler_ids.insert(h.id.clone()) {
            return Err(SinterError::schema(format!(
                "duplicate handler id: {}",
                h.id
            )));
        }
        if resource_ids.contains(&h.id) {
            return Err(SinterError::schema(format!(
                "handler id {} collides with a resource id",
                h.id
            )));
        }
    }
    let mut handler_index = BTreeMap::new();
    for (i, h) in state.handlers.iter().enumerate() {
        handler_index.insert(h.id.clone(), i);
    }

    // Refused in every phase, before anything is contacted.
    let declared_backups: Vec<String> = state.backups.iter().map(|(p, _)| p.clone()).collect();
    crate::backup::check_declared_overlap(&declared_backups)?;
    crate::backup::check_declared_stores(&declared_backups, &state.backup_stores)?;
    // A backup declared for resources must name resources of this recipe
    // (an id, or the id of a loop for all its instances).
    for (path, ids) in &state.backup_resources {
        for id in ids {
            if !state.resources.iter().any(|r| &r.id == id) {
                return Err(SinterError::schema(format!(
                    "backup path {}: resources names {}, which is not a resource of this recipe",
                    path, id
                )));
            }
        }
    }

    // A required variable needs a value from a variables file. A recipe no host
    // runs is not asked (`structure_only`), and nothing about its default is said.
    if !overrides.structure_only {
        for v in state.vars.iter().filter(|v| v.required) {
            if overrides.value(&v.name).is_none() {
                return Err(SinterError::schema(format!(
                    "{}: required_missing: variable {} is required: give it a value with --vars-file (or an environment file or --var)",
                    v.origin, v.name
                )));
            }
        }
    }

    // The final value of each variable after every layer (v1.18.0 V2): a
    // typed declaration may have none. A structure-only probe gives a
    // required one the neutral value `check_structure` chose; an optional one
    // without a value is Absent.
    let final_value = |v: &DeclVar| -> Option<Value> {
        match &v.value {
            Some(val) => Some(val.clone()),
            None if overrides.structure_only => overrides.value(&v.name).cloned(),
            None => None,
        }
    };
    // Schema check of every final value (design §6.3): after the layers are
    // merged, before any resource is evaluated with it and before anything
    // connects. The order (variable names) is fixed, so the first reported
    // violation is deterministic. A structure-only probe holds the recipe's
    // own defaults (checked when the recipe was parsed) or neutral values, so
    // it is not checked again.
    if !overrides.structure_only {
        let mut ordered: Vec<&DeclVar> = state.vars.iter().collect();
        ordered.sort_by(|a, b| a.name.cmp(&b.name));
        for v in ordered {
            let (Some(schema), Some(val)) = (&v.schema, &v.value) else {
                continue;
            };
            if let Err(violation) = crate::varschema::validate(schema, val) {
                let from = v
                    .source
                    .as_ref()
                    .map_or_else(|| "recipe default".to_string(), |s| s.shown());
                return Err(SinterError::schema(format!(
                    "{} (value from {})",
                    violation.message(&v.name, v.sensitive),
                    from
                )));
            }
        }
    }

    // Build variables.
    let mut vars = BTreeMap::new();
    let mut absent_vars: BTreeSet<String> = BTreeSet::new();
    let mut static_vars: BTreeMap<String, EvalVal> = BTreeMap::new();
    let mut sensitive_var_names: BTreeSet<String> = BTreeSet::new();
    // Declared optional variables, whether or not this execution gives them a
    // value: whether a reference is guarded does not depend on one run's
    // values (design §6.3).
    let optional_var_names: BTreeSet<String> = state
        .vars
        .iter()
        .filter(|v| v.optional)
        .map(|v| v.name.clone())
        .collect();
    for v in &state.vars {
        if v.sensitive {
            sensitive_var_names.insert(v.name.clone());
        }
        let Some(value) = final_value(v) else {
            if v.optional {
                absent_vars.insert(v.name.clone());
                continue;
            }
            // Unreachable: a required variable without a value failed above,
            // and every other declaration has a default. Fail closed anyway.
            return Err(SinterError::schema(format!(
                "{}: required_missing: variable {} has no value",
                v.origin, v.name
            )));
        };
        vars.insert(
            v.name.clone(),
            VarDef {
                name: v.name.clone(),
                value: value.clone(),
                sensitive: v.sensitive,
                required: v.required,
                origin: v.origin.clone(),
                source: v.source.clone(),
            },
        );
        static_vars.insert(
            v.name.clone(),
            if v.sensitive {
                EvalVal::known_sensitive(value)
            } else {
                EvalVal::known(value)
            },
        );
    }
    validate_declarations(
        &state.declarations,
        &state.handlers,
        &sensitive_var_names,
        state.plugins.as_deref(),
    )?;
    // The type of each whole variable: a variables file may replace a value
    // only by one of the same type (§19.5), so E0 operators and functions
    // applied to `vars.<name>` are type-checked here, at load (DESIGN §7.9).
    // A typed variable has its declared type even when it is Absent.
    let var_types: BTreeMap<String, &'static str> = state
        .vars
        .iter()
        .map(|v| (v.name.clone(), v.type_name()))
        .collect();
    // The scope of a structure-only probe (see [`Tolerance`]); built for no
    // other freeze.
    let probe_vars: BTreeMap<String, EvalVal> = if overrides.structure_only {
        state
            .vars
            .iter()
            .filter_map(|v| {
                let value = final_value(v)?;
                let val = if v.sensitive {
                    EvalVal::known_sensitive(value)
                } else {
                    EvalVal::known(neutral_value(&value))
                };
                Some((v.name.clone(), val))
            })
            .collect()
    } else {
        BTreeMap::new()
    };

    // v1.18.0 F3: the probes' paths and names are static strings
    // (variables allowed, facts and registers refused, like every static
    // identifier). A structure-only check, which does not judge what a
    // variable holds, keeps a probe whose string it cannot resolve without
    // that string (its name, type and fields are still checked).
    let probe_specs: Vec<crate::probes::ProbeSpec> = {
        let scope = Scope {
            vars: Some(&static_vars),
            absent_vars: Some(&absent_vars),
            facts: None,
            registers: None,
            resources: None,
            item: None,
            result: None,
            template: None,
            unresolved: None,
        };
        let mut out = Vec::new();
        for d in &state.probe_decls {
            let mut res = |d: &crate::probes::ProbeDecl, key: &str, raw: &Value| {
                let mut m = BTreeMap::new();
                m.insert(key.to_string(), raw.clone());
                static_string(
                    &m,
                    key,
                    &scope,
                    &format!("{}: probe {}", d.origin, d.name),
                    true,
                    false,
                )
            };
            match crate::probes::resolve(std::slice::from_ref(d), &mut res) {
                Ok(mut v) => out.append(&mut v),
                Err(_) if overrides.structure_only => {
                    let mut lenient = |_: &crate::probes::ProbeDecl, key: &str, _: &Value| {
                        Ok(if key == "path" { "/" } else { "unresolved" }.to_string())
                    };
                    out.append(&mut crate::probes::resolve(
                        std::slice::from_ref(d),
                        &mut lenient,
                    )?);
                }
                Err(e) => return Err(e),
            }
        }
        out
    };

    // v1.23.0: the values of `checks` are static too, and never sensitive
    // (an audit shows them). A structure-only check leaves out a check whose
    // variables it cannot resolve; its type and fields are still checked.
    let check_specs: Vec<crate::checks::CheckSpec> = {
        let scope = Scope {
            vars: Some(&static_vars),
            absent_vars: Some(&absent_vars),
            facts: None,
            registers: None,
            resources: None,
            item: None,
            result: None,
            template: None,
            unresolved: None,
        };
        let mut out = Vec::new();
        for d in &state.check_decls {
            let mut value = |key: &str, raw: &Value| {
                let ctx = format!("{}: check {}: {}", d.origin, d.name, key);
                let ev = eval_value_interpolated(raw, &scope).map_err(|e| {
                    SinterError::schema(format!(
                        "{ctx} must be known when the recipe is loaded ({e}); facts and registers may not form it"
                    ))
                })?;
                if ev.sensitive {
                    return Err(SinterError::schema(format!(
                        "{ctx} may not be built from sensitive values"
                    )));
                }
                ev.val.ok_or_else(|| {
                    SinterError::schema(format!("{ctx} must be known when the recipe is loaded"))
                })
            };
            match crate::checks::resolve(d, &mut value) {
                Ok(s) => out.push(s),
                Err(_) if overrides.structure_only => {}
                Err(e) => return Err(e),
            }
        }
        out
    };

    // Register producer map + validation of loop+register.
    let mut register_producers: BTreeMap<String, String> = BTreeMap::new();
    for r in &state.resources {
        if let Some(reg) = r.with.get("register").and_then(|v| v.as_str()) {
            if reg.is_empty() {
                return Err(SinterError::schema(format!(
                    "{}: register must be a non-empty identifier",
                    r.id
                )));
            }
            if r.loop_index.is_some() {
                return Err(SinterError::schema(format!(
                    "{}: register is forbidden inside a loop",
                    r.id
                )));
            }
            if let Some(prev) = register_producers.insert(reg.to_string(), r.id.clone()) {
                return Err(SinterError::schema(format!(
                    "duplicate register name {} (used by {} and {})",
                    reg, prev, r.id
                )));
            }
        }
    }

    // v1.18.0 R1: the type of each resource, for the register fields.
    let producer_types: BTreeMap<String, String> = state
        .resources
        .iter()
        .map(|r| (r.id.clone(), r.type_.clone()))
        .collect();

    // Resolve static identifiers, validate dependencies and ownership conflicts.
    let mut frozen: Vec<FrozenResource> = Vec::with_capacity(state.resources.len());
    // MIG-BACKUP-SAFETY: the files of each `kernel_module` resource, by id.
    let mut kmod_files: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut path_owner: BTreeMap<String, String> = BTreeMap::new();
    // `nm_connection` names: one resource per profile name (DESIGN §45.2).
    let mut nm_owner: BTreeMap<String, String> = BTreeMap::new();
    // `file_merge` resources by path: they share a path, not a part of it.
    let mut merge_owners = file_merge::MergeOwners::default();
    // `dnf_repository` ids and repository files claimed so far.
    let mut dnf_repo_owner = crate::dnf_repository::Owners::default();
    let mut account_name_owner: BTreeMap<(String, String), String> = BTreeMap::new();
    // Recipe-wide default environment, applied to `package`/`command`
    // resources as a base their own `env` overrides (DESIGN §27.1).
    let recipe_env = state.recipe_env.clone().unwrap_or(Value::Null);

    // Fields referencing an overridden variable, per frozen resource (the
    // other side of an ownership conflict). Empty without a variables file.
    let mut peer_refs: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
    let mut static_checks = static_values::StaticChecks::default();
    for r_written in &state.resources {
        // v1.18.0 R1 (design §13.2): `register` may be written on every
        // Core type. Outside `command` (where it stays a field, unchanged)
        // it is taken out of `with` here, so no type's own checks, change
        // digests or runners see it.
        let register_name = r_written
            .with
            .get("register")
            .and_then(|v| v.as_str())
            .map(String::from);
        let lifted;
        let r = match lift_register(r_written.type_.as_str(), &r_written.with, &r_written.id)? {
            Some(with) => {
                let mut c = r_written.clone();
                c.with = with;
                lifted = c;
                &lifted
            }
            None => r_written,
        };
        let refs = override_refs(&r.with, overrides);
        let mut stage = Stage::Unattributed;
        // Every early return of this resource's checks leaves the closure and
        // passes the one boundary below (DESIGN §19.5).
        #[allow(clippy::redundant_closure_call)]
        let checked: Result<FrozenResource> = (|| {
            // Dependency / notify reference validation.
            staged(&mut stage, Stage::ValueFree, || {
                for dep in &r.depends_on {
                    if !resource_ids.contains(dep) {
                        return Err(SinterError::schema(format!(
                            "{}: depends_on references unknown or unexpanded resource {}",
                            r.id, dep
                        )));
                    }
                }
                for n in &r.notify {
                    if !handler_ids.contains(n) {
                        return Err(SinterError::schema(format!(
                            "{}: notify references unknown handler {}",
                            r.id, n
                        )));
                    }
                }
                Ok(())
            })?;

            let item_eval = r.loop_item.as_ref().map(|v| EvalVal::known(v.clone()));
            let scope = Scope {
                vars: Some(&static_vars),
                absent_vars: Some(&absent_vars),
                facts: None,
                registers: None,
                resources: None,
                item: item_eval.as_ref(),
                result: None,
                template: None,
                unresolved: None,
            };
            let tol = Tolerance {
                on: overrides.structure_only,
                refs: &refs,
                probe_vars: &probe_vars,
                absent: &absent_vars,
                item: item_eval.as_ref(),
                with: &r.with,
                ctx: &r.id,
            };

            // Validate `when` parses and gather register references. Sensitive
            // conditions/resources keep token contents out of diagnostics. Only
            // the written text is checked here; no value is evaluated.
            staged(&mut stage, Stage::ValueFree, || {
                let mut expr_register_refs: BTreeSet<String> = BTreeSet::new();
                let mut scratch_names = BTreeSet::new();
                if let Some(w) = &r.when {
                    let when_sensitive = r.sensitive
                        || value_may_be_sensitive(&Value::Str(w.clone()), &sensitive_var_names);
                    let expr = parse_expr(w).map_err(|e| {
                        if when_sensitive {
                            SinterError::schema(format!(
                                "{}: invalid when expression (value redacted): {}",
                                r.id,
                                e.category()
                            ))
                        } else {
                            SinterError::schema(format!("{}: invalid when expression: {}", r.id, e))
                        }
                    })?;
                    // v1.18.0 W1 (OD-W3): the type errors a `when` shows
                    // before evaluation are refused here, at load.
                    crate::expressions::check_condition_types(&expr, &|n| {
                        var_types.get(n).copied()
                    })
                    .map_err(|e| {
                        if when_sensitive {
                            SinterError::schema(format!(
                                "{}: invalid when expression (value redacted): {}",
                                r.id,
                                e.category()
                            ))
                        } else {
                            SinterError::schema(format!("{}: invalid when expression: {}", r.id, e))
                        }
                    })?;
                    check_absent_guards(&expr, &optional_var_names, &r.id, "when")?;
                    collect_register_refs(&expr, &mut expr_register_refs, &mut scratch_names);
                }
                // changed_when is validated with the command's fields; only
                // its guards of optional variables are checked here.
                if let Some(Value::Str(cw)) = r.with.get("changed_when") {
                    if let Ok(expr) = parse_expr(cw) {
                        check_absent_guards(&expr, &optional_var_names, &r.id, "changed_when")?;
                    }
                }
                for v in r.with.values() {
                    check_value_static_types(
                        v,
                        &var_types,
                        &optional_var_names,
                        &r.id,
                        r.sensitive,
                        &sensitive_var_names,
                    )?;
                }
                // Gather register references from interpolated `with` values.
                for v in r.with.values() {
                    collect_value_register_refs(
                        v,
                        &mut expr_register_refs,
                        r.sensitive,
                        &sensitive_var_names,
                    )?;
                }
                for reg in &expr_register_refs {
                    let producer = register_producers.get(reg).ok_or_else(|| {
                        SinterError::schema(format!(
                            "{}: references unknown register {}",
                            r.id, reg
                        ))
                    })?;
                    if !r.depends_on.contains(producer) {
                        return Err(SinterError::schema(format!(
                            "{}: register {} must be listed directly in depends_on",
                            r.id, reg
                        )));
                    }
                }
                Ok(())
            })?;

            let mut fr = FrozenResource {
                id: r.id.clone(),
                type_: r.type_.clone(),
                with: merge_recipe_env(&r.type_, &r.with, &recipe_env),
                when: r.when.clone(),
                depends_on: r.depends_on.clone(),
                allow_skipped: r.allow_skipped.clone(),
                resource_refs: BTreeSet::new(),
                notify: r.notify.clone(),
                sensitive: r.sensitive,
                derived_sensitive: false,
                origin: r.origin.clone(),
                loop_index: r.loop_index,
                loop_item: r.loop_item.clone(),
                path: None,
                program: None,
                creates: None,
                removes: None,
                package_name: None,
                service_name: None,
                account_name: None,
                controller_source: None,
                controller_file: None,
                secret: None,
                register: register_name.clone(),
                mode: None,
                register_refs: BTreeSet::new(),
                plugin_origin: r.plugin_origin.clone(),
                fact_refs: Default::default(),
                accept_risk: r.accept_risk.clone(),
            };

            let resource_ctx = r.id.clone();
            // Whether diagnostics about a `with` field must be redacted for this
            // resource (explicit sensitivity or a reference to a sensitive
            // variable — including unparseable text that still names one).
            let field_sensitive = |key: &str| {
                r.sensitive
                    || r.with
                        .get(key)
                        .is_some_and(|v| value_may_be_sensitive(v, &sensitive_var_names))
            };
            match r.type_.as_str() {
                "file" => {
                    staged(&mut stage, Stage::ValueFree, || {
                        validate_with_fields(&r.with, FILE_FIELDS, &resource_ctx)?;
                        validate_on_conflict(&r.with, &resource_ctx)?;
                        validate_selinux_relabel(&r.with, &resource_ctx)?;
                        crate::restore_recipe::validate_source_host(&r.with, &resource_ctx)?;
                        crate::fetch::check_declaration(&r.with, &resource_ctx)?;
                        if let Some(v) = r.with.get("validate") {
                            validate_validate_spec(v, &resource_ctx)?;
                        }
                        Ok(())
                    })?;
                    let path = staged_field(&mut stage, &tol, "path", || {
                        let path = static_string(
                            &r.with,
                            "path",
                            &scope,
                            &resource_ctx,
                            true,
                            field_sensitive("path"),
                        )?;
                        validate_path(&path).map_err(|e| {
                            SinterError::schema(format!("{}: {}", resource_ctx, e.message))
                        })?;
                        Ok(path)
                    })?;
                    if let Some(p) = path.as_deref().filter(|_| crate::fetch::declares(&r.with)) {
                        crate::fetch::check_path(&resource_ctx, p)?;
                    }
                    fr.path = path;
                    validate_file_common(
                        &r.with,
                        &scope,
                        &resource_ctx,
                        &mut fr,
                        &sensitive_var_names,
                        &mut stage,
                        &tol,
                    )?;
                    // SR1: the controller file a `source` names, read when a
                    // run first needs it (or before any contact on an
                    // approval path), then never again for this load.
                    if matches!(r.with.get("source"), Some(Value::Str(_))) {
                        let spelled = staged_field(&mut stage, &tol, "source", || {
                            static_string(
                                &r.with,
                                "source",
                                &scope,
                                &resource_ctx,
                                true,
                                field_sensitive("source"),
                            )
                        })?;
                        if let Some(spelled) = spelled {
                            fr.controller_file =
                                Some(state.controller_files.source(&r.origin, &spelled));
                        }
                    }
                    // `content: { secret: <path> }`: resolve and confine the
                    // reference (a static literal). Nothing is decrypted while
                    // loading.
                    if let Some(content) = r.with.get("content") {
                        if let Ok(crate::secret_source::ContentShape::Secret(reference)) =
                            crate::secret_source::content_shape(content)
                        {
                            fr.secret = Some(staged(&mut stage, Stage::ValueFree, || {
                                crate::secret_source::resolve_reference_with(
                                    state.refs,
                                    &r.origin,
                                    reference,
                                    &resource_ctx,
                                    r.sensitive,
                                )
                            })?);
                        }
                    }
                }
                "directory" => {
                    staged(&mut stage, Stage::ValueFree, || {
                        validate_with_fields(&r.with, DIR_FIELDS, &resource_ctx)?;
                        crate::unpack::check_declaration(&r.with, &resource_ctx)?;
                        validate_on_conflict(&r.with, &resource_ctx)?;
                        validate_selinux_relabel(&r.with, &resource_ctx)
                    })?;
                    let path = staged_field(&mut stage, &tol, "path", || {
                        let path = static_string(
                            &r.with,
                            "path",
                            &scope,
                            &resource_ctx,
                            true,
                            field_sensitive("path"),
                        )?;
                        validate_path(&path).map_err(|e| {
                            SinterError::schema(format!("{}: {}", resource_ctx, e.message))
                        })?;
                        Ok(path)
                    })?;
                    if let Some(p) = path.as_deref().filter(|_| crate::unpack::declares(&r.with)) {
                        crate::unpack::check_path(&resource_ctx, p)?;
                    }
                    fr.path = path;
                }
                "link" => {
                    staged(&mut stage, Stage::ValueFree, || {
                        validate_with_fields(&r.with, LINK_FIELDS, &resource_ctx)?;
                        validate_on_conflict(&r.with, &resource_ctx)
                    })?;
                    let path = staged_field(&mut stage, &tol, "path", || {
                        let path = static_string(
                            &r.with,
                            "path",
                            &scope,
                            &resource_ctx,
                            true,
                            field_sensitive("path"),
                        )?;
                        validate_path(&path).map_err(|e| {
                            SinterError::schema(format!("{}: {}", resource_ctx, e.message))
                        })?;
                        Ok(path)
                    })?;
                    fr.path = path;
                }
                "template" => {
                    staged(&mut stage, Stage::ValueFree, || {
                        if r.with.contains_key("content") {
                            return Err(SinterError::schema(format!(
                                "{}: template does not support content; use source",
                                resource_ctx
                            )));
                        }
                        validate_with_fields(&r.with, TEMPLATE_FIELDS, &resource_ctx)?;
                        if let Some(v) = r.with.get("validate") {
                            validate_validate_spec(v, &resource_ctx)?;
                        }
                        Ok(())
                    })?;
                    let path = staged_field(&mut stage, &tol, "path", || {
                        let path = static_string(
                            &r.with,
                            "path",
                            &scope,
                            &resource_ctx,
                            true,
                            field_sensitive("path"),
                        )?;
                        validate_path(&path).map_err(|e| {
                            SinterError::schema(format!("{}: {}", resource_ctx, e.message))
                        })?;
                        Ok(path)
                    })?;
                    fr.path = path;
                    let controller_source = staged_field(&mut stage, &tol, "source", || {
                        let source = static_string(
                            &r.with,
                            "source",
                            &scope,
                            &resource_ctx,
                            true,
                            field_sensitive("source"),
                        )?;
                        let source_sensitive = r.sensitive
                            || value_references_sensitive_var(
                                &r.with["source"],
                                &sensitive_var_names,
                            );
                        let path = resolve_source(&r.origin, &source).map_err(|e| {
                            if source_sensitive {
                                SinterError::schema(format!(
                                    "{}: source validation failed (value redacted)",
                                    resource_ctx
                                ))
                            } else {
                                e
                            }
                        })?;
                        Ok((path, source))
                    })?;
                    // SR1: the one read of the body for this load (the
                    // checks below, the facts it references and every run
                    // use these bytes).
                    if let Some((_, spelled)) = &controller_source {
                        fr.controller_file =
                            Some(state.controller_files.source(&r.origin, spelled));
                    }
                    fr.controller_source = controller_source.map(|(p, _)| p);
                    validate_file_common(
                        &r.with,
                        &scope,
                        &resource_ctx,
                        &mut fr,
                        &sensitive_var_names,
                        &mut stage,
                        &tol,
                    )?;
                }
                "command" => {
                    staged(&mut stage, Stage::ValueFree, || {
                        validate_with_fields(&r.with, COMMAND_FIELDS, &resource_ctx)?;
                        crate::registers::check_register_limit(&r.with, &resource_ctx)
                            .map_err(SinterError::schema)
                    })?;
                    let program = staged_field(&mut stage, &tol, "program", || {
                        let program = static_string(
                            &r.with,
                            "program",
                            &scope,
                            &resource_ctx,
                            true,
                            field_sensitive("program"),
                        )?;
                        if !program.starts_with('/') {
                            return Err(SinterError::schema(format!(
                                "{}: program must be an absolute path",
                                resource_ctx
                            )));
                        }
                        Ok(program)
                    })?;
                    fr.program = program;
                    if let Some(v) = r.with.get("creates") {
                        if !v.is_null() {
                            let s = staged_field(&mut stage, &tol, "creates", || {
                                let s = static_string(
                                    &r.with,
                                    "creates",
                                    &scope,
                                    &resource_ctx,
                                    true,
                                    field_sensitive("creates"),
                                )?;
                                validate_path(&s).map_err(|e| {
                                    SinterError::schema(format!(
                                        "{}: creates: {}",
                                        resource_ctx, e.message
                                    ))
                                })?;
                                Ok(s)
                            })?;
                            fr.creates = s;
                        }
                    }
                    if let Some(v) = r.with.get("removes") {
                        if !v.is_null() {
                            let s = staged_field(&mut stage, &tol, "removes", || {
                                let s = static_string(
                                    &r.with,
                                    "removes",
                                    &scope,
                                    &resource_ctx,
                                    true,
                                    field_sensitive("removes"),
                                )?;
                                validate_path(&s).map_err(|e| {
                                    SinterError::schema(format!(
                                        "{}: removes: {}",
                                        resource_ctx, e.message
                                    ))
                                })?;
                                Ok(s)
                            })?;
                            fr.removes = s;
                        }
                    }
                    validate_command_fields(
                        &r.with,
                        &scope,
                        &resource_ctx,
                        &mut fr,
                        &sensitive_var_names,
                        &mut stage,
                        &tol,
                    )?;
                }
                "package" => {
                    staged(&mut stage, Stage::ValueFree, || {
                        validate_with_fields(&r.with, PACKAGE_FIELDS, &resource_ctx)?;
                        if let Some(v) = r.with.get("env") {
                            validate_env_map(v, &resource_ctx)?;
                        }
                        validate_package_timeout(&r.with, &resource_ctx)?;
                        package_accounts(&r.with, &resource_ctx)?;
                        validate_package_install_options(&r.with, &resource_ctx)?;
                        Ok(())
                    })?;
                    let name_sensitive = field_sensitive("name");
                    let name = staged_field(&mut stage, &tol, "name", || {
                        let name = static_string(
                            &r.with,
                            "name",
                            &scope,
                            &resource_ctx,
                            true,
                            name_sensitive,
                        )
                        .map_err(|e| {
                            if name_sensitive {
                                SinterError::schema(format!(
                            "{}: package name is not a statically-known string (value redacted)",
                            resource_ctx
                        ))
                            } else {
                                e
                            }
                        })?;
                        validate_package_name(&name, &resource_ctx, name_sensitive)?;
                        Ok(name)
                    })?;
                    fr.package_name = name;
                    staged(&mut stage, Stage::ValueFree, || {
                        validate_desired_enum(
                            &r.with,
                            "state",
                            &["present", "absent"],
                            &resource_ctx,
                            "package state is required and must be present or absent",
                        )
                    })?;
                }
                "service" => {
                    staged(&mut stage, Stage::ValueFree, || {
                        validate_with_fields(&r.with, SERVICE_FIELDS, &resource_ctx)
                    })?;
                    let name = staged_field(&mut stage, &tol, "name", || {
                        static_string(
                            &r.with,
                            "name",
                            &scope,
                            &resource_ctx,
                            true,
                            field_sensitive("name"),
                        )
                    })?;
                    fr.service_name = name;
                    staged(&mut stage, Stage::ValueFree, || {
                        check_service_with(&r.with, &resource_ctx)
                    })?;
                    // v1.22.0 P2A-05: a declared `masked` owns the mask link
                    // `/etc/systemd/system/<unit>` (a `link` or `file` of the
                    // same path is a load-time conflict), and the unit must
                    // be a plain unit file name. Masking an SSH unit is
                    // refused: it would cut the management connection at
                    // the next restart or boot.
                    if r.with.contains_key("masked") {
                        if let Some(n) = &fr.service_name {
                            let unit = canonical_unit(n);
                            let redact = field_sensitive("name");
                            let shown = if redact {
                                "(value redacted)".to_string()
                            } else {
                                format!("{:?}", n)
                            };
                            if !valid_mask_unit(&unit) {
                                stage = Stage::ValueFree;
                                return Err(SinterError::schema(format!(
                                    "{}: service name {} cannot be masked: masked needs a plain unit file name ([A-Za-z0-9:_.@\\-], at most 255 bytes, not starting with . or -)",
                                    resource_ctx, shown
                                )));
                            }
                            if matches!(r.with.get("masked"), Some(Value::Bool(true)))
                                && is_ssh_unit(&unit)
                            {
                                stage = Stage::ValueFree;
                                return Err(SinterError::schema(format!(
                                    "{}: masking the SSH unit {} is refused: it would stop remote management at the next restart or boot (mask it at the console if that is intended)",
                                    resource_ctx, shown
                                )));
                            }
                            let paths = [mask_link_path(&unit)];
                            if let Some((peer, message)) = owned::claim(
                                &mut path_owner,
                                &merge_owners,
                                &paths,
                                &r.id,
                                "service masked",
                            ) {
                                if !ownership_may_depend_on_values(&tol, &peer_refs, "path", &peer)
                                    && !ownership_may_depend_on_values(
                                        &tol, &peer_refs, "name", &peer,
                                    )
                                {
                                    stage = Stage::Ownership {
                                        field: "path",
                                        peer,
                                    };
                                    return Err(SinterError::schema(message));
                                }
                            }
                        }
                    }
                }
                "file_merge" => file_merge::freeze_fields(
                    r,
                    &scope,
                    &resource_ctx,
                    &mut fr,
                    &sensitive_var_names,
                    &mut stage,
                    &tol,
                )?,
                "ini_file" => ini_file::freeze_fields(
                    r,
                    &scope,
                    &resource_ctx,
                    &mut fr,
                    &sensitive_var_names,
                    &mut stage,
                    &tol,
                )?,
                "systemd_timer" => {
                    staged(&mut stage, Stage::ValueFree, || {
                        validate_with_fields(&r.with, SYSTEMD_TIMER_FIELDS, &resource_ctx)
                    })?;
                    let name = staged_field(&mut stage, &tol, "name", || {
                        let name = static_string(
                            &r.with,
                            "name",
                            &scope,
                            &resource_ctx,
                            true,
                            field_sensitive("name"),
                        )?;
                        if !crate::timer::valid_timer_name(&name) {
                            return Err(SinterError::schema(format!(
                                "{}: systemd_timer name is not a valid timer name ([A-Za-z0-9:_.-], 1-200 bytes, not starting with . or -, without .timer)",
                                resource_ctx
                            )));
                        }
                        Ok(name)
                    })?;
                    if let Some(name) = &name {
                        fr.service_name = Some(crate::timer::timer_unit(name));
                        fr.path = Some(crate::timer::unit_path(name));
                    }
                    if r.with.contains_key("unit") {
                        staged_field(&mut stage, &tol, "unit", || {
                            static_string(
                                &r.with,
                                "unit",
                                &scope,
                                &resource_ctx,
                                true,
                                field_sensitive("unit"),
                            )
                        })?;
                    }
                    staged(&mut stage, Stage::ValueFree, || {
                        crate::timer::TimerSpec::check(&r.with, &resource_ctx, true).map(|_| ())
                    })?;
                }
                "dnf_repository" => {
                    staged(&mut stage, Stage::ValueFree, || {
                        validate_with_fields(
                            &r.with,
                            crate::dnf_repository::FIELDS,
                            &resource_ctx,
                        )?;
                        crate::dnf_repository::RepoSpec::check(&r.with, &resource_ctx, true)
                            .map(|_| ())
                    })?;
                    // `name` and `file` are static: resolved and checked here.
                    let mut ident = BTreeMap::new();
                    for key in ["name", "file"] {
                        if matches!(r.with.get(key), None | Some(Value::Null)) {
                            continue;
                        }
                        let resolved = staged_field(&mut stage, &tol, key, || {
                            let v = static_string(
                                &r.with,
                                key,
                                &scope,
                                &resource_ctx,
                                true,
                                field_sensitive(key),
                            )?;
                            crate::dnf_repository::check_identifier(key, &v, &resource_ctx)?;
                            Ok(v)
                        })?;
                        if let Some(v) = resolved {
                            ident.insert(key, v);
                        }
                    }
                    if let Some(name) = ident.get("name") {
                        let file = match ident.get("file") {
                            Some(f) => Some(f.clone()),
                            // Declared but left unjudged by the structure check.
                            None if !matches!(r.with.get("file"), None | Some(Value::Null)) => None,
                            None => Some(crate::dnf_repository::default_file(name)),
                        };
                        if let Some(file) = file {
                            if let Some((field, peer, message)) = crate::dnf_repository::claim(
                                &mut dnf_repo_owner,
                                &mut path_owner,
                                name,
                                &file,
                                &r.id,
                            ) {
                                if !ownership_may_depend_on_values(&tol, &peer_refs, field, &peer)
                                    && !ownership_may_depend_on_values(
                                        &tol, &peer_refs, "path", &peer,
                                    )
                                    && !ownership_may_depend_on_values(
                                        &tol, &peer_refs, "name", &peer,
                                    )
                                {
                                    stage = Stage::Ownership { field, peer };
                                    return Err(SinterError::schema(message));
                                }
                            }
                            fr.path = Some(file);
                        }
                    }
                }
                "dnf_module" => {
                    staged(&mut stage, Stage::ValueFree, || {
                        validate_with_fields(&r.with, crate::dnfmod::FIELDS, &resource_ctx)?;
                        if let Some(v) = r.with.get("env") {
                            validate_env_map(v, &resource_ctx)?;
                        }
                        crate::dnfmod::ModuleSpec::check_literals(&r.with, &resource_ctx)
                    })?;
                    // `name`, `stream` and `state` are static: resolved and
                    // checked here, before any target is reached.
                    let mut parts: Vec<Option<String>> = Vec::new();
                    for key in ["name", "stream", "state"] {
                        parts.push(staged_field(&mut stage, &tol, key, || {
                            let v = static_string(
                                &r.with,
                                key,
                                &scope,
                                &resource_ctx,
                                key != "stream",
                                field_sensitive(key),
                            )?;
                            let ok = match key {
                                "state" => matches!(v.as_str(), "enabled" | "disabled" | "reset"),
                                "stream" if r.with.get(key).is_none_or(Value::is_null) => true,
                                _ => crate::dnfmod::valid_token(&v),
                            };
                            if !ok {
                                return Err(SinterError::schema(format!(
                                    "{}: dnf_module {} is not valid",
                                    resource_ctx, key
                                )));
                            }
                            Ok(v)
                        })?);
                    }
                    if let [Some(name), Some(stream), Some(module_state)] = parts.as_slice() {
                        let stream = (!r.with.get("stream").is_none_or(Value::is_null))
                            .then_some(stream.as_str());
                        // `stream` exactly with `enabled`. May depend on a
                        // variable in a structure-only check: left unjudged.
                        if !["name", "stream", "state"]
                            .iter()
                            .any(|k| tol.may_depend_on_values(k))
                        {
                            staged(&mut stage, Stage::ValueFree, || {
                                crate::dnfmod::ModuleSpec::from_parts(name, stream, module_state)
                                    .map(|_| ())
                                    .map_err(|why| {
                                        SinterError::schema(format!(
                                            "{}: dnf_module {}",
                                            resource_ctx, why
                                        ))
                                    })
                            })?;
                        }
                        // One resource per module.
                        if let Some(owner) = account_name_owner
                            .insert(("dnf_module".to_string(), name.clone()), r.id.clone())
                        {
                            if !ownership_may_depend_on_values(&tol, &peer_refs, "name", &owner) {
                                stage = Stage::Ownership {
                                    field: "name",
                                    peer: owner.clone(),
                                };
                                return Err(SinterError::schema(format!(
                                    "conflicting ownership of DNF module {} by resources {} and {}",
                                    name, owner, r.id
                                )));
                            }
                        }
                    }
                }
                "crypto_policy" => {
                    let redact = field_sensitive("policy");
                    // v1.22.0: the declaration decides at load; the run flag
                    // is decided at plan and apply.
                    let allow_weaker = r
                        .accept_risk
                        .contains(&crate::allowance::RiskRule::CryptoPolicyWeaker);
                    staged(&mut stage, Stage::ValueFree, || {
                        crate::cryptopol::PolicySpec::check_removed_fields(&r.with, &resource_ctx)?;
                        validate_with_fields(&r.with, crate::cryptopol::FIELDS, &resource_ctx)?;
                        crate::cryptopol::PolicySpec::check_literals(
                            &r.with,
                            &resource_ctx,
                            redact,
                            allow_weaker,
                        )
                    })?;
                    // `policy` is static: resolved here and held to the
                    // rules against silent weakening before any target is
                    // reached.
                    staged_field(&mut stage, &tol, "policy", || {
                        let policy =
                            static_string(&r.with, "policy", &scope, &resource_ctx, true, redact)?;
                        let mut resolved = BTreeMap::new();
                        resolved.insert("policy".to_string(), Value::Str(policy));
                        crate::cryptopol::PolicySpec::from_values(
                            &resolved,
                            &resource_ctx,
                            redact,
                            allow_weaker,
                        )
                        .map(|_| ())
                    })?;
                    // One system-wide policy: one resource per recipe.
                    if let Some(owner) = account_name_owner
                        .insert(("crypto_policy".to_string(), String::new()), r.id.clone())
                    {
                        stage = Stage::ValueFree;
                        return Err(SinterError::schema(format!(
                            "conflicting ownership of the system-wide crypto policy by resources {} and {} (a recipe may hold one crypto_policy)",
                            owner, r.id
                        )));
                    }
                }
                "tuned" => {
                    let redact = field_sensitive("profile");
                    staged(&mut stage, Stage::ValueFree, || {
                        validate_with_fields(&r.with, crate::tuned::FIELDS, &resource_ctx)?;
                        crate::tuned::TunedSpec::check_literals(&r.with, &resource_ctx, redact)
                    })?;
                    // `profile` is static: resolved here and held to the
                    // profile grammar before any target is reached.
                    if !r.with.get("profile").is_none_or(Value::is_null) {
                        staged_field(&mut stage, &tol, "profile", || {
                            let profile = static_string(
                                &r.with,
                                "profile",
                                &scope,
                                &resource_ctx,
                                true,
                                redact,
                            )?;
                            let mut resolved = r.with.clone();
                            resolved.insert("profile".to_string(), Value::Str(profile));
                            crate::tuned::TunedSpec::from_values(&resolved, &resource_ctx, redact)
                                .map(|_| ())
                        })?;
                    }
                    // One selected profile per host: one resource per recipe.
                    if let Some(owner) = account_name_owner
                        .insert(("tuned".to_string(), String::new()), r.id.clone())
                    {
                        stage = Stage::ValueFree;
                        return Err(SinterError::schema(format!(
                            "conflicting ownership of the TuneD profile by resources {} and {} (a recipe may hold one tuned)",
                            owner, r.id
                        )));
                    }
                }
                "hostname" => {
                    let redact = field_sensitive("name");
                    staged(&mut stage, Stage::ValueFree, || {
                        validate_with_fields(&r.with, crate::hostname::FIELDS, &resource_ctx)?;
                        crate::hostname::check_literals(&r.with, &resource_ctx, redact)
                    })?;
                    // `name` is static: resolved here and held to the name
                    // grammar before any target is reached.
                    staged_field(&mut stage, &tol, "name", || {
                        let name =
                            static_string(&r.with, "name", &scope, &resource_ctx, true, redact)?;
                        let mut resolved = BTreeMap::new();
                        resolved.insert("name".to_string(), Value::Str(name));
                        crate::hostname::name_from_values(&resolved, &resource_ctx, redact)
                            .map(|_| ())
                    })?;
                    // One host name: one resource per recipe.
                    if let Some(owner) = account_name_owner
                        .insert(("hostname".to_string(), String::new()), r.id.clone())
                    {
                        stage = Stage::ValueFree;
                        return Err(SinterError::schema(format!(
                            "conflicting ownership of the host name by resources {} and {} (a recipe may hold one hostname)",
                            owner, r.id
                        )));
                    }
                }
                "selinux_boolean" => {
                    let redact = field_sensitive("name");
                    staged(&mut stage, Stage::ValueFree, || {
                        validate_with_fields(
                            &r.with,
                            crate::selinux_boolean::FIELDS,
                            &resource_ctx,
                        )?;
                        crate::selinux_boolean::SeboolSpec::check_literals(
                            &r.with,
                            &resource_ctx,
                            redact,
                        )
                    })?;
                    // `name` is static: resolved here and held to the name
                    // grammar before any target is reached.
                    let name = staged_field(&mut stage, &tol, "name", || {
                        let name =
                            static_string(&r.with, "name", &scope, &resource_ctx, true, redact)?;
                        let mut resolved = r.with.clone();
                        resolved.insert("name".to_string(), Value::Str(name.clone()));
                        crate::selinux_boolean::SeboolSpec::from_values(
                            &resolved,
                            &resource_ctx,
                            redact,
                        )?;
                        Ok(name)
                    })?;
                    if let Some(name) = name {
                        // One resource per boolean.
                        if let Some(owner) = account_name_owner
                            .insert(("selinux_boolean".to_string(), name.clone()), r.id.clone())
                        {
                            if !ownership_may_depend_on_values(&tol, &peer_refs, "name", &owner) {
                                stage = Stage::Ownership {
                                    field: "name",
                                    peer: owner.clone(),
                                };
                                return Err(SinterError::schema(if redact {
                                    format!(
                                        "conflicting ownership of an SELinux boolean by resources {} and {}",
                                        owner, r.id
                                    )
                                } else {
                                    format!(
                                        "conflicting ownership of SELinux boolean {} by resources {} and {}",
                                        name, owner, r.id
                                    )
                                }));
                            }
                        }
                    }
                }
                "selinux_fcontext" | "selinux_port" => {
                    use crate::selinux_rules::{
                        FcontextSpec, PortSpec, FCONTEXT_FIELDS, PORT_FIELDS,
                    };
                    let port = r.type_ == "selinux_port";
                    let field = if port { "port" } else { "target" };
                    let redact = field_sensitive(field) || field_sensitive("setype");
                    staged(&mut stage, Stage::ValueFree, || {
                        let fields = if port { PORT_FIELDS } else { FCONTEXT_FIELDS };
                        validate_with_fields(&r.with, fields, &resource_ctx)?;
                        if port {
                            PortSpec::check_literals(&r.with, &resource_ctx, redact)
                        } else {
                            FcontextSpec::check_literals(&r.with, &resource_ctx, redact)
                        }
                    })?;
                    // `target` / `port` is static: resolved here and held to
                    // its grammar before any target is reached. What it is
                    // the rule of is owned by one resource.
                    let owned = staged_field(&mut stage, &tol, field, || {
                        let mut resolved = r.with.clone();
                        // `port` may be a number, or a variable that is one.
                        let v = static_value(&r.with, field, &scope, &resource_ctx, redact)?;
                        resolved.insert(field.to_string(), v);
                        // `setype` may be known only later.
                        if !matches!(r.with.get("setype"), None | Some(Value::Null)) {
                            resolved.insert("setype".to_string(), Value::Str("x".to_string()));
                        }
                        Ok(if port {
                            let s = PortSpec::from_values(&resolved, &resource_ctx, redact)?;
                            format!("{} port {}", s.protocol, s.ports.text())
                        } else {
                            let s = FcontextSpec::from_values(&resolved, &resource_ctx, redact)?;
                            format!("{} ({})", s.target, s.file_type())
                        })
                    })?;
                    if let Some(owned) = owned {
                        if let Some(owner) = account_name_owner
                            .insert((r.type_.clone(), owned.clone()), r.id.clone())
                        {
                            if !ownership_may_depend_on_values(&tol, &peer_refs, field, &owner) {
                                stage = Stage::Ownership {
                                    field,
                                    peer: owner.clone(),
                                };
                                return Err(SinterError::schema(format!(
                                    "conflicting ownership of {} by resources {} and {}",
                                    if redact {
                                        "an SELinux rule".to_string()
                                    } else {
                                        format!("the SELinux rule for {}", owned)
                                    },
                                    owner,
                                    r.id
                                )));
                            }
                        }
                    }
                }
                "timezone" => {
                    let redact = field_sensitive("name");
                    staged(&mut stage, Stage::ValueFree, || {
                        validate_with_fields(&r.with, crate::timezone::FIELDS, &resource_ctx)?;
                        crate::timezone::check_literals(&r.with, &resource_ctx, redact)
                    })?;
                    // `name` is static: resolved here and held to the zone
                    // grammar before any target is reached.
                    staged_field(&mut stage, &tol, "name", || {
                        let name =
                            static_string(&r.with, "name", &scope, &resource_ctx, true, redact)?;
                        let mut resolved = BTreeMap::new();
                        resolved.insert("name".to_string(), Value::Str(name));
                        crate::timezone::name_from_values(&resolved, &resource_ctx, redact)
                            .map(|_| ())
                    })?;
                    // One system time zone: one resource per recipe.
                    if let Some(owner) = account_name_owner
                        .insert(("timezone".to_string(), String::new()), r.id.clone())
                    {
                        stage = Stage::ValueFree;
                        return Err(SinterError::schema(format!(
                            "conflicting ownership of the system time zone by resources {} and {} (a recipe may hold one timezone)",
                            owner, r.id
                        )));
                    }
                    // The link it changes.
                    let paths = [crate::timezone::LOCALTIME.to_string()];
                    if let Some((peer, message)) =
                        owned::claim(&mut path_owner, &merge_owners, &paths, &r.id, "timezone")
                    {
                        if !ownership_may_depend_on_values(&tol, &peer_refs, "path", &peer) {
                            stage = Stage::Ownership {
                                field: "path",
                                peer,
                            };
                            return Err(SinterError::schema(message));
                        }
                    }
                }
                "locale" => {
                    let redact = field_sensitive("lang") || field_sensitive("lc");
                    staged(&mut stage, Stage::ValueFree, || {
                        validate_with_fields(&r.with, crate::locale::FIELDS, &resource_ctx)?;
                        crate::locale::LocaleSpec::check_literals(&r.with, &resource_ctx, redact)
                    })?;
                    // `lang` is static: resolved here and held to the locale
                    // grammar before any target is reached (`lc` holds
                    // literals, checked above).
                    if !r.with.get("lang").is_none_or(Value::is_null) {
                        staged_field(&mut stage, &tol, "lang", || {
                            let lang = static_string(
                                &r.with,
                                "lang",
                                &scope,
                                &resource_ctx,
                                true,
                                redact,
                            )?;
                            let mut resolved = r.with.clone();
                            resolved.insert("lang".to_string(), Value::Str(lang));
                            crate::locale::LocaleSpec::from_values(&resolved, &resource_ctx, redact)
                                .map(|_| ())
                        })?;
                    }
                    // One system default: one resource per recipe.
                    if let Some(owner) = account_name_owner
                        .insert(("locale".to_string(), String::new()), r.id.clone())
                    {
                        stage = Stage::ValueFree;
                        return Err(SinterError::schema(format!(
                            "conflicting ownership of the system default locale by resources {} and {} (a recipe may hold one locale)",
                            owner, r.id
                        )));
                    }
                    // Both locale files, whatever the OS.
                    let paths = crate::locale::owned_paths();
                    if let Some((peer, message)) =
                        owned::claim(&mut path_owner, &merge_owners, &paths, &r.id, "locale")
                    {
                        if !ownership_may_depend_on_values(&tol, &peer_refs, "path", &peer) {
                            stage = Stage::Ownership {
                                field: "path",
                                peer,
                            };
                            return Err(SinterError::schema(message));
                        }
                    }
                }
                "kernel_module" => {
                    staged(&mut stage, Stage::ValueFree, || {
                        validate_with_fields(&r.with, crate::kmod::FIELDS, &resource_ctx)?;
                        crate::kmod::ModuleSpec::check_literals(&r.with, &resource_ctx)
                    })?;
                    // `name` is static: it names the module and Sinter's
                    // files before any target is reached. `-` and `_` are
                    // the same module.
                    let name = staged_field(&mut stage, &tol, "name", || {
                        let name = static_string(
                            &r.with,
                            "name",
                            &scope,
                            &resource_ctx,
                            true,
                            field_sensitive("name"),
                        )?;
                        crate::kmod::ModuleSpec::check_name(&name, &resource_ctx)?;
                        Ok(crate::kmod::normalize(&name))
                    })?;
                    if let Some(name) = name {
                        // One resource per module.
                        if let Some(owner) = account_name_owner
                            .insert(("kernel_module".to_string(), name.clone()), r.id.clone())
                        {
                            if !ownership_may_depend_on_values(&tol, &peer_refs, "name", &owner) {
                                stage = Stage::Ownership {
                                    field: "name",
                                    peer: owner.clone(),
                                };
                                return Err(SinterError::schema(format!(
                                    "conflicting ownership of kernel module {} by resources {} and {}",
                                    name, owner, r.id
                                )));
                            }
                        }
                        // Both of its files, whatever the state.
                        let paths = crate::kmod::owned_paths(&name);
                        kmod_files.insert(fr.id.clone(), paths.clone());
                        if let Some((peer, message)) = owned::claim(
                            &mut path_owner,
                            &merge_owners,
                            &paths,
                            &r.id,
                            "kernel_module",
                        ) {
                            if !ownership_may_depend_on_values(&tol, &peer_refs, "path", &peer)
                                && !ownership_may_depend_on_values(&tol, &peer_refs, "name", &peer)
                            {
                                stage = Stage::Ownership {
                                    field: "path",
                                    peer,
                                };
                                return Err(SinterError::schema(message));
                            }
                        }
                    }
                }
                "sysctl" => {
                    staged(&mut stage, Stage::ValueFree, || {
                        validate_with_fields(&r.with, crate::sysctl::FIELDS, &resource_ctx)?;
                        crate::sysctl::SysctlSpec::check_literals(
                            &r.with,
                            &resource_ctx,
                            field_sensitive("value"),
                        )
                    })?;
                    // `name` is static: it names the parameter and Sinter's
                    // file before any target is reached.
                    let name = staged_field(&mut stage, &tol, "name", || {
                        let name = static_string(
                            &r.with,
                            "name",
                            &scope,
                            &resource_ctx,
                            true,
                            field_sensitive("name"),
                        )?;
                        crate::sysctl::SysctlSpec::check_name(&name, &resource_ctx)?;
                        Ok(name)
                    })?;
                    if let Some(name) = name {
                        if crate::sysctl::SysctlSpec::manages_file(&r.with) {
                            fr.path = Some(crate::sysctl::conf_path(&name));
                        }
                        // One resource per kernel parameter.
                        if let Some(owner) = account_name_owner
                            .insert(("sysctl".to_string(), name.clone()), r.id.clone())
                        {
                            if !ownership_may_depend_on_values(&tol, &peer_refs, "name", &owner) {
                                stage = Stage::Ownership {
                                    field: "name",
                                    peer: owner.clone(),
                                };
                                return Err(SinterError::schema(format!(
                                    "conflicting ownership of kernel parameter {} by resources {} and {}",
                                    name, owner, r.id
                                )));
                            }
                        }
                    }
                }
                "nm_connection" => {
                    staged(&mut stage, Stage::ValueFree, || {
                        validate_with_fields(&r.with, crate::nm::NM_FIELDS, &resource_ctx)
                    })?;
                    staged_field(&mut stage, &tol, "name", || {
                        static_string(
                            &r.with,
                            "name",
                            &scope,
                            &resource_ctx,
                            true,
                            field_sensitive("name"),
                        )
                    })?;
                    staged(&mut stage, Stage::ValueFree, || {
                        crate::nm::NmSpec::check(&r.with, &resource_ctx, true).map(|_| ())
                    })?;
                }
                "postgresql_role" => {
                    staged(&mut stage, Stage::ValueFree, || {
                        validate_with_fields(&r.with, crate::pgrole::PGROLE_FIELDS, &resource_ctx)
                    })?;
                    let name_sensitive = field_sensitive("name");
                    let name = staged_field(&mut stage, &tol, "name", || {
                        let name = static_string(
                            &r.with,
                            "name",
                            &scope,
                            &resource_ctx,
                            true,
                            name_sensitive,
                        )?;
                        if !crate::pgrole::valid_role_name(&name) {
                            return Err(SinterError::schema(format!(
                                "{}: postgresql_role name {} is not a valid role name",
                                resource_ctx,
                                if name_sensitive {
                                    "(value redacted)".to_string()
                                } else {
                                    format!("{:?}", name)
                                }
                            )));
                        }
                        Ok(name)
                    })?;
                    staged(&mut stage, Stage::ValueFree, || {
                        crate::pgrole::validate_literals(&r.with, &resource_ctx)
                    })?;
                    // One resource per role of one server (port, when literal).
                    let port = r
                        .with
                        .get("port")
                        .and_then(|v| v.as_int())
                        .map(|p| p.to_string())
                        // An omitted port is the server default, 5432.
                        .unwrap_or_else(|| "5432".to_string());
                    if let Some(name) = &name {
                        if let Some(owner) = account_name_owner.insert(
                            ("postgresql_role".to_string(), format!("{}@{}", name, port)),
                            r.id.clone(),
                        ) {
                            // May depend on a variable: left unjudged, the
                            // other checks go on.
                            if !ownership_may_depend_on_values(&tol, &peer_refs, "name", &owner) {
                                stage = Stage::Ownership {
                                    field: "name",
                                    peer: owner.clone(),
                                };
                                return Err(SinterError::schema(format!(
                                    "conflicting ownership of PostgreSQL role {} by resources {} and {}",
                                    if name_sensitive {
                                        "(value redacted)"
                                    } else {
                                        name.as_str()
                                    },
                                    owner,
                                    r.id
                                )));
                            }
                        }
                    }
                    // `password_verifier: { secret: <path> }`: resolve and confine
                    // the reference. Nothing is decrypted while loading.
                    if let Some(pv) = r.with.get("password_verifier") {
                        if let Ok(crate::secret_source::ContentShape::Secret(reference)) =
                            crate::secret_source::content_shape(pv)
                        {
                            fr.secret = Some(staged(&mut stage, Stage::ValueFree, || {
                                crate::secret_source::resolve_reference_with(
                                    state.refs,
                                    &r.origin,
                                    reference,
                                    &resource_ctx,
                                    r.sensitive || name_sensitive,
                                )
                            })?);
                        }
                    }
                }
                "group" | "user" => {
                    let kind = r.type_.as_str();
                    staged(&mut stage, Stage::ValueFree, || {
                        validate_with_fields(
                            &r.with,
                            if kind == "group" {
                                GROUP_FIELDS
                            } else {
                                USER_FIELDS
                            },
                            &resource_ctx,
                        )
                    })?;
                    let name_sensitive = field_sensitive("name");
                    let name = staged_field(&mut stage, &tol, "name", || {
                        let name = static_string(
                            &r.with,
                            "name",
                            &scope,
                            &resource_ctx,
                            true,
                            name_sensitive,
                        )?;
                        if !crate::accounts::valid_account_name(&name) {
                            return Err(SinterError::schema(format!(
                                "{}: {} name {} is not a valid account name",
                                resource_ctx,
                                kind,
                                if name_sensitive {
                                    "(value redacted)".to_string()
                                } else {
                                    format!("{:?}", name)
                                }
                            )));
                        }
                        Ok(name)
                    })?;
                    if let Some(name) = &name {
                        if let Some(owner) = account_name_owner
                            .insert((kind.to_string(), name.clone()), r.id.clone())
                        {
                            // May depend on a variable: left unjudged, the
                            // other checks go on.
                            if !ownership_may_depend_on_values(&tol, &peer_refs, "name", &owner) {
                                stage = Stage::Ownership {
                                    field: "name",
                                    peer: owner.clone(),
                                };
                                return Err(SinterError::schema(format!(
                                    "conflicting ownership of {} {} by resources {} and {}",
                                    kind,
                                    if name_sensitive {
                                        "(value redacted)"
                                    } else {
                                        name.as_str()
                                    },
                                    owner,
                                    r.id
                                )));
                            }
                        }
                    }
                    fr.account_name = name;
                    staged(&mut stage, Stage::ValueFree, || {
                        if r.with.contains_key("state") {
                            validate_desired_enum(
                                &r.with,
                                "state",
                                &["present", "absent"],
                                &resource_ctx,
                                &format!("{} state must be present or absent", kind),
                            )?;
                        }
                        crate::accounts::validate_account_literals(
                            kind,
                            &r.with,
                            &resource_ctx,
                            r.sensitive || name_sensitive,
                        )
                    })?;
                    // `password_hash: { secret: <path> }`: resolve and confine the
                    // reference. Nothing is decrypted while loading.
                    if let Some(ph) = r.with.get("password_hash") {
                        if let Ok(crate::secret_source::ContentShape::Secret(reference)) =
                            crate::secret_source::content_shape(ph)
                        {
                            fr.secret = Some(staged(&mut stage, Stage::ValueFree, || {
                                crate::secret_source::resolve_reference_with(
                                    state.refs,
                                    &r.origin,
                                    reference,
                                    &resource_ctx,
                                    r.sensitive || name_sensitive,
                                )
                            })?);
                        }
                    }
                }
                t if crate::plugin::run::is_plugin_type(t) => {
                    staged(&mut stage, Stage::ValueFree, || {
                        crate::plugin::check_declaration(
                            state.plugins.as_deref(),
                            t,
                            &r.with,
                            &resource_ctx,
                        )
                    })?;
                }
                other => {
                    stage = Stage::ValueFree;
                    return Err(SinterError::schema(format!(
                        "{}: unknown resource type {}",
                        resource_ctx, other
                    )));
                }
            }

            // One `nm_connection` per profile name (its name is static).
            if r.type_ == "nm_connection" {
                if let Some(Value::Str(n)) = r.with.get("name") {
                    if let Some(prev) = nm_owner.insert(n.clone(), r.id.clone()) {
                        stage = Stage::ValueFree;
                        return Err(SinterError::schema(format!(
                            "conflicting ownership of NetworkManager profile {:?} by resources {} and {}",
                            n, prev, r.id
                        )));
                    }
                }
            }

            // Ownership conflicts for filesystem resources.
            if matches!(
                r.type_.as_str(),
                "file"
                    | "template"
                    | "directory"
                    | "link"
                    | "systemd_timer"
                    | "sysctl"
                    | "ini_file"
            ) {
                if let Some(p) = &fr.path {
                    if let Some(prev) = path_owner.insert(p.clone(), r.id.clone()) {
                        // May depend on a variable: left unjudged, the other
                        // checks go on.
                        if !ownership_may_depend_on_values(&tol, &peer_refs, "path", &prev) {
                            stage = Stage::Ownership {
                                field: "path",
                                peer: prev.clone(),
                            };
                            return Err(SinterError::schema(format!(
                                "conflicting ownership of path {} by resources {} and {}",
                                p, prev, r.id
                            )));
                        }
                    }
                }
            }

            // A whole-path resource against `file_merge`, and `file_merge`
            // resources of one path among themselves.
            file_merge::check_ownership(
                &mut merge_owners,
                &path_owner,
                r,
                &fr,
                &scope,
                &mut stage,
                &tol,
                &peer_refs,
            )?;

            // Conservative static sensitivity used for early diagnostics. Computed
            // BEFORE template body validation so body-derived values are redacted
            // whenever sensitivity is explicit OR inherited from a sensitive
            // variable in a `with` field or in the `when` condition (DESIGN §31).
            // Iterate the FROZEN `with` (which already carries the merged
            // recipe-wide `env`), not the raw one: a default environment derived
            // from a sensitive variable must make the resource sensitive for early
            // diagnostics too.
            let mut derived_from_with = r.sensitive;
            for v in fr.with.values() {
                if value_references_sensitive_var(v, &sensitive_var_names) {
                    derived_from_with = true;
                }
            }
            // A `when` condition that references a sensitive variable makes the
            // whole resource's diagnostics sensitive: the raw expression tokens
            // must never surface, including from later runtime evaluation of the
            // condition itself.
            if let Some(w) = &r.when {
                if value_may_be_sensitive(&Value::Str(w.clone()), &sensitive_var_names) {
                    derived_from_with = true;
                }
            }
            let template_sensitive = r.sensitive || derived_from_with;

            // Template bodies can reference registers; those references require the
            // same direct-dependency validation as `with`/`when` interpolations.
            // Its messages name the template file, whose path is the `source`.
            stage = Stage::Field("source");
            // SR1: the body as read once for this load (bounded, the last
            // component not followed, a change while reading refused).
            let template_file = match (&fr.controller_source, &fr.controller_file) {
                (Some(_), Some(cf)) if fr.type_ == "template" => Some(cf.load()),
                _ => None,
            };
            // T1: the expressions of a `syntax: 2` body, for the facts it
            // references and its sensitivity below.
            let mut syntax2_exprs: Option<Vec<Expr>> = None;
            if fr.type_ == "template" {
                check_template_syntax2_with(&fr.with, &resource_ctx, template_sensitive)?;
                if let (Some(src), Some(file)) = (&fr.controller_source, &template_file) {
                    let body = controller_text(file).map_err(|why| {
                        if template_sensitive {
                            SinterError::schema(format!(
                                "{}: cannot read template (value redacted): {}",
                                resource_ctx, why
                            ))
                        } else {
                            SinterError::schema(format!(
                                "{}: cannot read template {}: {}",
                                resource_ctx,
                                src.display(),
                                why
                            ))
                        }
                    })?;
                    let syntax = crate::resources::template_syntax(&fr.with)
                        .map_err(|m| SinterError::schema(format!("{}: {}", resource_ctx, m)))?;
                    // The expressions of the body: every `{{ }}` (syntax 1),
                    // or every expression of the parsed control syntax
                    // (syntax 2, T1), each checked the same way below.
                    let mut body_exprs: Vec<Expr> = Vec::new();
                    // Syntax 2: the optional variables an enclosing
                    // `{% if defined(vars.x) %}` guards, per expression.
                    let mut body_guards: Vec<Vec<String>> = Vec::new();
                    if syntax == 2 {
                        let parsed = crate::resources::template2::parse(body).map_err(|e| {
                            SinterError::schema(if template_sensitive {
                                format!("{}: template: {}", resource_ctx, e.redacted())
                            } else {
                                format!(
                                    "{}: template {}: {}",
                                    resource_ctx,
                                    src.display(),
                                    e.message()
                                )
                            })
                        })?;
                        let ex = parsed.expressions();
                        // No implicit truthiness and no iteration of a
                        // scalar, where the text or the declared type
                        // already shows it (the render checks every value).
                        for (e, want) in ex
                            .conds
                            .iter()
                            .map(|e| (*e, "boolean"))
                            .chain(ex.iters.iter().map(|e| (*e, "list")))
                        {
                            if let Some(got) = template_static_type(e, &var_types) {
                                if got != want {
                                    return Err(SinterError::schema(format!(
                                        "{}: template: template_type_error: {} must be a {}, got {}{}",
                                        resource_ctx,
                                        if want == "boolean" { "an if condition" } else { "a for source" },
                                        want,
                                        got,
                                        if want == "boolean" {
                                            " (there is no implicit conversion; compare or use length())"
                                        } else {
                                            ""
                                        }
                                    )));
                                }
                            }
                        }
                        for (e, guarded) in ex.all {
                            body_exprs.push(e.clone());
                            body_guards.push(guarded);
                        }
                    } else {
                        if let Some(tag) = crate::expressions::unsupported_template_tag(body) {
                            return Err(SinterError::schema(if template_sensitive {
                                format!("{}: template: {}", resource_ctx, tag.describe())
                            } else {
                                format!(
                                    "{}: template {}: {}",
                                    resource_ctx,
                                    src.display(),
                                    tag.describe()
                                )
                            }));
                        }
                        for tok in extract_interpolation_exprs(body) {
                            let expr = parse_expr(&tok).map_err(|e| {
                                // DESIGN §31: body-derived fragments (including numeric
                                // literals) are sensitive when the resource is sensitive
                                // explicitly or through derived sensitivity.
                                if template_sensitive {
                                    SinterError::schema(format!(
                                        "{}: invalid template interpolation (value redacted): {}",
                                        resource_ctx,
                                        e.category()
                                    ))
                                } else {
                                    SinterError::schema(format!(
                                        "{}: invalid template interpolation: {}",
                                        resource_ctx, e
                                    ))
                                }
                            })?;
                            body_exprs.push(expr);
                        }
                    }
                    let mut body_regs: BTreeSet<String> = BTreeSet::new();
                    for (i, expr) in body_exprs.iter().enumerate() {
                        if syntax == 2 {
                            check_static_types(expr, &|n| var_types.get(n).copied()).map_err(
                                |e| {
                                    if template_sensitive {
                                        SinterError::schema(format!(
                                            "{}: invalid template expression (value redacted): {}",
                                            resource_ctx,
                                            e.category()
                                        ))
                                    } else {
                                        SinterError::schema(format!(
                                            "{}: invalid template expression: {}",
                                            resource_ctx, e
                                        ))
                                    }
                                },
                            )?;
                        }
                        let expr = expr.clone();
                        let mut names = BTreeSet::new();
                        collect_register_refs(&expr, &mut body_regs, &mut names);
                        let unguarded_optional: BTreeSet<String> = match body_guards.get(i) {
                            Some(g) if !g.is_empty() => optional_var_names
                                .iter()
                                .filter(|n| !g.contains(n))
                                .cloned()
                                .collect(),
                            _ => optional_var_names.clone(),
                        };
                        check_absent_guards(
                            &expr,
                            &unguarded_optional,
                            &resource_ctx,
                            "the template",
                        )?;
                        // A template body may only name what the recipe
                        // declares: a variable of the recipe, or a key of
                        // this resource's `vars` map. Checked here, before
                        // any host is contacted, instead of when the body
                        // is rendered in plan or apply.
                        let mut var_refs = BTreeSet::new();
                        let mut template_refs = BTreeSet::new();
                        collect_template_refs(&expr, &mut var_refs, &mut template_refs);
                        let template_keys: BTreeSet<&str> = match fr.with.get("vars") {
                            Some(Value::Map(m)) => m.keys().map(|k| k.as_str()).collect(),
                            _ => BTreeSet::new(),
                        };
                        let missing = var_refs
                            .iter()
                            .find(|n| {
                                !vars.contains_key(n.as_str()) && !absent_vars.contains(n.as_str())
                            })
                            .map(|n| format!("vars.{}", n))
                            .or_else(|| {
                                template_refs
                                    .iter()
                                    .find(|n| {
                                        !template_keys.contains(n.as_str())
                                            && !(syntax == 2
                                                && n.starts_with(
                                                    crate::resources::template2::LOOP_PREFIX,
                                                ))
                                    })
                                    .map(|n| format!("template.{}", n))
                            });
                        if let Some(name) = missing {
                            return Err(SinterError::schema(if template_sensitive {
                                format!(
                                    "{}: template references an undefined variable (value redacted)",
                                    resource_ctx
                                )
                            } else {
                                format!(
                                    "{}: template {} references the undefined variable {}",
                                    resource_ctx,
                                    src.display(),
                                    name
                                )
                            }));
                        }
                    }
                    if syntax == 2 {
                        syntax2_exprs = Some(body_exprs);
                    }
                    for reg in &body_regs {
                        let producer = register_producers.get(reg).ok_or_else(|| {
                            if template_sensitive {
                                SinterError::schema(format!(
                                    "{}: template references unknown register (value redacted)",
                                    resource_ctx
                                ))
                            } else {
                                SinterError::schema(format!(
                                    "{}: template references unknown register {}",
                                    resource_ctx, reg
                                ))
                            }
                        })?;
                        if !r.depends_on.contains(producer) {
                            return Err(if template_sensitive {
                                SinterError::schema(format!(
                                "{}: template register must be listed directly in depends_on (value redacted)",
                                resource_ctx
                            ))
                            } else {
                                SinterError::schema(format!(
                                "{}: template register {} must be listed directly in depends_on",
                                resource_ctx, reg
                            ))
                            });
                        }
                    }
                }
            }

            // Full conservative static sensitivity: explicit flag, any sensitive
            // variable referenced by interpolated fields, or a sensitive variable in
            // a template body.
            let mut derived = derived_from_with;
            // A resource that holds a secret is sensitive whatever it declares.
            if fr.secret.is_some() {
                derived = true;
            }
            // F4: the facts the resource references, by where.
            let mut fact_refs = crate::facts::FactRefs::default();
            if let Some(w) = &fr.when {
                crate::facts::FactRefs::add_expr(&mut fact_refs.when, w);
            }
            for (k, v) in &fr.with {
                match (k.as_str(), v) {
                    ("changed_when", Value::Str(cw)) => {
                        crate::facts::FactRefs::add_expr(&mut fact_refs.bound, cw)
                    }
                    _ => crate::facts::FactRefs::add_value(&mut fact_refs.bound, v),
                }
            }
            if let Some(exprs) = &syntax2_exprs {
                for expr in exprs {
                    expr.fact_refs(&mut fact_refs.bound);
                    if expr_references_sensitive_var(expr, &sensitive_var_names) {
                        derived = true;
                    }
                }
            } else if let Some(file) = &template_file {
                if let Ok(body) = controller_text(file) {
                    crate::facts::FactRefs::add_text(&mut fact_refs.bound, body);
                    for tok in extract_interpolation_exprs(body) {
                        if let Ok(expr) = parse_expr(&tok) {
                            if expr_references_sensitive_var(&expr, &sensitive_var_names) {
                                derived = true;
                            }
                        }
                    }
                }
            }
            // v1.18.0 F3: the probes the resource reads, by where; each must
            // be declared and have the field, and a sensitive field
            // (`content`, `sha256`) may be read only in the `when`.
            if let Some(w) = &fr.when {
                crate::probes::add_expr(&mut fact_refs.probes_when, w);
            }
            for (k, v) in &fr.with {
                match (k.as_str(), v) {
                    ("changed_when", Value::Str(cw)) => {
                        crate::probes::add_expr(&mut fact_refs.probes_bound, cw)
                    }
                    _ => crate::probes::add_value(&mut fact_refs.probes_bound, v),
                }
            }
            // Syntax 2 (T1): every parsed expression of the body (control
            // tags, filters and function calls included), like the facts
            // above; syntax 1: the `{{ }}` interpolations (audit
            // FINAL-INTEGRATION M-1).
            if let Some(exprs) = &syntax2_exprs {
                for expr in exprs {
                    expr.probe_refs(&mut fact_refs.probes_bound);
                }
            } else if let Some(file) = &template_file {
                if let Ok(body) = controller_text(file) {
                    crate::probes::add_text(&mut fact_refs.probes_bound, body);
                }
            }
            crate::probes::check_refs(
                &probe_specs,
                &fr.id,
                &fact_refs.probes_when,
                &fact_refs.probes_bound,
            )?;
            // v1.18.0 W1 (design §12.2): the `resources.<id>` it reads,
            // wherever an expression is written: `when`, the `with` values
            // and a bare `changed_when`, and the template body (syntax 2:
            // every parsed expression, control tags included, the way the
            // facts and probes above are taken; syntax 1: the `{{ }}`).
            // Each must be listed directly in `depends_on`.
            let mut resource_refs = declared_resource_refs(fr.when.as_deref(), &fr.with);
            if let Some(exprs) = &syntax2_exprs {
                for expr in exprs {
                    expr.resource_refs(&mut resource_refs);
                }
            } else if let Some(file) = &template_file {
                if let Ok(body) = controller_text(file) {
                    text_resource_refs(body, &mut resource_refs);
                }
            }
            if let Some(id) = resource_refs.iter().find(|id| !fr.depends_on.contains(id)) {
                return Err(resource_ref_not_direct(&fr.id, id));
            }
            fr.resource_refs = resource_refs;
            // v1.18.0 R1 (design §13.2): the `registers.<name>.<field>` it
            // reads, wherever an expression is written (the same places as
            // above); each field must be one the producer's type has.
            let mut register_fields: BTreeSet<(String, String)> = BTreeSet::new();
            declared_register_fields(fr.when.as_deref(), &fr.with, &mut register_fields);
            if let Some(exprs) = &syntax2_exprs {
                for expr in exprs {
                    expr.register_field_refs(&mut register_fields);
                }
            } else if let Some(file) = &template_file {
                if let Ok(body) = controller_text(file) {
                    text_register_fields(body, &mut register_fields);
                }
            }
            for (name, field) in &register_fields {
                let Some(ptype) = register_producers
                    .get(name)
                    .and_then(|pid| producer_types.get(pid))
                else {
                    // Unknown registers are refused above.
                    continue;
                };
                if let Some(m) = crate::registers::field_refusal(&fr.id, name, field, ptype) {
                    return Err(SinterError::schema(if fr.sensitive || derived {
                        format!(
                            "{}: unknown_field: a register field this resource reads does not exist (value redacted)",
                            fr.id
                        )
                    } else {
                        m
                    }));
                }
            }
            fr.register_refs = register_fields.into_iter().map(|(n, _)| n).collect();
            fr.fact_refs = fact_refs;
            fr.derived_sensitive = derived;
            mode_expression_rules(&fr, &sensitive_var_names)?;
            Ok(fr)
        })();
        match checked {
            Ok(mut fr) => {
                // v1.20.0 (DESIGN §7.10): the values known before anything is
                // contacted. Every problem is collected, so one run of
                // `validate` names them together.
                let known = if overrides.structure_only {
                    None
                } else {
                    Some((&static_vars, &absent_vars))
                };
                match static_checks.check(&fr, known) {
                    Ok(mode) => fr.mode = mode,
                    Err(e) => {
                        let e = withhold_override_values(
                            r,
                            &Stage::Unattributed,
                            &refs,
                            &peer_refs,
                            overrides,
                            e,
                        );
                        static_checks.record(e.message);
                    }
                }
                frozen.push(fr)
            }
            Err(e) if overrides.is_empty() => return Err(e),
            Err(e) => {
                let original = e.message.clone();
                let e = withhold_override_values(r, &stage, &refs, &peer_refs, overrides, e);
                // A structure check does not judge what a variable holds: a
                // failure the boundary withheld is left out, any other stays.
                if !(overrides.structure_only && e.message != original) {
                    return Err(e);
                }
            }
        }
        peer_refs.insert(r.id.clone(), refs);
    }

    let deferred = static_checks.finish()?;

    // Static loop input must be statically known: already guaranteed by IR being
    // literal values (facts/registers cannot form loop input).
    let _ = entry;

    // Dependency graph must be acyclic. Detect it during static validation.
    if overrides.structure_only {
        // A resource whose check was left out at the boundary above has no
        // frozen form: walk the declared graph instead (the same ids and
        // edges).
        let declared: Vec<(&str, &[String])> = state
            .resources
            .iter()
            .map(|r| (r.id.as_str(), r.depends_on.as_slice()))
            .collect();
        detect_dependency_cycle(&declared)?;
    } else {
        let edges: Vec<(&str, &[String])> = frozen
            .iter()
            .map(|r| (r.id.as_str(), r.depends_on.as_slice()))
            .collect();
        detect_dependency_cycle(&edges)?;
    }

    // R-3: `template.vars` values are passed to the template as written; a
    // `{{ ... }}` inside one is not evaluated and would be rendered literally.
    let mut warnings = loop_notes;
    warnings.extend(deferred);
    // DESIGN §63.2 (v1.22.0: per resource): every resource that may publish
    // in a directory others can write to is named once per load.
    for r in &state.resources {
        if r.accept_risk
            .contains(&crate::allowance::RiskRule::WritableParent)
            && r.loop_index.unwrap_or(0) == 0
        {
            let base = r.id.split('[').next().unwrap_or(&r.id);
            warnings.push(format!(
                "{} declares accept_risk writable-parent: with --accept-risk writable-parent, \
                 Sinter publishes and removes whole files directly in a directory other accounts \
                 can write to; those accounts can still replace or remove what Sinter wrote there",
                base
            ));
        }
    }
    // v1.18.0 MIG-BACKUP-SAFETY (supersedes the MIG-E4 warning, design
    // §11.6): the files the resources write as secrets. A declared backup
    // that covers one is refused by plan and apply before anything is copied
    // (`backup::check_secret_backups`, in the engine and, across the recipes
    // of a bundle, before any host is contacted); `validate` names it here.
    let secret_writes = secret_writes_of(&frozen, &kmod_files);
    {
        let declared: Vec<String> = state.backups.iter().map(|(p, _)| p.clone()).collect();
        let conflict = |recipients: &BTreeMap<String, Vec<String>>| {
            let enc = crate::backup::Encryption {
                recipients,
                declared: &state.backup_encrypt,
                secrets: &secret_writes,
            };
            crate::backup::backup_conflict(&declared, &secret_writes, &enc)
        };
        if let Some(m) = conflict(&state.backup_recipients) {
            // The project file, which a recipe does not know, may name them.
            let mut with = state.backup_recipients.clone();
            for p in &declared {
                with.entry(p.clone()).or_insert_with(|| vec![String::new()]);
            }
            let unless = match conflict(&with) {
                None => " unless the project file has backup.recipients",
                Some(_) => "",
            };
            warnings.push(format!("plan and apply refuse this recipe{unless}: {m}"));
        }
    }
    for fr in &frozen {
        // T1: `syntax: 2` evaluates `with.vars` (OD-T2).
        if fr.type_ != "template" || crate::resources::template_syntax(&fr.with) == Ok(2) {
            continue;
        }
        if let Some(Value::Map(m)) = fr.with.get("vars") {
            for (k, v) in m {
                if value_has_interpolation(v) {
                    warnings.push(format!(
                        "{}: template vars value {} contains {{{{ ... }}}}; template vars are not \
                         interpolated and the text would be rendered literally — reference \
                         vars.* or facts.* in the template body instead",
                        fr.id,
                        if fr.sensitive || fr.derived_sensitive {
                            "(name redacted)".to_string()
                        } else {
                            format!("{:?}", k)
                        }
                    ));
                }
            }
        }
    }

    for h in &state.handlers {
        if let Some((plugin, op)) = &h.plugin_op {
            crate::plugin::check_handler(state.plugins.as_deref(), plugin, op, &h.id)?;
        }
    }
    check_expanded_collisions(&frozen)?;
    crate::plugin::config_run::check_config_notify(
        state.plugins.as_deref(),
        &frozen,
        &state.handlers,
    )?;
    // DESIGN §44.3: a reload discards runtime-only changes. A plugin
    // resource whose type has no permanent facet and that can notify a
    // plugin handler loses its change when that handler reloads.
    if let Some(set) = state.plugins.as_deref() {
        let plugin_handlers: Vec<&str> = state
            .handlers
            .iter()
            .filter(|h| h.plugin_op.is_some())
            .map(|h| h.id.as_str())
            .collect();
        for r in &frozen {
            if !r
                .notify
                .iter()
                .any(|n| plugin_handlers.contains(&n.as_str()))
            {
                continue;
            }
            if let Some((_, rtype)) = set.resource_type(&r.type_) {
                if !rtype.facets().iter().any(|f| f.name() == "permanent") {
                    warnings.push(format!(
                        "{}: resource type {} changes only the runtime configuration and notifies a plugin handler; a reload would discard that change",
                        r.id, r.type_
                    ));
                }
            }
        }
    }
    let var_schemas = state
        .vars
        .iter()
        .filter_map(|v| Some((v.name.clone(), v.schema.clone()?)))
        .collect();
    Ok(Model {
        vars,
        absent_vars,
        var_schemas,
        resources: frozen,
        handlers: state.handlers,
        handler_index,
        register_producers,
        backups: state.backups.into_iter().map(|(p, _)| p).collect(),
        backup_stores: state.backup_stores,
        backup_timestamps: state.backup_timestamps,
        backup_recipients: state.backup_recipients,
        backup_encrypt: state.backup_encrypt,
        backup_resources: state.backup_resources,
        backups_skipped: Vec::new(),
        secret_writes,
        targets: state.targets,
        warnings,
        plugins: state.plugins,
        var_files: Vec::new(),
        probes: probe_specs,
        checks: check_specs,
    })
}

/// T1: the `with` of a `syntax: 2` template. `syntax` must be the literal
/// 1 or 2; with syntax 2, `vars` must be a map whose keys do not start
/// with the loop prefix (`__`, reserved for loop variables).
fn check_template_syntax2_with(
    with: &BTreeMap<String, Value>,
    ctx: &str,
    sensitive: bool,
) -> Result<()> {
    let syntax = crate::resources::template_syntax(with)
        .map_err(|m| SinterError::schema(format!("{}: {}", ctx, m)))?;
    if syntax != 2 {
        return Ok(());
    }
    match with.get("vars") {
        None => Ok(()),
        Some(Value::Map(m)) => {
            match m
                .keys()
                .find(|k| k.starts_with(crate::resources::template2::LOOP_PREFIX))
            {
                None => Ok(()),
                Some(k) => Err(SinterError::schema(format!(
                    "{}: template vars key {} starts with {}, which is reserved for loop \
                     variables in syntax 2",
                    ctx,
                    if sensitive {
                        "(name redacted)".to_string()
                    } else {
                        format!("{:?}", k)
                    },
                    crate::resources::template2::LOOP_PREFIX
                ))),
            }
        }
        Some(_) => Err(SinterError::schema(format!(
            "{}: template vars must be a map",
            ctx
        ))),
    }
}

/// The type a template `if` condition or `for` source is known to have
/// before rendering: a literal, a whole declared variable, or a function
/// whose result type is fixed. `None` when only the value shows it.
fn template_static_type(
    e: &Expr,
    var_types: &BTreeMap<String, &'static str>,
) -> Option<&'static str> {
    use crate::expressions::Func;
    match e {
        Expr::Str(_) => Some("string"),
        Expr::Int(_) => Some("integer"),
        Expr::Float(_) => Some("float"),
        Expr::Bool(_) => Some("boolean"),
        Expr::Null => Some("null"),
        Expr::Var(n) => var_types.get(n).copied(),
        Expr::Cmp(..) | Expr::In(..) | Expr::IsNull(..) | Expr::Not(_) => Some("boolean"),
        Expr::Call(f, _) => match f {
            Func::Length => Some("integer"),
            Func::Lower | Func::Upper | Func::Trim => Some("string"),
            Func::Keys | Func::Values | Func::Items => Some("list"),
            Func::Defined | Func::StartsWith | Func::EndsWith | Func::VersionCompare => {
                Some("boolean")
            }
        },
        _ => None,
    }
}

/// The `vars.<name>` and `template.<name>` references of an expression.
fn collect_template_refs(e: &Expr, vars: &mut BTreeSet<String>, template: &mut BTreeSet<String>) {
    match e {
        Expr::Or(items) | Expr::And(items) => {
            for i in items {
                collect_template_refs(i, vars, template);
            }
        }
        Expr::Cmp(a, _, b) | Expr::In(a, b, _) => {
            collect_template_refs(a, vars, template);
            collect_template_refs(b, vars, template);
        }
        Expr::Coalesce(items) | Expr::Call(_, items) => {
            for i in items {
                collect_template_refs(i, vars, template);
            }
        }
        Expr::Not(a) | Expr::IsNull(a, _) | Expr::Path(a, _) => {
            collect_template_refs(a, vars, template)
        }
        Expr::Var(name) => {
            vars.insert(name.clone());
        }
        Expr::TemplateVar(name) => {
            template.insert(name.clone());
        }
        _ => {}
    }
}

/// Whether a value (or any string nested in it) carries `{{ ... }}`.
fn value_has_interpolation(v: &Value) -> bool {
    match v {
        Value::Str(s) => crate::expressions::has_interpolation(s),
        Value::List(items) => items.iter().any(value_has_interpolation),
        Value::Map(m) => m.values().any(value_has_interpolation),
        _ => false,
    }
}

fn detect_dependency_cycle(resources: &[(&str, &[String])]) -> Result<()> {
    let index: BTreeMap<&str, usize> = resources
        .iter()
        .enumerate()
        .map(|(i, (id, _))| (*id, i))
        .collect();
    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        White,
        Gray,
        Black,
    }
    let mut marks = vec![Mark::White; resources.len()];
    fn visit(
        i: usize,
        resources: &[(&str, &[String])],
        index: &BTreeMap<&str, usize>,
        marks: &mut Vec<Mark>,
    ) -> Result<()> {
        marks[i] = Mark::Gray;
        for d in resources[i].1 {
            let di = *index.get(d.as_str()).ok_or_else(|| {
                SinterError::schema(format!("{}: unknown dependency {}", resources[i].0, d))
            })?;
            match marks[di] {
                Mark::Gray => {
                    return Err(SinterError::schema(format!(
                        "dependency cycle detected involving {}",
                        resources[di].0
                    )))
                }
                Mark::White => visit(di, resources, index, marks)?,
                Mark::Black => {}
            }
        }
        marks[i] = Mark::Black;
        Ok(())
    }
    for i in 0..resources.len() {
        if marks[i] == Mark::White {
            visit(i, resources, &index, &mut marks)?;
        }
    }
    Ok(())
}

/// The text of a controller file read once for this load (SR1): its bytes
/// as UTF-8, or a value-free reason (no path, no byte).
pub(crate) fn controller_text(
    file: &crate::ctlfile::ControllerFile,
) -> std::result::Result<&str, String> {
    let b = file.bytes().map_err(|r| r.reason())?;
    std::str::from_utf8(b).map_err(|_| "not valid UTF-8".to_string())
}

fn resolve_source(origin: &str, source: &str) -> Result<PathBuf> {
    resolve_source_pub(origin, source)
}

pub fn resolve_source_pub(origin: &str, source: &str) -> Result<PathBuf> {
    let p = Path::new(source);
    if p.is_absolute() {
        if !p.exists() {
            return Err(SinterError::schema(format!(
                "template/source file not found: {}",
                source
            )));
        }
        return Ok(p.to_path_buf());
    }
    let base = Path::new(origin).parent().unwrap_or_else(|| Path::new("."));
    let joined = base.join(p);
    if !joined.exists() {
        return Err(SinterError::schema(format!(
            "template/source file not found: {}",
            joined.display()
        )));
    }
    Ok(joined)
}

/// Refuse a reference to a declared `optional` variable (v1.18.0 V2) that
/// nothing guards (`absent_unguarded`, design §6.3; the rule is
/// [`crate::expressions::unguarded_optional_ref`]). The message names the
/// variable (never sensitive: an optional variable cannot be) and the place,
/// never the expression text.
fn check_absent_guards(
    expr: &Expr,
    optional_vars: &BTreeSet<String>,
    ctx: &str,
    place: &str,
) -> Result<()> {
    if optional_vars.is_empty() {
        return Ok(());
    }
    match crate::expressions::unguarded_optional_ref(expr, &|n| optional_vars.contains(n)) {
        None => Ok(()),
        Some(name) => Err(SinterError::schema(format!(
            "{ctx}: absent_unguarded: {place} reads vars.{name}, an optional variable, without \
             defined(vars.{name}) or `??`; it is absent when no layer gives it a value"
        ))),
    }
}

/// Load-time type check of the E0 operators and functions in every
/// interpolation of a `with` value (see [`check_static_types`]).
fn check_value_static_types(
    v: &Value,
    var_types: &BTreeMap<String, &'static str>,
    optional_vars: &BTreeSet<String>,
    ctx: &str,
    decl_sensitive: bool,
    sensitive_vars: &BTreeSet<String>,
) -> Result<()> {
    match v {
        Value::Str(s) if crate::expressions::has_interpolation(s) => {
            let sensitive = decl_sensitive || value_may_be_sensitive(v, sensitive_vars);
            for tok in extract_interpolation_exprs(s) {
                // A parse error is reported by the register pass that follows.
                let Ok(expr) = parse_expr(&tok) else { continue };
                check_static_types(&expr, &|n| var_types.get(n).copied()).map_err(|e| {
                    if sensitive {
                        SinterError::schema(format!(
                            "{}: invalid interpolation expression (value redacted): {}",
                            ctx,
                            e.category()
                        ))
                    } else {
                        SinterError::schema(format!(
                            "{}: invalid interpolation expression: {}",
                            ctx, e
                        ))
                    }
                })?;
                check_absent_guards(&expr, optional_vars, ctx, "an interpolation")?;
            }
            Ok(())
        }
        Value::List(items) => items.iter().try_for_each(|i| {
            check_value_static_types(
                i,
                var_types,
                optional_vars,
                ctx,
                decl_sensitive,
                sensitive_vars,
            )
        }),
        Value::Map(m) => m.values().try_for_each(|i| {
            check_value_static_types(
                i,
                var_types,
                optional_vars,
                ctx,
                decl_sensitive,
                sensitive_vars,
            )
        }),
        _ => Ok(()),
    }
}

fn collect_value_register_refs(
    v: &Value,
    out: &mut BTreeSet<String>,
    decl_sensitive: bool,
    sensitive_vars: &BTreeSet<String>,
) -> Result<()> {
    match v {
        Value::Str(s) => {
            if crate::expressions::has_interpolation(s) {
                // Parse tokens to find registers. When the value is sensitive
                // (sensitive resource or derived from a sensitive variable)
                // the token contents may carry secrets; parser errors are
                // reduced to their safe category instead of echoing input.
                let sensitive = decl_sensitive || value_may_be_sensitive(v, sensitive_vars);
                for tok in extract_interpolation_exprs(s) {
                    let expr = parse_expr(&tok).map_err(|e| {
                        if sensitive {
                            SinterError::schema(format!(
                                "invalid interpolation expression (value redacted): {}",
                                e.category()
                            ))
                        } else {
                            SinterError::schema(format!("invalid interpolation expression: {}", e))
                        }
                    })?;
                    let mut names = BTreeSet::new();
                    collect_register_refs(&expr, out, &mut names);
                }
            }
        }
        Value::List(items) => {
            for i in items {
                collect_value_register_refs(i, out, decl_sensitive, sensitive_vars)?;
            }
        }
        Value::Map(m) => {
            for i in m.values() {
                collect_value_register_refs(i, out, decl_sensitive, sensitive_vars)?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub fn extract_interpolation_exprs(s: &str) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    // One linear table instead of a scan to the end per unclosed `{{` (M-2).
    let close = crate::expressions::close_table(&chars);
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 2 < chars.len() && chars[i + 1] == '{' && chars[i + 2] == '{' {
            i += 3;
            continue;
        }
        if chars[i] == '{' && i + 1 < chars.len() && chars[i + 1] == '{' {
            let start = i + 2;
            if let Some(end) = close[start] {
                out.push(chars[start..end].iter().collect());
                i = end + 2;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn validate_file_common(
    with: &BTreeMap<String, Value>,
    scope: &Scope,
    ctx: &str,
    fr: &mut FrozenResource,
    sensitive_vars: &BTreeSet<String>,
    stage: &mut Stage,
    tol: &Tolerance,
) -> Result<()> {
    // Literal checks only: the written mode/owner/group text is checked, no
    // variable value is evaluated.
    staged(stage, Stage::ValueFree, || {
        let content = with.get("content");
        let source = with.get("source");
        if content.is_some() && source.is_some() {
            return Err(SinterError::schema(format!(
                "{}: content and source are mutually exclusive",
                ctx
            )));
        }
        if mode_is_expression(with) {
            // Checked by `static_values`.
        } else if let Some(Value::Str(s)) = with.get("mode") {
            let _ = parse_mode(s).map_err(|e| {
                if fr.sensitive {
                    SinterError::schema(format!("{}: invalid mode", ctx))
                } else {
                    SinterError::schema(format!("{}: {}", ctx, e.message))
                }
            })?;
        } else if let Some(v) = with.get("mode") {
            if !v.is_null() {
                return Err(SinterError::schema(format!(
                    "{}: mode must be a quoted four-digit octal string",
                    ctx
                )));
            }
        }
        if let Some(Value::Str(s)) = with.get("owner") {
            if crate::value::has_nul(s) || s.is_empty() {
                return Err(SinterError::schema(format!("{}: invalid owner", ctx)));
            }
        }
        if let Some(Value::Str(s)) = with.get("group") {
            if crate::value::has_nul(s) || s.is_empty() {
                return Err(SinterError::schema(format!("{}: invalid group", ctx)));
            }
        }
        Ok(())
    })?;
    // Validate that `source` is static when present.
    if with.get("source").is_some() {
        let sens = fr.sensitive || value_may_be_sensitive(&with["source"], sensitive_vars);
        staged_field(stage, tol, "source", || {
            static_string(with, "source", scope, ctx, true, sens)
        })?;
    }
    Ok(())
}

fn validate_command_fields(
    with: &BTreeMap<String, Value>,
    scope: &Scope,
    ctx: &str,
    fr: &mut FrozenResource,
    sensitive_vars: &BTreeSet<String>,
    stage: &mut Stage,
    tol: &Tolerance,
) -> Result<()> {
    // Literal checks only: the written args, numbers and changed_when text.
    staged(stage, Stage::ValueFree, || {
        if let Some(v) = with.get("args") {
            match v {
                Value::List(items) => {
                    for i in items {
                        if !matches!(i, Value::Str(_)) {
                            return Err(SinterError::schema(format!(
                                "{}: command args must be strings",
                                ctx
                            )));
                        }
                        if let Value::Str(s) = i {
                            if crate::value::has_nul(s) {
                                return Err(SinterError::schema(format!(
                                    "{}: command args may not contain NUL",
                                    ctx
                                )));
                            }
                        }
                    }
                }
                _ => {
                    return Err(SinterError::schema(format!(
                        "{}: command args must be a list of strings",
                        ctx
                    )))
                }
            }
        }
        if let Some(v) = with.get("timeout_seconds") {
            match v.as_int() {
                Some(n) if (1..=86400).contains(&n) => {}
                _ => {
                    return Err(SinterError::schema(format!(
                        "{}: timeout_seconds must be an integer in 1..86400",
                        ctx
                    )))
                }
            }
        }
        if let Some(v) = with.get("success_codes") {
            match v {
                Value::List(items) if !items.is_empty() => {
                    for i in items {
                        match i.as_int() {
                            Some(n) if (0..=255).contains(&n) => {}
                            _ => {
                                return Err(SinterError::schema(format!(
                                    "{}: success_codes must be integers in 0..255",
                                    ctx
                                )))
                            }
                        }
                    }
                }
                _ => {
                    return Err(SinterError::schema(format!(
                        "{}: success_codes must be a non-empty list of integers",
                        ctx
                    )))
                }
            }
        }
        if let Some(v) = with.get("changed_when") {
            if !v.is_null() {
                match v.as_str() {
                    Some(s) => {
                        // A changed_when expression is sensitive when the resource
                        // is sensitive or the expression references (or textually
                        // names) a sensitive variable: its tokens must never reach
                        // diagnostics on any parse/validation path.
                        let cw_sensitive = fr.sensitive
                            || value_may_be_sensitive(&Value::Str(s.to_string()), sensitive_vars);
                        let expr = parse_expr(s).map_err(|e| {
                            if cw_sensitive {
                                SinterError::schema(format!(
                                    "{}: invalid changed_when (value redacted): {}",
                                    ctx,
                                    e.category()
                                ))
                            } else {
                                SinterError::schema(format!("{}: invalid changed_when: {}", ctx, e))
                            }
                        })?;
                        validate_changed_when(&expr, ctx, cw_sensitive)?;
                    }
                    None => {
                        return Err(SinterError::schema(format!(
                            "{}: changed_when must be a string or null",
                            ctx
                        )))
                    }
                }
            }
        }
        // Written presence, not the frozen values: a structure-only check may
        // have left one of them unjudged.
        let written = |k: &str| with.get(k).is_some_and(|v| !v.is_null());
        if written("creates") && written("removes") {
            return Err(SinterError::schema(format!(
                "{}: creates and removes are mutually exclusive",
                ctx
            )));
        }
        Ok(())
    })?;
    // Validate cwd statically if present (must be an absolute path, no facts
    // permitted for the identifier, no sensitive).
    if let Some(v) = with.get("cwd") {
        if !v.is_null() {
            let sens = fr.sensitive || value_may_be_sensitive(v, sensitive_vars);
            staged_field(stage, tol, "cwd", || {
                let s = static_string(with, "cwd", scope, ctx, true, sens)?;
                validate_path(&s)
                    .map_err(|e| SinterError::schema(format!("{}: cwd: {}", ctx, e.message)))
            })?;
        }
    }
    // env: keys must be strings, reserved names rejected.
    staged(stage, Stage::ValueFree, || {
        if let Some(v) = with.get("env") {
            match v {
                Value::Map(m) => {
                    for (k, val) in m {
                        if RESERVED_ENV.contains(&k.as_str()) {
                            return Err(SinterError::schema(format!(
                                "{}: env name {} is reserved by the command baseline",
                                ctx, k
                            )));
                        }
                        if !matches!(val, Value::Str(_)) {
                            return Err(SinterError::schema(format!(
                                "{}: env values must be strings",
                                ctx
                            )));
                        }
                    }
                }
                _ => {
                    return Err(SinterError::schema(format!(
                        "{}: env must be a map of strings",
                        ctx
                    )))
                }
            }
        }
        Ok(())
    })
}

pub(crate) const RESERVED_ENV: &[&str] = &["PATH", "LANG", "LC_ALL", "HOME"];

/// The accounts a `package` resource declares that installing it creates
/// (`creates_accounts: { users: [...], groups: [...] }`, DESIGN §49.2).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct PackageAccounts {
    pub(crate) users: Vec<String>,
    pub(crate) groups: Vec<String>,
}

/// Read and check `creates_accounts` of a package's `with` map. Only the keys
/// `users` and `groups` exist; each is a list of literal account names (no
/// expression: plan must know them without evaluating anything). A missing
/// or null `creates_accounts` declares nothing.
pub(crate) fn package_accounts(
    with: &BTreeMap<String, Value>,
    ctx: &str,
) -> Result<PackageAccounts> {
    let mut out = PackageAccounts::default();
    let m = match with.get("creates_accounts") {
        None | Some(Value::Null) => return Ok(out),
        Some(Value::Map(m)) => m,
        Some(_) => {
            return Err(SinterError::schema(format!(
                "{}: creates_accounts must be a map with the keys users and groups",
                ctx
            )))
        }
    };
    for (key, val) in m {
        let into = match key.as_str() {
            "users" => &mut out.users,
            "groups" => &mut out.groups,
            _ => {
                return Err(SinterError::schema(format!(
                    "{}: creates_accounts has no key {:?} (only users and groups)",
                    ctx, key
                )))
            }
        };
        let list = match val {
            Value::Null => continue,
            Value::List(l) => l,
            _ => {
                return Err(SinterError::schema(format!(
                    "{}: creates_accounts.{} must be a list of account names",
                    ctx, key
                )))
            }
        };
        for item in list {
            match item {
                Value::Str(name) if crate::accounts::valid_account_name(name) => {
                    if !into.contains(name) {
                        into.push(name.clone());
                    }
                }
                _ => {
                    return Err(SinterError::schema(format!(
                        "{}: creates_accounts.{} must list literal account names ([A-Za-z_][A-Za-z0-9_.-]*, at most 32 bytes)",
                        ctx, key
                    )))
                }
            }
        }
    }
    Ok(out)
}

fn validate_env_map(value: &Value, ctx: &str) -> Result<()> {
    match value {
        Value::Null => Ok(()),
        Value::Map(m) => {
            for (key, val) in m {
                let mut chars = key.chars();
                let valid = chars
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                    && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
                if !valid {
                    return Err(SinterError::schema(format!(
                        "{}: invalid environment variable name {:?}",
                        ctx, key
                    )));
                }
                if RESERVED_ENV.contains(&key.as_str()) {
                    return Err(SinterError::schema(format!(
                        "{}: env name {} is reserved by the command baseline",
                        ctx, key
                    )));
                }
                if !matches!(val, Value::Str(_)) {
                    return Err(SinterError::schema(format!(
                        "{}: env values must be strings",
                        ctx
                    )));
                }
            }
            Ok(())
        }
        _ => Err(SinterError::schema(format!(
            "{}: env must be a map of strings",
            ctx
        ))),
    }
}

/// Allowed keys of a `file`/`template`/`file_merge` `validate` map.
const VALIDATE_FIELDS: &[&str] = &["program", "args", "timeout_seconds"];

/// Validate the optional `validate` map of a `file`/`template`/`file_merge` resource. It
/// names a command run against the *staged* file before it is published
/// (DESIGN §24.6). The shape is checked here; the command itself is only
/// resolved and run at apply time.
fn validate_validate_spec(value: &Value, ctx: &str) -> Result<()> {
    match value {
        Value::Null => Ok(()),
        Value::Map(m) => {
            for k in m.keys() {
                if !VALIDATE_FIELDS.contains(&k.as_str()) {
                    return Err(SinterError::schema(format!(
                        "{}: validate has no field {}",
                        ctx, k
                    )));
                }
            }
            match m.get("program") {
                Some(Value::Str(p)) => {
                    if p.is_empty() {
                        return Err(SinterError::schema(format!(
                            "{}: validate.program must not be empty",
                            ctx
                        )));
                    }
                    if !crate::expressions::has_interpolation(p) && !p.starts_with('/') {
                        return Err(SinterError::schema(format!(
                            "{}: validate.program must be an absolute path",
                            ctx
                        )));
                    }
                }
                _ => {
                    return Err(SinterError::schema(format!(
                        "{}: validate.program is required and must be a string",
                        ctx
                    )))
                }
            }
            if let Some(v) = m.get("args") {
                match v {
                    Value::Null => {}
                    Value::List(items) => {
                        for i in items {
                            match i {
                                // A NUL here is the lowered `{{ staged }}`
                                // placeholder: a recipe NUL was already
                                // rejected by `lower_validate_placeholders`.
                                Value::Str(_) => {}
                                _ => {
                                    return Err(SinterError::schema(format!(
                                        "{}: validate.args must be a list of strings",
                                        ctx
                                    )))
                                }
                            }
                        }
                    }
                    _ => {
                        return Err(SinterError::schema(format!(
                            "{}: validate.args must be a list of strings",
                            ctx
                        )))
                    }
                }
            }
            if let Some(v) = m.get("timeout_seconds") {
                if !matches!(v, Value::Null) {
                    match v.as_int() {
                        Some(n) if (1..=86400).contains(&n) => {}
                        _ => {
                            return Err(SinterError::schema(format!(
                                "{}: validate.timeout_seconds must be an integer in 1..86400",
                                ctx
                            )))
                        }
                    }
                }
            }
            Ok(())
        }
        _ => Err(SinterError::schema(format!(
            "{}: validate must be a map with program/args/timeout_seconds",
            ctx
        ))),
    }
}

fn validate_changed_when(e: &Expr, ctx: &str, sensitive: bool) -> Result<()> {
    let mut regs = BTreeSet::new();
    let mut names = BTreeSet::new();
    collect_register_refs(e, &mut regs, &mut names);
    if !regs.is_empty() {
        return Err(SinterError::schema(format!(
            "{}: changed_when may not reference registers",
            ctx
        )));
    }
    validate_changed_when_fields(e, ctx, sensitive)
}

fn validate_changed_when_fields(e: &Expr, ctx: &str, sensitive: bool) -> Result<()> {
    match e {
        Expr::Or(items) | Expr::And(items) => items
            .iter()
            .try_for_each(|i| validate_changed_when_fields(i, ctx, sensitive)),
        Expr::Cmp(a, _, b) | Expr::In(a, b, _) => {
            validate_changed_when_fields(a, ctx, sensitive)?;
            validate_changed_when_fields(b, ctx, sensitive)
        }
        Expr::Coalesce(items) | Expr::Call(_, items) => items
            .iter()
            .try_for_each(|i| validate_changed_when_fields(i, ctx, sensitive)),
        Expr::Not(a) | Expr::IsNull(a, _) | Expr::Path(a, _) => {
            validate_changed_when_fields(a, ctx, sensitive)
        }
        Expr::ResultField(name) => match name.as_str() {
            "executed" | "exit_code" | "stdout" | "stderr" | "stdout_complete"
            | "stderr_complete" => Ok(()),
            // The offending field name is expression content: redact it when
            // the expression is sensitive instead of echoing the token.
            other => Err(SinterError::schema(if sensitive {
                format!(
                    "{}: changed_when may not read an unknown result field (value redacted)",
                    ctx
                )
            } else {
                format!("{}: changed_when may not read result.{}", ctx, other)
            })),
        },
        // v1.18.0 W1: like a register, a resource result is not read by
        // changed_when (it decides the reported change of a command from
        // that command's own result).
        Expr::Resource(..) => Err(SinterError::schema(format!(
            "{}: changed_when may not reference resources.*",
            ctx
        ))),
        Expr::Var(_)
        | Expr::Fact(_)
        | Expr::Probe(..)
        | Expr::Register(_, _)
        | Expr::Item
        | Expr::TemplateVar(_)
        | Expr::Str(_)
        | Expr::Int(_)
        | Expr::Float(_)
        | Expr::Bool(_)
        | Expr::Null => Ok(()),
    }
}

/// The value of `key` as the recipe alone gives it: no facts, no registers,
/// nothing sensitive.
fn static_value(
    with: &BTreeMap<String, Value>,
    key: &str,
    scope: &Scope,
    ctx: &str,
    sensitive: bool,
) -> Result<Value> {
    let raw = with.get(key).unwrap_or(&Value::Null);
    let ev = eval_value_interpolated(raw, scope).map_err(|e| {
        if sensitive {
            SinterError::schema(format!(
                "{}: {} must be a statically-known string (value redacted): {}",
                ctx,
                key,
                e.category()
            ))
        } else {
            SinterError::schema(format!(
                "{}: {} must be a statically-known string ({}); facts and registers may not form identifiers",
                ctx, key, e
            ))
        }
    })?;
    if ev.sensitive {
        return Err(SinterError::schema(format!(
            "{}: {} may not be built from sensitive values",
            ctx, key
        )));
    }
    ev.val
        .ok_or_else(|| SinterError::schema(format!("{}: {} must be statically known", ctx, key)))
}

fn static_string(
    with: &BTreeMap<String, Value>,
    key: &str,
    scope: &Scope,
    ctx: &str,
    require: bool,
    sensitive: bool,
) -> Result<String> {
    let raw = match with.get(key) {
        Some(v) => v,
        None => {
            if require {
                return Err(SinterError::schema(format!(
                    "{}: missing required field {}",
                    ctx, key
                )));
            } else {
                return Ok(String::new());
            }
        }
    };
    if raw.is_null() {
        return Ok(String::new());
    }
    match static_value(with, key, scope, ctx, sensitive)? {
        Value::Str(s) => {
            if s.contains('\0') {
                return Err(SinterError::schema(format!(
                    "{}: {} may not contain NUL bytes",
                    ctx, key
                )));
            }
            Ok(s)
        }
        other => Err(SinterError::schema(format!(
            "{}: {} must be a string, got {}",
            ctx,
            key,
            other.type_name()
        ))),
    }
}

fn validate_with_fields(with: &BTreeMap<String, Value>, allowed: &[&str], ctx: &str) -> Result<()> {
    for k in with.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(SinterError::schema(format!(
                "{}: unknown field with.{}",
                ctx, k
            )));
        }
    }
    Ok(())
}

pub const FILE_FIELDS: &[&str] = &[
    "path",
    "state",
    "content",
    "source",
    // v1.25.0: content the target downloads and checks (`crate::fetch`).
    "url",
    "sha256",
    "max_bytes",
    "timeout_seconds",
    "owner",
    "group",
    "mode",
    "validate",
    // v1.18.0 MIG-E4 (design `migration-collect-restore.md` §11.3, §8.4).
    "on_conflict",
    "source_host",
    // Owner #72 (design §10.1): audit compares this resource's SELinux type
    // with the target policy default. Marking only; never a label change.
    "selinux_relabel",
];
pub const DIR_FIELDS: &[&str] = &[
    "path",
    "state",
    "owner",
    "group",
    "mode",
    "parents",
    // v1.25.0: a directory made from an archive (`crate::unpack`).
    "archive",
    "sha256",
    "strip_top",
    "max_bytes",
    "max_entries",
    "timeout_seconds",
    "on_conflict",
    "selinux_relabel",
];

/// `selinux_relabel` of `file`/`directory` (Owner #72, design §10.1): absent
/// or a literal bool. Output like `parents`: a computed value (an
/// interpolated string) is not a marking the recipe text can be read for.
pub(crate) fn validate_selinux_relabel(with: &BTreeMap<String, Value>, ctx: &str) -> Result<()> {
    match with.get("selinux_relabel") {
        None | Some(Value::Null) | Some(Value::Bool(_)) => Ok(()),
        Some(_) => Err(SinterError::schema(format!(
            "{}: selinux_relabel must be true or false",
            ctx
        ))),
    }
}

/// Whether a resource is marked for the SELinux type comparison (validated
/// at load; absent/false is unmarked).
pub(crate) fn selinux_relabel_marked(with: &BTreeMap<String, Value>) -> bool {
    matches!(with.get("selinux_relabel"), Some(Value::Bool(true)))
}
pub const LINK_FIELDS: &[&str] = &["path", "target", "state", "on_conflict"];

/// `on_conflict` of `file`, `directory` and `link` (v1.18.0 MIG-E4, design
/// `migration-collect-restore.md` §11.3): what apply does when the object
/// already exists and differs from the declared state. `replace` (the
/// default, today's behaviour) or `refuse` (plan reports the conflict and
/// apply fails the resource before any change). Only a literal is accepted,
/// so the value that runs is the value written.
pub const ON_CONFLICT_KEY: &str = "on_conflict";

/// Validate `on_conflict` (absent, or the literal `replace` / `refuse`).
pub(crate) fn validate_on_conflict(with: &BTreeMap<String, Value>, ctx: &str) -> Result<()> {
    match with.get(ON_CONFLICT_KEY) {
        None => Ok(()),
        Some(Value::Str(s)) if s == "replace" || s == "refuse" => Ok(()),
        Some(_) => Err(SinterError::schema(format!(
            "{}: on_conflict must be the literal replace or refuse",
            ctx
        ))),
    }
}

/// Whether a resource declares `on_conflict: refuse` (validated at load).
pub(crate) fn on_conflict_refuses(with: &BTreeMap<String, Value>) -> bool {
    matches!(with.get(ON_CONFLICT_KEY), Some(Value::Str(s)) if s == "refuse")
}
pub const TEMPLATE_FIELDS: &[&str] = &[
    "path", "state", "source", "owner", "group", "mode", "vars", "validate", "syntax",
];
pub const COMMAND_FIELDS: &[&str] = &[
    "program",
    "args",
    "cwd",
    "env",
    "timeout_seconds",
    "success_codes",
    "creates",
    "removes",
    "changed_when",
    "register",
    // v1.18.0 R1 (design §13.4, OD-R1).
    "register_limit_bytes",
];
pub const PACKAGE_FIELDS: &[&str] = &[
    "name",
    "state",
    "env",
    "creates_accounts",
    "timeout_seconds",
    // v1.22.0 P2A-01 (design `package-install-weak-deps.md`): DNF only.
    // (string literals, not the constants: docs-site check-webmcp reads them)
    "install_weak_deps",
    // v1.22.0 P2A-07 (Owner decision OD-W1): APT only.
    "install_recommends",
];

/// `install_weak_deps` of a `package` (v1.22.0 P2A-01): a literal boolean,
/// the DNF `install_weak_deps` setting of this resource's install
/// transaction. DNF targets only.
pub const PACKAGE_INSTALL_WEAK_DEPS: &str = "install_weak_deps";
/// `install_recommends` of a `package` (v1.22.0 P2A-07, OD-W1): a literal
/// boolean, APT's `APT::Install-Recommends` for this resource's install.
/// APT targets only. Never mapped onto `install_weak_deps` or back.
pub const PACKAGE_INSTALL_RECOMMENDS: &str = "install_recommends";

/// Validate a package's optional `install_weak_deps` / `install_recommends`
/// (v1.22.0 P2A-01, P2A-07): each a literal YAML boolean, so the value that
/// runs is the value written (a string such as `"false"`, a number, `null`
/// or an expression is refused); not both on one resource (one is a DNF and
/// the other an APT option, so no target could take both); and never with a
/// literal `state: absent` (removal never asks the resolver). A `state`
/// written as an expression is checked again when the resource runs.
pub(crate) fn validate_package_install_options(
    with: &BTreeMap<String, Value>,
    ctx: &str,
) -> Result<()> {
    for key in [PACKAGE_INSTALL_WEAK_DEPS, PACKAGE_INSTALL_RECOMMENDS] {
        match with.get(key) {
            None | Some(Value::Bool(_)) => {}
            Some(_) => {
                return Err(SinterError::schema(format!(
                    "{}: {} must be the literal true or false",
                    ctx, key
                )))
            }
        }
    }
    if with.contains_key(PACKAGE_INSTALL_WEAK_DEPS) && with.contains_key(PACKAGE_INSTALL_RECOMMENDS)
    {
        return Err(SinterError::schema(format!(
            "{}: install_weak_deps (DNF) and install_recommends (APT) cannot both be set on one resource; \
             use one resource per OS family (for example with when: on facts.os.family)",
            ctx
        )));
    }
    if matches!(with.get("state"), Some(Value::Str(s)) if s == "absent") {
        if let Some(key) = [PACKAGE_INSTALL_WEAK_DEPS, PACKAGE_INSTALL_RECOMMENDS]
            .into_iter()
            .find(|k| with.contains_key(*k))
        {
            return Err(SinterError::schema(format!(
                "{}: {} only affects an install and cannot be used with state: absent",
                ctx, key
            )));
        }
    }
    Ok(())
}

/// The recipe's literal value of `install_weak_deps` or
/// `install_recommends` (validated at load; anything but a boolean reads as
/// not given here and is refused again by the run).
pub(crate) fn package_install_option(with: &BTreeMap<String, Value>, key: &str) -> Option<bool> {
    match with.get(key) {
        Some(Value::Bool(b)) => Some(*b),
        _ => None,
    }
}
/// Seconds a package mutation (the install or removal command itself) may
/// run when the recipe gives no `timeout_seconds`, and the ceiling of that
/// field. The default is the value every release before v1.17.0 used.
pub const PACKAGE_DEFAULT_TIMEOUT_SECS: u64 = 300;
pub const PACKAGE_MAX_TIMEOUT_SECS: u64 = 3600;

/// Validate a package resource's optional `timeout_seconds`: a literal YAML
/// integer in `1..=PACKAGE_MAX_TIMEOUT_SECS`. A string (also a quoted number
/// or an expression), a float, a boolean, `null`, zero, a negative value or
/// anything larger is refused, so the value that runs is the value written.
pub(crate) fn validate_package_timeout(with: &BTreeMap<String, Value>, ctx: &str) -> Result<()> {
    package_timeout_from(with)
        .map(|_| ())
        .map_err(|_| package_timeout_error(ctx))
}

fn package_timeout_error(ctx: &str) -> SinterError {
    SinterError::schema(format!(
        "{}: timeout_seconds must be an integer in 1..{} (seconds)",
        ctx, PACKAGE_MAX_TIMEOUT_SECS
    ))
}

fn package_timeout_from(with: &BTreeMap<String, Value>) -> std::result::Result<u64, ()> {
    match with.get("timeout_seconds") {
        None => Ok(PACKAGE_DEFAULT_TIMEOUT_SECS),
        Some(Value::Int(n)) if (1..=PACKAGE_MAX_TIMEOUT_SECS as i64).contains(n) => Ok(*n as u64),
        Some(_) => Err(()),
    }
}

/// The package mutation timeout of a frozen package resource (validated at
/// load; checked again here so an unvalidated value can never run).
pub(crate) fn package_timeout_secs(res: &FrozenResource) -> Result<u64> {
    package_timeout_from(&res.with).map_err(|_| package_timeout_error(&res.id))
}
pub const SERVICE_FIELDS: &[&str] = &[
    "name", "state", "enabled",
    // v1.22.0 P2A-05: literal boolean; `systemctl mask` / `unmask`.
    "masked",
];
pub const SYSTEMD_TIMER_FIELDS: &[&str] = &[
    "name",
    "unit",
    "on_calendar",
    "on_boot_sec",
    "on_unit_active_sec",
    "persistent",
    "accuracy_sec",
    "randomized_delay_sec",
    "description",
    "state",
    "enabled",
];
pub const GROUP_FIELDS: &[&str] = &["name", "state", "gid", "system"];
pub const USER_FIELDS: &[&str] = &[
    "name",
    "state",
    "uid",
    "group",
    "groups",
    // v1.19.0 C: supplementary groups to remove (`gpasswd -d`).
    "groups_absent",
    "shell",
    "home",
    // v1.22.0 P2A-04: the GECOS field (`useradd -c` / `usermod -c`).
    "comment",
    "create_home",
    "system",
    "password_hash",
    // v1.18.0 MIG-E3 (design `migration-collect-restore.md` §7.3).
    "password_locked",
    "password_aging",
    // v1.25.0: the expiry of the account (shadow field 8).
    "expires",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, name: &str, content: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, content).unwrap();
        p
    }

    #[test]
    fn expands_loop_ids() {
        let d = tempfile::tempdir().unwrap();
        let p = write(
            d.path(),
            "r.yaml",
            "version: 1\nresources:\n  - id: pkg\n    type: package\n    with:\n      name: \"{{ item }}\"\n      state: present\n    loop:\n      - a\n      - b\n",
        );
        let m = load_model(&p).unwrap();
        assert_eq!(m.resources.len(), 2);
        assert_eq!(m.resources[0].id, "pkg[0]");
        assert_eq!(m.resources[1].id, "pkg[1]");
    }

    #[test]
    fn include_order_and_dup_detection() {
        let d = tempfile::tempdir().unwrap();
        write(
            d.path(),
            "base.yaml",
            "version: 1\nvars:\n  x:\n    value: 1\n",
        );
        let p = write(
            d.path(),
            "main.yaml",
            "version: 1\ninclude:\n  - base.yaml\nresources:\n  - id: f\n    type: file\n    with:\n      path: /tmp/x\n",
        );
        let m = load_model(&p).unwrap();
        assert!(m.vars.contains_key("x"));
    }

    #[test]
    fn duplicate_include_is_error() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "base.yaml", "version: 1\n");
        let p = write(
            d.path(),
            "main.yaml",
            "version: 1\ninclude:\n  - base.yaml\n  - base.yaml\n",
        );
        assert!(load_model(&p).is_err());
    }

    #[test]
    fn ownership_conflict_detected() {
        let d = tempfile::tempdir().unwrap();
        let p = write(
            d.path(),
            "r.yaml",
            "version: 1\nresources:\n  - id: a\n    type: file\n    with:\n      path: /tmp/x\n  - id: b\n    type: directory\n    with:\n      path: /tmp/x\n",
        );
        assert!(load_model(&p).is_err());
    }

    #[test]
    fn loop_register_rejected() {
        let d = tempfile::tempdir().unwrap();
        let p = write(
            d.path(),
            "r.yaml",
            "version: 1\nresources:\n  - id: c\n    type: command\n    with:\n      program: /bin/true\n      register: r\n    loop:\n      - a\n",
        );
        assert!(load_model(&p).is_err());
    }

    #[test]
    fn register_direct_dependency_required() {
        let d = tempfile::tempdir().unwrap();
        let p = write(
            d.path(),
            "r.yaml",
            "version: 1\nresources:\n  - id: c1\n    type: command\n    with:\n      program: /bin/true\n      register: r\n  - id: c2\n    type: command\n    with:\n      program: /bin/true\n    when: registers.r.exit_code == 0\n",
        );
        assert!(load_model(&p).is_err());
    }

    #[test]
    fn reserved_env_rejected() {
        let d = tempfile::tempdir().unwrap();
        let p = write(
            d.path(),
            "r.yaml",
            "version: 1\nresources:\n  - id: c\n    type: command\n    with:\n      program: /bin/true\n      env:\n        PATH: /evil\n",
        );
        assert!(load_model(&p).is_err());
    }

    #[test]
    fn facts_cannot_form_path() {
        let d = tempfile::tempdir().unwrap();
        let p = write(
            d.path(),
            "r.yaml",
            "version: 1\nresources:\n  - id: f\n    type: file\n    with:\n      path: \"{{ facts.hostname }}.conf\"\n",
        );
        assert!(load_model(&p).is_err());
    }

    #[test]
    fn sensitive_path_rejected() {
        let d = tempfile::tempdir().unwrap();
        let p = write(
            d.path(),
            "r.yaml",
            "version: 1\nvars:\n  p:\n    value: /tmp/x\n    sensitive: true\nresources:\n  - id: f\n    type: file\n    with:\n      path: \"{{ vars.p }}\"\n",
        );
        assert!(load_model(&p).is_err());
    }
}

// ---------------------------------------------------------------------------
// WP-VARS (DESIGN §19.5): prepare / freeze_with and value-free diagnostics.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod vars_tests {
    use super::*;

    /// A fictitious value that must never reach a diagnostic.
    const CANARY: &str = "SINTER_VARS_CANARY_DO_NOT_PRINT_20261019";

    fn write(dir: &Path, name: &str, body: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        p
    }

    fn s(v: &str) -> Value {
        Value::Str(v.to_string())
    }

    /// Overrides, all from one layer.
    fn ov(pairs: &[(&str, Value)], layer: &str) -> VarOverrides {
        let mut o = VarOverrides::default();
        for (n, v) in pairs {
            o.insert(n, v.clone(), layer);
        }
        o
    }

    fn dbg(r: &Result<Model>) -> String {
        match r {
            Ok(m) => format!("OK {m:?}"),
            Err(e) => format!("ERR {:?} {}", e.kind, e.message),
        }
    }

    fn files_under(root: &Path, out: &mut Vec<PathBuf>) {
        let Ok(rd) = std::fs::read_dir(root) else {
            return;
        };
        let mut v: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
        v.sort();
        for p in v {
            if p.is_dir() {
                if p.file_name().is_some_and(|n| n == "node_modules") {
                    continue;
                }
                files_under(&p, out);
            } else if matches!(
                p.extension().and_then(|e| e.to_str()),
                Some("yaml" | "yml" | "toml")
            ) {
                out.push(p);
            }
        }
    }

    /// Every shipped recipe and fixture: freezing a copy without overrides
    /// equals the established path, errors included.
    #[test]
    fn freeze_with_no_overrides_equals_load_model_on_every_shipped_file() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let mut files = Vec::new();
        for d in ["examples", "tests/fixtures", "docs-site/src", "release"] {
            files_under(&root.join(d), &mut files);
        }
        let mut compared = 0;
        for f in &files {
            let established = dbg(&load_model(f));
            match prepare(f) {
                Ok(p) => {
                    assert_eq!(
                        dbg(&p.freeze_with(&VarOverrides::default())),
                        established,
                        "{}",
                        f.display()
                    );
                    assert_eq!(dbg(&p.freeze_default()), established, "{}", f.display());
                    compared += 1;
                }
                Err(e) => assert_eq!(format!("ERR {:?} {}", e.kind, e.message), established),
            }
        }
        assert!(compared > 30, "compared {compared}");
        eprintln!(
            "WP-VARS: {} files, {compared} prepared and compared",
            files.len()
        );
    }

    const SITE: &str = "version: 1\ntargets: { groups: [web] }\nvars:\n  site_root: { value: \"CHANGE_ME\" }\n  port: { value: 80 }\nresources:\n  - id: index\n    type: file\n    with: { path: \"{{ vars.site_root }}/index.html\", content: \"listen {{ vars.port }}\\n\" }\n";

    /// `check_structure` never refuses a recipe that freezes with its own
    /// values (it is a subset of the same checks), on every shipped file.
    #[test]
    fn check_structure_accepts_every_recipe_that_freezes() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let mut files = Vec::new();
        for d in ["examples", "tests/fixtures", "docs-site/src", "release"] {
            files_under(&root.join(d), &mut files);
        }
        let mut checked = 0;
        for f in &files {
            if load_model(f).is_ok() {
                let p = prepare(f).unwrap();
                p.check_structure()
                    .unwrap_or_else(|e| panic!("{}: {}", f.display(), e.message));
                checked += 1;
            }
        }
        assert!(checked > 15, "checked {checked}");
    }

    /// A recipe that freezes with its own values passes the structure check
    /// whatever its string variables hold: nothing a variable decides is
    /// judged, on every shipped file.
    #[test]
    fn check_structure_accepts_a_valid_recipe_whatever_its_string_variables_hold() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let mut files = Vec::new();
        for d in ["examples", "tests/fixtures", "docs-site/src", "release"] {
            files_under(&root.join(d), &mut files);
        }
        let (mut checked, mut changed) = (0, 0);
        for f in &files {
            if load_model(f).is_err() {
                continue;
            }
            for held in [
                "CHANGE_ME",
                "",
                "rel/path",
                "has space",
                "A!",
                "/",
                "\u{0}x",
            ] {
                let mut p = prepare(f).unwrap();
                let mut any = false;
                for v in p.state.vars.iter_mut().filter(|v| !v.sensitive) {
                    if matches!(v.value, Some(Value::Str(_))) {
                        v.value = Some(Value::Str(held.to_string()));
                        any = true;
                    }
                }
                p.check_structure()
                    .unwrap_or_else(|e| panic!("{} with {held:?}: {}", f.display(), e.message));
                checked += 1;
                changed += usize::from(any);
            }
        }
        assert!(
            checked > 100 && changed >= 14,
            "checked {checked}, changed {changed}"
        );
        eprintln!("D-15: {checked} structure checks, {changed} with string variables changed");
    }

    #[test]
    fn check_structure_judges_structure_and_not_a_variables_value() {
        let d = tempfile::tempdir().unwrap();
        // The placeholder default fails freezing, not the structure check.
        let p = write(d.path(), "site.yaml", SITE);
        assert!(load_model(&p).is_err());
        prepare(&p).unwrap().check_structure().unwrap();
        // Structure errors fail it, with or without a variable next to them.
        let head = "version: 1\nvars:\n  root: { value: CHANGE_ME }\nresources:\n";
        for (what, resources) in [
            ("unknown type", "  - { id: d, type: nosuch, with: { path: \"{{ vars.root }}/x\" } }\n"),
            ("unknown field", "  - { id: d, type: file, with: { path: \"{{ vars.root }}/x\", nosuch: 1 } }\n"),
            ("duplicate id", "  - { id: d, type: file, with: { path: /x, content: y } }\n  - { id: d, type: file, with: { path: /y, content: y } }\n"),
            ("unknown dependency", "  - { id: d, type: file, depends_on: [zz], with: { path: \"{{ vars.root }}/x\", content: y } }\n"),
            ("unknown handler", "  - { id: d, type: file, notify: [zz], with: { path: \"{{ vars.root }}/x\", content: y } }\n"),
            ("cycle", "  - { id: a, type: file, depends_on: [b], with: { path: \"{{ vars.root }}/x\", content: y } }\n  - { id: b, type: file, depends_on: [a], with: { path: \"{{ vars.root }}/y\", content: y } }\n"),
            ("literal relative path", "  - { id: d, type: file, with: { path: rel/x, content: y } }\n"),
            ("undeclared variable", "  - { id: d, type: file, with: { path: \"{{ vars.nope }}/x\", content: y } }\n"),
        ] {
            let p = write(d.path(), "r.yaml", &format!("{head}{resources}"));
            let e = prepare(&p)
                .and_then(|p| p.check_structure())
                .expect_err(what);
            assert_eq!(e.kind, crate::error::ErrorKind::Schema, "{what}");
            assert!(!e.message.contains("withheld"), "{what}: {}", e.message);
        }
        // A recipe with no variable has nothing to leave out: it must freeze.
        let p = write(
            d.path(),
            "novars.yaml",
            "version: 1\nresources:\n  - { id: d, type: file, with: { path: rel/x, content: y } }\n",
        );
        assert!(prepare(&p).unwrap().check_structure().is_err());
    }

    /// A sensitive variable is never registered as a value to leave out: a
    /// failure on a field built from one is kept, and its value is redacted.
    #[test]
    fn check_structure_keeps_a_failure_on_a_sensitive_variables_field() {
        let d = tempfile::tempdir().unwrap();
        let p = write(
            d.path(),
            "r.yaml",
            "version: 1\nvars:\n  tok: { value: relsecretvalue, sensitive: true }\nresources:\n  - { id: d, type: file, with: { path: \"{{ vars.tok }}/x\", content: y } }\n",
        );
        let e = prepare(&p).unwrap().check_structure().expect_err("kept");
        assert!(!e.message.contains("relsecretvalue"), "{}", e.message);
    }

    /// A recipe with the placeholder variable `root` (no usable default), a
    /// sensitive `tok` and an integer `n`, given resources, structure-checked.
    fn structure_of(dir: &Path, resources: &str) -> Result<()> {
        structure_holding(dir, "CHANGE_ME", resources)
    }

    /// [`structure_of`] with `root` holding `held` (a YAML scalar).
    fn structure_holding(dir: &Path, held: &str, resources: &str) -> Result<()> {
        let head = format!(
            "version: 1\nvars:\n  root: {{ value: {held} }}\n  n: {{ value: 7 }}\n  flag: {{ value: false }}\n  flag2: {{ value: true }}\n  lst: {{ value: [a] }}\n  tok: {{ value: {CANARY}, sensitive: true }}\nresources:\n"
        );
        let p = write(dir, "r.yaml", &format!("{head}{resources}"));
        prepare(&p).and_then(|p| p.check_structure())
    }

    /// The checks that follow a field a variable decides still run: a field
    /// the check cannot judge (the placeholder fails it) is left out and
    /// nothing else is.
    #[test]
    fn check_structure_goes_on_past_a_field_a_variable_decides() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "t.j2", "x\n");
        write(d.path(), "bad.j2", "{% if a %}x{% endif %}\n");
        let root = "\"{{ vars.root }}/x\"";
        for (what, resources, want) in [
            // Fails whatever the variables hold, in the same field.
            ("undeclared variable", "  - { id: a, type: file, with: { path: \"{{ vars.root }}/{{ vars.nope }}\", content: y } }\n".to_string(), "undefined variable"),
            ("sensitive value", "  - { id: a, type: file, with: { path: \"{{ vars.root }}/{{ vars.tok }}\", content: y } }\n".to_string(), "sensitive values"),
            ("other type", format!("  - {{ id: a, type: file, with: {{ path: {root}, source: \"{{{{ vars.n }}}}\" }} }}\n"), "must be a string"),
            // A later check of the same resource, per kind of resource.
            ("file owner", format!("  - {{ id: a, type: file, with: {{ path: {root}, owner: \"\", content: y }} }}\n"), "invalid owner"),
            ("file group", format!("  - {{ id: a, type: file, with: {{ path: {root}, group: \"\", content: y }} }}\n"), "invalid group"),
            ("file content and source", format!("  - {{ id: a, type: file, with: {{ path: {root}, content: y, source: s }} }}\n"), "mutually exclusive"),
            ("file secret", format!("  - {{ id: a, type: file, with: {{ path: {root}, content: {{ secret: ../b.age }} }} }}\n"), "secret reference"),
            ("template mode", format!("  - {{ id: a, type: template, with: {{ path: {root}, source: \"{{{{ vars.root }}}}/t\", mode: \"99\" }} }}\n"), "mode"),
            ("template literal source", format!("  - {{ id: a, type: template, with: {{ path: {root}, source: nosuch.j2 }} }}\n"), "not found"),
            ("template body", format!("  - {{ id: a, type: template, with: {{ path: {root}, source: bad.j2 }} }}\n"), "{% ... %}"),
            ("command removes", format!("  - {{ id: a, type: command, with: {{ program: /bin/true, creates: {root}, removes: /r }} }}\n"), "mutually exclusive"),
            ("command cwd", format!("  - {{ id: a, type: command, with: {{ program: /bin/true, removes: {root}, cwd: rel }} }}\n"), "cwd"),
            ("account secret", "  - { id: a, type: user, with: { name: \"{{ vars.root }}\", password_hash: { secret: ../b.age } } }\n".to_string(), "secret reference"),
            ("group state", "  - { id: a, type: group, with: { name: \"{{ vars.root }}\", state: sideways } }\n".to_string(), "state"),
            ("role secret", "  - { id: a, type: postgresql_role, with: { name: \"{{ vars.root }}\", password_verifier: { secret: ../b.age } } }\n".to_string(), "secret reference"),
            // Ownership that the failing resource still holds.
            ("path owner", "  - { id: a, type: template, with: { path: /etc/same, source: \"{{ vars.root }}/t\" } }\n  - { id: b, type: file, with: { path: /etc/same, content: y } }\n".to_string(), "conflicting ownership of path"),
            // Another resource after the failing one.
            ("next resource", format!("  - {{ id: a, type: file, with: {{ path: {root}, content: y }} }}\n  - {{ id: b, type: file, with: {{ path: /y, owner: \"\", content: y }} }}\n"), "invalid owner"),
        ] {
            let e = structure_of(d.path(), &resources)
                .expect_err(&format!("{what}: not refused"));
            assert_eq!(e.kind, crate::error::ErrorKind::Schema, "{what}");
            assert!(!e.message.contains("withheld"), "{what}: {}", e.message);
            assert!(e.message.contains(want), "{what}: {}", e.message);
            assert!(!e.message.contains(CANARY), "{what}: {}", e.message);
        }
    }

    /// What a variable may decide stays undecided, in every kind of resource,
    /// and so does a conflict between things named by a variable.
    #[test]
    fn check_structure_leaves_what_a_variable_decides_undecided() {
        let d = tempfile::tempdir().unwrap();
        let root = "\"{{ vars.root }}/x\"";
        let name = "\"{{ vars.root }}\"";
        for (what, resources) in [
            ("file", format!("  - {{ id: a, type: file, with: {{ path: {root}, content: y }} }}\n")),
            ("directory", format!("  - {{ id: a, type: directory, with: {{ path: {root} }} }}\n")),
            ("link", format!("  - {{ id: a, type: link, with: {{ path: {root}, target: /t }} }}\n")),
            ("template", format!("  - {{ id: a, type: template, with: {{ path: {root}, source: \"{{{{ vars.root }}}}/t.j2\" }} }}\n")),
            ("command", format!("  - {{ id: a, type: command, with: {{ program: /bin/true, creates: {root}, cwd: {root} }} }}\n")),
            ("package", "  - { id: a, type: package, with: { name: \"{{ vars.root }} x\", state: present } }\n".to_string()),
            ("service", format!("  - {{ id: a, type: service, with: {{ name: {name}, state: running }} }}\n")),
            ("user", format!("  - {{ id: a, type: user, with: {{ name: {name} }} }}\n")),
            ("group", format!("  - {{ id: a, type: group, with: {{ name: {name} }} }}\n")),
            ("role", format!("  - {{ id: a, type: postgresql_role, with: {{ name: {name} }} }}\n")),
            ("path owned twice", format!("  - {{ id: a, type: file, with: {{ path: {root}, content: y }} }}\n  - {{ id: b, type: file, with: {{ path: {root}, content: y }} }}\n")),
            ("account owned twice", format!("  - {{ id: a, type: user, with: {{ name: {name} }} }}\n  - {{ id: b, type: user, with: {{ name: {name} }} }}\n")),
            ("role owned twice", format!("  - {{ id: a, type: postgresql_role, with: {{ name: {name} }} }}\n  - {{ id: b, type: postgresql_role, with: {{ name: {name} }} }}\n")),
        ] {
            for held in [
                "CHANGE_ME",
                "\"\"",
                "rel/path",
                "\"has space\"",
                "\"A!\"",
                "\"/\"",
                "/srv",
            ] {
                structure_holding(d.path(), held, &resources)
                    .unwrap_or_else(|e| panic!("{what} with {held}: {}", e.message));
            }
        }
        // The same conflicts are refused where the names are literal.
        for (what, resources) in [
            ("path", "  - { id: a, type: file, with: { path: /x, content: y } }\n  - { id: b, type: file, with: { path: /x, content: y } }\n"),
            ("user", "  - { id: a, type: user, with: { name: dup } }\n  - { id: b, type: user, with: { name: dup } }\n"),
            ("role", "  - { id: a, type: postgresql_role, with: { name: dup } }\n  - { id: b, type: postgresql_role, with: { name: dup } }\n"),
        ] {
            let e = structure_of(d.path(), resources).expect_err(what);
            assert!(e.message.contains("conflicting ownership"), "{what}: {}", e.message);
        }
    }

    /// What fails whatever the variables hold is refused at every field that
    /// is checked on its own: leaving the field out would hide it.
    #[test]
    fn check_structure_keeps_what_fails_whatever_a_variable_holds_at_every_field() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "t.j2", "x\n");
        let u = "\"{{ vars.root }}/{{ vars.nope }}\"";
        let sole_list = "\"{{ vars.lst }}\"";
        for (what, field, resources) in [
            (
                "file path",
                u,
                "  - { id: a, type: file, with: { path: FIELD, content: y } }\n",
            ),
            (
                "file source",
                u,
                "  - { id: a, type: file, with: { path: /x, source: FIELD } }\n",
            ),
            (
                "directory path",
                u,
                "  - { id: a, type: directory, with: { path: FIELD } }\n",
            ),
            (
                "link path",
                u,
                "  - { id: a, type: link, with: { path: FIELD, target: /t } }\n",
            ),
            (
                "template path",
                u,
                "  - { id: a, type: template, with: { path: FIELD, source: t.j2 } }\n",
            ),
            (
                "template source",
                u,
                "  - { id: a, type: template, with: { path: /x, source: FIELD } }\n",
            ),
            (
                "command program",
                "\"/{{ vars.root }}/{{ vars.nope }}\"",
                "  - { id: a, type: command, with: { program: FIELD } }\n",
            ),
            (
                "command creates",
                u,
                "  - { id: a, type: command, with: { program: /bin/true, creates: FIELD } }\n",
            ),
            (
                "command removes",
                u,
                "  - { id: a, type: command, with: { program: /bin/true, removes: FIELD } }\n",
            ),
            (
                "command cwd",
                u,
                "  - { id: a, type: command, with: { program: /bin/true, cwd: FIELD } }\n",
            ),
            (
                "package name",
                u,
                "  - { id: a, type: package, with: { name: FIELD, state: present } }\n",
            ),
            (
                "service name",
                u,
                "  - { id: a, type: service, with: { name: FIELD, state: running } }\n",
            ),
            (
                "user name",
                u,
                "  - { id: a, type: user, with: { name: FIELD } }\n",
            ),
            (
                "group name",
                u,
                "  - { id: a, type: group, with: { name: FIELD } }\n",
            ),
            (
                "role name",
                u,
                "  - { id: a, type: postgresql_role, with: { name: FIELD } }\n",
            ),
            // A variable of another type, used as the whole value.
            (
                "file path (list)",
                sole_list,
                "  - { id: a, type: file, with: { path: FIELD, content: y } }\n",
            ),
            (
                "template source (list)",
                sole_list,
                "  - { id: a, type: template, with: { path: /x, source: FIELD } }\n",
            ),
            (
                "command creates (list)",
                sole_list,
                "  - { id: a, type: command, with: { program: /bin/true, creates: FIELD } }\n",
            ),
            (
                "package name (list)",
                sole_list,
                "  - { id: a, type: package, with: { name: FIELD, state: present } }\n",
            ),
            (
                "user name (list)",
                sole_list,
                "  - { id: a, type: user, with: { name: FIELD } }\n",
            ),
            // The loop item takes part in the same field.
            (
                "loop item",
                u,
                "  - { id: a, type: file, loop: [x, y], with: { path: FIELD, content: y } }\n",
            ),
        ] {
            let resources = resources.replace("FIELD", field);
            let e = structure_of(d.path(), &resources).expect_err(&format!("{what}: not refused"));
            assert!(!e.message.contains("withheld"), "{what}: {}", e.message);
            assert!(!e.message.contains(CANARY), "{what}: {}", e.message);
        }
    }

    /// A failure that depends on the value of a variable is left undecided,
    /// whatever the type of the variable and the way the field is built.
    #[test]
    fn check_structure_leaves_undecided_what_a_value_a_boolean_or_an_item_decides() {
        let d = tempfile::tempdir().unwrap();
        let file = |path: &str| {
            format!("  - {{ id: a, type: file, with: {{ path: \"{path}\", content: y }} }}\n")
        };
        // `||` and `&&` evaluate their right side only for some values.
        for (what, resources) in [
            ("or, right side only when false", file("/a/{{ vars.flag || vars.root }}")),
            ("or, right side only when false (true)", file("{{ vars.root }}/{{ vars.flag2 || vars.root }}")),
            ("and, right side only when true", file("/a/{{ vars.flag2 && vars.root }}")),
            ("item and a variable", "  - { id: a, type: file, loop: [x, y], with: { path: \"{{ vars.root }}/{{ item }}\", content: y } }\n".to_string()),
        ] {
            structure_of(d.path(), &resources).unwrap_or_else(|e| panic!("{what}: {}", e.message));
        }
        // A NUL in a default is a value, not a structure.
        structure_holding(d.path(), "\"a\\u0000b\"", &file("{{ vars.root }}/x"))
            .unwrap_or_else(|e| panic!("nul: {}", e.message));
        // What fails for every value of the booleans is refused (an integer is
        // never an operand of `||` or `&&`).
        let e = structure_of(d.path(), &file("/a/{{ vars.n || vars.flag }}")).expect_err("or int");
        assert!(!e.message.contains("withheld"), "{}", e.message);
        let e =
            structure_of(d.path(), &file("/a/{{ vars.n && vars.flag2 }}")).expect_err("and int");
        assert!(!e.message.contains("withheld"), "{}", e.message);
        // Used as the whole value, `flag2 && root` is a boolean for every value.
        let e = structure_of(
            d.path(),
            "  - { id: a, type: user, with: { name: \"{{ vars.flag2 && vars.root }}\" } }\n",
        )
        .expect_err("and, whole value");
        assert!(!e.message.contains("withheld"), "{}", e.message);
    }

    /// A field that names more booleans than are tried is left undecided.
    #[test]
    fn check_structure_leaves_a_field_naming_many_booleans_undecided() {
        let d = tempfile::tempdir().unwrap();
        let names: Vec<String> = (1..=MAX_PROBED_BOOLS + 1)
            .map(|i| format!("b{i}"))
            .collect();
        let decl: String = names
            .iter()
            .map(|n| format!("  {n}: {{ value: false }}\n"))
            .collect();
        let used: String = names
            .iter()
            .map(|n| format!("{{{{ vars.{n} }}}}"))
            .collect();
        let p = write(
            d.path(),
            "r.yaml",
            &format!(
                "version: 1\nvars:\n  root: {{ value: CHANGE_ME }}\n{decl}resources:\n  - {{ id: a, type: file, with: {{ path: \"{{{{ vars.root }}}}/{used}\", content: y }} }}\n"
            ),
        );
        prepare(&p).unwrap().check_structure().unwrap();
    }

    /// A freeze that runs a recipe never leaves a field out. A field that only
    /// *mentions* an overridden variable (its name in literal text, or an
    /// operand `||` never reads) evaluates with the empty scope of that
    /// freeze, so only `Tolerance::on` keeps its other failure a failure.
    #[test]
    fn freeze_with_never_leaves_a_failing_field_out() {
        let d = tempfile::tempdir().unwrap();
        for (what, path) in [
            ("name in literal text", "rel/vars.root"),
            ("dot-dot beside the name", "/etc/../vars.root"),
            ("operand never read", "rel/{{ true || vars.root }}"),
        ] {
            let p = write(
                d.path(),
                "r.yaml",
                &format!(
                    "version: 1\nvars:\n  root: {{ value: /srv }}\nresources:\n  - {{ id: a, type: file, with: {{ path: \"{path}\", content: y }} }}\n"
                ),
            );
            let prepared = prepare(&p).unwrap();
            let e = prepared
                .freeze_with(&ov(&[("root", s("/x"))], "hosts.web01"))
                .err()
                .unwrap_or_else(|| {
                    panic!("{what}: a failing field was left out of a running freeze")
                });
            assert!(e.message.contains("withheld"), "{what}: {}", e.message);
            // The structure check, which does not run the recipe, leaves it.
            prepared
                .check_structure()
                .unwrap_or_else(|e| panic!("{what}: {}", e.message));
        }
    }

    /// The probe holds the empty string for a string variable. A comparison
    /// with the empty string decides which side of `||` is read, so a failure
    /// only the other side raises depends on the value and is left undecided
    /// (the declared default `prod` is not empty).
    #[test]
    fn check_structure_probes_a_string_variable_with_the_empty_string() {
        let d = tempfile::tempdir().unwrap();
        let p = write(
            d.path(),
            "r.yaml",
            "version: 1\nvars:\n  s: { value: prod }\n  n: { value: 7 }\nresources:\n  - { id: a, type: file, with: { path: \"/a/{{ vars.s == '' || vars.n }}\", content: y } }\n",
        );
        // It fails with its own default (an integer is no operand of `||`) ...
        assert!(load_model(&p).is_err());
        // ... and holds for a variable that is empty.
        prepare(&p).unwrap().check_structure().unwrap();
    }

    /// A failure left out resets the stage, so that a check added later
    /// without a stage of its own is treated conservatively (`staged`).
    #[test]
    fn a_field_left_out_resets_the_stage() {
        let with: BTreeMap<String, Value> =
            BTreeMap::from([("path".to_string(), s("{{ vars.root }}/x"))]);
        let refs: BTreeMap<String, BTreeSet<String>> =
            BTreeMap::from([("path".to_string(), BTreeSet::from(["root".to_string()]))]);
        let probe: BTreeMap<String, EvalVal> =
            BTreeMap::from([("root".to_string(), EvalVal::known(s("")))]);
        let tol = Tolerance {
            on: true,
            refs: &refs,
            probe_vars: &probe,
            absent: &BTreeSet::new(),
            item: None,
            with: &with,
            ctx: "a",
        };
        let mut stage = Stage::ValueFree;
        let left_out = staged_field(&mut stage, &tol, "path", || {
            Err::<(), _>(SinterError::schema("fails for this value"))
        });
        assert!(matches!(left_out, Ok(None)));
        assert!(matches!(stage, Stage::Unattributed), "{stage:?}");
        // A failure that holds whatever the variables hold keeps its message.
        let with: BTreeMap<String, Value> =
            BTreeMap::from([("path".to_string(), s("{{ vars.nope }}/x"))]);
        let tol = Tolerance { with: &with, ..tol };
        let mut stage = Stage::Unattributed;
        assert!(staged_field(&mut stage, &tol, "path", || Err::<(), _>(
            SinterError::schema("x")
        ))
        .is_err());
        assert!(matches!(stage, Stage::ValueFree), "{stage:?}");
    }

    /// A conflict a variable takes part in is left undecided, on whichever
    /// side the variable is, and the resource's later checks still run.
    #[test]
    fn check_structure_leaves_a_conflict_a_variable_decides_and_goes_on() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "bad.j2", "{% if a %}x{% endif %}\n");
        // `root` holds a usable value here: a and b collide with it, and with
        // no other value they would not.
        for (what, held, resources) in [
            ("variable, then literal", "/srv", "  - { id: a, type: file, with: { path: \"{{ vars.root }}/x\", content: y } }\n  - { id: b, type: file, with: { path: /srv/x, content: y } }\n"),
            ("literal, then variable", "/srv", "  - { id: a, type: file, with: { path: /srv/x, content: y } }\n  - { id: b, type: file, with: { path: \"{{ vars.root }}/x\", content: y } }\n"),
            ("account, variable then literal", "dup", "  - { id: a, type: user, with: { name: \"{{ vars.root }}\" } }\n  - { id: b, type: user, with: { name: dup } }\n"),
            ("account, literal then variable", "dup", "  - { id: a, type: user, with: { name: dup } }\n  - { id: b, type: user, with: { name: \"{{ vars.root }}\" } }\n"),
            ("role, variable then literal", "dup", "  - { id: a, type: postgresql_role, with: { name: \"{{ vars.root }}\" } }\n  - { id: b, type: postgresql_role, with: { name: dup } }\n"),
        ] {
            structure_holding(d.path(), held, resources)
                .unwrap_or_else(|e| panic!("{what}: {}", e.message));
        }
        for (what, held, resources, want) in [
            ("template body after a path conflict", "/srv", "  - { id: a, type: file, with: { path: \"{{ vars.root }}/x\", content: y } }\n  - { id: b, type: template, with: { path: \"{{ vars.root }}/x\", source: bad.j2 } }\n", "{% ... %}"),
            ("template body after a path conflict, literal first", "/srv", "  - { id: a, type: file, with: { path: /srv/x, content: y } }\n  - { id: b, type: template, with: { path: \"{{ vars.root }}/x\", source: bad.j2 } }\n", "{% ... %}"),
            ("secret after an account conflict, literal first", "dup", "  - { id: a, type: user, with: { name: dup } }\n  - { id: b, type: user, with: { name: \"{{ vars.root }}\", password_hash: { secret: ../b.age } } }\n", "secret reference"),
            ("secret after a role conflict, literal first", "dup", "  - { id: a, type: postgresql_role, with: { name: dup } }\n  - { id: b, type: postgresql_role, with: { name: \"{{ vars.root }}\", password_verifier: { secret: ../b.age } } }\n", "secret reference"),
            ("secret after an account conflict", "dup", "  - { id: a, type: user, with: { name: \"{{ vars.root }}\" } }\n  - { id: b, type: user, with: { name: dup, password_hash: { secret: ../b.age } } }\n", "secret reference"),
            ("secret after a role conflict", "dup", "  - { id: a, type: postgresql_role, with: { name: \"{{ vars.root }}\" } }\n  - { id: b, type: postgresql_role, with: { name: dup, password_verifier: { secret: ../b.age } } }\n", "secret reference"),
        ] {
            let e = structure_holding(d.path(), held, resources).expect_err(what);
            assert!(e.message.contains(want), "{what}: {}", e.message);
        }
    }

    /// A freeze that runs a recipe is the freeze it was: the same field that
    /// the structure check leaves undecided fails there, and fails first.
    #[test]
    fn freezing_still_fails_on_the_first_failing_check() {
        let d = tempfile::tempdir().unwrap();
        let p = write(
            d.path(),
            "r.yaml",
            "version: 1\nvars:\n  root: { value: CHANGE_ME }\nresources:\n  - { id: a, type: file, with: { path: \"{{ vars.root }}/x\", owner: \"\", content: y } }\n",
        );
        let e = load_model(&p).unwrap_err();
        assert!(e.message.contains("path must be absolute"), "{}", e.message);
        let e = prepare(&p)
            .unwrap()
            .freeze_with(&ov(&[("root", s("/srv"))], "hosts.web01"))
            .unwrap_err();
        assert!(e.message.contains("invalid owner"), "{}", e.message);
        // A field an override decides fails the freeze that runs it: it is
        // never left out there.
        let e = prepare(&p)
            .unwrap()
            .freeze_with(&ov(&[("root", s("rel"))], "hosts.web01"))
            .unwrap_err();
        assert!(e.message.contains("withheld"), "{}", e.message);
        assert!(!e.message.contains("invalid owner"), "{}", e.message);
    }

    #[test]
    fn a_failing_default_is_never_frozen_when_overridden() {
        let d = tempfile::tempdir().unwrap();
        let p = write(d.path(), "site.yaml", SITE);
        assert!(load_model(&p)
            .unwrap_err()
            .message
            .contains("path must be absolute"));
        let m = prepare(&p)
            .unwrap()
            .freeze_with(&ov(&[("site_root", s("/srv/a"))], "hosts.web01"))
            .unwrap();
        assert_eq!(m.resources[0].path.as_deref(), Some("/srv/a/index.html"));
        assert_eq!(m.vars["site_root"].value, s("/srv/a"));
        assert_eq!(m.vars["port"].value, Value::Int(80));
    }

    #[test]
    fn one_prepared_recipe_many_hosts_without_mixing() {
        let d = tempfile::tempdir().unwrap();
        let p = write(d.path(), "site.yaml", SITE);
        let pr = prepare(&p).unwrap();
        let a = ov(
            &[("site_root", s("/srv/a")), ("port", Value::Int(8081))],
            "hosts.a",
        );
        let a1 = pr.freeze_with(&a).unwrap();
        let b = pr
            .freeze_with(&ov(&[("site_root", s("/srv/b"))], "hosts.b"))
            .unwrap();
        let a2 = pr.freeze_with(&a).unwrap();
        assert_eq!(b.resources[0].path.as_deref(), Some("/srv/b/index.html"));
        assert_eq!(b.vars["port"].value, Value::Int(80));
        assert_eq!(a1.vars["port"].value, Value::Int(8081));
        assert_eq!(format!("{a1:?}"), format!("{a2:?}"));
        assert_ne!(format!("{a1:?}"), format!("{b:?}"));
        // The prepared recipe keeps its defaults.
        let defaults: BTreeMap<&str, Option<&Value>> = pr
            .var_defs()
            .iter()
            .map(|v| (v.name.as_str(), v.value.as_ref()))
            .collect();
        assert_eq!(defaults["site_root"], Some(&s("CHANGE_ME")));
        assert_eq!(defaults["port"], Some(&Value::Int(80)));
        drop(a1);
        assert_eq!(a2.resources[0].path.as_deref(), Some("/srv/a/index.html"));
    }

    #[test]
    fn concurrent_freezes_of_one_prepared_recipe_stay_separate() {
        let d = tempfile::tempdir().unwrap();
        let p = write(d.path(), "site.yaml", SITE);
        let pr = prepare(&p).unwrap();
        let hosts: Vec<String> = (0..16).map(|i| format!("h{i:02}")).collect();
        let models: Vec<(String, Model)> = std::thread::scope(|sc| {
            let handles: Vec<_> = hosts
                .iter()
                .map(|h| {
                    let pr = &pr;
                    sc.spawn(move || {
                        let o = ov(
                            &[
                                ("site_root", s(&format!("/srv/{h}"))),
                                ("port", Value::Int(h[1..].parse::<i64>().unwrap() + 9000)),
                            ],
                            &format!("hosts.{h}"),
                        );
                        (h.clone(), pr.freeze_with(&o).unwrap())
                    })
                })
                .collect();
            handles.into_iter().map(|j| j.join().unwrap()).collect()
        });
        for (h, m) in &models {
            assert_eq!(
                m.resources[0].path.as_deref(),
                Some(format!("/srv/{h}/index.html").as_str())
            );
            assert_eq!(
                m.vars["port"].value,
                Value::Int(h[1..].parse::<i64>().unwrap() + 9000)
            );
        }
    }

    #[test]
    fn override_rules_name_types_never_values() {
        let d = tempfile::tempdir().unwrap();
        let p = write(
            d.path(),
            "r.yaml",
            "version: 1\nvars:\n  a: { value: \"x\" }\n  n: { value: 1 }\n  tok: { value: \"t\", sensitive: true }\nresources: []\n",
        );
        let pr = prepare(&p).unwrap();
        for (o, want) in [
            (ov(&[("nope", s(CANARY))], "vars"), "is not declared"),
            (
                ov(&[("tok", s(CANARY))], "vars"),
                "is sensitive and cannot be overridden",
            ),
            (
                ov(&[("a", Value::List(vec![s(CANARY)]))], "vars"),
                "must be string, not list",
            ),
            (
                ov(&[("n", Value::Float(1.5))], "vars"),
                "must be integer, not float",
            ),
        ] {
            let e = pr.freeze_with(&o).unwrap_err();
            assert!(e.message.contains(want), "{}", e.message);
            assert!(!e.message.contains(CANARY), "{}", e.message);
        }
    }

    /// The error of `body` frozen with `overrides` from `hosts.web01`.
    fn override_error(dir: &Path, body: &str, overrides: &[(&str, Value)]) -> SinterError {
        let p = write(dir, "r.yaml", body);
        prepare(&p)
            .unwrap()
            .freeze_with(&ov(overrides, "hosts.web01"))
            .unwrap_err()
    }

    fn assert_withheld(e: &SinterError, id: &str, check: &str, var: &str) {
        let m = &e.message;
        assert!(!m.contains(CANARY), "LEAK: {m}");
        assert!(m.starts_with(&format!("{id}: ")), "{m}");
        assert!(m.contains(check), "want {check:?}: {m}");
        assert!(m.contains(&format!("{var} (hosts.web01)")), "{m}");
        assert!(m.ends_with("the value is withheld"), "{m}");
        let json = serde_json::json!({ "error": { "kind": "schema", "message": m } }).to_string();
        assert!(!json.contains(CANARY));
        assert!(!crate::diff::sanitize_line(m).contains(CANARY));
    }

    /// The same failure with the canary as the recipe's own default prints
    /// it (established behavior, unchanged): proves each case reaches a
    /// message that would carry the value.
    fn established_prints_value(dir: &Path, body: &str) {
        let p = write(dir, "base.yaml", body);
        let e = load_model(&p).unwrap_err();
        assert!(e.message.contains(CANARY), "{}", e.message);
    }

    fn one_var(name: &str, default: &str, resources: &str) -> String {
        format!("version: 1\nvars:\n  {name}: {{ value: \"{default}\" }}\nresources:\n{resources}")
    }

    #[test]
    fn invalid_paths_of_every_path_resource_are_withheld() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "t.tmpl", "x\n");
        for (id, ty, extra) in [
            ("f", "file", "content: x"),
            ("dir", "directory", "state: present"),
            ("ln", "link", "target: /etc/hosts"),
            ("tpl", "template", "source: t.tmpl"),
        ] {
            let res = format!(
                "  - id: {id}\n    type: {ty}\n    with: {{ path: \"{{{{ vars.root }}}}/x\", {extra} }}\n"
            );
            established_prints_value(d.path(), &one_var("root", CANARY, &res));
            let e = override_error(
                d.path(),
                &one_var("root", "/ok", &res),
                &[("root", s(CANARY))],
            );
            assert_withheld(&e, id, "field path", "root");
        }
    }

    #[test]
    fn command_fields_are_withheld() {
        let d = tempfile::tempdir().unwrap();
        for field in ["creates", "removes", "cwd"] {
            let res = format!(
                "  - id: cmd\n    type: command\n    with: {{ program: /bin/true, {field}: \"{{{{ vars.c }}}}\" }}\n"
            );
            established_prints_value(d.path(), &one_var("c", CANARY, &res));
            let e = override_error(d.path(), &one_var("c", "/ok", &res), &[("c", s(CANARY))]);
            assert_withheld(&e, "cmd", &format!("field {field}"), "c");
        }
        // program: written text must start with "/" (a value-free declaration
        // check, message kept); a value of the wrong shape is attributed.
        let res = "  - id: cmd\n    type: command\n    with: { program: \"{{ vars.c }}\" }\n";
        let p = write(d.path(), "r.yaml", &one_var("c", "/bin/true", res));
        let established = load_model(&p).unwrap_err().message;
        assert_eq!(established, "cmd: program must be an absolute path");
        let e = override_error(
            d.path(),
            &one_var("c", "/bin/true", res),
            &[("c", s(CANARY))],
        );
        assert_eq!(e.message, established);
        let res = "  - id: cmd\n    type: command\n    with: { program: \"/opt/{{ vars.c }}\" }\n";
        let body = "version: 1\nvars:\n  c: { value: [a] }\nresources:\n".to_string() + res;
        let e = override_error(d.path(), &body, &[("c", Value::List(vec![s(CANARY)]))]);
        assert_withheld(&e, "cmd", "field program", "c");
    }

    #[test]
    fn names_of_packages_accounts_and_roles_are_withheld() {
        let d = tempfile::tempdir().unwrap();
        let bad = format!("bad name {CANARY}");
        for (id, res) in [
            ("pkg", "  - id: pkg\n    type: package\n    with: { name: \"{{ vars.n }}\", state: present }\n"),
            ("u", "  - id: u\n    type: user\n    with: { name: \"{{ vars.n }}\" }\n"),
            ("g", "  - id: g\n    type: group\n    with: { name: \"{{ vars.n }}\" }\n"),
            ("role", "  - id: role\n    type: postgresql_role\n    with: { name: \"{{ vars.n }}\" }\n"),
        ] {
            established_prints_value(d.path(), &one_var("n", &bad, res));
            let e = override_error(d.path(), &one_var("n", "ok", res), &[("n", s(&bad))]);
            assert_withheld(&e, id, "field name", "n");
        }
        // A service name cannot fail on a string; a wrong shape still is
        // attributed (the evaluator names only types).
        let res = "  - id: svc\n    type: service\n    with: { name: \"{{ vars.n }}\", state: running }\n";
        let body = "version: 1\nvars:\n  n: { value: [a] }\nresources:\n".to_string() + res;
        let e = override_error(d.path(), &body, &[("n", Value::List(vec![s(CANARY)]))]);
        assert_withheld(&e, "svc", "field name", "n");
    }

    #[test]
    fn ownership_conflicts_are_withheld_on_either_side() {
        let d = tempfile::tempdir().unwrap();
        let leak = format!("/srv/{CANARY}");
        // Both sides from the file.
        let two = "version: 1\nvars:\n  a: { value: \"/srv/x\" }\n  b: { value: \"/srv/y\" }\nresources:\n  - id: ra\n    type: file\n    with: { path: \"{{ vars.a }}\", content: a }\n  - id: rb\n    type: file\n    with: { path: \"{{ vars.b }}\", content: b }\n";
        established_prints_value(
            d.path(),
            &two.replace("/srv/x", &leak).replace("/srv/y", &leak),
        );
        let e = override_error(d.path(), two, &[("a", s(&leak)), ("b", s(&leak))]);
        assert_withheld(&e, "rb", "conflicts with resource ra", "b");
        assert!(e.message.contains("a (hosts.web01)"), "{}", e.message);
        // Only the other side from the file: the literal equals its value.
        let peer = format!("version: 1\nvars:\n  a: {{ value: \"/srv/x\" }}\nresources:\n  - id: ra\n    type: file\n    with: {{ path: \"{{{{ vars.a }}}}\", content: a }}\n  - id: rb\n    type: file\n    with: {{ path: \"{leak}\", content: b }}\n");
        let e = override_error(d.path(), &peer, &[("a", s(&leak))]);
        assert!(!e.message.contains(CANARY), "{}", e.message);
        assert!(e
            .message
            .contains("ownership of field path (conflicts with resource ra)"));
        // Accounts and roles.
        for (ty, extra) in [("user", ""), ("group", ""), ("postgresql_role", "")] {
            let body = format!("version: 1\nvars:\n  a: {{ value: x }}\n  b: {{ value: y }}\nresources:\n  - id: one\n    type: {ty}\n    with: {{ name: \"{{{{ vars.a }}}}\"{extra} }}\n  - id: two\n    type: {ty}\n    with: {{ name: \"{{{{ vars.b }}}}\"{extra} }}\n");
            let name = format!("n{}", &CANARY.to_ascii_lowercase()[..20]);
            let e = override_error(d.path(), &body, &[("a", s(&name)), ("b", s(&name))]);
            assert!(!e.message.contains(&name), "{ty}: {}", e.message);
            assert!(
                e.message
                    .contains("ownership of field name (conflicts with resource one)"),
                "{ty}: {}",
                e.message
            );
        }
    }

    #[test]
    fn template_sources_are_withheld() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "ok.tmpl", "x\n");
        let res = "  - id: conf\n    type: template\n    with: { path: /etc/x.conf, source: \"{{ vars.t }}\" }\n";
        // Missing source.
        established_prints_value(d.path(), &one_var("t", &format!("{CANARY}.tmpl"), res));
        let e = override_error(
            d.path(),
            &one_var("t", "ok.tmpl", res),
            &[("t", s(&format!("{CANARY}.tmpl")))],
        );
        assert_withheld(&e, "conf", "field source", "t");
        // A source that exists but cannot be read as a template (a directory).
        std::fs::create_dir(d.path().join(format!("{CANARY}.d"))).unwrap();
        established_prints_value(d.path(), &one_var("t", &format!("{CANARY}.d"), res));
        let e = override_error(
            d.path(),
            &one_var("t", "ok.tmpl", res),
            &[("t", s(&format!("{CANARY}.d")))],
        );
        assert_withheld(&e, "conf", "field source", "t");
        // An unsupported tag in a body the file selects names the file.
        write(d.path(), &format!("{CANARY}.tmpl"), "{% if x %}\n");
        let e = override_error(
            d.path(),
            &one_var("t", "ok.tmpl", res),
            &[("t", s(&format!("{CANARY}.tmpl")))],
        );
        assert_withheld(&e, "conf", "field source", "t");
        // file.source: only its shape is checked while loading.
        let res =
            "  - id: f\n    type: file\n    with: { path: /etc/f, source: \"{{ vars.t }}\" }\n";
        let body = "version: 1\nvars:\n  t: { value: [a] }\nresources:\n".to_string() + res;
        let e = override_error(d.path(), &body, &[("t", Value::List(vec![s(CANARY)]))]);
        assert_withheld(&e, "f", "field source", "t");
    }

    #[test]
    fn evaluation_failures_carry_no_value_with_or_without_the_boundary() {
        let d = tempfile::tempdir().unwrap();
        let body = "version: 1\nvars:\n  l: { value: [\"a\"] }\nresources:\n  - id: f\n    type: file\n    with: { path: \"/x/{{ vars.l }}\", content: x }\n";
        let e = override_error(d.path(), body, &[("l", Value::List(vec![s(CANARY)]))]);
        assert_withheld(&e, "f", "field path", "l");
        let p = write(
            d.path(),
            "r.yaml",
            &body.replace("[\"a\"]", &format!("[\"{CANARY}\"]")),
        );
        assert!(!load_model(&p).unwrap_err().message.contains(CANARY));
    }

    #[test]
    fn value_free_checks_keep_their_message_on_a_resource_that_uses_the_file() {
        let d = tempfile::tempdir().unwrap();
        for (body, want) in [
            // Unknown field.
            ("version: 1\nvars:\n  r: { value: /ok }\nresources:\n  - id: f\n    type: file\n    with: { path: \"{{ vars.r }}\", content: x, colour: red }\n", "unknown field"),
            // Unknown dependency.
            ("version: 1\nvars:\n  r: { value: /ok }\nresources:\n  - id: f\n    type: file\n    depends_on: [nope]\n    with: { path: \"{{ vars.r }}\", content: x }\n", "depends_on references unknown"),
            // Invalid enumeration.
            ("version: 1\nvars:\n  n: { value: jq }\nresources:\n  - id: p\n    type: package\n    with: { name: \"{{ vars.n }}\", state: sideways }\n", "package state"),
            // Invalid literal mode.
            ("version: 1\nvars:\n  r: { value: /ok }\nresources:\n  - id: f\n    type: file\n    with: { path: \"{{ vars.r }}\", content: x, mode: \"999\" }\n", "mode"),
        ] {
            let p = write(d.path(), "r.yaml", body);
            let established = load_model(&p).unwrap_err().message;
            assert!(established.contains(want), "{established}");
            let name = if body.contains("vars.n") { "n" } else { "r" };
            let value = if name == "n" { s("curl") } else { s("/srv/other") };
            let e = prepare(&p)
                .unwrap()
                .freeze_with(&ov(&[(name, value)], "hosts.web01"))
                .unwrap_err();
            assert_eq!(e.message, established);
        }
    }

    #[test]
    fn checks_on_fields_without_file_values_keep_their_message() {
        let d = tempfile::tempdir().unwrap();
        let body = "version: 1\nvars:\n  port: { value: 80 }\nresources:\n  - id: f\n    type: file\n    with: { path: relative/path, content: \"{{ vars.port }}\" }\n";
        let p = write(d.path(), "r.yaml", body);
        let established = load_model(&p).unwrap_err().message;
        let e = prepare(&p)
            .unwrap()
            .freeze_with(&ov(&[("port", Value::Int(9))], "groups.web"))
            .unwrap_err();
        assert_eq!(e.message, established);
    }

    #[test]
    fn an_unattributed_failure_withholds_when_the_resource_uses_the_file() {
        let r = RawResource {
            id: "f".into(),
            type_: "file".into(),
            with: BTreeMap::from([
                ("path".to_string(), s("{{ vars.root }}/x")),
                ("content".to_string(), s("plain")),
            ]),
            when: None,
            depends_on: vec![],
            allow_skipped: Default::default(),
            notify: vec![],
            sensitive: false,
            origin: "r.yaml".into(),
            loop_index: None,
            loop_item: None,
            register_refs: BTreeSet::new(),
            plugin_origin: None,
            accept_risk: BTreeSet::new(),
        };
        let o = ov(&[("root", s(CANARY))], "hosts.web01");
        let refs = override_refs(&r.with, &o);
        let original = || SinterError::schema(format!("f: something about {CANARY}"));
        let e = withhold_override_values(
            &r,
            &Stage::Unattributed,
            &refs,
            &BTreeMap::new(),
            &o,
            original(),
        );
        assert_withheld(&e, "f", "check not attributed to one field", "root");
        // Value-free keeps; a field without file values keeps.
        let e = withhold_override_values(
            &r,
            &Stage::ValueFree,
            &refs,
            &BTreeMap::new(),
            &o,
            original(),
        );
        assert!(e.message.contains("something about"));
        let e = withhold_override_values(
            &r,
            &Stage::Field("content"),
            &refs,
            &BTreeMap::new(),
            &o,
            original(),
        );
        assert!(e.message.contains("something about"));
    }

    #[test]
    fn a_check_that_succeeds_returns_the_stage_to_unattributed() {
        let mut stage = Stage::Unattributed;
        staged(&mut stage, Stage::ValueFree, || Ok(())).unwrap();
        assert!(matches!(stage, Stage::Unattributed));
        let _ = staged(&mut stage, Stage::Field("path"), || -> Result<()> {
            Err(SinterError::schema("x"))
        });
        assert!(matches!(stage, Stage::Field("path")));
    }

    #[test]
    fn diagnostics_differ_per_layer_and_carry_no_value() {
        let d = tempfile::tempdir().unwrap();
        let body = "version: 1\nvars:\n  root: { value: /ok }\nresources:\n  - id: index\n    type: file\n    with: { path: \"{{ vars.root }}/i\", content: x }\n";
        let p = write(d.path(), "r.yaml", body);
        let pr = prepare(&p).unwrap();
        let mut agg: BTreeMap<String, Vec<&str>> = BTreeMap::new();
        for host in ["web01", "web02", "web03"] {
            let e = pr
                .freeze_with(&ov(
                    &[("root", s(&format!("{CANARY}-{host}")))],
                    &format!("hosts.{host}"),
                ))
                .unwrap_err();
            agg.entry(e.message).or_default().push(host);
        }
        assert_eq!(agg.len(), 3);
        assert!(!serde_json::to_string(&agg).unwrap().contains(CANARY));
        // Same layer, different values: one message.
        let mut agg: BTreeSet<String> = BTreeSet::new();
        for v in ["a", "b"] {
            agg.insert(
                pr.freeze_with(&ov(&[("root", s(&format!("{CANARY}{v}")))], "vars"))
                    .unwrap_err()
                    .message,
            );
        }
        assert_eq!(agg.len(), 1);
    }

    #[test]
    fn overridden_values_never_change_sensitivity() {
        let d = tempfile::tempdir().unwrap();
        let p = write(d.path(), "site.yaml", SITE);
        let pr = prepare(&p).unwrap();
        let m = pr
            .freeze_with(&ov(&[("site_root", s("/srv/a"))], "hosts.web01"))
            .unwrap();
        assert!(!m.resources[0].sensitive);
        assert!(!m.resources[0].derived_sensitive);
        assert!(!m.vars["site_root"].sensitive);
        // A resource that is sensitive through another variable stays so.
        let body = "version: 1\nvars:\n  root: { value: /srv }\n  tok: { value: t, sensitive: true }\nresources:\n  - id: f\n    type: file\n    with: { path: \"{{ vars.root }}/f\", content: \"{{ vars.tok }}\" }\n";
        let p = write(d.path(), "s.yaml", body);
        let pr = prepare(&p).unwrap();
        let base = pr.clone().freeze_default().unwrap();
        let m = pr
            .freeze_with(&ov(&[("root", s("/srv/b"))], "vars"))
            .unwrap();
        assert!(base.resources[0].derived_sensitive && m.resources[0].derived_sensitive);
        assert!(m.vars["tok"].sensitive);
    }

    #[test]
    fn include_declared_variables_are_overridden_by_name() {
        let d = tempfile::tempdir().unwrap();
        write(
            d.path(),
            "part.yaml",
            "version: 1\nvars:\n  inner: { value: /srv/default }\nresources:\n  - id: f\n    type: file\n    with: { path: \"{{ vars.inner }}/f\", content: x }\n",
        );
        let p = write(
            d.path(),
            "main.yaml",
            "version: 1\ninclude:\n  - part.yaml\nvars:\n  outer: { value: 1 }\nresources: []\n",
        );
        let pr = prepare(&p).unwrap();
        let names: BTreeSet<&str> = pr.declared().map(|(n, _, _)| n).collect();
        assert_eq!(names, BTreeSet::from(["inner", "outer"]));
        let m = pr
            .freeze_with(&ov(&[("inner", s("/srv/h1"))], "hosts.h1"))
            .unwrap();
        assert_eq!(m.resources[0].path.as_deref(), Some("/srv/h1/f"));
    }

    #[test]
    fn secret_references_are_untouched_by_overrides() {
        let d = tempfile::tempdir().unwrap();
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/secrets/go-recipient.age");
        std::fs::copy(&fixture, d.path().join("secret.age")).unwrap();
        let p = write(
            d.path(),
            "r.yaml",
            "version: 1\nvars:\n  root: { value: /srv }\nresources:\n  - id: f\n    type: file\n    with: { path: \"{{ vars.root }}/f\", content: { secret: secret.age } }\n",
        );
        let pr = prepare(&p).unwrap();
        let base = pr.clone().freeze_default().unwrap();
        let m = pr
            .freeze_with(&ov(&[("root", s("/srv/h1"))], "hosts.h1"))
            .unwrap();
        assert_eq!(m.resources[0].path.as_deref(), Some("/srv/h1/f"));
        assert_eq!(
            format!("{:?}", m.resources[0].secret),
            format!("{:?}", base.resources[0].secret)
        );
        assert!(m.resources[0].secret.is_some() && m.resources[0].derived_sensitive);
        // A reference is a static literal: a variable can never select it.
        let p = write(
            d.path(),
            "dyn.yaml",
            "version: 1\nvars:\n  ref: { value: secret.age }\nresources:\n  - id: f\n    type: file\n    with: { path: /etc/f, content: { secret: \"{{ vars.ref }}\" } }\n",
        );
        let established = load_model(&p).unwrap_err().message;
        let e = prepare(&p)
            .map(|pr| pr.freeze_with(&ov(&[("ref", s(CANARY))], "vars")))
            .and_then(|r| r.map(|_| ()))
            .unwrap_err();
        assert_eq!(e.message, established);
        assert!(!e.message.contains(CANARY));
    }
}

/// v1.18.0 V2: typed variable schemas through the loader and the freeze
/// (design §6). No host is involved: every check here runs before contact.
#[cfg(test)]
mod v2_schema_tests {
    use super::*;

    const CANARY: &str = "V2_SCHEMA_CANARY_DO_NOT_PRINT";

    fn recipe(dir: &Path, body: &str) -> PathBuf {
        let p = dir.join("r.yaml");
        std::fs::write(&p, body).unwrap();
        p
    }

    fn ov(pairs: &[(&str, Value)]) -> VarOverrides {
        let mut o = VarOverrides::default();
        for (n, v) in pairs {
            o.insert(n, v.clone(), "vars");
        }
        o
    }

    fn s(x: &str) -> Value {
        Value::Str(x.to_string())
    }

    fn err_of(r: Result<Model>) -> String {
        match r {
            Ok(_) => panic!("expected an error"),
            Err(e) => e.message,
        }
    }

    const TYPED: &str = "version: 1\nvars:\n  port: { type: int, min: 1, max: 65535, value: 8080 }\n  db: { type: string, format: fqdn, required: true }\n  sub: { type: string, format: name, optional: true }\nresources:\n  - id: conf\n    type: file\n    with:\n      path: \"/srv/{{ vars.sub ?? 'default' }}/app.conf\"\n      content: \"{{ vars.db }}:{{ vars.port }}\"\n";

    #[test]
    fn a_required_typed_variable_needs_a_value_from_a_layer() {
        let d = tempfile::tempdir().unwrap();
        let p = recipe(d.path(), TYPED);
        let pr = prepare(&p).unwrap();
        let declared: BTreeMap<&str, &str> = pr.declared().map(|(n, t, _)| (n, t)).collect();
        assert_eq!(declared["db"], "string");
        assert_eq!(declared["port"], "integer");
        assert_eq!(declared["sub"], "string");
        let e = err_of(pr.clone().freeze_default());
        assert!(
            e.contains("required_missing: variable db is required"),
            "{e}"
        );
        let m = pr.freeze_with(&ov(&[("db", s("db.example.com"))])).unwrap();
        assert_eq!(m.vars["db"].value, s("db.example.com"));
        // The recipe no host runs is still checked for structure only.
        pr.check_structure().unwrap();
    }

    #[test]
    fn final_values_are_checked_against_the_schema_without_showing_them() {
        let d = tempfile::tempdir().unwrap();
        let pr = prepare(&recipe(d.path(), TYPED)).unwrap();
        let cases: Vec<(Vec<(&str, Value)>, &str)> = vec![
            (vec![("db", s(CANARY))], "schema_format: variable db"),
            (
                vec![("db", s("db.example.com")), ("port", Value::Int(70000))],
                "schema_range: variable port: expected an integer from 1 to 65535",
            ),
            (
                vec![("db", s("db.example.com")), ("port", Value::Int(0))],
                "schema_range",
            ),
            (
                vec![
                    ("db", s("db.example.com")),
                    ("sub", s(&format!("-{CANARY}"))),
                ],
                "schema_format: variable sub",
            ),
        ];
        for (o, want) in cases {
            let e = err_of(pr.freeze_with(&ov(&o)));
            assert!(e.contains(want), "{want}: {e}");
            assert!(e.contains("(value from vars)"), "{e}");
            assert!(!e.contains(CANARY) && !e.contains("70000"), "{e}");
        }
        // The declared type of an intermediate layer is still exact.
        let e = err_of(pr.freeze_with(&ov(&[("db", Value::Int(1))])));
        assert!(e.contains("variable db must be string, not integer"), "{e}");
        let e = err_of(pr.freeze_with(&ov(&[("db", s("db.example.com")), ("port", s("8080"))])));
        assert!(
            e.contains("variable port must be integer, not string"),
            "{e}"
        );
    }

    #[test]
    fn the_first_violation_is_reported_in_name_order() {
        let d = tempfile::tempdir().unwrap();
        let pr = prepare(&recipe(
            d.path(),
            "version: 1\nvars:\n  b: { type: int, max: 1, value: 0 }\n  a: { type: int, max: 1, value: 0 }\nresources: []\n",
        ))
        .unwrap();
        let o = ov(&[("b", Value::Int(5)), ("a", Value::Int(5))]);
        let first = err_of(pr.freeze_with(&o));
        assert!(first.starts_with("schema_range: variable a:"), "{first}");
        for _ in 0..5 {
            assert_eq!(err_of(pr.freeze_with(&o)), first);
        }
    }

    #[test]
    fn an_optional_variable_is_absent_without_a_value_and_is_read_through_its_guard() {
        let d = tempfile::tempdir().unwrap();
        let pr = prepare(&recipe(d.path(), TYPED)).unwrap();
        let db = ("db", s("db.example.com"));
        let m = pr.freeze_with(&ov(std::slice::from_ref(&db))).unwrap();
        assert!(m.absent_vars.contains("sub"));
        assert!(!m.vars.contains_key("sub"));
        assert_eq!(
            m.resources[0].path.as_deref(),
            Some("/srv/default/app.conf")
        );
        let m = pr.freeze_with(&ov(&[db, ("sub", s("blue"))])).unwrap();
        assert!(m.absent_vars.is_empty());
        assert_eq!(m.resources[0].path.as_deref(), Some("/srv/blue/app.conf"));
    }

    fn opt_recipe(expr_field: &str) -> String {
        format!(
            "version: 1\nvars:\n  opt: {{ type: map, values: {{ type: string }}, optional: true }}\n  flag: {{ type: string, optional: true }}\nresources:\n  - id: r\n    type: file\n{expr_field}"
        )
    }

    #[test]
    fn unguarded_references_to_optional_variables_are_refused_at_load() {
        let d = tempfile::tempdir().unwrap();
        let bad = [
            "    when: \"vars.flag == 'x'\"\n    with: { path: /a, content: x }\n",
            "    when: \"vars.flag is null\"\n    with: { path: /a, content: x }\n",
            "    when: \"length(vars.opt) > 0\"\n    with: { path: /a, content: x }\n",
            "    when: \"vars.flag ?? vars.flag == 'x'\"\n    with: { path: /a, content: x }\n",
            "    when: \"(vars.flag == 'x') ?? false\"\n    with: { path: /a, content: x }\n",
            "    when: \"vars.flag == 'x' && defined(vars.flag)\"\n    with: { path: /a, content: x }\n",
            "    when: \"defined(vars.opt) && vars.flag == 'x'\"\n    with: { path: /a, content: x }\n",
            "    with: { path: /a, content: \"{{ vars.flag }}\" }\n",
            "    with: { path: \"/srv/{{ vars.opt.k }}\", content: x }\n",
        ];
        for b in bad {
            let pr = prepare(&recipe(d.path(), &opt_recipe(b))).unwrap();
            for o in [ov(&[]), ov(&[("flag", s("x"))])] {
                let e = err_of(pr.freeze_with(&o));
                assert!(e.contains("absent_unguarded"), "{b}: {e}");
            }
            let e = pr.check_structure().unwrap_err().message;
            assert!(e.contains("absent_unguarded"), "{b}: {e}");
        }
    }

    #[test]
    fn guarded_references_to_optional_variables_load() {
        let d = tempfile::tempdir().unwrap();
        let good = [
            "    when: \"defined(vars.flag) && vars.flag == 'x'\"\n    with: { path: /a, content: x }\n",
            "    when: \"!defined(vars.flag) || vars.flag == 'x'\"\n    with: { path: /a, content: x }\n",
            "    when: \"(vars.flag ?? 'y') == 'x'\"\n    with: { path: /a, content: x }\n",
            "    when: \"defined(vars.opt.k)\"\n    with: { path: /a, content: x }\n",
            "    with: { path: \"/srv/{{ vars.opt.k ?? 'd' }}\", content: \"{{ vars.flag ?? '' }}\" }\n",
        ];
        for g in good {
            let pr = prepare(&recipe(d.path(), &opt_recipe(g))).unwrap();
            pr.check_structure()
                .unwrap_or_else(|e| panic!("{g}: {}", e.message));
            pr.freeze_with(&ov(&[]))
                .unwrap_or_else(|e| panic!("{g}: {}", e.message));
            let mut with_values = ov(&[("flag", s("x"))]);
            with_values.insert(
                "opt",
                Value::Map(BTreeMap::from([("k".to_string(), s("v"))])),
                "vars",
            );
            let m = pr
                .freeze_with(&with_values)
                .unwrap_or_else(|e| panic!("{g}: {}", e.message));
            if g.contains("/srv/") {
                assert_eq!(m.resources[0].path.as_deref(), Some("/srv/v"));
            }
        }
    }

    #[test]
    fn template_bodies_follow_the_same_guard_rule() {
        let d = tempfile::tempdir().unwrap();
        let body = |t: &str| {
            std::fs::write(d.path().join("t.tmpl"), t).unwrap();
            prepare(&recipe(
                d.path(),
                "version: 1\nvars:\n  flag: { type: string, optional: true }\nresources:\n  - id: t\n    type: template\n    with: { path: /etc/t, source: t.tmpl }\n",
            ))
            .unwrap()
            .freeze_with(&ov(&[]))
        };
        let e = err_of(body("a {{ vars.flag }} b\n"));
        assert!(e.contains("absent_unguarded"), "{e}");
        body("a {{ vars.flag ?? 'none' }} b\n").unwrap();
    }

    #[test]
    fn declaration_rules() {
        let d = tempfile::tempdir().unwrap();
        let bad = [
            (
                "x: { type: int, required: true, optional: true }",
                "both required and optional",
            ),
            (
                "x: { type: int, optional: true, value: 1 }",
                "optional and have a value",
            ),
            (
                "x: { type: int, optional: true, sensitive: true, value: 1 }",
                "optional",
            ),
            ("x: { optional: true }", "needs type"),
            ("x: { type: int }", "has a type but no value"),
            ("x: { min: 1, value: 2 }", "needs type"),
            ("x: { type: integer, value: 2 }", "unknown type"),
            ("x: { type: int, value: \"2\" }", "schema_type_mismatch"),
            ("x: { type: float, value: 2 }", "schema_type_mismatch"),
            ("x: { type: int, min: 3, value: 2 }", "schema_range"),
            (
                "x: { type: map, fields: { a: { type: int } }, values: { type: int }, value: {} }",
                "fields and values",
            ),
            (
                "x: { type: int, required: true, sensitive: true }",
                "required and sensitive",
            ),
            (
                "x: { type: int, optional: yes }",
                "optional must be a boolean",
            ),
        ];
        for (decl, want) in bad {
            let e = prepare(&recipe(
                d.path(),
                &format!("version: 1\nvars:\n  {decl}\nresources: []\n"),
            ))
            .map(|_| ())
            .unwrap_err()
            .message;
            assert!(e.contains(want), "{decl}: want {want}: {e}");
        }
    }

    #[test]
    fn a_sensitive_variable_may_have_a_schema_and_its_errors_carry_the_class_only() {
        let d = tempfile::tempdir().unwrap();
        let e = prepare(&recipe(
            d.path(),
            &format!(
                "version: 1\nvars:\n  tok: {{ type: string, format: port, sensitive: true, value: \"{CANARY}\" }}\nresources: []\n"
            ),
        ))
        .map(|_| ())
        .unwrap_err()
        .message;
        assert!(e.contains("schema_format: variable tok (sensitive)"), "{e}");
        assert!(!e.contains(CANARY) && !e.contains("port"), "{e}");
        let m = load_model(&recipe(
            d.path(),
            "version: 1\nvars:\n  tok: { type: string, format: port, sensitive: true, value: \"8443\" }\nresources: []\n",
        ))
        .unwrap();
        assert!(m.vars["tok"].sensitive);
    }

    #[test]
    fn untyped_declarations_keep_their_meaning() {
        let d = tempfile::tempdir().unwrap();
        let pr = prepare(&recipe(
            d.path(),
            "version: 1\nvars:\n  big: { value: [1, [2, [3, [4, [5, [6, [7, [8, [9]]]]]]]]] }\nresources: []\n",
        ))
        .unwrap();
        // No schema, no V2 bound: as before.
        pr.clone().freeze_default().unwrap();
        let e = err_of(pr.freeze_with(&ov(&[("big", s("x"))])));
        assert!(e.contains("must be list, not string"), "{e}");
    }

    #[test]
    fn a_value_for_a_declaration_without_default_overrides_nothing() {
        // AUDIT-V2 LOW-1: a typed `required` / `optional` declaration has no
        // recipe default, so the layer that gives it a value overrides
        // nothing (provenance and `vars explain` only; the approval binding
        // has no `overridden`).
        let overridden = |m: &Model, name: &str| -> serde_json::Value {
            crate::varsresolve::provenance(m)
                .into_iter()
                .find(|e| e["name"] == name)
                .unwrap()["overridden"]
                .clone()
        };
        let d = tempfile::tempdir().unwrap();
        let pr = prepare(&recipe(d.path(), TYPED)).unwrap();
        let m = pr
            .clone()
            .freeze_with(&ov(&[
                ("db", s("db.example.com")),
                ("sub", s("web")),
                ("port", Value::Int(8081)),
            ]))
            .unwrap();
        assert_eq!(overridden(&m, "db"), serde_json::json!([]));
        assert_eq!(overridden(&m, "sub"), serde_json::json!([]));
        // A declaration with a default still records it.
        assert_eq!(
            overridden(&m, "port"),
            serde_json::json!(["recipe default"])
        );
        // The bundle layer (here for the optional `sub`; a `required`
        // variable needs a variables file whatever the bundle gives, DESIGN
        // §40.5): nothing below it; a later layer overrides the bundle only.
        let mut b = pr.clone();
        b.set_bundle_default("sub", &s("web"), "b").unwrap();
        let mb = b.freeze_with(&ov(&[("db", s("db.example.com"))])).unwrap();
        assert_eq!(overridden(&mb, "sub"), serde_json::json!([]));
        let mb2 = b
            .freeze_with(&ov(&[("db", s("db.example.com")), ("sub", s("api"))]))
            .unwrap();
        assert_eq!(overridden(&mb2, "sub"), serde_json::json!(["bundle b"]));
        // `overridden` is not part of the local approval binding: the old
        // chain (with "recipe default") binds exactly as the corrected one.
        let mut old_chain = m.clone();
        for name in ["db", "sub"] {
            old_chain
                .vars
                .get_mut(name)
                .unwrap()
                .source
                .as_mut()
                .unwrap()
                .overridden = vec![crate::varsresolve::LAYER_DEFAULT.to_string()];
        }
        assert_eq!(bind(&old_chain), bind(&m));
    }

    // ---- Phase B: the local approval binding (design §6.8 I-1..I-5) ----

    const KEY: [u8; 32] = [7u8; 32];

    fn bind(m: &Model) -> serde_json::Value {
        crate::varsresolve::approval_binding(
            &KEY,
            None,
            "web01",
            &m.vars,
            &m.var_schemas,
            &m.absent_vars,
            &m.var_files,
        )
        .unwrap()
    }

    fn named(b: &serde_json::Value) -> Vec<String> {
        b["named"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].as_str().unwrap().to_string())
            .collect()
    }

    fn mismatch(a: &serde_json::Value, b: &serde_json::Value) -> String {
        crate::varsresolve::binding_mismatch(a, b, &BTreeSet::new())
    }

    #[test]
    fn an_absent_optional_variable_is_bound_explicitly_never_omitted() {
        // I-1.
        let d = tempfile::tempdir().unwrap();
        let pr = prepare(&recipe(d.path(), TYPED)).unwrap();
        let absent = pr
            .clone()
            .freeze_with(&ov(&[("db", s("db.example.com"))]))
            .unwrap();
        assert!(absent.absent_vars.contains("sub") && !absent.vars.contains_key("sub"));
        let b_absent = bind(&absent);
        crate::varsresolve::check_approval_binding(&b_absent).unwrap();
        assert_eq!(b_absent["variables"], 3, "the Absent variable is counted");
        assert_eq!(named(&b_absent), ["db", "port", "sub"]);
        // Omitting it would be another binding.
        let omitted = crate::varsresolve::approval_binding(
            &KEY,
            None,
            "web01",
            &absent.vars,
            &absent.var_schemas,
            &BTreeSet::new(),
            &absent.var_files,
        )
        .unwrap();
        assert_ne!(omitted["digest"], b_absent["digest"]);
        // Absent differs from every value, the empty string included, and a
        // mismatch names the variable (it is never sensitive, V2-D5).
        for given in ["web", ""] {
            let m = pr
                .clone()
                .freeze_with(&ov(&[("db", s("db.example.com")), ("sub", s(given))]));
            let Ok(m) = m else {
                // "" is not a valid `name`: the schema refuses it before any
                // binding exists.
                assert_eq!(given, "");
                continue;
            };
            let b = bind(&m);
            assert_eq!(b["variables"], 3);
            assert_ne!(b["digest"], b_absent["digest"]);
            assert_eq!(mismatch(&b_absent, &b), "variables differ: sub");
        }
        // The same Absent state binds identically (deterministic).
        let again = pr.freeze_with(&ov(&[("db", s("db.example.com"))])).unwrap();
        assert_eq!(bind(&again), b_absent);
    }

    #[test]
    fn a_typed_default_and_an_equal_var_encode_identically() {
        // I-2: the value, its type and its schema encode alike whatever
        // layer gave them; only the layer itself (bound on purpose,
        // OD-L3-4) tells them apart.
        let body = "version: 1\nvars:\n  port: { type: int, value: 8080 }\n  ratio: { type: float, value: 1.5 }\n  label: { type: string, value: \"8080\" }\n  tags: { type: list, items: { type: string }, value: [a, b] }\n  limits: { type: map, values: { type: int }, value: { cpu: 2 } }\nresources: []\n";
        let d = tempfile::tempdir().unwrap();
        let pr = prepare(&recipe(d.path(), body)).unwrap();
        let defaults = pr.clone().freeze_default().unwrap();
        let cli = crate::varsresolve::parse_cli_vars(&[
            "port=8080".to_string(),
            "ratio=1.5".to_string(),
            "label=\"8080\"".to_string(),
            "tags=[a, b]".to_string(),
            "limits={cpu: 2}".to_string(),
        ])
        .unwrap();
        let mut o = VarOverrides::default();
        for v in &cli {
            o.insert_with_source(
                &v.name,
                v.value.clone(),
                crate::varsresolve::VarSource {
                    layer: crate::varsresolve::LAYER_COMMAND_LINE.to_string(),
                    ..Default::default()
                },
            );
        }
        let from_cli = pr.freeze_with(&o).unwrap();
        for name in ["port", "ratio", "label", "tags", "limits"] {
            assert_eq!(
                crate::canonical::canonical_value(&defaults.vars[name].value).unwrap(),
                crate::canonical::canonical_value(&from_cli.vars[name].value).unwrap(),
                "{name}"
            );
            assert_eq!(defaults.var_schemas[name], from_cli.var_schemas[name]);
        }
        // `"8080"` stays a string, 8080 an integer: no conversion.
        assert_ne!(
            crate::canonical::canonical_value(&from_cli.vars["port"].value).unwrap(),
            crate::canonical::canonical_value(&from_cli.vars["label"].value).unwrap()
        );
        // The layer differs, so the bindings differ, and every variable is
        // named (OD-L3-4)...
        let (a, b) = (bind(&defaults), bind(&from_cli));
        assert_ne!(a["digest"], b["digest"]);
        assert_eq!(
            mismatch(&a, &b),
            "variables differ: label, limits, port, ratio, tags"
        );
        // ... and with the provenance made equal, the bindings are identical.
        let mut same = from_cli.clone();
        for (name, v) in same.vars.iter_mut() {
            v.source = defaults.vars[name].source.clone();
        }
        assert_eq!(bind(&same), a);
    }

    #[test]
    fn the_schema_is_bound_with_the_value() {
        // I-4 (V2-D16): the same value under another schema is another
        // approval; an untyped declaration binds no schema.
        let d = tempfile::tempdir().unwrap();
        let typed = prepare(&recipe(d.path(), TYPED))
            .unwrap()
            .freeze_with(&ov(&[("db", s("db.example.com"))]))
            .unwrap();
        let narrower = TYPED.replace("max: 65535", "max: 65534");
        let d2 = tempfile::tempdir().unwrap();
        let narrowed = prepare(&recipe(d2.path(), &narrower))
            .unwrap()
            .freeze_with(&ov(&[("db", s("db.example.com"))]))
            .unwrap();
        assert_eq!(typed.vars["port"].value, narrowed.vars["port"].value);
        let (a, b) = (bind(&typed), bind(&narrowed));
        assert_ne!(a["digest"], b["digest"]);
        assert_eq!(mismatch(&a, &b), "variables differ: port");
        // The schema of an Absent variable is bound too.
        let sub_wider = TYPED.replace("format: name, optional", "optional");
        let d3 = tempfile::tempdir().unwrap();
        let wider = prepare(&recipe(d3.path(), &sub_wider))
            .unwrap()
            .freeze_with(&ov(&[("db", s("db.example.com"))]))
            .unwrap();
        assert_eq!(mismatch(&a, &bind(&wider)), "variables differ: sub");
        // Untyped: the same value and type, no schema.
        let untyped = "version: 1\nvars:\n  port: { value: 8080 }\nresources: []\n";
        let typed_one = "version: 1\nvars:\n  port: { type: int, value: 8080 }\nresources: []\n";
        let d4 = tempfile::tempdir().unwrap();
        let u = prepare(&recipe(d4.path(), untyped))
            .unwrap()
            .freeze_default()
            .unwrap();
        let d5 = tempfile::tempdir().unwrap();
        let t = prepare(&recipe(d5.path(), typed_one))
            .unwrap()
            .freeze_default()
            .unwrap();
        assert!(u.var_schemas.is_empty());
        assert_eq!(u.vars["port"].value, t.vars["port"].value);
        assert_ne!(bind(&u)["digest"], bind(&t)["digest"]);
    }

    #[test]
    fn nested_numbers_and_strings_never_collide_in_a_local_approval() {
        // I-5: with LOW-3's typed form, [1.5] and ["1.5"] (and a map holding
        // either) are different approvals.
        let d = tempfile::tempdir().unwrap();
        let p = recipe(d.path(), "version: 1\nvars:\n  xs: { type: list, value: [] }\n  m: { type: map, value: {} }\nresources: []\n");
        let pr = prepare(&p).unwrap();
        let num = pr
            .clone()
            .freeze_with(&ov(&[
                ("xs", Value::List(vec![Value::Float(1.5)])),
                (
                    "m",
                    Value::Map([("k".to_string(), Value::Float(1.5))].into()),
                ),
            ]))
            .unwrap();
        let text = pr
            .freeze_with(&ov(&[
                ("xs", Value::List(vec![s("1.5")])),
                ("m", Value::Map([("k".to_string(), s("1.5"))].into())),
            ]))
            .unwrap();
        let (a, b) = (bind(&num), bind(&text));
        assert_ne!(a["digest"], b["digest"]);
        assert_eq!(mismatch(&a, &b), "variables differ: m, xs");
    }
}
