//! Target dependencies that only some resource types need (v1.22.0 Phase
//! 2-D, finding P2C-F01; `docs/design/v1.22.0/target-dependencies.md`).
//!
//! Sinter detects a target's capabilities once, when a run connects
//! (`engine::Engine::connect`). A program that every run needs is a connect
//! error. A program that only some resource types need does not stop the
//! run: each resource that needs it is refused on its own, before it
//! changes anything, and every other resource runs normally.
//!
//! This module adds the run-level side of that: when such a program is
//! missing and resources of this run need it, the run carries ONE notice for
//! the target, decided before the first resource runs, that names the
//! program, the package that provides it, the resources and features that
//! need it and where to install it. The notice informs only: it never
//! installs anything, never skips an inspection and never changes which
//! resources are refused.
//!
//! Phase 2-D-R1 (P2D-F04): when the recipe itself has a `package` resource
//! that installs the package, apply looks for the program once more after
//! that resource succeeded ([`Engine::redetect_after_attr_package`]) and the
//! ordinary checks then run in full for the resources after it. Plan defers
//! those resources to apply instead of refusing them. `sinter apply
//! --require-target-tools` stops before the first change when the program
//! is missing and nothing in the recipe is sure to install it in time.
//!
//! The only such program today is `/usr/bin/getfattr` (package `attr`): the
//! parent-path walk (DESIGN §23, §24.4) needs it to prove that no ACL,
//! SELinux label or other extended attribute makes a path unsafe, for every
//! resource that reads or writes a path on the target. `/usr/bin/getfacl`
//! (package `acl`) is optional: without it the walk reads the ACL
//! attributes through `getfattr` itself.

use crate::engine::{Engine, Mode, TargetSpec};
use crate::error::{Result, SinterError};
use crate::expressions::EvalVal;
use crate::model::{FrozenResource, Model};
use crate::result::{Change, Disposition, Execution, ResourceResult};
use std::collections::BTreeMap;

/// The program whose absence the notice reports.
pub const GETFATTR: &str = "/usr/bin/getfattr";

/// The package that provides [`GETFATTR`] on every supported OS family.
pub const ATTR_PACKAGE: &str = "attr";

/// The model feature (not a resource) that also needs [`GETFATTR`]: the
/// pre-apply backup of `backup.paths` inspects each path the same way.
pub const BACKUP_PATHS_FEATURE: &str = "backup.paths";

/// The most resource ids the text names; the JSON document lists all.
const TEXT_ID_LIMIT: usize = 10;

/// Built-in resource types that read or write a path on the target through
/// the parent-path walk, and so need [`GETFATTR`]. Kept in step with
/// `Engine::run_resource` and the inventory in
/// `docs/design/v1.22.0/target-dependencies.md` §3; a test checks that every
/// listed type is a known type and that unlisted types run without it.
pub const ACCESS_METADATA_TYPES: &[&str] = &[
    "file",
    "template",
    "directory",
    "link",
    "file_merge",
    "ini_file",
    "dnf_repository",
    "dnf_module",
    "systemd_timer",
    "kernel_module",
    "sysctl",
    "tuned",
    "locale",
    "timezone",
    "selinux_boolean",
    "selinux_fcontext",
    "selinux_port",
    "crypto_policy",
];

/// Whether a resource of type `type_` needs [`GETFATTR`] on the target.
/// A configuration-file type of a Resource Plugin (format 2) publishes a
/// file and needs it; any other plugin type runs its own commands only.
pub fn type_needs_access_metadata(model: &Model, type_: &str) -> bool {
    ACCESS_METADATA_TYPES.contains(&type_)
        || model
            .plugins
            .as_deref()
            .is_some_and(|s| s.config_type(type_).is_some())
}

/// How a run reaches its target, as the notice names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetConnection {
    /// The host `sinter` runs on.
    Local,
    /// A managed host over SSH: `address` as given (after any OpenSSH
    /// `HostName` mapping), `:port` added when it is not 22.
    Ssh { address: String },
}

impl TargetConnection {
    pub fn of(spec: &TargetSpec) -> Self {
        match &spec.ssh {
            None => TargetConnection::Local,
            Some(s) => TargetConnection::Ssh {
                address: if s.port == 22 || s.port == 0 {
                    s.host.clone()
                } else {
                    format!("{}:{}", s.host, s.port)
                },
            },
        }
    }
}

/// One target-level notice: a program that some resources of this run need
/// is missing on the target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetNotice {
    /// The program, by its absolute path.
    pub tool: &'static str,
    /// The package that provides it.
    pub package: &'static str,
    /// The command that installs it on the detected OS family, or a
    /// per-family list when the family is not one Sinter knows.
    pub install: String,
    pub connection: TargetConnection,
    /// The hostname the target reported.
    pub hostname: String,
    /// The ids of the resources that need the program, in model order, one
    /// entry per id (loop items `id[n]` count once, as `id`).
    pub resources: Vec<String>,
    /// Model features other than resources that need it.
    pub features: Vec<&'static str>,
    /// The first `package` resource of the run that installs the package
    /// and is not known to be skipped (P2D-F04).
    pub installed_by: Option<AttrInstaller>,
    /// Those of `resources` that run after [`Self::installed_by`]: plan
    /// defers them, apply checks them after it looked again.
    pub deferred: Vec<String>,
    /// Apply: the resource after which it looked for the program again, and
    /// whether it was there.
    pub redetected: Option<(String, bool)>,
    /// The notice of an audit, which changes nothing.
    pub audit: bool,
}

/// A `package` resource that installs [`ATTR_PACKAGE`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttrInstaller {
    pub resource: String,
    /// `false`: its condition, state or dependencies cannot be decided
    /// before it runs, so it may be skipped.
    pub certain: bool,
}

impl AttrInstaller {
    fn verb(&self) -> &'static str {
        if self.certain {
            "is to install"
        } else {
            "may install"
        }
    }

    /// Why plan defers the check of a path resource after this one.
    pub(crate) fn deferral(&self) -> String {
        format!(
            "package resource {} {} the '{}' package earlier in this run; apply looks for \
             {} again after it, then checks the path in full (parent directories, ACLs, \
             extended attributes, SELinux labels) and refuses it if the program is still \
             missing or the path is not safe",
            crate::diff::sanitize_line(&self.resource),
            self.verb(),
            ATTR_PACKAGE,
            GETFATTR
        )
    }
}

/// The install command of the `attr` package for an OS family as
/// `facts.os_family` reports it.
pub fn attr_install_hint(os_family: &str) -> String {
    match os_family {
        "redhat" => "dnf install attr".to_string(),
        "debian" => "apt install attr".to_string(),
        _ => "dnf install attr on the RHEL family, apt install attr on Debian/Ubuntu".to_string(),
    }
}

/// The notices of one run. `has_getfattr` is the capability the run
/// detected when it connected. Empty when nothing is missing or nothing in
/// the model needs what is missing.
pub fn missing_tool_notices(
    model: &Model,
    has_getfattr: bool,
    os_family: &str,
    target: &TargetSpec,
    hostname: &str,
) -> Vec<TargetNotice> {
    if has_getfattr {
        return Vec::new();
    }
    let mut resources: Vec<String> = Vec::new();
    for r in &model.resources {
        if !type_needs_access_metadata(model, &r.type_) {
            continue;
        }
        let id = base_id(&r.id).to_string();
        if !resources.contains(&id) {
            resources.push(id);
        }
    }
    let mut features = Vec::new();
    if !model.backups.is_empty() {
        features.push(BACKUP_PATHS_FEATURE);
    }
    if resources.is_empty() && features.is_empty() {
        return Vec::new();
    }
    vec![TargetNotice {
        tool: GETFATTR,
        package: ATTR_PACKAGE,
        install: attr_install_hint(os_family),
        connection: TargetConnection::of(target),
        hostname: hostname.to_string(),
        resources,
        features,
        installed_by: None,
        deferred: Vec::new(),
        redetected: None,
        audit: false,
    }]
}

/// A list of ids as the text names it: at most [`TEXT_ID_LIMIT`].
fn id_list(ids: &[String]) -> String {
    let shown: Vec<String> = ids
        .iter()
        .take(TEXT_ID_LIMIT)
        .map(|i| crate::diff::sanitize_line(i))
        .collect();
    let more = ids.len().saturating_sub(TEXT_ID_LIMIT);
    format!(
        "{} resource(s): {}{}",
        ids.len(),
        shown.join(", "),
        if more > 0 {
            format!(" and {} more", more)
        } else {
            String::new()
        }
    )
}

/// The id of a resource as the notice names it: a loop item `id[n]` is `id`.
fn base_id(id: &str) -> &str {
    id.split('[').next().unwrap_or(id)
}

impl TargetNotice {
    /// How the text names the target.
    fn target_words(&self) -> String {
        let host = crate::diff::sanitize_line(&self.hostname);
        match &self.connection {
            TargetConnection::Local => format!("the local target (hostname {})", host),
            TargetConnection::Ssh { address } => format!(
                "SSH target {} (hostname {})",
                crate::diff::sanitize_line(address),
                host
            ),
        }
    }

    /// Where the package has to be installed.
    fn where_words(&self) -> &'static str {
        match self.connection {
            TargetConnection::Local => "on this host",
            TargetConnection::Ssh { .. } => {
                "on the managed host, not on the controller that runs sinter"
            }
        }
    }

    /// What needs the program and is refused without it, as one phrase.
    fn refused_words(&self) -> String {
        let refused: Vec<String> = self
            .resources
            .iter()
            .filter(|r| !self.deferred.contains(r))
            .cloned()
            .collect();
        let mut parts = Vec::new();
        if !refused.is_empty() {
            parts.push(id_list(&refused));
        }
        for f in &self.features {
            parts.push(f.to_string());
        }
        parts.join("; ")
    }

    /// The one-line text of the notice (fixed words and sanitized fields).
    pub fn text(&self) -> String {
        let mut t = format!(
            "{} has no {} (package '{}'): Sinter cannot inspect access metadata (POSIX \
             ACLs, SELinux labels, other extended attributes) there, so it ",
            self.target_words(),
            self.tool,
            self.package,
        );
        let refused = self.refused_words();
        if self.audit {
            t.push_str(&format!(
                "does not read what needs it and reports it as an error, never as compliant or \
                 drifted: {}. Resources that do not need it are audited normally. Install the \
                 package {}: {}. Audit never changes the target",
                refused,
                self.where_words(),
                self.install
            ));
            return t;
        }
        if refused.is_empty() {
            t.push_str("cannot check what needs it yet");
        } else {
            t.push_str(&format!(
                "refuses what needs it before that changes anything: {}",
                refused
            ));
        }
        if let (Some(by), false) = (&self.installed_by, self.deferred.is_empty()) {
            t.push_str(&format!(
                ". Deferred to apply: {}, because {}",
                id_list(&self.deferred),
                by.deferral()
            ));
        }
        t.push_str(". Resources that do not need it run normally");
        if !refused.is_empty() {
            t.push_str(&format!(
                ". Install the package {}: {}",
                self.where_words(),
                self.install
            ));
            if self.resources.len() > self.deferred.len() {
                t.push_str(&match &self.installed_by {
                    Some(by) => format!(
                        ", or move package resource {} before every resource that needs it",
                        crate::diff::sanitize_line(&by.resource)
                    ),
                    None => format!(
                        ", or put a package resource that installs it (name: {}, state: present) \
                         before them in the recipe",
                        self.package
                    ),
                });
            }
            if !self.features.is_empty() {
                t.push_str(&format!(
                    ". {} runs before the first resource, so for it the package must be there \
                     before the run",
                    self.features.join(", ")
                ));
            }
        }
        t.push_str(". Sinter never installs it on its own");
        match &self.redetected {
            Some((id, true)) => t.push_str(&format!(
                ". Apply found it after package resource {} and checked the later resources with \
                 it",
                crate::diff::sanitize_line(id)
            )),
            Some((id, false)) => t.push_str(&format!(
                ". Apply looked for it again after package resource {}: it is still missing",
                crate::diff::sanitize_line(id)
            )),
            None => {}
        }
        t
    }

    /// The same notice for an audit, which runs no `package` resource.
    pub(crate) fn for_audit(mut self) -> TargetNotice {
        self.audit = true;
        self.installed_by = None;
        self.deferred.clear();
        self
    }

    /// The same notice without the SSH address, for an MCP output (which
    /// never shows the address or user of a registered target).
    pub fn with_address_withheld(&self) -> TargetNotice {
        let mut n = self.clone();
        if let TargetConnection::Ssh { address } = &mut n.connection {
            *address = "[target]".to_string();
        }
        n
    }

    /// The JSON form (`target_notices[]` of a run report).
    pub fn to_json(&self) -> serde_json::Value {
        let (connection, address) = match &self.connection {
            TargetConnection::Local => ("local", serde_json::Value::Null),
            TargetConnection::Ssh { address } => ("ssh", serde_json::json!(address)),
        };
        serde_json::json!({
            "kind": "missing_tool",
            "tool": self.tool,
            "package": self.package,
            "install": self.install,
            "target": {
                "connection": connection,
                "address": address,
                "hostname": self.hostname,
            },
            "resources": self.resources,
            "features": self.features,
            "installed_by": self.installed_by.as_ref().map(|b| serde_json::json!({
                "resource": b.resource,
                "certain": b.certain,
            })),
            "deferred_resources": self.deferred,
            "redetected": self.redetected.as_ref().map(|(id, found)| serde_json::json!({
                "after": id,
                "found": found,
            })),
            "text": self.text(),
        })
    }
}

/// What is known, before a run, about whether a resource will run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outlook {
    Runs,
    /// Not decidable before the run (a register, an apply-time value).
    Undecided,
    /// Its condition is false, or a dependency is known to be skipped.
    Skipped,
}

/// The answer of [`Engine::required_tools`].
pub struct RequiredTools {
    /// Why the run must not start, with the correct way.
    pub refusal: Option<String>,
    /// The recipe is sure to install the package, for the recipes after it.
    pub installs: bool,
}

/// `backup.paths` is copied before the first resource, so a `package`
/// resource of the recipe cannot help it: said on the refusal of a backup
/// that failed for want of the program. The error is otherwise unchanged.
pub(crate) fn explain_backup_refusal(mut e: SinterError) -> SinterError {
    if is_missing_getfattr(&e.message) {
        e.message.push_str(
            "; backup.paths is copied before the first resource runs, so a package resource of \
             this recipe cannot install it in time: install the package before this run (by hand, \
             or with a recipe of its own applied first), then apply again",
        );
    }
    e
}

/// Whether a refusal is the one of a target without [`GETFATTR`]
/// ([`crate::targetfs::TargetFs::missing_getfattr_refusal`]).
pub(crate) fn is_missing_getfattr(message: &str) -> bool {
    message.contains("the target has no /usr/bin/getfattr, so ")
}

impl Engine {
    /// Whether `res` is a `package` resource naming [`ATTR_PACKAGE`] (on
    /// DNF also `attr.<arch>`), whatever its `state`.
    fn names_attr_package(&self, res: &FrozenResource) -> bool {
        if res.type_ != "package" {
            return false;
        }
        let Some(name) = res.package_name.as_deref() else {
            return false;
        };
        match self.fs.pkg_backend {
            Some(crate::platform::PackageBackend::Dnf) => {
                crate::platform::split_rpm_arch(name).0 == ATTR_PACKAGE
            }
            Some(crate::platform::PackageBackend::Apt) => name == ATTR_PACKAGE,
            None => false,
        }
    }

    /// Whether `state` of `res` is `present`; `None` when it cannot be
    /// decided now.
    fn wants_present(&self, res: &FrozenResource) -> Option<bool> {
        let item = res.loop_item.as_ref().map(|v| EvalVal::known(v.clone()));
        let scope = self.scope(item.as_ref(), None, None);
        match crate::expressions::eval_value_interpolated(res.with.get("state")?, &scope) {
            Ok(EvalVal {
                val: Some(crate::value::Value::Str(s)),
                ..
            }) => Some(s == "present"),
            _ => None,
        }
    }

    /// `seen`: the answers for resources already asked about.
    fn outlook(&self, res: &FrozenResource, seen: &mut BTreeMap<String, Outlook>) -> Outlook {
        if let Some(o) = seen.get(&res.id) {
            return *o;
        }
        let o = self.decide_outlook(res, seen);
        seen.insert(res.id.clone(), o);
        o
    }

    fn decide_outlook(
        &self,
        res: &FrozenResource,
        seen: &mut BTreeMap<String, Outlook>,
    ) -> Outlook {
        let item = res.loop_item.as_ref().map(|v| EvalVal::known(v.clone()));
        let mut out = match self.eval_condition(res, item.as_ref()) {
            Ok(Some(true)) => Outlook::Runs,
            Ok(Some(false)) => return Outlook::Skipped,
            Ok(None) | Err(_) => Outlook::Undecided,
        };
        for dep in &res.depends_on {
            let of = self
                .model
                .resources
                .iter()
                .find(|r| &r.id == dep)
                .map(|r| self.outlook(r, seen));
            match of {
                Some(Outlook::Runs) => {}
                Some(Outlook::Skipped) if res.allow_skipped.contains(dep) => {}
                Some(Outlook::Skipped) => return Outlook::Skipped,
                Some(Outlook::Undecided) | None => out = Outlook::Undecided,
            }
        }
        out
    }

    /// The resources that install the package, by position in `order`, not
    /// one that is known to be skipped or to want it absent.
    fn attr_installers(&self, order: &[usize]) -> Vec<(usize, AttrInstaller)> {
        let mut seen = BTreeMap::new();
        order
            .iter()
            .enumerate()
            .filter_map(|(pos, i)| {
                let res = &self.model.resources[*i];
                if !self.names_attr_package(res) {
                    return None;
                }
                let present = self.wants_present(res);
                let outlook = self.outlook(res, &mut seen);
                (present != Some(false) && outlook != Outlook::Skipped).then(|| {
                    (
                        pos,
                        AttrInstaller {
                            resource: res.id.clone(),
                            certain: present == Some(true) && outlook == Outlook::Runs,
                        },
                    )
                })
            })
            .collect()
    }

    /// Decide the notices of this run (when it connects, and again when a
    /// plan learns what earlier recipes plan). Reads nothing on the target.
    pub(crate) fn decide_target_notices(&mut self) {
        let mut notices = missing_tool_notices(
            &self.model,
            !self.fs.lacks_getfattr(),
            &self.facts.os_family,
            &self.opts.target,
            &self.facts.hostname,
        );
        if let (Some(n), Ok(order)) = (
            notices.first_mut(),
            crate::engine::execution_order(&self.model),
        ) {
            let carried = self.carried_attr_install().cloned();
            let first = match carried {
                // An earlier recipe of the bundle: before everything here.
                Some(by) => Some((None, by)),
                None => self
                    .attr_installers(&order)
                    .into_iter()
                    .next()
                    .map(|(pos, by)| (Some(pos), by)),
            };
            if let Some((at, by)) = first {
                let too_early: Vec<&str> = order
                    .iter()
                    .enumerate()
                    .filter(|(pos, _)| at.is_some_and(|at| *pos < at))
                    .map(|(_, i)| &self.model.resources[*i])
                    .filter(|r| type_needs_access_metadata(&self.model, &r.type_))
                    .map(|r| base_id(&r.id))
                    .collect();
                n.deferred = n
                    .resources
                    .iter()
                    .filter(|r| !too_early.contains(&r.as_str()))
                    .cloned()
                    .collect();
                n.installed_by = Some(by);
            }
        }
        self.target_notices = notices;
    }

    /// The notices an audit of this engine reports.
    pub fn audit_target_notices(&self) -> Vec<TargetNotice> {
        self.target_notices
            .iter()
            .cloned()
            .map(TargetNotice::for_audit)
            .collect()
    }

    /// Plan: what the result `r` of `res` means for the resources after it
    /// on a target without [`GETFATTR`]. `Some` when apply looks for the
    /// program again after `res` and may find it. `opaque`: an earlier
    /// planned change may alter anything, so also a package found installed
    /// may have its program by then.
    pub(crate) fn plan_attr_install(
        &self,
        res: &FrozenResource,
        r: &ResourceResult,
        opaque: bool,
    ) -> Option<AttrInstaller> {
        if !self.fs.lacks_getfattr()
            || !self.names_attr_package(res)
            || self.wants_present(res) == Some(false)
            || r.is_failure()
            || r.disposition != Disposition::Normal
            || !(r.unknown || r.change != Change::None || opaque)
        {
            return None;
        }
        Some(AttrInstaller {
            resource: res.id.clone(),
            certain: r.change != Change::None && !r.unknown,
        })
    }

    /// Plan: [`Self::plan_attr_install`] of the resource just planned, kept
    /// for the resources after it.
    pub(crate) fn note_planned_attr_install(&mut self, res: &FrozenResource, r: &ResourceResult) {
        if self.planned.attr_install.is_some() {
            return;
        }
        self.planned.attr_install = self.plan_attr_install(res, r, self.planned.opaque.is_some());
        if self.planned.attr_install.is_none()
            && self.fs.lacks_getfattr()
            && self.names_attr_package(res)
            && r.disposition == Disposition::Normal
            && !r.is_failure()
            && self.wants_present(res) == Some(true)
        {
            self.fs.set_missing_getfattr_context(format!(
                "package resource {} finds the '{}' package installed, so it changes nothing and \
                 the program stays missing: reinstall the package on the host",
                res.id, ATTR_PACKAGE
            ));
        }
    }

    /// Plan: a resource refused only because the target has no
    /// [`GETFATTR`], after a resource that installs it, is not known yet
    /// (types whose own observation does not defer, such as the
    /// configuration-file types of a plugin). Anything else is unchanged.
    pub(crate) fn defer_missing_getfattr(
        &self,
        res: &FrozenResource,
        dispatched: Result<ResourceResult>,
    ) -> Result<ResourceResult> {
        let Some(by) = self
            .planned
            .attr_install
            .as_ref()
            .filter(|_| self.opts.mode == Mode::Plan && self.fs.lacks_getfattr())
        else {
            return dispatched;
        };
        let refused = match &dispatched {
            Err(e) => is_missing_getfattr(&e.message),
            Ok(r) => r.is_failure() && r.reason.as_deref().is_some_and(is_missing_getfattr),
        };
        if !refused {
            return dispatched;
        }
        let mut r = crate::engine::unknown_result(res);
        r.reason = Some(format!(
            "{}; nothing at the path was observed",
            missing_getfattr_deferral(by)
        ));
        Ok(r)
    }

    /// Apply: after a `package` resource that installs [`ATTR_PACKAGE`]
    /// succeeded (changed, or found it installed), look for the program
    /// again with the probe used when the run connected. Everything Sinter
    /// concluded without it is dropped, so the resources after this one get
    /// the ordinary checks in full. A failed probe changes nothing: they are
    /// refused as before.
    pub(crate) fn redetect_after_attr_package(
        &mut self,
        res: &FrozenResource,
        rr: &mut ResourceResult,
    ) {
        if self.opts.mode != Mode::Apply
            || !self.fs.lacks_getfattr()
            || !self.names_attr_package(res)
            || self.wants_present(res) != Some(true)
            || rr.is_failure()
            || rr.is_indeterminate()
            || rr.unknown
            || rr.execution != Execution::Succeeded
        {
            return;
        }
        let found = match self.fs.redetect_getfattr() {
            Ok(f) => f,
            Err(e) => {
                rr.notes.push(format!(
                    "could not look for {} again after this package: {}; resources that need it \
                     are refused",
                    GETFATTR, e.message
                ));
                return;
            }
        };
        if found {
            rr.notes.push(format!(
                "{} is available now; the resources after this one are checked with it",
                GETFATTR
            ));
        } else {
            rr.notes.push(format!(
                "{} is still missing after this package; resources that need it are refused",
                GETFATTR
            ));
            self.fs.set_missing_getfattr_context(format!(
                "package resource {} succeeded and the program is still missing: check the files \
                 of the '{}' package on the host and reinstall it",
                res.id, ATTR_PACKAGE
            ));
        }
        for n in &mut self.target_notices {
            n.redetected = Some((res.id.clone(), found));
        }
    }

    /// Whether the target has every program some resource types need.
    pub fn has_target_tools(&self) -> bool {
        !self.fs.lacks_getfattr()
    }

    /// `sinter apply --require-target-tools`: whether a program that this
    /// run needs is missing on the target and nothing is sure to install it
    /// before it is needed. `earlier`: an earlier recipe of the run is sure
    /// to install it on this host. Read-only: beyond what connecting read,
    /// it asks the package manager's database whether the package of an
    /// installing resource is there already (then that resource installs
    /// nothing).
    pub fn required_tools(&mut self, earlier: bool) -> Result<RequiredTools> {
        let ok = |installs| RequiredTools {
            refusal: None,
            installs,
        };
        if !self.fs.lacks_getfattr() || earlier {
            return Ok(ok(earlier));
        }
        let order = crate::engine::execution_order(&self.model)?;
        let mut sure: Option<usize> = None;
        let mut why_not = Vec::new();
        for (pos, by) in self.attr_installers(&order) {
            let id = crate::diff::sanitize_line(&by.resource);
            if !by.certain {
                why_not.push((
                    pos,
                    format!("package resource {id} may be skipped: whether it runs is decided only during the run"),
                ));
                continue;
            }
            let res = self.model.resources[order[pos]].clone();
            let observed = match (self.fs.pkg_backend, res.package_name.as_deref()) {
                (Some(b), Some(n)) => self.observe_package_detail(b, n, false).map(|o| o.state),
                _ => continue,
            };
            match observed {
                Ok(crate::resources::PackageState::Absent) => {
                    sure = Some(pos);
                    break;
                }
                Ok(crate::resources::PackageState::Installed) => why_not.push((
                    pos,
                    format!("package resource {id} finds the package installed already and changes nothing: reinstall it on the host"),
                )),
                Err(e) => why_not.push((
                    pos,
                    format!("whether package resource {id} installs it could not be observed ({})", e.message),
                )),
            }
        }
        let mut need: Vec<String> = Vec::new();
        let mut last = 0;
        let mut seen = BTreeMap::new();
        for (pos, i) in order.iter().enumerate() {
            let r = &self.model.resources[*i];
            if sure.is_some_and(|s| s < pos)
                || !type_needs_access_metadata(&self.model, &r.type_)
                || self.outlook(r, &mut seen) == Outlook::Skipped
            {
                continue;
            }
            last = pos;
            let id = base_id(&r.id).to_string();
            if !need.contains(&id) {
                need.push(id);
            }
        }
        let backup = !self.model.backups.is_empty();
        if need.is_empty() && !backup {
            return Ok(ok(sure.is_some()));
        }
        if let Some(s) = sure {
            let id = &self.model.resources[order[s]].id;
            why_not.push((
                0,
                format!(
                    "package resource {} installs it too late for them",
                    crate::diff::sanitize_line(id)
                ),
            ));
        }
        let mut needed_by = Vec::new();
        if !need.is_empty() {
            needed_by.push(id_list(&need));
        }
        if backup {
            needed_by.push(format!(
                "{BACKUP_PATHS_FEATURE} (copied before the first resource)"
            ));
        }
        // Named only as far as it could have helped.
        let why: Vec<String> = why_not
            .into_iter()
            .filter(|(pos, _)| *pos <= last)
            .map(|(_, w)| w)
            .collect();
        let target = TargetNotice {
            tool: GETFATTR,
            package: ATTR_PACKAGE,
            install: attr_install_hint(&self.facts.os_family),
            connection: TargetConnection::of(&self.opts.target),
            hostname: self.facts.hostname.clone(),
            resources: need,
            features: Vec::new(),
            installed_by: None,
            deferred: Vec::new(),
            redetected: None,
            audit: false,
        };
        Ok(RequiredTools {
            installs: sure.is_some(),
            refusal: Some(format!(
                "--require-target-tools: {} has no {} (package '{}'), which this run needs for \
                 {}, and no earlier package resource is sure to install it{}; stopped before the \
                 backup and the first change, nothing was changed. Install the package {}: {}{}. \
                 Without --require-target-tools, apply changes the resources before the first one \
                 that needs the program and stops there",
                target.target_words(),
                target.tool,
                target.package,
                needed_by.join("; "),
                if why.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", why.join("; "))
                },
                target.where_words(),
                target.install,
                if target.resources.is_empty() {
                    String::new()
                } else {
                    format!(
                        ", or put a package resource that installs it (name: {}, state: present) \
                         before them in the recipe",
                        target.package
                    )
                },
            )),
        })
    }
}

/// The plan text of a path resource deferred for want of [`GETFATTR`].
pub(crate) fn missing_getfattr_deferral(by: &AttrInstaller) -> String {
    format!(
        "parent path check deferred to apply: the target has no {} now, and {}",
        GETFATTR,
        by.deferral()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Engine, Mode, RunOptions, RunReport, SshSpec, TargetSpec};
    use crate::executor::FakeTarget;
    use crate::output::{render_apply, render_plan, OutputFormat, RenderOptions};

    /// A service (needs no getfattr) before a file and a directory (both
    /// need it). The service is planned to change, so before P2C-F01 the
    /// plan deferred the file's parent check to apply.
    const MIXED: &str = "version: 1\nresources:\n  - id: s\n    type: service\n    with: { name: nginx.service, state: running, enabled: true }\n  - id: f\n    type: file\n    with: { path: /etc/app/a, content: \"a\\n\" }\n  - id: d\n    type: directory\n    with: { path: /etc/app/sub }\n";

    /// Only types that need no getfattr.
    const UNAFFECTED: &str = "version: 1\nresources:\n  - id: s\n    type: service\n    with: { name: nginx.service, state: running, enabled: true }\n  - id: g\n    type: group\n    with: { name: appg }\n";

    fn model(body: &str) -> Model {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("r.yaml");
        std::fs::write(&p, body).unwrap();
        crate::model::load_model(&p).unwrap()
    }

    fn target(getfattr: bool) -> FakeTarget {
        let mut t = FakeTarget::ubuntu2404()
            .with_fake_fs()
            .with_fs_dir("/etc/app")
            .with_service("nginx.service", ("loaded", "inactive", "disabled"));
        if !getfattr {
            t.executables.remove(GETFATTR);
        }
        t
    }

    fn ssh_spec() -> TargetSpec {
        TargetSpec {
            ssh: Some(SshSpec {
                host: "192.0.2.10".to_string(),
                port: 2222,
                user: "admin".to_string(),
                ..Default::default()
            }),
        }
    }

    fn engine(body: &str, mode: Mode, t: FakeTarget, spec: TargetSpec) -> Engine {
        let opts = RunOptions {
            mode,
            sudo: true,
            target: spec,
            verbose: false,
            fault: None,
            fake_target: Some(t),
        };
        Engine::new(model(body), opts).unwrap()
    }

    fn run(body: &str, mode: Mode, t: FakeTarget, spec: TargetSpec) -> RunReport {
        engine(body, mode, t, spec).run().unwrap()
    }

    fn find<'a>(r: &'a RunReport, id: &str) -> &'a crate::result::ResourceResult {
        r.resources.iter().find(|x| x.id == id).unwrap()
    }

    fn text_of(r: &RunReport, apply: bool) -> String {
        let ro = RenderOptions {
            verbose: false,
            format: OutputFormat::Text,
            color: false,
        };
        let mut out = Vec::new();
        if apply {
            render_apply(r, &ro, &mut out).unwrap();
        } else {
            render_plan(r, &ro, &mut out).unwrap();
        }
        String::from_utf8(out).unwrap()
    }

    fn assert_missing_tool_refusal(r: &crate::result::ResourceResult) {
        assert!(r.is_failure(), "{}: {:?}", r.id, r.reason);
        assert_missing_tool_words(r.reason.as_deref().unwrap_or(""));
    }

    fn assert_missing_tool_words(why: &str) {
        assert!(
            why.contains("the target has no /usr/bin/getfattr"),
            "{}",
            why
        );
        assert!(why.contains("not an unsafe path"), "{}", why);
        assert!(why.contains("apt install attr"), "{}", why);
        assert!(why.contains("Sinter never installs it"), "{}", why);
        assert!(!why.contains("refusing unsafe path"), "{}", why);
    }

    #[test]
    fn plan_without_getfattr_gives_one_notice_and_a_certain_refusal() {
        let e = engine(MIXED, Mode::Plan, target(false), TargetSpec { ssh: None });
        // Known before the run touches any resource.
        assert_eq!(e.target_notices().len(), 1);
        let n = e.target_notices()[0].clone();
        assert_eq!(n.tool, "/usr/bin/getfattr");
        assert_eq!(n.package, "attr");
        assert_eq!(n.install, "apt install attr");
        assert_eq!(n.connection, TargetConnection::Local);
        assert_eq!(n.resources, vec!["f".to_string(), "d".to_string()]);
        assert!(n.features.is_empty());
        let t = n.text();
        assert!(t.starts_with("the local target (hostname "), "{t}");
        assert!(t.contains("2 resource(s): f, d."), "{t}");
        assert!(
            t.contains("Install the package on this host: apt install attr"),
            "{t}"
        );
        assert!(t.contains("Sinter never installs it"), "{t}");
        // The earlier planned service change does not defer the refusal to
        // apply (apply detects the tool before any resource runs): the plan
        // fails at `f` with the reason apply would give (exit 4).
        let Err(err) = e.run() else {
            panic!("the plan must stop at f");
        };
        assert_eq!(err.kind, crate::error::ErrorKind::Plan);
        assert!(err.message.starts_with("f: "), "{}", err.message);
        assert_missing_tool_words(&err.message);
        assert!(!err.message.contains("deferred"), "{}", err.message);
    }

    #[test]
    fn plan_with_getfattr_still_defers_after_an_earlier_planned_change() {
        // Control: with the program present but the inspection failing
        // (fault injection), the refusal after an earlier planned service
        // change stays deferred to apply, as before P2C-F01, with the old
        // words; there is no notice.
        let opts = RunOptions {
            mode: Mode::Plan,
            sudo: true,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: Some("uninspectable_parent".to_string()),
            fake_target: Some(target(true)),
        };
        let e = Engine::new(model(MIXED), opts).unwrap();
        assert!(e.target_notices().is_empty());
        let rep = e.run().unwrap();
        let f = find(&rep, "f");
        assert!(!f.is_failure(), "{:?}", f.reason);
        let notes = format!("{:?} {}", f.reason, f.notes.join("\n"));
        assert!(
            notes.contains("parent path check deferred to apply"),
            "{notes}"
        );
        assert!(
            notes.contains("cannot inspect access metadata of parent path"),
            "{notes}"
        );
        assert!(!notes.contains("getfattr"), "{notes}");
    }

    #[test]
    fn apply_without_getfattr_changes_the_service_and_nothing_at_the_refused_paths() {
        let rep = run(MIXED, Mode::Apply, target(false), TargetSpec { ssh: None });
        assert_eq!(rep.target_notices.len(), 1);
        let s = find(&rep, "s");
        assert!(!s.is_failure(), "{:?}", s.reason);
        assert_missing_tool_refusal(find(&rep, "f"));
        // Apply stops at the first failure (existing fail-fast rule): `d`
        // is not run, with `f`'s reason.
        let d = find(&rep, "d");
        assert_eq!(d.execution, crate::result::Execution::NotRun);
        assert_missing_tool_words(d.reason.as_deref().unwrap_or(""));
        for id in ["f", "d"] {
            assert_eq!(find(&rep, id).change, crate::result::Change::None, "{id}");
        }
        let fs = rep.fake_fs.as_ref().unwrap();
        assert!(!fs.nodes.contains_key("/etc/app/a"));
        assert!(!fs.nodes.contains_key("/etc/app/sub"));
        // No staging, write or mkdir command was sent for them.
        assert!(
            !rep.commands.iter().any(|c| c
                .args
                .iter()
                .any(|a| a.contains("/etc/app/") && !c.program.ends_with("/stat"))),
            "{:?}",
            rep.commands
                .iter()
                .map(|c| (&c.program, &c.args))
                .collect::<Vec<_>>()
        );
        assert_eq!(rep.status, crate::engine::AggregateStatus::ApplyFailed);
        assert!(text_of(&rep, true).contains("note: the local target"));
    }

    #[test]
    fn without_getfattr_a_run_that_needs_no_path_has_no_notice() {
        for mode in [Mode::Plan, Mode::Apply] {
            let rep = run(UNAFFECTED, mode, target(false), TargetSpec { ssh: None });
            assert!(rep.target_notices.is_empty());
            assert_eq!(
                rep.status,
                crate::engine::AggregateStatus::Success,
                "{mode:?}"
            );
            let doc = crate::output::run_report_json(&rep, "plan");
            assert!(doc.get("target_notices").is_none());
            assert!(!text_of(&rep, mode == Mode::Apply).contains("getfattr"));
        }
    }

    #[test]
    fn with_getfattr_the_mixed_run_is_normal() {
        for mode in [Mode::Plan, Mode::Apply] {
            let rep = run(MIXED, mode, target(true), TargetSpec { ssh: None });
            assert!(rep.target_notices.is_empty());
            assert_eq!(
                rep.status,
                crate::engine::AggregateStatus::Success,
                "{mode:?}"
            );
            assert!(crate::output::run_report_json(&rep, "plan")
                .get("target_notices")
                .is_none());
        }
    }

    #[test]
    fn an_ssh_target_is_named_and_the_controller_is_ruled_out() {
        let e = engine(MIXED, Mode::Plan, target(false), ssh_spec());
        let n = &e.target_notices()[0];
        assert_eq!(
            n.connection,
            TargetConnection::Ssh {
                address: "192.0.2.10:2222".to_string()
            }
        );
        let t = n.text();
        assert!(
            t.starts_with("SSH target 192.0.2.10:2222 (hostname "),
            "{t}"
        );
        assert!(
            t.contains("on the managed host, not on the controller that runs sinter"),
            "{t}"
        );
        // The local wording says "this host"; the SSH one never does.
        assert!(!t.contains("on this host"), "{t}");
        let w = n.with_address_withheld();
        assert!(w.text().starts_with("SSH target [target] (hostname "));
        assert_eq!(w.to_json()["target"]["address"], "[target]");
        assert!(!w.to_json().to_string().contains("192.0.2.10"));
        let mut spec = ssh_spec();
        spec.ssh.as_mut().unwrap().port = 22;
        assert_eq!(
            TargetConnection::of(&spec),
            TargetConnection::Ssh {
                address: "192.0.2.10".to_string()
            }
        );
    }

    #[test]
    fn json_and_text_carry_the_same_notice() {
        // A plan with a resource that needs the tool stops with its error
        // (above); a completed report is an apply's, or a plan whose
        // affected resources are all skipped (`when: false`).
        const SKIPPED: &str = "version: 1\nresources:\n  - id: s\n    type: service\n    with: { name: nginx.service, state: running, enabled: true }\n  - id: f\n    type: file\n    when: \"false\"\n    with: { path: /etc/app/a, content: \"a\\n\" }\n  - id: d\n    type: directory\n    when: \"false\"\n    with: { path: /etc/app/sub }\n";
        for (mode, apply, body) in [(Mode::Plan, false, SKIPPED), (Mode::Apply, true, MIXED)] {
            let rep = run(body, mode, target(false), ssh_spec());
            let doc = crate::output::run_report_json(&rep, if apply { "apply" } else { "plan" });
            let arr = doc["target_notices"].as_array().unwrap();
            assert_eq!(arr.len(), 1);
            let j = &arr[0];
            assert_eq!(j["kind"], "missing_tool");
            assert_eq!(j["tool"], "/usr/bin/getfattr");
            assert_eq!(j["package"], "attr");
            assert_eq!(j["install"], "apt install attr");
            assert_eq!(j["target"]["connection"], "ssh");
            assert_eq!(j["target"]["address"], "192.0.2.10:2222");
            assert_eq!(j["resources"], serde_json::json!(["f", "d"]));
            assert_eq!(j["features"], serde_json::json!([]));
            let text = text_of(&rep, apply);
            let line = format!("note: {}", j["text"].as_str().unwrap());
            assert!(text.contains(&line), "{text}\n{line}");
            assert_eq!(j["text"].as_str().unwrap(), rep.target_notices[0].text());
            // The MCP mapping carries it too, without the address.
            let m = crate::mcp::plan_report_json(&rep, true);
            let mj = &m["target_notices"][0];
            assert_eq!(mj["tool"], "/usr/bin/getfattr");
            assert_eq!(mj["target"]["address"], "[target]");
            assert_eq!(mj["resources"], serde_json::json!(["f", "d"]));
            assert!(!m.to_string().contains("192.0.2.10"));
        }
    }

    #[test]
    fn backup_paths_and_family_hints_and_many_ids() {
        let mut m = model(UNAFFECTED);
        let spec = TargetSpec { ssh: None };
        assert!(missing_tool_notices(&m, false, "debian", &spec, "h").is_empty());
        m.backups.push("/etc/app".to_string());
        let n = missing_tool_notices(&m, false, "redhat", &spec, "h");
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].features, vec![BACKUP_PATHS_FEATURE]);
        assert!(n[0].resources.is_empty());
        assert_eq!(n[0].install, "dnf install attr");
        assert!(n[0].text().contains(": backup.paths."), "{}", n[0].text());
        assert!(missing_tool_notices(&m, true, "redhat", &spec, "h").is_empty());
        assert!(attr_install_hint("suse").contains("dnf install attr on the RHEL family"));
        assert!(attr_install_hint("suse").contains("apt install attr on Debian/Ubuntu"));

        let mut body = String::from("version: 1\nresources:\n");
        for i in 0..12 {
            body.push_str(&format!(
                "  - id: f{i}\n    type: file\n    with: {{ path: /etc/app/f{i}, content: x }}\n"
            ));
        }
        let m = model(&body);
        let n = missing_tool_notices(&m, false, "debian", &spec, "h");
        assert_eq!(n[0].resources.len(), 12);
        let t = n[0].text();
        assert!(t.contains("12 resource(s): f0, f1,"), "{t}");
        assert!(t.contains("f9 and 2 more"), "{t}");
        assert!(!t.contains("f10"), "{t}");
    }

    #[test]
    fn every_listed_type_is_a_known_resource_type() {
        // A type that does not exist here would make the notice name
        // nothing; each listed type must be accepted by the loader.
        let samples = [
            ("file", "path: /etc/x, content: x"),
            ("directory", "path: /etc/x"),
            ("link", "path: /etc/x, target: /etc/y"),
            ("sysctl", "name: vm.swappiness, value: \"10\""),
            ("timezone", "name: UTC"),
        ];
        for (ty, with) in samples {
            assert!(ACCESS_METADATA_TYPES.contains(&ty));
            let body = format!(
                "version: 1\nresources:\n  - id: r\n    type: {ty}\n    with: {{ {with} }}\n"
            );
            let m = model(&body);
            let n = missing_tool_notices(&m, false, "debian", &TargetSpec { ssh: None }, "h");
            assert_eq!(n[0].resources, vec!["r".to_string()], "{ty}");
        }
        for ty in [
            "package",
            "service",
            "user",
            "group",
            "command",
            "hostname",
            "nm_connection",
            "postgresql_role",
        ] {
            assert!(!ACCESS_METADATA_TYPES.contains(&ty), "{ty}");
        }
    }

    // ---- v1.22.0 P2D-F04: installing the package in the same run ----

    const ATTR: &str =
        "  - id: tools\n    type: package\n    with: { name: attr, state: present }\n";
    const FILE: &str =
        "  - id: f\n    type: file\n    with: { path: /etc/app/a, content: \"a\\n\" }\n";
    const DIR: &str = "  - id: d\n    type: directory\n    with: { path: /etc/app/sub }\n";
    const LOCAL: TargetSpec = TargetSpec { ssh: None };

    fn recipe(parts: &[&str]) -> String {
        format!("version: 1\nresources:\n{}", parts.concat())
    }

    fn el(getfattr: bool) -> FakeTarget {
        let mut t = FakeTarget::rocky10().with_fake_fs().with_fs_dir("/etc/app");
        if !getfattr {
            t.executables.remove(GETFATTR);
        }
        t
    }

    fn el9() -> FakeTarget {
        FakeTarget::rocky9().with_fake_fs().as_root()
    }

    fn mutations(r: &RunReport) -> Vec<String> {
        r.commands
            .iter()
            .filter(|c| {
                let p = c.program.rsplit('/').next().unwrap_or("");
                match p {
                    "stat" | "getfattr" | "getfacl" | "test" | "cat" | "hostname" | "uname"
                    | "rpm" | "dpkg-query" | "id" | "readlink" | "getent" | "sha256sum" => false,
                    "dnf" | "apt-get" => c.args.iter().any(|a| a == "install"),
                    _ => true,
                }
            })
            .map(|c| format!("{} {:?}", c.program, c.args))
            .collect()
    }

    fn probes(r: &RunReport) -> usize {
        r.commands
            .iter()
            .filter(|c| c.program == "/usr/bin/test" && c.args == ["-x", GETFATTR])
            .count()
    }

    fn assert_deferred(r: &crate::result::ResourceResult, by: &str) {
        assert!(r.unknown && !r.is_failure(), "{}: {:?}", r.id, r.reason);
        let why = r.reason.as_deref().unwrap_or("");
        assert!(
            why.starts_with(
                "parent path check deferred to apply: the target has no /usr/bin/getfattr now, \
                 and package resource "
            ),
            "{why}"
        );
        assert!(why.contains(by), "{why}");
        assert!(
            why.contains("refuses it if the program is still missing or the path is not safe"),
            "{why}"
        );
        assert!(!why.contains("would succeed"), "{why}");
    }

    #[test]
    fn plan_defers_what_comes_after_the_attr_package_and_names_it() {
        for (body, t) in [
            (recipe(&[ATTR, FILE, DIR]), target(false)),
            (recipe(&[ATTR, FILE, DIR]), el(false)),
            (
                recipe(&[&ATTR.replace("name: attr", "name: attr.x86_64"), FILE, DIR]),
                el(false),
            ),
        ] {
            let rep = run(&body, Mode::Plan, t, LOCAL);
            assert_eq!(rep.status, crate::engine::AggregateStatus::Success);
            assert_eq!(find(&rep, "tools").change, crate::result::Change::Changed);
            for id in ["f", "d"] {
                assert_deferred(
                    find(&rep, id),
                    "package resource tools is to install the 'attr' package earlier in this run",
                );
            }
            // Plan changes nothing and does not look for the program again.
            assert_eq!(mutations(&rep), Vec::<String>::new());
            assert_eq!(probes(&rep), 1);
            let j = &crate::output::run_report_json(&rep, "plan")["target_notices"][0];
            assert_eq!(
                j["installed_by"],
                serde_json::json!({"resource": "tools", "certain": true})
            );
            assert_eq!(j["deferred_resources"], serde_json::json!(["f", "d"]));
            assert_eq!(j["redetected"], serde_json::Value::Null);
            let t = j["text"].as_str().unwrap();
            assert!(t.contains("cannot check what needs it yet. Deferred to apply: 2 resource(s): f, d, because package resource tools is to install"), "{t}");
            assert!(!t.contains("refuses what needs it"), "{t}");
            assert!(!t.contains("Install the package"), "{t}");
        }
    }

    /// A second target in the state the first apply left.
    fn after(rep: &RunReport, mut t: FakeTarget) -> FakeTarget {
        t.packages.insert("attr".to_string());
        t.executables.insert(GETFATTR.to_string());
        t.fs = rep.fake_fs.clone();
        t
    }

    #[test]
    fn one_apply_installs_attr_and_checks_and_writes_the_rest() {
        for (base, spec) in [
            (target(false), LOCAL),
            (target(false), ssh_spec()),
            (el(false), LOCAL),
            (el(false), ssh_spec()),
        ] {
            let body = recipe(&[ATTR, FILE, DIR]);
            let rep = run(&body, Mode::Apply, base.clone(), spec.clone());
            assert_eq!(
                rep.status,
                crate::engine::AggregateStatus::Success,
                "{:?}",
                rep.resources
            );
            for id in ["tools", "f", "d"] {
                assert_eq!(
                    find(&rep, id).change,
                    crate::result::Change::Changed,
                    "{id}"
                );
            }
            assert!(find(&rep, "tools").notes.iter().any(|n| n
                == "/usr/bin/getfattr is available now; the resources after this one are checked with it"));
            // Once when it connected, once after the package.
            assert_eq!(probes(&rep), 2);
            let at = |p: &dyn Fn(&crate::executor::CommandRecord) -> bool| {
                rep.commands.iter().position(p).unwrap()
            };
            let installed = at(&|c| {
                (c.program.ends_with("dnf") || c.program.ends_with("apt-get"))
                    && c.args.iter().any(|a| a == "install")
            });
            let walked = at(&|c| c.program == GETFATTR);
            assert!(installed < walked, "the walk runs after the install");
            let j = &crate::output::run_report_json(&rep, "apply")["target_notices"][0];
            assert_eq!(
                j["redetected"],
                serde_json::json!({"after": "tools", "found": true})
            );
            assert!(j["text"].as_str().unwrap().ends_with(
                "Apply found it after package resource tools and checked the later resources with it"
            ));
            // Again: nothing to do, no notice.
            let again = run(&body, Mode::Apply, after(&rep, base.clone()), spec.clone());
            assert_eq!(again.status, crate::engine::AggregateStatus::Success);
            assert!(again.target_notices.is_empty());
            for r in &again.resources {
                assert_eq!(r.change, crate::result::Change::None, "{}", r.id);
            }
            let a = crate::audit::run_audit(engine(
                &body,
                Mode::Plan,
                after(&rep, base.clone()),
                spec.clone(),
            ))
            .unwrap();
            assert!(a.target_notices.is_empty());
            assert_eq!(a.summary.compliant, 3, "{}", a.render_text());
        }
    }

    /// The full check runs after the bootstrap: a parent only the program
    /// (or only `stat`) can show to be unsafe is refused, and nothing there
    /// is written.
    #[test]
    fn an_unsafe_parent_is_still_refused_after_the_install() {
        let acl = |t: FakeTarget| {
            t.with_observations(
                "getfattr",
                vec![crate::executor::Output {
                    completion: crate::executor::Completion::Exited(0),
                    stdout: b"# file: /\nsystem.posix_acl_access=0sAgAAAAEABwD/////AgAHAOgDAAAEAAUA/////xAABwD/////IAAFAP////8=\n\n".to_vec(),
                    stderr: Vec::new(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                }],
            )
        };
        let mode = |mut t: FakeTarget| {
            t.fs.as_mut()
                .unwrap()
                .nodes
                .get_mut("/etc/app")
                .unwrap()
                .mode = 0o777;
            t
        };
        let body = recipe(&[ATTR, FILE]);
        for (t, want) in [
            (acl(target(false)), "carries extended access metadata"),
            (mode(target(false)), "grants group or other write access"),
        ] {
            let rep = run(&body, Mode::Apply, t, LOCAL);
            assert_eq!(find(&rep, "tools").change, crate::result::Change::Changed);
            let f = find(&rep, "f");
            assert!(f.is_failure());
            let why = f.reason.as_deref().unwrap();
            assert!(why.contains(want), "{why}");
            assert!(!why.contains("the target has no"), "{why}");
            assert!(!rep
                .fake_fs
                .as_ref()
                .unwrap()
                .nodes
                .contains_key("/etc/app/a"));
        }
    }

    /// A verdict reached without the program is not used after it: the same
    /// directory was refused before the package and is accepted after it.
    #[test]
    fn a_refusal_from_before_the_install_is_not_reused() {
        let mut e = engine(&recipe(&[ATTR, FILE]), Mode::Apply, target(false), LOCAL);
        let seen = |e: &mut Engine| match e.fs.observed_stat("/etc/app/a").unwrap() {
            crate::targetfs::Observed::Refused(r) => Some(r.message),
            _ => None,
        };
        assert!(is_missing_getfattr(&seen(&mut e).unwrap()));
        let n = e.execution_log().len();
        assert!(seen(&mut e).is_some());
        assert_eq!(e.execution_log().len(), n, "control: the verdict is cached");
        let tools = e.model.resources[0].clone();
        let mut rr = crate::engine::unknown_result(&tools);
        rr.unknown = false;
        rr.execution = Execution::Succeeded;
        // Still missing: nothing is accepted.
        e.redetect_after_attr_package(&tools, &mut rr);
        assert!(seen(&mut e)
            .unwrap()
            .contains("package resource tools succeeded and the program is still missing"));
        // A failed install does not even look.
        rr.execution = Execution::Failed;
        let n = e.execution_log().len();
        e.redetect_after_attr_package(&tools, &mut rr);
        assert_eq!(e.execution_log().len(), n);
    }

    #[test]
    fn a_failed_install_stops_the_run_as_before() {
        let mut t = target(false);
        t.manager_completion = Some(crate::executor::Completion::Exited(100));
        let rep = run(&recipe(&[ATTR, FILE, DIR]), Mode::Apply, t, LOCAL);
        assert!(find(&rep, "tools").is_failure() || find(&rep, "tools").is_indeterminate());
        for id in ["f", "d"] {
            assert_eq!(find(&rep, id).execution, Execution::NotRun, "{id}");
        }
        assert_eq!(probes(&rep), 1);
        assert_eq!(rep.target_notices[0].redetected, None);
    }

    #[test]
    fn installed_but_still_missing_keeps_the_refusal_and_says_so() {
        let mut t = target(false);
        t.package_executables.clear();
        let rep = run(&recipe(&[ATTR, FILE, DIR]), Mode::Apply, t, LOCAL);
        assert_eq!(find(&rep, "tools").change, crate::result::Change::Changed);
        let f = find(&rep, "f");
        assert_missing_tool_refusal(f);
        assert!(f.reason.as_deref().unwrap().contains(
            "package resource tools succeeded and the program is still missing: check the files"
        ));
        assert_eq!(find(&rep, "d").execution, Execution::NotRun);
        assert_eq!(
            rep.target_notices[0].redetected,
            Some(("tools".to_string(), false))
        );
        assert!(!rep
            .fake_fs
            .as_ref()
            .unwrap()
            .nodes
            .contains_key("/etc/app/a"));
    }

    /// The package database says installed, the program is not there: plan
    /// is certain, because the package resource changes nothing.
    #[test]
    fn a_broken_installed_package_is_a_certain_refusal() {
        let body = recipe(&[ATTR, FILE]);
        let t = || target(false).with_package("attr");
        let Err(e) = engine(&body, Mode::Plan, t(), LOCAL).run() else {
            panic!("certain");
        };
        assert_missing_tool_words(&e.message);
        assert!(
            e.message
                .contains("package resource tools finds the 'attr' package installed"),
            "{}",
            e.message
        );
        // After something plan cannot see through, apply may find it.
        const CMD: &str =
            "  - id: repair\n    type: command\n    with: { program: /usr/bin/repair, args: [] }\n";
        let rep = run(&recipe(&[CMD, ATTR, FILE]), Mode::Plan, t(), LOCAL);
        assert_deferred(find(&rep, "f"), "package resource tools may install");
        let rep = run(&body, Mode::Apply, t(), LOCAL);
        assert_missing_tool_refusal(find(&rep, "f"));
        assert_eq!(probes(&rep), 2);
    }

    #[test]
    fn without_an_earlier_installing_resource_plan_stays_certain() {
        const OTHER: &str =
            "  - id: p\n    type: package\n    with: { name: nano, state: present }\n";
        let gone = ATTR.replace("present", "absent");
        let skipped = ATTR.replace(
            "    with:",
            "    when: \"facts.os.family == 'redhat'\"\n    with:",
        );
        for (body, hint) in [
            (recipe(&[FILE, ATTR]), "or move package resource tools before every resource"),
            (recipe(&[OTHER, FILE]), "or put a package resource that installs it (name: attr, state: present) before them"),
            (recipe(&[&gone, FILE]), "or put a package resource"),
            (recipe(&[&skipped, FILE]), "or put a package resource"),
        ] {
            let e = engine(&body, Mode::Plan, target(false), LOCAL);
            let t = e.target_notices()[0].text();
            assert!(t.contains("refuses what needs it before that changes anything: 1 resource(s): f."), "{t}");
            assert!(t.contains(hint), "{t}");
            assert!(e.target_notices()[0].deferred.is_empty());
            let Err(err) = e.run() else {
                panic!("certain: {body}");
            };
            assert_missing_tool_words(&err.message);
            assert!(!err.message.contains("deferred"), "{}", err.message);
        }
    }

    /// A condition plan cannot decide: "may install", never "is to".
    #[test]
    fn an_undecided_installing_resource_defers_with_may() {
        let body = format!(
            "version: 1\nresources:\n  - id: c\n    type: command\n    with: {{ program: /usr/bin/check, args: [], register: out }}\n{}{}",
            ATTR.replace("    with:", "    depends_on: [c]\n    when: \"registers.out.exit_code == 0\"\n    with:"),
            FILE
        );
        let t = || target(false).with_executable("/usr/bin/check");
        let rep = run(&body, Mode::Plan, t(), LOCAL);
        assert_deferred(find(&rep, "f"), "package resource tools may install");
        assert_eq!(
            rep.target_notices[0].installed_by,
            Some(AttrInstaller {
                resource: "tools".into(),
                certain: false
            })
        );
        // The strict flag does not count on it.
        let mut e = engine(&body, Mode::Apply, t(), LOCAL);
        let why = e.required_tools(false).unwrap().refusal.unwrap();
        assert!(
            why.contains("package resource tools may be skipped"),
            "{why}"
        );
        // Without the flag, apply runs and succeeds.
        let rep = run(&body, Mode::Apply, t(), LOCAL);
        assert_eq!(
            rep.status,
            crate::engine::AggregateStatus::Success,
            "{:?}",
            rep.resources
        );
    }

    #[test]
    fn a_loop_item_installs_it_too() {
        const LOOP: &str = "  - id: tools\n    type: package\n    loop: [nano, attr]\n    with: { name: \"{{ item }}\", state: present }\n";
        let body = recipe(&[LOOP, FILE]);
        let rep = run(&body, Mode::Plan, target(false), LOCAL);
        assert_deferred(find(&rep, "f"), "package resource tools[1] is to install");
        let rep = run(&body, Mode::Apply, target(false), LOCAL);
        assert_eq!(rep.status, crate::engine::AggregateStatus::Success);
    }

    /// Execution order counts, not the order in the file.
    #[test]
    fn execution_order_decides() {
        let body = recipe(&[
            &FILE.replace("    with:", "    depends_on: [tools]\n    with:"),
            ATTR,
        ]);
        let rep = run(&body, Mode::Plan, target(false), LOCAL);
        assert!(find(&rep, "f").unknown);
        let rep = run(&body, Mode::Apply, target(false), LOCAL);
        assert_eq!(rep.status, crate::engine::AggregateStatus::Success);
    }

    #[test]
    fn a_sensitive_resource_is_deferred_too() {
        let body = recipe(&[
            ATTR,
            &FILE.replace("    with:", "    sensitive: true\n    with:"),
        ]);
        let rep = run(&body, Mode::Plan, target(false), LOCAL);
        assert!(find(&rep, "f").unknown);
        assert!(!text_of(&rep, false).contains("/etc/app/a"));
    }

    /// Every type that needs the program is deferred, not refused.
    #[test]
    fn every_type_that_needs_the_program_is_deferred() {
        let plain = || el9().with_fs_dir("/etc/app");
        let dnf4 = || {
            let mut t = el9()
                .with_fs_dir("/usr/bin")
                .with_fs_dir("/etc/yum.repos.d")
                .with_fs_dir("/etc/dnf")
                .with_fs_dir("/etc/dnf/modules.d");
            t.fs.as_mut()
                .unwrap()
                .put_symlink("/usr/bin/dnf", "dnf-3", 0, 0);
            t
        };
        // Without the program even `/sys` or `/usr` is not walked, so every
        // directory the types look at exists here: the refusal is the
        // missing program's, not "nothing is there".
        let kmod = || {
            let mut t = plain()
                .with_modules(&["br_netfilter"], &[])
                .with_fs_dir("/sys/module");
            t.executables.insert("/usr/sbin/modprobe".to_string());
            t
        };
        let samples: Vec<(&str, &str, FakeTarget)> = vec![
            ("file", "path: /etc/app/x, content: x", plain()),
            ("template", "path: /etc/app/x, source: t.j2", plain()),
            ("directory", "path: /etc/app/x", plain()),
            ("link", "path: /etc/app/x, target: /etc/app/y", plain()),
            ("file_merge", "path: /etc/app/x, merge: line, line: a, create: true", plain()),
            (
                "ini_file",
                "path: /etc/app/x, create: true, settings: [{ section: s, key: a, value: b }]",
                plain(),
            ),
            (
                "dnf_repository",
                "name: r, description: r, baseurl: \"https://repo.invalid/\", gpgcheck: true, gpgkey: \"https://repo.invalid/k\"",
                dnf4(),
            ),
            ("dnf_module", "name: nodejs, stream: \"20\", state: enabled", dnf4()),
            ("systemd_timer", "name: t, unit: t.service, on_calendar: daily", plain().with_systemd_analyze().with_loaded_unit(
                    "t.service",
                    "[Service]\nExecStart=/usr/bin/true\n",
                    ("loaded", "inactive", "static"),
                )),
            ("kernel_module", "name: br_netfilter", kmod()),
            (
                "sysctl",
                "name: vm.swappiness, value: 10",
                plain().with_sysctl(&[("vm.swappiness", "60")]),
            ),
            ("timezone", "name: UTC", plain()),
            (
                "locale",
                "lang: en_US.UTF-8",
                plain().with_locales(&["en_US.utf8"], None),
            ),
            ("tuned", "profile: balanced", plain().with_tuned(None)),
            (
                "selinux_boolean",
                "name: virt_use_nfs, value: true",
                plain().with_selinux_booleans("Enforcing", &[("virt_use_nfs", false)], None),
            ),
            (
                "selinux_fcontext",
                "target: /srv/a, setype: var_t",
                plain().with_selinux_rules("Enforcing", "", ""),
            ),
            (
                "selinux_port",
                "port: 8181, setype: http_port_t",
                plain().with_selinux_rules("Enforcing", "", ""),
            ),
            (
                "crypto_policy",
                "policy: FUTURE",
                plain().with_crypto_policies("DEFAULT"),
            ),
        ];
        let tested: Vec<&str> = samples.iter().map(|(t, _, _)| *t).collect();
        let sorted = |v: &[&str]| {
            let mut v: Vec<String> = v.iter().map(|x| x.to_string()).collect();
            v.sort();
            v
        };
        assert_eq!(sorted(&tested), sorted(ACCESS_METADATA_TYPES));
        let mut untested = Vec::new();
        for (ty, with, mut t) in samples {
            let body = recipe(&[
                ATTR,
                &format!("  - id: r\n    type: {ty}\n    with: {{ {with} }}\n"),
            ]);
            let d = tempfile::tempdir().unwrap();
            let p = d.path().join("r.yaml");
            std::fs::write(&p, &body).unwrap();
            std::fs::write(d.path().join("t.j2"), "x\n").unwrap();
            let m = match crate::model::load_model(&p) {
                Ok(m) => m,
                Err(e) => {
                    untested.push(format!("{ty}: {}", e.message));
                    continue;
                }
            };
            t.executables.remove(GETFATTR);
            let opts = RunOptions {
                mode: Mode::Plan,
                sudo: false,
                target: LOCAL,
                verbose: false,
                fault: None,
                fake_target: Some(t),
            };
            match Engine::new(m, opts).unwrap().run() {
                Ok(rep) => {
                    let r = find(&rep, "r");
                    let said = format!("{:?} {}", r.reason, r.notes.join("\n"));
                    if r.is_failure()
                        || !said.contains("parent path check deferred to apply: the target has no")
                    {
                        untested.push(format!("{ty}: {} {said}", r.change.label()));
                    }
                }
                Err(e) => untested.push(format!("{ty}: {}", e.message)),
            }
        }
        assert_eq!(untested, Vec::<String>::new());
    }

    // ---- audit ----

    #[test]
    fn audit_shows_the_notice_and_keeps_its_result() {
        let body = recipe(&[ATTR, FILE, DIR]);
        let a =
            crate::audit::run_audit(engine(&body, Mode::Plan, target(false), ssh_spec())).unwrap();
        assert_eq!(a.target_notices.len(), 1);
        let t = a.target_notices[0].text();
        assert!(t.contains("does not read what needs it and reports it as an error, never as compliant or drifted: 2 resource(s): f, d."), "{t}");
        assert!(!t.contains("Deferred") && !t.contains("apply"), "{t}");
        assert_eq!(a.summary.errors, 2, "{}", a.render_text());
        assert_eq!(a.summary.drifted, 1);
        assert!(a.render_text().contains(&format!("note: {t}\n")));
        let j = crate::output::audit_report_json(&a);
        assert_eq!(j["target_notices"][0]["text"], serde_json::json!(t));
        assert_eq!(j["target_notices"][0]["tool"], "/usr/bin/getfattr");
        assert_eq!(
            j["target_notices"][0]["resources"],
            serde_json::json!(["f", "d"])
        );
        // Nothing affected, or nothing missing: the document is unchanged.
        for (b, g) in [(UNAFFECTED, false), (MIXED, true)] {
            let a = crate::audit::run_audit(engine(b, Mode::Plan, target(g), LOCAL)).unwrap();
            assert!(crate::output::audit_report_json(&a)
                .get("target_notices")
                .is_none());
            assert!(!a.render_text().contains("getfattr"));
        }
    }

    // ---- backup.paths ----

    #[test]
    fn a_backup_is_still_refused_and_says_why_the_recipe_cannot_help() {
        let body =
            format!("version: 1\nbackup:\n  paths: [/etc/app/conf]\nresources:\n{ATTR}{FILE}");
        let e = engine(&body, Mode::Apply, target(false), LOCAL);
        let t = e.target_notices()[0].text();
        assert!(t.contains("refuses what needs it before that changes anything: backup.paths. Deferred to apply: 1 resource(s): f,"), "{t}");
        assert!(t.contains("backup.paths runs before the first resource, so for it the package must be there before the run"), "{t}");
        let Err(err) = e.run() else {
            panic!("the backup must be refused");
        };
        assert!(
            err.message.contains("the target has no /usr/bin/getfattr"),
            "{}",
            err.message
        );
        assert!(err.message.contains("backup.paths is copied before the first resource runs, so a package resource of this recipe cannot install it in time"), "{}", err.message);
        assert_eq!(err.kind.exit_code(), 5);
        assert!(err.backup.is_some());
    }

    // ---- --require-target-tools ----

    fn strict(body: &str, t: FakeTarget, spec: TargetSpec) -> crate::error::Result<RunReport> {
        engine(body, Mode::Apply, t, spec)
            .with_require_target_tools(true)
            .run()
    }

    #[test]
    fn the_strict_flag_stops_before_anything_changes() {
        let bk = format!("version: 1\nbackup:\n  paths: [/etc/app/conf]\nresources:\n{ATTR}{FILE}");
        for (body, want) in [
            (MIXED.to_string(), "for 2 resource(s): f, d, and no earlier"),
            (
                recipe(&[FILE, ATTR, DIR]),
                "(package resource tools installs it too late for them)",
            ),
            (
                bk,
                "for backup.paths (copied before the first resource), and no earlier",
            ),
        ] {
            let mut e = engine(&body, Mode::Apply, target(false), ssh_spec());
            let commands = |e: &Engine| e.execution_log().len();
            let connected = commands(&e);
            let why = e.required_tools(false).unwrap().refusal.unwrap();
            // At most the read-only package query beyond connecting.
            assert!(commands(&e) <= connected + 1);
            let Err(err) = strict(&body, target(false), ssh_spec()) else {
                panic!("must stop");
            };
            assert_eq!(err.message, why);
            assert_eq!(err.kind, crate::error::ErrorKind::Connect);
            assert_eq!(err.kind.exit_code(), 3);
            assert!(
                why.starts_with("--require-target-tools: SSH target 192.0.2.10:2222 (hostname "),
                "{why}"
            );
            for part in [
                want,
                "/usr/bin/getfattr (package 'attr')",
                "nothing was changed",
                "apt install attr",
                "on the managed host",
            ] {
                assert!(why.contains(part), "{part}: {why}");
            }
        }
    }

    #[test]
    fn the_strict_flag_passes_when_nothing_is_missing_or_attr_comes_first() {
        for (body, t) in [
            (recipe(&[ATTR, FILE, DIR]), target(false)),
            (recipe(&[ATTR, FILE, DIR]), el(false)),
            (MIXED.to_string(), target(true)),
            (UNAFFECTED.to_string(), target(false)),
            // The only affected resource is known to be skipped.
            (
                recipe(&[&FILE.replace("    with:", "    when: \"false\"\n    with:")]),
                target(false),
            ),
        ] {
            let rep = strict(&body, t, LOCAL).unwrap();
            assert_eq!(
                rep.status,
                crate::engine::AggregateStatus::Success,
                "{body}"
            );
        }
        // With the program there, the flag sends no command of its own.
        let with = strict(MIXED, target(true), LOCAL).unwrap();
        let without = run(MIXED, Mode::Apply, target(true), LOCAL);
        assert_eq!(with.commands.len(), without.commands.len());
    }

    #[test]
    fn the_strict_flag_does_not_count_on_an_installed_package() {
        let Err(e) = strict(
            &recipe(&[ATTR, FILE]),
            target(false).with_package("attr"),
            LOCAL,
        ) else {
            panic!("must stop");
        };
        assert!(
            e.message
                .contains("finds the package installed already and changes nothing"),
            "{}",
            e.message
        );
    }

    /// An approval binds what plan knew: a deferred resource is unknown in
    /// the plan, and no approval lets an unknown resource run.
    #[test]
    fn a_deferred_resource_cannot_be_approved() {
        const KEY: &[u8] = b"synthetic-key-for-tests-only-0000";
        let opts = RunOptions {
            mode: Mode::Plan,
            sudo: true,
            target: LOCAL,
            verbose: false,
            fault: None,
            fake_target: Some(target(false)),
        };
        let mut rep = Engine::new_approval_replan(model(&recipe(&[ATTR, FILE])), opts.clone())
            .unwrap()
            .with_approval_binding(crate::approved_plan::Binding::Keyed(
                zeroize::Zeroizing::new(KEY.to_vec()),
            ))
            .run()
            .unwrap();
        let plan = crate::approved_plan::ApprovedPlan::for_tests_from_report(&rep, KEY);
        let f = plan.resource("f").unwrap();
        assert!(f.unknown);
        assert!(crate::approved_plan::unusable("f", f)
            .unwrap()
            .contains("unknown_at_approval"));
        // Even forced past that check, the apply refuses it.
        let snap = rep.approval_snapshot.take().unwrap();
        let rep = Engine::new_approved_apply(
            model(&recipe(&[ATTR, FILE])),
            RunOptions {
                mode: Mode::Apply,
                ..opts
            },
            std::sync::Arc::new(crate::progress::NoopSink),
            snap,
            plan,
        )
        .unwrap()
        .run()
        .unwrap();
        let f = find(&rep, "f");
        assert!(f.is_failure());
        assert!(f.reason.as_deref().unwrap().contains("unknown_at_approval"));
        assert!(!rep
            .fake_fs
            .as_ref()
            .unwrap()
            .nodes
            .contains_key("/etc/app/a"));
    }

    /// A later recipe of a bundle on the same host (DESIGN §49.1).
    #[test]
    fn an_earlier_recipe_that_installs_it_defers_the_next_one() {
        let first = engine(&recipe(&[ATTR]), Mode::Plan, target(false), LOCAL)
            .with_plan_carry(Default::default(), "base".into())
            .run()
            .unwrap();
        let e = engine(&recipe(&[FILE]), Mode::Plan, target(false), LOCAL)
            .with_plan_carry(first.plan_carry.clone().unwrap(), "app".into());
        assert_eq!(e.target_notices()[0].deferred, vec!["f".to_string()]);
        let rep = e.run().unwrap();
        assert_deferred(
            find(&rep, "f"),
            "package resource tools (recipe base) is to install",
        );
    }
}
