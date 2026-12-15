//! Format-2 config types in plan, apply and audit (v1.18.0 P3;
//! plugin-platform §6.3, §7.2).
//!
//! A resource of a config type (`[type.config]`, `publish@1`) owns one
//! Sinter-owned file in the product's managed include directory. Plan and
//! audit observe only: the live file, the main configuration and its
//! includes, read through the held-descriptor reader. Apply runs the
//! managed-publication pipeline (`publish::run`): validator on a staged
//! tree, re-check, atomic publication, byte/metadata/label verification. The
//! reload happens in the handler phase, only when a resource changed, through
//! the type's handler operation and its effect probe
//! ([`Engine::run_plugin_handler`]).
//!
//! Everything the pipeline needs about includes is derived here, in
//! [`derive_config`], from the bytes observed in this run (audit P2 L-2).
//!
//! A reload that fails after publication restores the previous files
//! (OD-P4, `publish::restore`); files that cannot be restored stay on disk
//! and are reported as a failure with the divergence spelled out
//! (`run::not_restored_text`), never as a success.

use super::include::{
    check_include_roots, managed_include, relative_mirrors, rewrite_managed, scan, Include,
};
use super::probe::LoadState;
use super::publish::{self, Candidate, FileState, Inputs, PublishTarget, Rewrite, TreePlan};
use super::reason::ReasonCode;
use super::v2::{ConfigPaths, ConfigSpec, TypeInfoV2};
use super::PluginSet;
use crate::engine::{Engine, Mode};
use crate::error::{Result, SinterError};
use crate::model::FrozenResource;
use crate::result::{Change, Disposition, Execution, ResourceResult, Verification};
use crate::value::Value;
use std::sync::Arc;

/// What a failed, ineffective or undecided reload leaves behind (F-C1).
/// Used when the restore of OD-P4 did not bring the previous configuration
/// back (impossible, failed or unknown).
/// Everything plan, apply and audit need about one config resource.
pub(crate) struct ConfigView {
    pub provenance: String,
    pub path: String,
    pub desired: Vec<u8>,
    pub live: FileState,
    pub mode: u32,
    pub changed: bool,
    pub sensitive: bool,
    pub derived: Derived,
    pub spec: ConfigSpec,
    pub paths: ConfigPaths,
    pub validator: String,
    /// Whether the running service loaded the (unchanged) live file; `None`
    /// when the file changes in this run or the type has no load check.
    pub runtime: Option<LoadState>,
    /// v1.18.0 P4-R1: the unit facts of the runtime check (OD-A4), when the
    /// profile describes the service; OD-A1 keeps the first as the state
    /// before the apply.
    pub unit_state: Option<super::apache_runtime::UnitState>,
}

impl ConfigView {
    /// The live file is already desired but the running service has not
    /// been shown to run it: the handler must reload (and probe) again.
    pub fn reload_pending(&self) -> bool {
        matches!(
            self.runtime,
            Some(LoadState::NotLoaded { .. }) | Some(LoadState::Unknown(_))
        )
    }
}

/// The include facts the pipeline needs, derived in one place (L-2).
pub(crate) struct Derived {
    pub live_includes: Vec<Include>,
    pub candidate_includes: Vec<Include>,
    pub mirrors: Vec<(String, String)>,
    pub managed_rel: String,
    pub managed_glob: String,
    pub main_rel: String,
    pub file_name: String,
    pub rewrite: Rewrite,
}

fn refused(code: ReasonCode, id: &str, m: impl AsRef<str>) -> SinterError {
    SinterError::apply(code.msg(format!("{}: {}", id, m.as_ref())))
}

/// Derive every include fact from the main configuration's bytes and the
/// candidate's bytes (audit P2 L-2): the managed include, the include roots
/// (TP-14), the relative files the staged tree mirrors, and the rewrite of
/// the main file for the tree. Any doubt refuses with `path_refused`.
pub(crate) fn derive_config(
    spec: &ConfigSpec,
    paths: &ConfigPaths,
    main_bytes: &[u8],
    file_name: &str,
    candidate: &[u8],
) -> std::result::Result<Derived, String> {
    let d = dialect_of(spec, paths)?;
    let text = std::str::from_utf8(main_bytes)
        .map_err(|_| ReasonCode::PathRefused.msg(format!("{} is not valid UTF-8", paths.main)))?;
    // v1.18.0 P4 (RECHECK-P2 R-L1): Apache resolves relative includes
    // against ServerRoot and the probe reads the profile's pidfile, so the
    // main file must keep both as the profile assumes.
    if spec.render == super::apache::RENDER_VHOST {
        let sr = paths.server_root.as_deref().unwrap_or_default();
        super::apache::check_main(&d, text, sr, &paths.pidfile, &paths.defines, &paths.aliases)?;
    }
    let cand_text = std::str::from_utf8(candidate)
        .map_err(|_| ReasonCode::SchemaRefused.msg("the rendered file is not valid UTF-8"))?;
    let live_includes = scan(&d, text)?;
    let candidate_includes = scan(&d, cand_text)?;
    let inc = managed_include(&d, &live_includes, &paths.dir, &[file_name])?.clone();
    let roots = [paths.conf_root.as_str()];
    let live_read: Vec<&str> = paths.live_read.iter().map(String::as_str).collect();
    check_include_roots(&live_includes, &roots, &live_read)?;
    check_include_roots(&candidate_includes, &roots, &live_read)?;
    let mirrors = relative_mirrors(&d, &live_includes, &inc)?
        .into_iter()
        .map(|rel| {
            let live = format!("{}/{}", paths.conf_root, rel);
            (rel, live)
        })
        .collect();
    let managed_rel = paths
        .dir
        .strip_prefix(&format!("{}/", paths.conf_root))
        .filter(|r| crate::fsvtree::relpath_ok(r))
        .ok_or_else(|| {
            ReasonCode::PathRefused.msg("the managed directory is not below the configuration root")
        })?
        .to_string();
    let managed_glob = inc
        .resolved
        .rsplit_once('/')
        .map(|(_, g)| g.to_string())
        .unwrap_or_default();
    // The main file's path below the configuration root (`nginx.conf`;
    // `conf/httpd.conf` for EL httpd): the staged tree keeps it.
    let main_rel = paths
        .main
        .strip_prefix(&format!("{}/", paths.conf_root))
        .map(str::to_string)
        .filter(|b| crate::fsvtree::relpath_ok(b))
        .ok_or_else(|| {
            ReasonCode::PathRefused.msg("the main file is not below the configuration root")
        })?;
    // The rewrite rescans the bytes the pipeline reads when it builds the
    // tree (they may differ from the bytes above if someone edited the main
    // file in between) and finds the managed include again; any doubt
    // refuses the tree.
    let (dd, dir, rel, fname) = (
        d.clone(),
        paths.dir.clone(),
        managed_rel.clone(),
        file_name.to_string(),
    );
    // v1.18.0 P4-R1 (Ubuntu): the variables the service gets from the
    // statically checked envvars are put at the top of the staged main file
    // as `Define` lines, so the validator reads the configuration with the
    // values the service runs with (OS-profile data, never a shell value).
    let prelude = if spec.render == super::apache::RENDER_VHOST {
        super::apache::define_lines(&paths.defines)
    } else {
        String::new()
    };
    let rewrite: Rewrite = Arc::new(move |src: &[u8], tree: &str| {
        let text = std::str::from_utf8(src)
            .map_err(|_| ReasonCode::PathRefused.msg("the main file is not valid UTF-8"))?;
        let incs = scan(&dd, text)?;
        let inc = managed_include(&dd, &incs, &dir, &[fname.as_str()])?;
        rewrite_managed(text, inc, &format!("{}/{}", tree, rel))
            .map(|t| format!("{}{}", prelude, t).into_bytes())
    });
    Ok(Derived {
        live_includes,
        candidate_includes,
        mirrors,
        managed_rel,
        managed_glob,
        main_rel,
        file_name: file_name.to_string(),
        rewrite,
    })
}

/// The include dialect of a config type's renderer on one target.
fn dialect_of(
    spec: &ConfigSpec,
    paths: &ConfigPaths,
) -> std::result::Result<super::include::DialectSpec, String> {
    match spec.render.as_str() {
        super::nginx::RENDER_SERVER => Ok(super::nginx::dialect(&paths.main)),
        super::apache::RENDER_VHOST => match paths.server_root.as_deref() {
            Some(sr) => Ok(super::apache::dialect(sr)),
            None => Err(ReasonCode::PathRefused.msg("the OS profile names no server_root")),
        },
        other => Err(ReasonCode::SchemaRefused.msg(format!("unknown renderer {}", other))),
    }
}

fn config_of<'a>(
    set: &'a PluginSet,
    res: &FrozenResource,
) -> Result<(&'a super::VerifiedPlugin, &'a TypeInfoV2, &'a ConfigSpec)> {
    let (p, t) = set.config_type(&res.type_).ok_or_else(|| {
        SinterError::schema(format!("{}: unknown resource type {}", res.id, res.type_))
    })?;
    let c = t.config.as_ref().expect("a config type");
    Ok((p, t, c))
}

impl Engine {
    /// Observe a config resource (plan, apply and audit; never mutates).
    pub(crate) fn plugin_config_view(&mut self, res: &FrozenResource) -> Result<ConfigView> {
        self.plugin_config_view_for(res, true)
    }

    /// [`Self::plugin_config_view`] with the Apache publication prechecks
    /// (Listen port, proxy modules) on or off. Audit turns them off: they
    /// decide whether an apply may publish, not whether the live state
    /// matches, so a busy port must not turn a drift into an audit error
    /// (P4-R1 real-host finding). Plan and apply keep them.
    pub(crate) fn plugin_config_view_for(
        &mut self,
        res: &FrozenResource,
        publication_prechecks: bool,
    ) -> Result<ConfigView> {
        let set = self.model.plugins.clone().ok_or_else(|| {
            SinterError::schema(format!("{}: unknown resource type {}", res.id, res.type_))
        })?;
        let (plugin, info, spec) = config_of(&set, res)?;
        let catalog = plugin
            .catalog()
            .and_then(|r| set.catalog(r))
            .ok_or_else(|| {
                SinterError::schema(format!(
                    "{}: the catalog of plugin {} is not loaded",
                    res.id,
                    plugin.id()
                ))
            })?;
        let provenance = format!(
            "plugin={}@{} plugin_sha256={} catalog={}@{} catalog_sha256={} registry=first-party",
            plugin.id(),
            plugin.version(),
            plugin.sha256(),
            catalog.id(),
            catalog.version(),
            catalog.sha256()
        );
        let sensitive = res.sensitive || res.derived_sensitive;
        // Literal values only (`{{ }}` refused), defaults applied.
        let values = info
            .check_values(&res.with, &res.id)
            .map_err(|e| SinterError::apply(e.message))?;
        let os = info.os.as_ref().ok_or_else(|| {
            refused(
                ReasonCode::OsUnsupported,
                &res.id,
                "the type has no OS profiles",
            )
        })?;
        let profile = os
            .select(super::osprofile::HostFacts::of(&self.facts))
            .map_err(|m| SinterError::apply(format!("{}: {}", res.id, m)))?;
        info.check_host_paths(&values, profile)
            .map_err(|m| SinterError::apply(format!("{}: {}", res.id, m)))?;
        let paths = spec
            .paths(profile)
            .map_err(|m| SinterError::apply(format!("{}: {}", res.id, m)))?;
        // v1.18.0 P4-R1: the operations this OS uses (profile `ops`).
        let (validator_op, _, _) = spec.ops_for(profile);
        let validator_op = validator_op.to_string();

        let name = match values.get("name") {
            Some(Value::Str(n)) => n.clone(),
            _ => {
                return Err(refused(
                    ReasonCode::SchemaRefused,
                    &res.id,
                    "field name is required",
                ))
            }
        };
        let file_name = spec.file_name(&name);
        let path = format!("{}/{}", paths.dir, file_name);
        if !super::fields::path_syntax_ok(&path) {
            return Err(refused(
                ReasonCode::PathRefused,
                &res.id,
                "the file path is not a normal absolute path",
            ));
        }
        let desired = match spec.render.as_str() {
            super::nginx::RENDER_SERVER => super::nginx::render_server(&values)
                .map_err(|m| refused(ReasonCode::SchemaRefused, &res.id, m))?,
            super::apache::RENDER_VHOST => super::apache::render_vhost(&values)
                .map_err(|m| refused(ReasonCode::SchemaRefused, &res.id, m))?,
            other => {
                return Err(refused(
                    ReasonCode::SchemaRefused,
                    &res.id,
                    format!("unknown renderer {}", other),
                ))
            }
        };
        let main = PublishTarget::observe(&mut self.fs, &paths.main).map_err(|e| {
            refused(
                ReasonCode::ObserveFailed,
                &res.id,
                format!("{}: {}", paths.main, e.msg),
            )
        })?;
        if !main.exists {
            return Err(refused(
                ReasonCode::ObserveFailed,
                &res.id,
                format!(
                    "the main configuration {} does not exist (is the package installed?)",
                    paths.main
                ),
            ));
        }
        // v1.18.0 P4-R1 (OD-A4): the configuration the service reads must be
        // the one Sinter validates; read-only, also in plan and audit.
        let unit_state = match &paths.unit {
            Some(unit) => {
                super::apache_runtime::check_runtime(&mut self.fs, profile, unit, &paths.pidfile)
                    .map_err(|m| SinterError::apply(format!("{}: {}", res.id, m)))?
            }
            None => None,
        };
        let derived = derive_config(spec, &paths, &main.bytes, &file_name, &desired)
            .map_err(|m| SinterError::apply(format!("{}: {}", res.id, m)))?;
        let live = PublishTarget::observe(&mut self.fs, &path).map_err(|e| {
            refused(
                ReasonCode::ObserveFailed,
                &res.id,
                format!("{}: {}", path, e.msg),
            )
        })?;
        if publication_prechecks && spec.render == super::apache::RENDER_VHOST {
            self.apache_prechecks(res, profile, &values, &desired, &live)
                .map_err(|m| SinterError::apply(format!("{}: {}", res.id, m)))?;
        }
        if live.exists && live.nlink != 1 {
            return Err(refused(
                ReasonCode::PathRefused,
                &res.id,
                format!(
                    "{} has {} hard links; Sinter does not replace a managed file that is also reachable under another name",
                    path, live.nlink
                ),
            ));
        }
        let changed = !(live.exists
            && live.bytes == desired
            && live.uid == 0
            && live.gid == 0
            && (live.mode & 0o7777) == spec.mode);
        // Caddy review H-1 / F-C1: after a failed reload the file is already
        // desired, so without this check a later run would report success.
        let runtime = (!changed).then(|| {
            super::probe::load_state_for(
                &mut self.fs,
                &paths.pidfile,
                &live.mtime,
                spec.probe,
                paths.process.as_deref(),
            )
        });
        Ok(ConfigView {
            provenance,
            path,
            desired,
            live,
            mode: spec.mode,
            changed,
            sensitive,
            derived,
            spec: spec.clone(),
            paths,
            validator: validator_op,
            runtime,
            unit_state,
        })
    }

    /// v1.18.0 P4-R1 (OD-A3): what the target must already provide for the
    /// rendered virtual host (read-only, plan and apply): the proxy modules
    /// on a layout that enables modules with links (Sinter never runs
    /// `a2enmod`), and, for every port the file starts to `Listen` on, a
    /// free port (`ss`) that the SELinux policy's default port type allows
    /// (profile data). A bind that still fails later (a race) is WA-10 and
    /// is handled by the restore and the safe start (OD-A1).
    fn apache_prechecks(
        &mut self,
        _res: &FrozenResource,
        profile: &super::osprofile::OsProfile,
        values: &std::collections::BTreeMap<String, Value>,
        desired: &[u8],
        live: &FileState,
    ) -> std::result::Result<(), String> {
        if super::apache::uses_proxy(values) {
            if let Some(mods) = profile.paths.get("mods_enabled") {
                for m in ["proxy.load", "proxy_http.load"] {
                    let p = format!("{}/{}", mods, m);
                    let text = PublishTarget::link_text(&mut self.fs, &p)
                        .map_err(|e| ReasonCode::ObserveFailed.msg(format!("{}: {}", p, e.msg)))?;
                    if text.as_deref() != Some(format!("../mods-available/{}", m).as_str()) {
                        return Err(ReasonCode::PathRefused.msg(format!(
                            "field proxy needs mod_proxy and mod_proxy_http enabled ({} is not the package's link); enable them first, for example with a2enmod proxy proxy_http (Sinter does not run it)",
                            p
                        )));
                    }
                }
            }
        }
        let wanted = super::apache::listen_ports(desired);
        let had = if live.exists {
            super::apache::listen_ports(&live.bytes)
        } else {
            Vec::new()
        };
        let new: Vec<u32> = wanted.into_iter().filter(|p| !had.contains(p)).collect();
        if new.is_empty() {
            return Ok(());
        }
        if !profile.selinux_ports.is_empty() {
            if let Some(p) = new.iter().find(|p| !profile.selinux_ports.contains(p)) {
                return Err(ReasonCode::PathRefused.msg(format!(
                    "Listen {}: the port is not one the SELinux policy lets httpd bind by default (http_port_t: {}); a graceful restart would fail to bind it and stop the service (WA-10). Sinter does not change SELinux; use a listed port",
                    p,
                    profile
                        .selinux_ports
                        .iter()
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
        }
        let ss = profile.paths.get("ss").cloned().ok_or_else(|| {
            ReasonCode::PathRefused.msg("field listen needs the OS profile's ss path (port check)")
        })?;
        let busy = super::apache_runtime::read_listening(&mut self.fs, &ss)?;
        if let Some(p) = new.iter().find(|p| busy.contains(p)) {
            return Err(ReasonCode::PathRefused.msg(format!(
                "Listen {}: the port is already listened on (by this or another service); a graceful restart that cannot bind it stops the service (WA-10), so Sinter refuses before publishing",
                p
            )));
        }
        Ok(())
    }

    /// `dispatch_resource` for a config type (plan and apply).
    pub(crate) fn run_plugin_config(&mut self, res: &FrozenResource) -> Result<ResourceResult> {
        // C1, again here before anything is observed (the run-level gate
        // refused an unattested validator or an unallowed handler already).
        if let Some(set) = self.model.plugins.clone() {
            let missing = super::run::unallowed_mutations(&set, res);
            if !missing.is_empty() {
                return Err(SinterError::schema(format!(
                    "{}: resource type {} needs operations the trust file does not attest or allow: {}",
                    res.id,
                    res.type_,
                    missing.join(", ")
                )));
            }
        }
        let v = self.plugin_config_view(res)?;
        let sensitive = v.sensitive;
        if !v.changed && !v.reload_pending() {
            // AUDIT-P3 M-3: with no running master the running configuration
            // is not confirmed, so the result is never "verified".
            let stopped = matches!(v.runtime, Some(LoadState::NotRunning { .. }));
            let mut r = result(
                res,
                sensitive,
                Execution::Succeeded,
                Change::None,
                if stopped {
                    Verification::NotPerformed
                } else {
                    Verification::Verified
                },
            );
            r.reason = Some(if stopped {
                "the Sinter-owned configuration file already has the desired bytes and metadata, but the service is not running, so the running configuration was not confirmed (the service reads the file when it starts; Sinter does not start it)".into()
            } else {
                "the Sinter-owned configuration file already has the desired bytes and metadata"
                    .into()
            });
            r.notes.push(format!(
                "{} file={} unchanged=yes runtime={}",
                v.provenance,
                v.path,
                v.runtime
                    .as_ref()
                    .map_or("not-checked".to_string(), |l| l.describe())
            ));
            return Ok(r);
        }
        if !v.changed {
            // Reload pending: no file is written; the run re-validates the
            // live tree (apply) and notifies the handler, whose effect probe
            // decides. Reported as a change so the notification fires.
            let runtime = v.runtime.as_ref().map(|l| l.describe()).unwrap_or_default();
            if self.opts.mode == Mode::Plan {
                let mut r = result(
                    res,
                    sensitive,
                    Execution::Succeeded,
                    Change::Changed,
                    Verification::NotPerformed,
                );
                r.reason = Some(format!(
                    "reload pending: the file already has the desired bytes, but the running service has not loaded it ({})",
                    runtime
                ));
                r.notes.push(format!(
                    "{} file={} reload_pending=yes would_validate={} would_publish=none reload=handler {}",
                    v.provenance, v.path, v.validator, v.spec.handler
                ));
                return Ok(r);
            }
            let set = self.model.plugins.clone().expect("checked above");
            let (plugin, _, spec) = config_of(&set, res)?;
            let catalog = plugin
                .catalog()
                .and_then(|r| set.catalog(r))
                .expect("checked in the view");
            let validator = catalog.op(&v.validator).ok_or_else(|| {
                SinterError::schema(format!(
                    "{}: validator {} is not in the catalog",
                    res.id, v.validator
                ))
            })?;
            self.keep_service_before(&v, plugin.id());
            let (mut r, plan) = apply_view_with_restore(&mut self.fs, res, &v, validator, true)?;
            // AUDIT-P3 L-4: a file changed after the view makes the pipeline
            // publish; its restore plan waits like any other.
            if let Some(plan) = plan {
                self.stack_restore(res, plugin.id(), &spec.handler, plan);
            }
            r.change = Change::Changed;
            r.reason = Some(format!(
                "reload pending: nothing was written; the live tree was validated again and the handler is notified ({})",
                runtime
            ));
            r.notes.push("reload_pending=yes".to_string());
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
            r.diff = Some(crate::diff::content_diff(
                v.live.exists.then_some(v.live.bytes.as_slice()),
                &v.desired,
                sensitive,
            ));
            r.notes.push(format!(
                "{} file={} would_validate={} would_publish={} reload=on-change (handler {})",
                v.provenance,
                v.path,
                v.validator,
                if v.live.exists { "replace" } else { "new" },
                v.spec.handler
            ));
            if v.live.exists && v.live.bytes == v.desired {
                r.notes.push(format!(
                    "only the metadata differs (mode {:o}, owner {}:{}; wanted {:o}, 0:0)",
                    v.live.mode & 0o7777,
                    v.live.uid,
                    v.live.gid,
                    v.mode
                ));
            }
            return Ok(r);
        }
        // Apply: the managed-publication pipeline.
        let set = self.model.plugins.clone().expect("checked above");
        let (plugin, _, spec) = config_of(&set, res)?;
        let catalog = plugin
            .catalog()
            .and_then(|r| set.catalog(r))
            .expect("checked in the view");
        let validator = catalog.op(&v.validator).ok_or_else(|| {
            SinterError::schema(format!(
                "{}: validator {} is not in the catalog",
                res.id, v.validator
            ))
        })?;
        self.keep_service_before(&v, plugin.id());
        let (r, plan) = apply_view_with_restore(&mut self.fs, res, &v, validator, false)?;
        // OD-P4: the restore plan waits in controller memory for the handlers
        // this resource notifies; a failed or undecided reload restores it.
        if let Some(plan) = plan {
            self.stack_restore(res, plugin.id(), &spec.handler, plan);
        }
        Ok(r)
    }

    /// OD-A1 condition 1: the unit state at the first view of this run,
    /// before anything was published (apply only; never replaced). The
    /// earlier resources of the run that acted and may have changed the
    /// service are kept with it (AUDIT-P4R1 L-1).
    fn keep_service_before(&mut self, v: &ConfigView, plugin: &str) {
        if let (Some(unit), Some(u)) = (&v.paths.unit, &v.unit_state) {
            if self.service_before.contains_key(unit) {
                return;
            }
            self.service_before.insert(unit.clone(), u.clone());
            if let Some(ids) = self.earlier_steps_not_known_safe(plugin) {
                self.service_before_unsure.insert(unit.clone(), ids);
            }
        }
    }

    /// Keep a restore plan only under the notified handlers that run the
    /// type's own probe handler (plugin of the type, op = the config
    /// handler). A plan stacked under any other handler (another plugin's,
    /// a service or command handler) would never be taken by a probe and
    /// would be restored without a reload after the service loaded the
    /// files (RECHECK-P3 R-M1).
    fn stack_restore(
        &mut self,
        res: &FrozenResource,
        plugin_id: &str,
        handler_op: &str,
        plan: super::publish::RestorePlan,
    ) {
        for h in &res.notify {
            let probe_handler = self
                .model
                .handler_index
                .get(h)
                .and_then(|&i| self.model.handlers[i].plugin_op.as_ref())
                .is_some_and(|(p, op)| p == plugin_id && op == handler_op);
            if probe_handler {
                self.config_restores
                    .entry(h.clone())
                    .or_default()
                    .push((res.id.clone(), plan.clone()));
            }
        }
    }
}

/// Apply one observed config resource through the pipeline and map the
/// outcome to a resource result (generic over the target, so the mapping is
/// tested with a scripted target).
#[cfg(test)]
pub(crate) fn apply_view<T: PublishTarget>(
    t: &mut T,
    res: &FrozenResource,
    v: &ConfigView,
    validator: &super::VerifiedOp,
    revalidate: bool,
) -> Result<ResourceResult> {
    apply_view_with_restore(t, res, v, validator, revalidate).map(|(r, _)| r)
}

/// [`apply_view`] and, when files were published, the restore plan of
/// OD-P4 (controller memory only).
pub(crate) fn apply_view_with_restore<T: PublishTarget>(
    t: &mut T,
    res: &FrozenResource,
    v: &ConfigView,
    validator: &super::VerifiedOp,
    revalidate: bool,
) -> Result<(ResourceResult, Option<publish::RestorePlan>)> {
    let sensitive = v.sensitive;
    let d = &v.derived;
    let inputs = Inputs {
        candidates: vec![Candidate {
            path: v.path.clone(),
            bytes: v.desired.clone(),
            uid: Some(0),
            gid: Some(0),
            mode: Some(v.mode),
            includes: Vec::new(),
            tree_rel: Some(format!("{}/{}", d.managed_rel, d.file_name)),
        }],
        tree: Some(TreePlan {
            root: v.paths.conf_root.clone(),
            main_rel: d.main_rel.clone(),
            main_path: v.paths.main.clone(),
            rewrite: d.rewrite.clone(),
            mirrors: d.mirrors.clone(),
            managed_dir: v.paths.dir.clone(),
            managed_rel: d.managed_rel.clone(),
            managed_glob: d.managed_glob.clone(),
            link_source: v.paths.link_source.clone(),
        }),
        validator: Some(validator),
        managed_roots: vec![v.paths.dir.clone(), v.paths.conf_root.clone()],
        live_includes: d.live_includes.clone(),
        candidate_includes: d.candidate_includes.clone(),
        sensitive,
        revalidate,
    };
    let out = publish::run(t, &inputs);
    let plan = publish::RestorePlan::of(&inputs, &out);
    let mut notes = vec![format!(
        "{} file={} validated={} published={}",
        v.provenance,
        v.path,
        if out.validated { "yes" } else { "no" },
        if out.published.is_empty() {
            "none".to_string()
        } else {
            out.published.join(",")
        }
    )];
    notes.extend(out.notes.iter().cloned());
    if !out.leftovers.is_empty() {
        notes.push(format!(
            "left on the target (the next apply refuses until it is removed): {}",
            out.leftovers.join(", ")
        ));
    }
    if !out.pre_images.is_empty() {
        notes.push(format!(
            "pre-image of {} kept in controller memory for this run only (restored when the reload fails, is not confirmed or does not take place, unless someone else changed the file; OD-P4)",
            out.pre_images
                .iter()
                .map(|p| p.path.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let fail_msg = |o: &publish::Outcome| {
        format!(
            "{}: {}{}",
            res.id,
            o.reason.clone().unwrap_or_default(),
            if o.leftovers.is_empty() {
                String::new()
            } else {
                format!(" (left on the target: {})", o.leftovers.join(", "))
            }
        )
    };
    match out.status {
        publish::Status::Unchanged if revalidate && !out.validated => {
            Err(SinterError::apply(format!(
                "{}: the live tree was not validated again before the pending reload",
                res.id
            )))
        }
        publish::Status::Unchanged => {
            let mut r = result(
                res,
                sensitive,
                Execution::Succeeded,
                Change::None,
                Verification::Verified,
            );
            r.reason = Some("unchanged when the pipeline observed it".into());
            r.notes = notes;
            Ok((r, plan.clone()))
        }
        publish::Status::Published => {
            let mut r = result(
                res,
                sensitive,
                Execution::Succeeded,
                Change::Changed,
                Verification::Verified,
            );
            r.notes = notes;
            Ok((r, plan.clone()))
        }
        publish::Status::Failed => {
            let e = SinterError::apply(fail_msg(&out));
            Err(match out.change {
                publish::Change::Changed => e.changed(),
                publish::Change::Possible => e.possible(),
                publish::Change::None => e,
            })
        }
        publish::Status::Indeterminate => {
            let e = SinterError::indeterminate(fail_msg(&out));
            Err(match out.change {
                publish::Change::Changed => e.changed(),
                _ => e.possible(),
            })
        }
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

/// The config spec whose handler is `op` in plugin `plugin_id`, if any: a
/// plugin handler of that operation runs with the spec's effect probe.
pub(crate) fn probe_spec_for_handler<'a>(
    set: &'a PluginSet,
    plugin_id: &str,
    op: &str,
) -> Option<(&'a TypeInfoV2, &'a ConfigSpec)> {
    let p = set.plugins().iter().find(|p| p.id() == plugin_id)?;
    let v2 = p.v2()?;
    v2.types.values().find_map(|t| {
        t.config
            .as_ref()
            .filter(|c| c.handler == op)
            .map(|c| (t, c))
    })
}

/// The mutate-class operations a config resource needs that the trust file
/// does not attest (validator) or allow (handler).
pub(crate) fn unattested_config_ops(set: &PluginSet, res: &FrozenResource) -> Option<Vec<String>> {
    let (p, t) = set.config_type(&res.type_)?;
    let c = t.config.as_ref()?;
    let Some(catalog) = p.catalog().and_then(|r| set.catalog(r)) else {
        return Some(vec!["(the catalog is not loaded)".to_string()]);
    };
    let mut out = Vec::new();
    // v1.18.0 P4-R1: the operations of every supported OS profile (`ops`);
    // the target is not known when this gate runs.
    let mut validators = vec![c.validator.clone()];
    let mut handlers = vec![c.handler.clone()];
    if let Some(os) = t.os.as_ref() {
        for p in os.supported() {
            let (v, h, _) = c.ops_for(p);
            validators.push(v.to_string());
            handlers.push(h.to_string());
        }
    }
    validators.sort();
    validators.dedup();
    handlers.sort();
    handlers.dedup();
    for v in &validators {
        if !catalog.op(v).is_some_and(|o| o.is_enabled()) {
            out.push(format!("{} (validator: attested_validator)", v));
        }
    }
    for h in &handlers {
        if !catalog.op(h).is_some_and(|o| o.is_enabled()) {
            out.push(format!("{} (handler: allowed_mutate)", h));
        }
    }
    Some(out)
}

/// v1.18.0 P4-R1: for a plugin handler that is a config type's handler, the
/// per-OS variants (profile `ops`) the trust file does not allow; `None`
/// when the handler is not a config type's.
pub(crate) fn unallowed_handler_variants(
    set: &PluginSet,
    plugin_id: &str,
    op: &str,
) -> Option<Vec<String>> {
    let (info, spec) = probe_spec_for_handler(set, plugin_id, op)?;
    let p = set.plugins().iter().find(|p| p.id() == plugin_id)?;
    let catalog = p.catalog().and_then(|r| set.catalog(r))?;
    let mut out: Vec<String> = info
        .os
        .as_ref()
        .map(|os| {
            os.supported()
                .map(|pr| spec.ops_for(pr).1.to_string())
                .filter(|h| {
                    !catalog
                        .op(h)
                        .is_some_and(|o| o.is_handler() && o.is_enabled())
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out.dedup();
    Some(out)
}

/// Load-time rule (v1.18.0 P3): a config resource must notify a `plugin`
/// handler of its type's handler operation, so a changed file is reloaded
/// (and the reload's effect probed) in the same run. Without it the file
/// would be published and never take effect.
pub(crate) fn check_config_notify(
    set: Option<&PluginSet>,
    resources: &[FrozenResource],
    handlers: &[crate::model::FrozenHandler],
) -> Result<()> {
    let Some(set) = set else {
        return Ok(());
    };
    for r in resources {
        let Some((p, t)) = set.config_type(&r.type_) else {
            continue;
        };
        let c = t.config.as_ref().expect("a config type");
        let ok = r.notify.iter().any(|n| {
            handlers.iter().any(|h| {
                &h.id == n
                    && h.plugin_op
                        .as_ref()
                        .is_some_and(|(pid, op)| pid == p.id() && op == &c.handler)
            })
        });
        if !ok {
            return Err(ReasonCode::SchemaRefused.schema_error(format!(
                "{}: resource type {} must notify a plugin handler of operation {} (handlers: - {{ id: <id>, type: plugin, plugin: {}, op: {} }}, then notify: [<id>]); otherwise a changed file would never be reloaded",
                r.id, r.type_, c.handler, p.id(), c.handler
            )));
        }
    }
    Ok(())
}

/// The audit view of a config resource: `(compliant, details, reason)`.
pub(crate) fn audit_summary(v: &ConfigView) -> (bool, Vec<(String, String, String)>, String) {
    let mut details = Vec::new();
    if !v.live.exists {
        details.push((
            "file".to_string(),
            "absent".to_string(),
            "present".to_string(),
        ));
    } else {
        if v.live.bytes != v.desired {
            details.push((
                "content".to_string(),
                format!("{} bytes (differs)", v.live.bytes.len()),
                format!("{} bytes", v.desired.len()),
            ));
        }
        if (v.live.mode & 0o7777) != v.mode {
            details.push((
                "mode".to_string(),
                format!("{:04o}", v.live.mode & 0o7777),
                format!("{:04o}", v.mode),
            ));
        }
        if v.live.uid != 0 || v.live.gid != 0 {
            details.push((
                "owner".to_string(),
                format!("{}:{}", v.live.uid, v.live.gid),
                "0:0".to_string(),
            ));
        }
        // OD-C9 / WA-08: audit is compliant only when the running service
        // is shown to run the file; not loaded, undecidable and not running
        // are drift on `runtime` (a file that matches on disk proves nothing
        // about the running configuration).
        if v.reload_pending() || matches!(v.runtime, Some(LoadState::NotRunning { .. })) {
            details.push((
                "runtime".to_string(),
                v.runtime.as_ref().map(|l| l.describe()).unwrap_or_default(),
                "loaded by the running service".to_string(),
            ));
        }
    }
    (
        details.is_empty(),
        details,
        format!(
            "{} file={} observed=file,main,includes runtime={}",
            v.provenance,
            v.path,
            v.runtime
                .as_ref()
                .map_or("not-checked (file differs)".to_string(), |l| l.describe())
        ),
    )
}
