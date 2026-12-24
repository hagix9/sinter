//! Plan, apply and audit of `ini_file`.
//!
//! The file is observed with the partial-edit helpers (the `file`
//! resource's parent gate, no symlink followed, a second hard link refused,
//! bounded size), the decision is made by the pure [`crate::ini_file`]
//! code, and a change is published through the `file` resource's own
//! publication path ([`Engine::partial_publish`]): the same parent checks,
//! staging, atomic replacement, identity and content re-check, metadata
//! rules (an existing file keeps its owner, group, mode and SELinux label
//! unless the recipe declares them) and verification. Nothing here writes
//! on its own.

use std::collections::BTreeMap;

use crate::audit::{AuditDriftDetail, AuditResourceResult, AuditResourceStatus};
use crate::engine::{Engine, Mode};
use crate::error::{ErrorKind, Result, SinterError};
use crate::expressions::EvalVal;
use crate::ini_file::{self as ini, Drift, IniSpec};
use crate::inifile;
use crate::model::FrozenResource;
use crate::paths::mode_to_string;
use crate::resources::PARTIAL_EDIT_MAX_BYTES;
use crate::result::{DiffBody, ResourceResult};
use crate::targetfs::{ObjKind, Observed, Stat};
use crate::value::Value;

pub(crate) fn evaluated_spec(
    res: &FrozenResource,
    vals: &BTreeMap<String, EvalVal>,
) -> Result<IniSpec> {
    let plain = crate::timer_engine::plain_values(vals)?;
    IniSpec::check(&plain, &res.id, false)?.ok_or_else(|| {
        SinterError::apply(format!(
            "{}: ini_file fields are not fully evaluated",
            res.id
        ))
    })
}

fn any_sensitive(res: &FrozenResource, vals: &BTreeMap<String, EvalVal>) -> bool {
    res.sensitive || res.derived_sensitive || vals.values().any(|v| v.sensitive)
}

fn missing_path(res: &FrozenResource) -> SinterError {
    SinterError::schema(format!("{}: ini_file resource missing path", res.id))
}

/// A refusal as the resource's error. Refusals built by this type name
/// rules, line numbers, the path and section and key names only; for a
/// resource declared `sensitive: true` even those are withheld.
fn refused(res: &FrozenResource, why: &str) -> String {
    if res.sensitive {
        format!(
            "{}: ini_file was refused (details withheld: the resource is sensitive)",
            res.id
        )
    } else {
        format!("{}: {}", res.id, why)
    }
}

fn decide_on(
    spec: &IniSpec,
    path: &str,
    bytes: Option<&[u8]>,
    audit: bool,
) -> std::result::Result<ini::Decision, String> {
    let text = match bytes {
        None => None,
        Some(b) => Some(
            inifile::check_text(b, PARTIAL_EDIT_MAX_BYTES)
                .map_err(|e| format!("{} is not read: {}", path, e.0))?,
        ),
    };
    if audit {
        ini::audit(spec, path, text)
    } else {
        ini::decide(spec, path, text)
    }
}

impl Engine {
    pub(crate) fn run_ini_file(
        &mut self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
    ) -> Result<ResourceResult> {
        let path = res.path.clone().ok_or_else(|| missing_path(res))?;
        let vals = self.eval_with(res, item)?;
        let declared_sensitive = any_sensitive(res, &vals);
        if declared_sensitive {
            // What the filesystem layer refuses from here on names no path
            // or uid either (the dispatcher resets this).
            self.fs.set_redact(true);
        }
        let spec = evaluated_spec(res, &vals)?;
        let (stat, bytes) = self.partial_observe(res, &path)?;
        let decision = match decide_on(&spec, &path, bytes.as_deref(), false) {
            Ok(d) => d,
            Err(why) => {
                // Plan sees the file as it is now. When an earlier planned
                // change can alter it, apply decides.
                if self.opts.mode == Mode::Plan {
                    if let Some(earlier) = self.planned.affecting(&path) {
                        return Err(SinterError::unknown(if res.sensitive {
                            format!("deferred to apply ({})", earlier)
                        } else {
                            format!("deferred to apply: {} ({})", why, earlier)
                        }));
                    }
                }
                return Err(SinterError::apply(refused(res, &why)));
            }
        };
        let sensitive = declared_sensitive || decision.credentials;
        let mut r = self.partial_publish(
            res,
            &path,
            stat,
            bytes.as_deref(),
            &vals,
            decision.new_content.map(String::into_bytes),
            sensitive,
            None,
        )?;
        r.sensitive = r.sensitive || sensitive;
        // What is shown is the managed keys only (old and new value of each
        // that differs): a line of the file this resource does not manage is
        // never displayed. A redacted or summary diff stays as it is.
        if let Some(diff) = r.diff.as_mut() {
            if matches!(diff.body, DiffBody::Text { .. }) {
                diff.body = if sensitive {
                    DiffBody::Redacted
                } else {
                    let side = |pick: fn(&Drift) -> &String| -> Vec<String> {
                        decision
                            .drift
                            .iter()
                            .map(|d| crate::diff::sanitize_line(&format!("{}: {}", d.0, pick(d))))
                            .collect()
                    };
                    DiffBody::Text {
                        removed: side(|d| &d.1),
                        added: side(|d| &d.2),
                    }
                };
            }
        }
        Ok(r)
    }
}

fn audit_result(
    res: &FrozenResource,
    status: AuditResourceStatus,
    sensitive: bool,
    reason: Option<String>,
) -> AuditResourceResult {
    AuditResourceResult {
        id: res.id.clone(),
        type_: res.type_.clone(),
        origin: res.origin.clone(),
        status,
        sensitive,
        details: Vec::new(),
        reason,
        loop_index: res.loop_index,
        name: None,
        seen: None,
        want: None,
    }
}

fn detail(dimension: &str, observed: String, desired: String, sensitive: bool) -> AuditDriftDetail {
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

/// A failed step of the audit: an unknown value means the resource is not
/// auditable; everything else is an error, never drift and never absence.
fn audit_failure(res: &FrozenResource, sensitive: bool, e: &SinterError) -> AuditResourceResult {
    let status = if e.kind == ErrorKind::Unknown {
        AuditResourceStatus::NotAuditable
    } else {
        AuditResourceStatus::Error
    };
    let reason = if sensitive {
        "observation failed (details redacted)".to_string()
    } else {
        e.message.clone()
    };
    audit_result(res, status, sensitive, Some(reason))
}

fn audit_stat(engine: &mut Engine, path: &str) -> Result<Stat> {
    match engine.fs.observed_stat(path)? {
        Observed::Value(st) if st.kind == ObjKind::File => Ok(st),
        Observed::Value(_) | Observed::ParentAbsent | Observed::Gone => Err(SinterError::apply(
            format!("{} changed while it was observed", path),
        )),
        Observed::Refused(e) => Err(SinterError::apply(format!(
            "{} was not observed: Sinter's parent path check refuses it ({})",
            path, e.message
        ))),
    }
}

/// Audit an `ini_file`: drift per managed key, and the declared metadata.
/// Every other byte of the file is never drift. Every refusal (symlink,
/// hard link, oversized or unreadable file, a managed section that cannot
/// be read with certainty) is an error, never drift. Reads only.
pub(crate) fn audit_ini_file(
    engine: &mut Engine,
    res: &FrozenResource,
    item: Option<&EvalVal>,
    sensitive: bool,
) -> AuditResourceResult {
    let Some(path) = res.path.clone() else {
        return audit_failure(res, sensitive, &missing_path(res));
    };
    let vals = match engine.eval_with(res, item) {
        Ok(v) => v,
        Err(e) => return audit_failure(res, sensitive, &e),
    };
    let sensitive = sensitive || any_sensitive(res, &vals);
    let spec = match evaluated_spec(res, &vals) {
        Ok(s) => s,
        Err(e) => return audit_failure(res, sensitive, &e),
    };
    let current = match crate::audit::audit_partial_read(engine, &path) {
        Ok(c) => c,
        Err(e) => return audit_failure(res, sensitive, &e),
    };
    let decision = match decide_on(&spec, &path, current.as_deref(), true) {
        Ok(d) => d,
        Err(why) => {
            let e = SinterError::apply(refused(res, &why));
            return audit_failure(res, sensitive, &e);
        }
    };
    let sensitive = sensitive || decision.credentials;
    let withheld = engine.fs.content_withheld(&path);
    let mut details: Vec<AuditDriftDetail> = decision
        .drift
        .into_iter()
        .map(|(dim, observed, desired)| {
            // DESIGN §63.3: in a directory other accounts can write to, what
            // the file holds is never shown.
            let observed = if withheld {
                "[not shown: the file is in a directory other accounts can write to]".to_string()
            } else {
                observed
            };
            detail(&dim, observed, desired, sensitive)
        })
        .collect();

    // Declared metadata of an existing file only: an undeclared dimension is
    // never compared.
    if current.is_some()
        && ["owner", "group", "mode"]
            .iter()
            .any(|k| !matches!(vals.get(*k).map(|v| &v.val), None | Some(Some(Value::Null))))
    {
        let stat = match audit_stat(engine, &path) {
            Ok(s) => s,
            Err(e) => return audit_failure(res, sensitive, &e),
        };
        let meta = match engine.file_meta(res, &vals, ObjKind::File, sensitive) {
            Ok(m) => m,
            Err(e) => return audit_failure(res, sensitive, &e),
        };
        if let (true, Some(uid)) = (meta.manage_owner, meta.owner_uid) {
            if stat.uid != uid {
                details.push(detail(
                    "owner",
                    stat.uid.to_string(),
                    uid.to_string(),
                    sensitive,
                ));
            }
        }
        if let (true, Some(gid)) = (meta.manage_group, meta.group_gid) {
            if stat.gid != gid {
                details.push(detail(
                    "group",
                    stat.gid.to_string(),
                    gid.to_string(),
                    sensitive,
                ));
            }
        }
        if let (true, Some(mode)) = (meta.manage_mode, meta.mode) {
            if (stat.mode & 0o7777) != mode {
                details.push(detail(
                    "mode",
                    mode_to_string(stat.mode & 0o7777),
                    mode_to_string(mode),
                    sensitive,
                ));
            }
        }
    }

    if details.is_empty() {
        audit_result(
            res,
            AuditResourceStatus::Compliant,
            sensitive,
            Some("the managed keys match the desired state".to_string()),
        )
    } else {
        let mut r = audit_result(res, AuditResourceStatus::Drift, sensitive, None);
        r.details = details;
        r
    }
}
