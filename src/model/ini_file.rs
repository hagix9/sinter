//! Load-time checks of `ini_file` (the shape of a declaration and its
//! static `path`).
//!
//! An `ini_file` owns its path: all managed keys of one file are declared
//! in one resource, so a second `ini_file`, a whole-path resource (`file`,
//! `template`, `directory`, `link`, `systemd_timer`, `sysctl`), a
//! `dnf_repository`, a `file_merge` or a native type's own file (`timezone`,
//! `locale`, `kernel_module`) on the same path is a load-time conflict. The
//! caller records the path in the recipe's path owners.

use super::{
    mode_is_expression, require_optional_mode, require_static_string_field, staged, staged_field,
    static_string, validate_path, validate_with_fields, value_may_be_sensitive,
    value_references_sensitive_var, Declaration, FrozenResource, RawResource, Stage, Tolerance,
};
use crate::error::{Result, SinterError};
use crate::expressions::Scope;
use crate::ini_file::{IniSpec, FIELDS};
use crate::value::Value;
use std::collections::{BTreeMap, BTreeSet};

fn check_owner_group(with: &BTreeMap<String, Value>, ctx: &str) -> Result<()> {
    for key in ["owner", "group"] {
        match with.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::Str(s)) if !s.is_empty() && !crate::value::has_nul(s) => {}
            Some(_) => {
                return Err(SinterError::schema(format!("{}: invalid {}", ctx, key)));
            }
        }
    }
    Ok(())
}

/// v1.22.0 (safe-system-config-edit §3.4): DNF, RPM, APT and
/// NetworkManager configuration are ordinary partial edits; the content rule
/// package-trust decides at plan and apply, and the generic rules (one owner
/// per path, symlink and parent checks, partial-edit limits) apply as to any
/// path.
fn check_path(path: &str, ctx: &str) -> Result<()> {
    validate_path(path).map_err(|e| SinterError::schema(format!("{}: {}", ctx, e.message)))
}

/// Declaration-level shape check: unknown fields, wrong types and bad
/// literal values. A `value` that carries `{{ ... }}` is judged when it is
/// known.
pub(super) fn check_shape(d: &Declaration, sensitive_var_names: &BTreeSet<String>) -> Result<()> {
    let ctx = &d.id;
    let field_sensitive = |key: &str| {
        d.sensitive
            || d.with
                .get(key)
                .is_some_and(|v| value_may_be_sensitive(v, sensitive_var_names))
    };
    validate_with_fields(&d.with, FIELDS, ctx)?;
    require_static_string_field(&d.with, "path", ctx, field_sensitive("path"))?;
    if let Some(Value::Str(p)) = d.with.get("path") {
        if !crate::expressions::has_interpolation(p) {
            check_path(p, ctx)?;
        }
    }
    require_optional_mode(
        &d.with,
        ctx,
        d.sensitive
            || d.with
                .get("mode")
                .is_some_and(|v| value_references_sensitive_var(v, sensitive_var_names)),
    )?;
    check_owner_group(&d.with, ctx)?;
    IniSpec::check(&d.with, ctx, true).map(|_| ())
}

/// Resolve the static `path` of one `ini_file` and check the declaration.
/// The engine evaluates and checks the fields again when the resource runs.
pub(super) fn freeze_fields(
    r: &RawResource,
    scope: &Scope,
    ctx: &str,
    fr: &mut FrozenResource,
    sensitive_vars: &BTreeSet<String>,
    stage: &mut Stage,
    tol: &Tolerance,
) -> Result<()> {
    let path_sensitive = r.sensitive
        || r.with
            .get("path")
            .is_some_and(|v| value_may_be_sensitive(v, sensitive_vars));
    staged(stage, Stage::ValueFree, || {
        validate_with_fields(&r.with, FIELDS, ctx)?;
        if mode_is_expression(&r.with) {
            // Checked by `static_values`.
        } else if let Some(Value::Str(s)) = r.with.get("mode") {
            crate::paths::parse_mode(s).map_err(|e| {
                if r.sensitive {
                    SinterError::schema(format!("{}: invalid mode", ctx))
                } else {
                    SinterError::schema(format!("{}: {}", ctx, e.message))
                }
            })?;
        }
        check_owner_group(&r.with, ctx)?;
        IniSpec::check(&r.with, ctx, true).map(|_| ())
    })?;
    fr.path = staged_field(stage, tol, "path", || {
        let path = static_string(&r.with, "path", scope, ctx, true, path_sensitive)?;
        check_path(&path, ctx)?;
        Ok(path)
    })?;
    Ok(())
}
