//! The values of a recipe that are known before anything is contacted
//! (v1.20.0; DESIGN §7.10). `validate`, `plan` and `apply` refuse here what
//! would otherwise fail on the first host: a misspelled `state` that comes
//! from a loop item, a key an item does not have, a `mode` that is no mode.
//!
//! This is an added layer. Nothing a run checks is removed, and a resource
//! is refused here only for what makes every run of it fail:
//!
//! * a `when` that is false whatever the hosts report: the resource is
//!   skipped, so its values are not judged (the skip contract is unchanged);
//! * a `when` that is true whatever the hosts report: a value that cannot be
//!   evaluated (a missing key, a type error) is refused, and so is a value
//!   the type does not accept;
//! * any other `when` (it reads a fact, a probe, a register or a resource
//!   result, or cannot be evaluated): a value that cannot be evaluated is
//!   left to the run, which evaluates it only when the `when` is true there;
//!   a value that is known and not accepted is refused, as the same text
//!   written as a literal is.
//!
//! A `when` that itself fails to evaluate stays the resource's error in plan
//! and apply (OD-W2); it is never read as false. No message holds a value.

use super::*;
use std::cell::Cell;

/// Most problems listed by one refusal (Owner decision P1-OD-07).
const MAX_LISTED: usize = 20;

/// What the `when` of a resource is in every run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Condition {
    True,
    False,
    /// Only a run decides (or reports it as an error).
    Open,
}

/// The declared variables with their values, and the optional ones without.
type Known<'a> = (&'a BTreeMap<String, EvalVal>, &'a BTreeSet<String>);

#[derive(Default)]
pub(super) struct StaticChecks {
    listed: Vec<String>,
    total: usize,
    /// The work allowed for these checks is used up: the rest is left to the
    /// run. A recipe is never refused for being large here.
    exhausted: bool,
    /// Work left for the whole load.
    work: Option<usize>,
}

impl StaticChecks {
    /// Check one resource. `Ok`: the settled value of its `mode` expression
    /// (`None` when it has none or the value is not settled). `known` is
    /// `None` for a structure-only check, which judges no variable's value:
    /// what rests on the loop item alone is still checked.
    pub(super) fn check(
        &mut self,
        r: &FrozenResource,
        known: Option<Known<'_>>,
    ) -> Result<Option<Value>> {
        // A plugin's own types and the resources a plugin expands into are
        // judged by the plugin rules, and some of the latter run only on
        // some systems.
        if self.exhausted
            || r.plugin_origin.is_some()
            || crate::plugin::run::is_plugin_type(&r.type_)
        {
            return unsettled_mode(r);
        }
        let (out, left) =
            crate::expressions::with_own_eval_budget(self.work, || check_one(r, known));
        self.work = Some(left);
        if left == 0 {
            self.exhausted = true;
            return unsettled_mode(r);
        }
        out
    }

    pub(super) fn record(&mut self, message: String) {
        self.total += 1;
        if self.listed.len() < MAX_LISTED {
            self.listed.push(message);
        }
    }

    /// One problem is reported by its own message; several as a numbered list
    /// on one line: an error is printed with its line breaks escaped, so that
    /// text from a recipe cannot look like a line of its own.
    pub(super) fn finish(self) -> Result<()> {
        match self.total {
            0 => Ok(()),
            1 => Err(SinterError::schema(self.listed.concat())),
            n => {
                let more = if n > self.listed.len() {
                    format!(", the first {} are listed", self.listed.len())
                } else {
                    String::new()
                };
                Err(SinterError::schema(format!(
                    "{} resources have values that are not accepted{}: {}",
                    n,
                    more,
                    self.listed
                        .iter()
                        .enumerate()
                        .map(|(i, m)| format!("({}) {m}", i + 1))
                        .collect::<Vec<_>>()
                        .join("; ")
                )))
            }
        }
    }
}

/// A resource these checks do not judge. A `mode` expression that nothing
/// checked must not run, so it is refused rather than left open.
fn unsettled_mode(r: &FrozenResource) -> Result<Option<Value>> {
    if r.mode_is_expression() {
        return Err(SinterError::schema(format!(
            "{}: mode could not be resolved before connecting: the recipe needs too much \
             evaluation; write the mode as a literal",
            r.id
        )));
    }
    Ok(None)
}

fn check_one(r: &FrozenResource, known: Option<Known<'_>>) -> Result<Option<Value>> {
    let item = r.loop_item.as_ref().map(|v| EvalVal::known(v.clone()));
    let seen = Cell::new(false);
    let scope = Scope {
        vars: known.map(|k| k.0),
        absent_vars: known.map(|k| k.1),
        item: item.as_ref(),
        unresolved: Some(&seen),
        ..Scope::empty()
    };
    let condition = condition(r, &scope);
    if condition == Condition::False {
        return Ok(None);
    }
    let sensitive = r.sensitive || r.derived_sensitive;
    let mut vals: BTreeMap<String, EvalVal> = BTreeMap::new();
    for (k, v) in &r.with {
        seen.set(false);
        match eval_value_interpolated(v, &scope) {
            Ok(ev) => {
                vals.insert(k.clone(), ev);
            }
            // Something only a run knows was read: there it may be
            // evaluated differently.
            Err(_) if seen.get() || condition == Condition::Open => {
                vals.insert(k.clone(), EvalVal::unknown());
            }
            // Declared nowhere in this recipe: a component that another
            // recipe includes is validated on its own this way. A run still
            // refuses the resource.
            Err(e) if e.category() == "undefined variable" => {
                vals.insert(k.clone(), EvalVal::unknown());
            }
            Err(e) => {
                let why = if sensitive {
                    format!("{} (value redacted)", e.category())
                } else {
                    e.to_string()
                };
                return Err(SinterError::schema(format!(
                    "{}: cannot evaluate with.{}: {}",
                    r.id, k, why
                )));
            }
        }
    }
    let sensitive = sensitive || vals.values().any(|v| v.sensitive);
    accepted(r, &vals, sensitive).map_err(|e| {
        if sensitive {
            SinterError::schema(format!(
                "{}: a value of this {} is not accepted (details redacted)",
                r.id, r.type_
            ))
        } else if e.message.starts_with(&format!("{}:", r.id)) {
            SinterError::schema(e.message)
        } else {
            SinterError::schema(format!("{}: {}", r.id, e.message))
        }
    })?;
    if !r.mode_is_expression() {
        return Ok(None);
    }
    let Some(mode) = vals.get("mode") else {
        return Ok(None);
    };
    if mode.sensitive {
        return Err(SinterError::schema(format!(
            "{}: mode may not be built from sensitive values",
            r.id
        )));
    }
    match &mode.val {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(Value::Null)),
        Some(Value::Str(s)) if parse_mode(s).is_ok() => Ok(Some(Value::Str(s.clone()))),
        Some(_) => Err(SinterError::schema(format!(
            "{}: mode must resolve to a four-digit octal string such as \"0644\"",
            r.id
        ))),
    }
}

fn condition(r: &FrozenResource, scope: &Scope) -> Condition {
    let Some(w) = &r.when else {
        return Condition::True;
    };
    let Ok(expr) = parse_expr(w) else {
        return Condition::Open;
    };
    match crate::expressions::eval_boolean(&expr, scope) {
        Ok(EvalVal {
            val: Some(Value::Bool(b)),
            ..
        }) => {
            if b {
                Condition::True
            } else {
                Condition::False
            }
        }
        _ => Condition::Open,
    }
}

/// The check a run makes of the evaluated values of one resource before it
/// observes the host: the same functions where the type has one. Values that
/// only a run knows are left out (`file`, `directory`, `link`, `template`,
/// `package`, `service`), or leave the whole check to the run (the others).
fn accepted(r: &FrozenResource, vals: &BTreeMap<String, EvalVal>, sensitive: bool) -> Result<()> {
    use crate::resources::{ev_bool, ev_str};
    use crate::timer_engine::plain_values;
    let bad = |m: &str| SinterError::schema(format!("{}: {}", r.id, m));
    let known = |k: &str| vals.get(k).is_none_or(|v| !v.is_unknown());
    // A string field: `None` when absent, null or only known in a run.
    let text = |k: &str| -> Result<Option<String>> {
        if !known(k) {
            return Ok(None);
        }
        Ok(ev_str(vals, k)?.map(|(s, _)| s))
    };
    match r.type_.as_str() {
        kind @ ("file" | "directory" | "link" | "template") => {
            if !known("state") {
                return Ok(());
            }
            match text("state")?.as_deref() {
                None | Some("present") => {}
                Some("absent") => return Ok(()),
                Some(_) => {
                    return Err(bad(&format!(
                        "{kind} state must resolve to present or absent"
                    )))
                }
            }
            if kind == "link" {
                if known("target") && text("target")?.is_none() {
                    return Err(bad("link target is required when present"));
                }
                return Ok(());
            }
            for key in ["owner", "group"] {
                if text(key)?.is_some_and(|s| s.is_empty() || crate::value::has_nul(&s)) {
                    return Err(bad(&format!("invalid {key}")));
                }
            }
            Ok(())
        }
        "package" => {
            if !known("state") {
                return Ok(());
            }
            match text("state")?.as_deref() {
                Some("present" | "absent") => Ok(()),
                _ => Err(bad(
                    "package state is required and must resolve to present or absent",
                )),
            }
        }
        "service" => {
            if !matches!(
                text("state")?.as_deref(),
                None | Some("running" | "stopped")
            ) {
                return Err(bad("service state must resolve to running or stopped"));
            }
            if known("enabled") {
                ev_bool(vals, "enabled")?;
            }
            Ok(())
        }
        // What a command does with its values depends on its guards.
        "command" => Ok(()),
        _ if vals.values().any(|v| v.is_unknown()) => Ok(()),
        "group" => crate::accounts::group_desired(r, vals, sensitive).map(|_| ()),
        "user" => crate::accounts::user_desired(r, vals, sensitive).map(|_| ()),
        "postgresql_role" => crate::pgrole::role_desired(r, vals).map(|_| ()),
        "file_merge" => crate::filemerge_engine::evaluated_spec(r, vals).map(|_| ()),
        "ini_file" => crate::ini_file_engine::evaluated_spec(r, vals).map(|_| ()),
        "dnf_repository" => crate::dnf_repository_engine::evaluated_spec(r, vals).map(|_| ()),
        "systemd_timer" => crate::timer_engine::evaluated_spec(r, vals).map(|_| ()),
        "nm_connection" => crate::nm::NmSpec::check(&plain_values(vals)?, &r.id, false).map(|_| ()),
        "dnf_module" => {
            let plain = crate::dnfmod_engine::spec_values(vals)?;
            crate::dnfmod::ModuleSpec::from_values(&plain, &r.id).map(|_| ())
        }
        "kernel_module" => {
            crate::kmod::ModuleSpec::from_values(&plain_values(vals)?, &r.id).map(|_| ())
        }
        "sysctl" => crate::sysctl::SysctlSpec::from_values(&plain_values(vals)?, &r.id, sensitive)
            .map(|_| ()),
        "tuned" => {
            crate::tuned::TunedSpec::from_values(&plain_values(vals)?, &r.id, sensitive).map(|_| ())
        }
        "locale" => crate::locale::LocaleSpec::from_values(&plain_values(vals)?, &r.id, sensitive)
            .map(|_| ()),
        "crypto_policy" => {
            crate::cryptopol::PolicySpec::from_values(&plain_values(vals)?, &r.id, sensitive)
                .map(|_| ())
        }
        "hostname" => {
            crate::hostname::name_from_values(&plain_values(vals)?, &r.id, sensitive).map(|_| ())
        }
        "timezone" => {
            crate::timezone::name_from_values(&plain_values(vals)?, &r.id, sensitive).map(|_| ())
        }
        _ => Ok(()),
    }
}
