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
//!
//! The checks have a work limit of their own. What they do not get to is not
//! refused for that: the run checks it, as it checks everything else, and
//! the load says how many resources were left (`static_checks_deferred`), so
//! that a recipe is never taken for checked when it was not. Only a `mode`
//! expression must be settled here.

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

pub(super) struct StaticChecks {
    listed: Vec<String>,
    total: usize,
    /// Work left for the whole load; `None` once it is used up: the rest is
    /// left to the run. A recipe is never refused for being large here.
    work: Option<usize>,
    /// The first resource left to the run for that reason, and how many.
    deferred: Option<(String, usize)>,
}

impl Default for StaticChecks {
    fn default() -> Self {
        Self::with_work(crate::expressions::MAX_TOTAL_EVAL_WORK)
    }
}

impl StaticChecks {
    fn with_work(work: usize) -> Self {
        StaticChecks {
            listed: Vec::new(),
            total: 0,
            work: Some(work),
            deferred: None,
        }
    }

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
        if r.plugin_origin.is_some() || crate::plugin::run::is_plugin_type(&r.type_) {
            return Ok(None);
        }
        if let Some(work) = self.work {
            let (out, left) =
                crate::expressions::with_own_eval_budget(work, || check_one(r, known));
            self.work = left;
            if left.is_some() {
                return out;
            }
        }
        unsettled_mode(r)?;
        self.deferred
            .get_or_insert_with(|| (crate::diff::sanitize_line(&r.id).to_string(), 0))
            .1 += 1;
        Ok(None)
    }

    /// What was left to the run, for a person and (by its first word) for a
    /// program. It names one resource and no value.
    fn note(&self) -> Option<String> {
        let (first, n) = self.deferred.as_ref()?;
        Some(format!(
            "static_checks_deferred: the values of {n} resource(s), the first is {first}, were \
             not checked before connecting because the recipe needs too much evaluation; plan \
             and apply check them on each host"
        ))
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
    /// `Ok`: the note about what was not checked, if any.
    pub(super) fn finish(self) -> Result<Option<String>> {
        let note = self.note();
        // A refusal must not read as the whole list either.
        let rest = note
            .as_deref()
            .map(|n| format!("; {n}"))
            .unwrap_or_default();
        match self.total {
            0 => Ok(note),
            1 => Err(SinterError::schema(self.listed.concat() + &rest)),
            n => {
                let more = if n > self.listed.len() {
                    format!(", the first {} are listed", self.listed.len())
                } else {
                    String::new()
                };
                Err(SinterError::schema(format!(
                    "{} resources have values that are not accepted{}: {}{rest}",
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

/// A `mode` expression that nothing checked must not run, so it is refused
/// rather than left open.
fn unsettled_mode(r: &FrozenResource) -> Result<()> {
    if r.mode_is_expression() {
        return Err(SinterError::schema(format!(
            "{}: mode could not be resolved before connecting: the recipe needs too much \
             evaluation; write the mode as a literal",
            r.id
        )));
    }
    Ok(())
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
            if kind == "file" && crate::fetch::FIELDS.iter().all(|k| known(k)) {
                crate::fetch::of_values(&r.id, vals)?;
            }
            if kind == "directory" && crate::unpack::FIELDS.iter().all(|k| known(k)) {
                crate::unpack::of_values(&r.id, vals)?;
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
            let enabled = if known("enabled") {
                ev_bool(vals, "enabled")?
            } else {
                None
            };
            // v1.22.0 P2A-05: `masked` is a literal; a value that resolves
            // to running or to enabled: true contradicts `masked: true`.
            if matches!(r.with.get("masked"), Some(crate::value::Value::Bool(true))) {
                if known("state") && text("state")?.as_deref() == Some("running") {
                    return Err(bad(
                        "service masked: true cannot be combined with state: running",
                    ));
                }
                if enabled == Some(true) {
                    return Err(bad(
                        "service masked: true cannot be combined with enabled: true",
                    ));
                }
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
        "crypto_policy" => crate::cryptopol::PolicySpec::from_values(
            &plain_values(vals)?,
            &r.id,
            sensitive,
            r.accept_risk
                .contains(&crate::allowance::RiskRule::CryptoPolicyWeaker),
        )
        .map(|_| ()),
        "hostname" => {
            crate::hostname::name_from_values(&plain_values(vals)?, &r.id, sensitive).map(|_| ())
        }
        "selinux_boolean" => {
            crate::selinux_boolean::SeboolSpec::from_values(&plain_values(vals)?, &r.id, sensitive)
                .map(|_| ())
        }
        "selinux_fcontext" => {
            crate::selinux_rules::FcontextSpec::from_values(&plain_values(vals)?, &r.id, sensitive)
                .map(|_| ())
        }
        "selinux_port" => {
            crate::selinux_rules::PortSpec::from_values(&plain_values(vals)?, &r.id, sensitive)
                .map(|_| ())
        }
        "timezone" => {
            crate::timezone::name_from_values(&plain_values(vals)?, &r.id, sensitive).map(|_| ())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resource(id: &str, type_: &str, with: &[(&str, &str)]) -> FrozenResource {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("r.yaml");
        std::fs::write(
            &path,
            "version: 1\nresources:\n  - { id: a, type: file, with: { path: /x, content: c } }\n",
        )
        .unwrap();
        let mut r = load_model(&path).unwrap().resources.remove(0);
        r.id = id.to_string();
        r.type_ = type_.to_string();
        r.with = with
            .iter()
            .map(|(k, v)| (k.to_string(), Value::Str(v.to_string())))
            .collect();
        r
    }

    /// The work one check of `r` takes.
    fn cost(r: &FrozenResource) -> usize {
        let (_, left) = crate::expressions::with_own_eval_budget(1_000_000, || check_one(r, None));
        1_000_000 - left.unwrap()
    }

    fn run(work: usize, rs: &[&FrozenResource]) -> Result<Option<String>> {
        let mut c = StaticChecks::with_work(work);
        for r in rs {
            if let Err(e) = c.check(r, None) {
                c.record(e.message);
            }
        }
        c.finish()
    }

    #[test]
    fn the_limit_is_reached_only_by_one_unit_more() {
        let good = resource(
            "good",
            "service",
            &[("name", "a"), ("state", "{{ \"running\" }}")],
        );
        let bad = resource(
            "bad",
            "service",
            &[("name", "a"), ("state", "{{ \"runing\" }}")],
        );
        let (g, b) = (cost(&good), cost(&bad));
        assert!(g >= 1 && b >= 1);
        // Below and exactly at the limit: everything is checked, nothing is noted.
        for spare in [1, 0] {
            assert_eq!(run(g + g + spare, &[&good, &good]).unwrap(), None);
            let e = run(g + b + spare, &[&good, &bad]).unwrap_err().message;
            assert!(
                e.contains("bad") && !e.contains("static_checks_deferred"),
                "{e}"
            );
        }
        // One unit short: the second one is left to the run, never refused, and that is said.
        for second in [&good, &bad] {
            let n = run(g + cost(second) - 1, &[&good, second])
                .unwrap()
                .unwrap();
            assert!(
                n.starts_with("static_checks_deferred: the values of 1 resource(s)"),
                "{n}"
            );
            assert!(n.contains(&format!("the first is {},", second.id)), "{n}");
        }
        // From there on nothing is judged, also what costs nothing.
        let n = run(g, &[&good, &good, &bad, &good]).unwrap().unwrap();
        assert!(n.contains("3 resource(s), the first is good"), "{n}");
    }

    #[test]
    fn a_refusal_says_what_was_not_checked() {
        let bad = resource(
            "bad",
            "service",
            &[("name", "a"), ("state", "{{ \"runing\" }}")],
        );
        let b = cost(&bad);
        let e = run(b, &[&bad, &bad]).unwrap_err().message;
        assert!(
            e.contains("; static_checks_deferred: the values of 1 resource(s)"),
            "{e}"
        );
        let e = run(2 * b, &[&bad, &bad, &bad]).unwrap_err().message;
        assert!(e.starts_with("2 resources have values"), "{e}");
        assert!(
            e.contains("; static_checks_deferred: the values of 1 resource(s)"),
            "{e}"
        );
    }

    #[test]
    fn a_mode_expression_is_never_deferred() {
        let m = resource("m", "file", &[("path", "/x"), ("mode", "{{ \"0644\" }}")]);
        let c = cost(&m);
        assert_eq!(run(c, &[&m]).unwrap(), None);
        let e = run(c - 1, &[&m]).unwrap_err().message;
        assert!(
            e.contains("mode could not be resolved before connecting"),
            "{e}"
        );
        assert!(
            !e.contains("0644") && !e.contains("static_checks_deferred"),
            "{e}"
        );
    }

    #[test]
    fn the_note_holds_no_value_and_one_line() {
        let r = resource(
            "a\nb",
            "service",
            &[
                ("name", "SECRET-CANARY"),
                ("state", "{{ \"SECRET-CANARY\" }}"),
            ],
        );
        let n = run(0, &[&r]).unwrap().unwrap();
        assert!(
            !n.contains("CANARY") && !n.contains('\n') && !n.contains("{{"),
            "{n}"
        );
    }
}
