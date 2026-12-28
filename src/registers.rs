//! Registers of every Core resource type (v1.18.0 R1, design
//! `docs/design/v1.18.0/vars-facts-when-register-template.md` §13).
//!
//! `with.register: <name>` may be written on every Core resource type (not
//! inside a loop, names unique, a consumer lists the producer directly in
//! `depends_on`: DESIGN §10.5). `registers.<name>.<field>` reads a closed
//! set of fields:
//!
//! * every type: `status`, `changed`, `skipped`, `reason`;
//! * `command` only, unchanged: `executed`, `exit_code`, `stdout`, `stderr`,
//!   `stdout_complete`, `stderr_complete`, `execution`;
//! * per type, `observed.<field>` (read-only observation right before the
//!   resource) and `result.<field>` (the same observation right after it,
//!   apply only): [`observed_fields`].
//!
//! Plan knows `observed.*` (Unknown when an earlier planned change may
//! make it differ in apply), `changed` where the plan predicts it, and the
//! status of a skip; `result.*`, the status of a resource that runs and
//! command output are Unknown. Audit knows only `observed.*`. A value is
//! never shown: no text or JSON document carries one (DESIGN §31.3).
//!
//! An observation is taken only for a register some resource reads, and
//! only with the observation commands Core already uses (`stat`,
//! `sha256sum`, `readlink`, the package query, `systemctl show`); plan and
//! audit never run a recipe's command for it.
//!
//! No approval path accepts a resource that reads `registers.*`
//! ([`crate::facts::binding_refusals`]): a register value is made during the
//! run and is not bound to an approval in this version (Owner instruction
//! 2026-12-06 #4 §3.5).

use crate::engine::Engine;
use crate::expressions::{EvalVal, UnknownReason};
use crate::model::FrozenResource;
use crate::result::{Change, Disposition, Execution, ResourceResult, Verification};
use crate::targetfs::{ObjKind, Observed};
use crate::value::Value;
use std::collections::BTreeMap;

/// The fields every register has.
pub const COMMON_FIELDS: &[&str] = &["status", "changed", "skipped", "reason"];

/// The fields only a `command` register has (DESIGN §10.5, unchanged).
pub const COMMAND_FIELDS: &[&str] = &[
    "executed",
    "exit_code",
    "stdout",
    "stderr",
    "stdout_complete",
    "stderr_complete",
    "execution",
];

/// The Core resource types that may declare `register` (every built-in
/// type; a plugin type may not, design §13.2).
pub const CORE_TYPES: &[&str] = &[
    "file",
    "directory",
    "link",
    "template",
    "command",
    "package",
    "service",
    "nm_connection",
    "file_merge",
    "ini_file",
    "dnf_repository",
    "dnf_module",
    "crypto_policy",
    "tuned",
    "hostname",
    "timezone",
    "selinux_boolean",
    "selinux_fcontext",
    "selinux_port",
    "locale",
    "kernel_module",
    "sysctl",
    "systemd_timer",
    "postgresql_role",
    "group",
    "user",
];

/// The longest string a field of `observed` / `result` may hold; a longer
/// one makes the field unavailable (never truncated, design §13.4).
pub const MAX_FIELD_STRING: usize = 4096;
/// The most elements a list field of `observed` / `result` may hold.
pub const MAX_FIELD_LIST: usize = 1024;

/// `register_limit_bytes` of a `command` (design §13.4, OD-R1): the bytes of
/// `stdout` and of `stderr` a register keeps. Default 64 KiB, at most the
/// capture limit (1 MiB), at least 1 KiB. Longer output is not truncated:
/// the field is null and its `*_complete` flag false, as for output over
/// the capture limit.
pub const REGISTER_LIMIT_DEFAULT: usize = 64 * 1024;
pub const REGISTER_LIMIT_MIN: usize = 1024;
pub const REGISTER_LIMIT_MAX: usize = crate::executor::MAX_CAPTURE;

/// The closed `observed.<field>` (and `result.<field>`) set of a type.
/// Types not listed have none. Deviation from the design examples,
/// recorded: `package` gives `installed`, not versions (the package query
/// Core runs has no version, as for F3 probes).
pub fn observed_fields(type_: &str) -> &'static [&'static str] {
    match type_ {
        "file" | "template" => &["kind", "sha256"],
        "directory" => &["kind"],
        "link" => &["kind", "target"],
        "package" => &["installed"],
        "service" => &["active_state"],
        _ => &[],
    }
}

/// Every field name `registers.<name>.<field>` may use for a producer of
/// this type (`observed.kind`, ...).
pub fn fields(type_: &str) -> Vec<String> {
    let mut out: Vec<String> = COMMON_FIELDS.iter().map(|s| s.to_string()).collect();
    if type_ == "command" {
        out.extend(COMMAND_FIELDS.iter().map(|s| s.to_string()));
    }
    for f in observed_fields(type_) {
        out.push(format!("observed.{}", f));
        out.push(format!("result.{}", f));
    }
    out
}

/// The load-time refusal of a field a producer of `type_` does not have.
pub fn field_refusal(consumer: &str, name: &str, field: &str, type_: &str) -> Option<String> {
    let all = fields(type_);
    if all.iter().any(|f| f == field) {
        return None;
    }
    Some(format!(
        "{}: unknown_field: registers.{}.{}: a {} register has the fields {}",
        consumer,
        name,
        field,
        type_,
        all.join(", ")
    ))
}

/// `register_limit_bytes` of a frozen command (validated at load).
pub fn register_limit(res: &FrozenResource) -> usize {
    match res.with.get("register_limit_bytes") {
        Some(Value::Int(n)) if *n >= 0 => {
            (*n as usize).clamp(REGISTER_LIMIT_MIN, REGISTER_LIMIT_MAX)
        }
        _ => REGISTER_LIMIT_DEFAULT,
    }
}

/// Validate `register_limit_bytes` (a literal integer in the bounds; only
/// with `register`).
pub fn check_register_limit(
    with: &BTreeMap<String, Value>,
    ctx: &str,
) -> std::result::Result<(), String> {
    let Some(v) = with.get("register_limit_bytes") else {
        return Ok(());
    };
    match v {
        Value::Int(n) if (REGISTER_LIMIT_MIN as i64..=REGISTER_LIMIT_MAX as i64).contains(n) => {}
        _ => {
            return Err(format!(
                "{}: register_limit_bytes must be an integer in {}..{} (bytes)",
                ctx, REGISTER_LIMIT_MIN, REGISTER_LIMIT_MAX
            ))
        }
    }
    if !matches!(with.get("register"), Some(Value::Str(_))) {
        return Err(format!(
            "{}: register_limit_bytes needs register (it limits what the register keeps)",
            ctx
        ));
    }
    Ok(())
}

/// One observation: per field of [`observed_fields`], the value (`None`:
/// unavailable). A value over the field limits is unavailable.
pub type Observation = BTreeMap<&'static str, Option<Value>>;

fn bounded(v: Value) -> Option<Value> {
    match &v {
        Value::Str(s) if s.len() > MAX_FIELD_STRING => None,
        Value::List(l) if l.len() > MAX_FIELD_LIST => None,
        _ => Some(v),
    }
}

fn all_unavailable(type_: &str) -> Observation {
    observed_fields(type_).iter().map(|f| (*f, None)).collect()
}

impl Engine {
    /// The read-only observation of a producer's own object (no mutation
    /// permit; the observation commands Core already uses). A failure makes
    /// the fields unavailable; it never fails the resource.
    pub(crate) fn register_observe(&mut self, res: &FrozenResource) -> Observation {
        let sensitive = res.sensitive || res.derived_sensitive;
        let mut out = all_unavailable(&res.type_);
        match res.type_.as_str() {
            "file" | "template" | "directory" | "link" => {
                let Some(path) = res.path.clone() else {
                    return out;
                };
                let st = match self.fs.observed_stat(&path) {
                    Ok(Observed::Value(st)) => st.kind,
                    Ok(Observed::ParentAbsent) | Ok(Observed::Gone) => ObjKind::Absent,
                    Ok(Observed::Refused(_)) | Err(_) => return out,
                };
                out.insert(
                    "kind",
                    Some(Value::Str(
                        crate::probes::EntryKind::of(st).name().to_string(),
                    )),
                );
                if matches!(res.type_.as_str(), "file" | "template") {
                    let digest = if st == ObjKind::File {
                        match self.fs.observed(&path, |fs| fs.sha256(&path)) {
                            Ok(Observed::Value(Some(d))) => Some(Value::Str(d)),
                            _ => None,
                        }
                    } else {
                        Some(Value::Null)
                    };
                    out.insert("sha256", digest);
                }
                if res.type_ == "link" {
                    let target = if st == ObjKind::Symlink {
                        match self.fs.observed(&path, |fs| fs.readlink(&path)) {
                            Ok(Observed::Value(t)) => bounded(Value::Str(t)),
                            _ => None,
                        }
                    } else {
                        Some(Value::Null)
                    };
                    out.insert("target", target);
                }
            }
            "package" => {
                let (Some(name), Some(backend)) = (res.package_name.clone(), self.fs.pkg_backend)
                else {
                    return out;
                };
                if let Ok(o) = self.observe_package_sensitive(backend, &name, sensitive) {
                    out.insert(
                        "installed",
                        Some(Value::Bool(o == crate::resources::PackageState::Installed)),
                    );
                }
            }
            "service" => {
                let Some(name) = res.service_name.clone() else {
                    return out;
                };
                if let Ok(o) = self.observe_service_sensitive(&name, sensitive) {
                    out.insert("active_state", bounded(Value::Str(o.active_state)));
                }
            }
            _ => {}
        }
        out
    }
}

/// How the `observed` and `result` fields of one view are given.
pub enum Part<'a> {
    /// Taken (some fields may be unavailable).
    Taken(&'a Observation),
    /// Known null: the resource did not run (skipped, blocked, a satisfied
    /// guard), so there is nothing it observed.
    NotRun,
    /// Unknown until apply runs the producer.
    Unknown(UnknownReason),
}

/// The view `registers.<name>.*` reads of one producer, from its result.
/// `command` is the map Core built for a command (`None`: none was built,
/// the command did not run: not executed, or Unknown in plan).
pub fn view(
    r: &ResourceResult,
    res: &FrozenResource,
    plan: bool,
    observed: Part<'_>,
    result: Part<'_>,
    command: Option<&EvalVal>,
) -> BTreeMap<String, EvalVal> {
    let sensitive = r.sensitive
        || res.sensitive
        || res.derived_sensitive
        || command.is_some_and(|c| c.sensitive);
    let mark = |v: EvalVal| if sensitive { v.mark_sensitive() } else { v };
    let known = |v: Value| {
        if sensitive {
            EvalVal::known_sensitive(v)
        } else {
            EvalVal::known(v)
        }
    };
    let unknown = |why: UnknownReason| mark(EvalVal::unknown_because(why, Some(r.id.clone())));
    let mut m: BTreeMap<String, EvalVal> = BTreeMap::new();
    let all_unknown = r.is_unknown_dependency();
    // status / changed / skipped / reason.
    let status: Option<&str> = if all_unknown {
        None
    } else {
        match r.disposition {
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
        }
    };
    m.insert(
        "status".into(),
        match status {
            Some(s) => known(Value::Str(s.into())),
            None => unknown(UnknownReason::ApplyTimeValue),
        },
    );
    let changed = if all_unknown
        || (plan && r.disposition == Disposition::Normal && r.execution != Execution::Succeeded)
    {
        None
    } else {
        match r.change {
            Change::Changed => Some(true),
            Change::None => Some(false),
            Change::Possible => None,
        }
    };
    m.insert(
        "changed".into(),
        match changed {
            Some(b) => known(Value::Bool(b)),
            None => unknown(UnknownReason::ApplyTimeValue),
        },
    );
    m.insert(
        "skipped".into(),
        if all_unknown {
            unknown(UnknownReason::ApplyTimeValue)
        } else {
            known(Value::Bool(
                r.disposition == Disposition::SkippedByCondition,
            ))
        },
    );
    let reason: Option<Value> = match status {
        None => None,
        Some("skipped") => Some(Value::Str("when_false".into())),
        Some("blocked") => Some(Value::Str("dependency_blocked".into())),
        Some("guard_satisfied") => Some(Value::Str("guard_satisfied".into())),
        Some("failed") => Some(Value::Str("execution_failed".into())),
        Some("indeterminate") => Some(Value::Str("execution_indeterminate".into())),
        Some(_) if r.verification == Verification::Failed => {
            Some(Value::Str("verification_failed".into()))
        }
        Some(_) => Some(Value::Null),
    };
    m.insert(
        "reason".into(),
        match reason {
            Some(v) => known(v),
            None => unknown(UnknownReason::ApplyTimeValue),
        },
    );
    // observed.* / result.*.
    for (ns, part) in [("observed", observed), ("result", result)] {
        for f in observed_fields(&res.type_) {
            let v = match &part {
                Part::Taken(o) => match o.get(f).cloned().flatten() {
                    Some(v) => known(v),
                    None => unknown(UnknownReason::RegisterFieldUnavailable),
                },
                Part::NotRun => known(Value::Null),
                Part::Unknown(why) => unknown(why.clone()),
            };
            m.insert(format!("{}.{}", ns, f), v);
        }
    }
    // The command fields, unchanged (DESIGN §10.5).
    if res.type_ == "command" {
        match command {
            Some(c) => match &c.val {
                Some(Value::Map(cm)) => {
                    for f in COMMAND_FIELDS {
                        if let Some(v) = cm.get(*f) {
                            m.insert(f.to_string(), known(v.clone()));
                        }
                    }
                    // A command register's `changed` keeps its meaning.
                    if let Some(v) = cm.get("changed") {
                        m.insert("changed".into(), known(v.clone()));
                    }
                }
                _ => {
                    let why = c
                        .reason
                        .as_ref()
                        .map(|i| i.reason.clone())
                        .unwrap_or(UnknownReason::RegisterNotRun);
                    for f in COMMAND_FIELDS {
                        m.insert(f.to_string(), unknown(why.clone()));
                    }
                    m.insert("changed".into(), unknown(why.clone()));
                }
            },
            None if all_unknown || (plan && r.disposition == Disposition::Normal) => {
                for f in COMMAND_FIELDS {
                    m.insert(f.to_string(), unknown(UnknownReason::RegisterNotRun));
                }
            }
            None => {
                // Not executed (skipped, blocked, stopped): the structured
                // not-executed result.
                let nm = crate::engine::command_register_map(
                    false,
                    None,
                    None,
                    None,
                    r.execution.label(),
                    REGISTER_LIMIT_DEFAULT,
                );
                for f in COMMAND_FIELDS {
                    if let Some(v) = nm.get(*f) {
                        m.insert(f.to_string(), known(v.clone()));
                    }
                }
            }
        }
    }
    m
}

/// The view of a producer in audit: only `observed.*` is known (audit runs
/// nothing); every other field is Unknown.
pub fn audit_view(
    res: &FrozenResource,
    observed: Option<&Observation>,
) -> BTreeMap<String, EvalVal> {
    let sensitive = res.sensitive || res.derived_sensitive;
    let unknown = |why: UnknownReason| {
        let v = EvalVal::unknown_because(why, Some(res.id.clone()));
        if sensitive {
            v.mark_sensitive()
        } else {
            v
        }
    };
    let mut m = BTreeMap::new();
    for f in fields(&res.type_) {
        let v = match (f.strip_prefix("observed."), observed) {
            (Some(of), Some(o)) => match o.get(of).cloned().flatten() {
                Some(v) if sensitive => EvalVal::known_sensitive(v),
                Some(v) => EvalVal::known(v),
                None => unknown(UnknownReason::RegisterFieldUnavailable),
            },
            _ => unknown(UnknownReason::RegisterNotRun),
        };
        m.insert(f, v);
    }
    m
}

/// Whether a planned change of `prior` may make the plan's observation of
/// `producer` differ from apply's (design §13.3, the §11.3 rule of probes):
/// a path type changes only what is on, above or below its path; every
/// other type may change anything. Stricter than the probe rule for a
/// producer without a path (`package`, `service`): any earlier change
/// counts (a unit file or a repository file can change what they show).
pub fn stale_by(prior: &FrozenResource, producer: &FrozenResource) -> bool {
    let confined = matches!(
        prior.type_.as_str(),
        "file" | "directory" | "link" | "template"
    );
    match (confined, prior.path.as_deref(), producer.path.as_deref()) {
        (true, Some(a), Some(b)) => crate::probes::paths_overlap(a, b),
        (true, _, Some(_)) => false,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn model(body: &str) -> crate::model::Model {
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let p = d.path().join("r.yml");
        std::fs::write(&p, body).unwrap();
        crate::model::load_model(&p).unwrap()
    }

    const BODY: &str = "version: 1
resources:
  - id: f
    type: file
    with: { path: /etc/app/f, content: x, register: rf }
  - id: s
    type: file
    sensitive: true
    with: { path: /etc/app/s, content: x, register: rs }
  - id: g
    type: command
    with: { program: /usr/bin/true, register: rg }
";

    fn res<'a>(m: &'a crate::model::Model, id: &str) -> &'a FrozenResource {
        m.resources.iter().find(|r| r.id == id).unwrap()
    }

    fn result(id: &str, d: Disposition, e: Execution, c: Change) -> ResourceResult {
        let mut r = ResourceResult::skipped(id, "file", "r.yml");
        r.disposition = d;
        r.execution = e;
        r.change = c;
        r.verification = Verification::Verified;
        r.reason = None;
        r
    }

    fn val(v: &BTreeMap<String, EvalVal>, f: &str) -> Option<Value> {
        v.get(f)
            .unwrap_or_else(|| panic!("no field {f}"))
            .val
            .clone()
    }

    fn obs(kind: &str, sha: Option<&str>) -> Observation {
        let mut o = Observation::new();
        o.insert("kind", Some(Value::Str(kind.into())));
        o.insert("sha256", sha.map(|s| Value::Str(s.into())));
        o
    }

    #[test]
    fn the_status_table_in_apply() {
        let m = model(BODY);
        let f = res(&m, "f");
        let o = obs("absent", None);
        let after = obs("file", Some("ab"));
        for (d, e, c, status, reason, changed) in [
            (
                Disposition::Normal,
                Execution::Succeeded,
                Change::Changed,
                "succeeded",
                Value::Null,
                Some(true),
            ),
            (
                Disposition::Normal,
                Execution::Failed,
                Change::Possible,
                "failed",
                Value::Str("execution_failed".into()),
                None,
            ),
            (
                Disposition::Normal,
                Execution::Indeterminate,
                Change::Possible,
                "indeterminate",
                Value::Str("execution_indeterminate".into()),
                None,
            ),
            (
                Disposition::SkippedByCondition,
                Execution::NotRun,
                Change::None,
                "skipped",
                Value::Str("when_false".into()),
                Some(false),
            ),
            (
                Disposition::BlockedByDependency,
                Execution::NotRun,
                Change::None,
                "blocked",
                Value::Str("dependency_blocked".into()),
                Some(false),
            ),
            (
                Disposition::GuardSatisfied,
                Execution::Succeeded,
                Change::None,
                "guard_satisfied",
                Value::Str("guard_satisfied".into()),
                Some(false),
            ),
        ] {
            let r = result("f", d, e, c);
            let ran = d == Disposition::Normal;
            let v = view(
                &r,
                f,
                false,
                if ran { Part::Taken(&o) } else { Part::NotRun },
                if ran {
                    Part::Taken(&after)
                } else {
                    Part::NotRun
                },
                None,
            );
            assert_eq!(
                val(&v, "status"),
                Some(Value::Str(status.into())),
                "{status}"
            );
            assert_eq!(val(&v, "reason"), Some(reason), "{status}");
            assert_eq!(val(&v, "changed"), changed.map(Value::Bool), "{status}");
            assert_eq!(
                val(&v, "skipped"),
                Some(Value::Bool(d == Disposition::SkippedByCondition))
            );
            if ran {
                assert_eq!(val(&v, "observed.kind"), Some(Value::Str("absent".into())));
                // Not taken in this observation: unavailable (Unknown).
                assert_eq!(val(&v, "observed.sha256"), None);
                assert_eq!(val(&v, "result.sha256"), Some(Value::Str("ab".into())));
            } else {
                assert_eq!(val(&v, "observed.kind"), Some(Value::Null));
                assert_eq!(val(&v, "result.kind"), Some(Value::Null));
            }
            // The closed set: exactly the fields of the type.
            let mut keys: Vec<&String> = v.keys().collect();
            keys.sort();
            let mut want = fields("file");
            want.sort();
            assert_eq!(keys, want.iter().collect::<Vec<_>>());
        }
    }

    #[test]
    fn plan_unknowns_unavailable_fields_and_sensitivity() {
        let m = model(BODY);
        let f = res(&m, "f");
        let o = obs("absent", None);
        let r = result(
            "f",
            Disposition::Normal,
            Execution::Succeeded,
            Change::Changed,
        );
        let v = view(
            &r,
            f,
            true,
            Part::Taken(&o),
            Part::Unknown(UnknownReason::ApplyTimeValue),
            None,
        );
        assert_eq!(val(&v, "status"), None);
        assert_eq!(val(&v, "reason"), None);
        assert_eq!(val(&v, "changed"), Some(Value::Bool(true)));
        assert_eq!(val(&v, "observed.kind"), Some(Value::Str("absent".into())));
        assert_eq!(val(&v, "result.kind"), None);
        let why = v["result.kind"].reason.as_ref().unwrap();
        assert_eq!(why.reason.code(), "apply_time_value");
        assert_eq!(why.known_after.as_deref(), Some("f"));
        // An observation field that could not be taken is Unknown, never a
        // guessed value.
        let v = view(&r, f, false, Part::Taken(&o), Part::Taken(&o), None);
        assert_eq!(val(&v, "observed.sha256"), None);
        assert_eq!(
            v["observed.sha256"].reason.as_ref().unwrap().reason.code(),
            "register_field_unavailable"
        );
        // An unknown dependency: everything Unknown.
        let mut u = r.clone();
        u.unknown = true;
        u.execution = Execution::NotRun;
        let v = view(
            &u,
            f,
            true,
            Part::Unknown(UnknownReason::ApplyTimeValue),
            Part::Unknown(UnknownReason::ApplyTimeValue),
            None,
        );
        assert!(v.values().all(|x| x.val.is_none()));
        // Sensitive producer: every field sensitive.
        let s = res(&m, "s");
        let v = view(&r, s, false, Part::Taken(&o), Part::Taken(&o), None);
        assert!(v.values().all(|x| x.sensitive));
        let v = view(&r, f, false, Part::Taken(&o), Part::Taken(&o), None);
        assert!(v.values().all(|x| !x.sensitive));
    }

    #[test]
    fn command_views_keep_the_command_fields() {
        let m = model(BODY);
        let g = res(&m, "g");
        let r = result(
            "g",
            Disposition::Normal,
            Execution::Succeeded,
            Change::Changed,
        );
        let map = crate::engine::command_register_map(
            true,
            Some(&crate::executor::Completion::Exited(0)),
            Some(&crate::executor::Output {
                completion: crate::executor::Completion::Exited(0),
                stdout: b"out".to_vec(),
                stderr: vec![b'e'; 2000],
                stdout_truncated: false,
                stderr_truncated: false,
            }),
            Some(false),
            "succeeded",
            1024,
        );
        let c = EvalVal::known(Value::Map(map));
        let v = view(&r, g, false, Part::NotRun, Part::NotRun, Some(&c));
        assert_eq!(val(&v, "stdout"), Some(Value::Str("out".into())));
        // Over register_limit_bytes: null and incomplete.
        assert_eq!(val(&v, "stderr"), Some(Value::Null));
        assert_eq!(val(&v, "stderr_complete"), Some(Value::Bool(false)));
        // `changed` keeps the command's meaning (changed_when false).
        assert_eq!(val(&v, "changed"), Some(Value::Bool(false)));
        assert_eq!(val(&v, "status"), Some(Value::Str("succeeded".into())));
        // Plan: the command fields are register_not_run.
        let p = view(&r, g, true, Part::NotRun, Part::NotRun, None);
        assert_eq!(
            p["exit_code"].reason.as_ref().unwrap().reason.code(),
            "register_not_run"
        );
        // Not executed (skipped): the structured not-executed result.
        let sk = result(
            "g",
            Disposition::SkippedByCondition,
            Execution::NotRun,
            Change::None,
        );
        let v = view(&sk, g, false, Part::NotRun, Part::NotRun, None);
        assert_eq!(val(&v, "executed"), Some(Value::Bool(false)));
        assert_eq!(val(&v, "execution"), Some(Value::Str("not_run".into())));
        assert_eq!(val(&v, "stdout_complete"), Some(Value::Bool(true)));
    }

    #[test]
    fn audit_knows_only_observed() {
        let m = model(BODY);
        let f = res(&m, "f");
        let o = obs("file", Some("cd"));
        let v = audit_view(f, Some(&o));
        assert_eq!(val(&v, "observed.sha256"), Some(Value::Str("cd".into())));
        for k in [
            "status",
            "changed",
            "skipped",
            "reason",
            "result.kind",
            "result.sha256",
        ] {
            assert_eq!(val(&v, k), None, "{k}");
        }
        let v = audit_view(f, None);
        assert!(v.values().all(|x| x.val.is_none()));
    }

    #[test]
    fn limits_fields_and_staleness() {
        assert_eq!(
            bounded(Value::Str("a".repeat(MAX_FIELD_STRING))),
            Some(Value::Str("a".repeat(MAX_FIELD_STRING)))
        );
        assert_eq!(bounded(Value::Str("a".repeat(MAX_FIELD_STRING + 1))), None);
        assert!(bounded(Value::List(vec![Value::Int(1); MAX_FIELD_LIST])).is_some());
        assert!(bounded(Value::List(vec![Value::Int(1); MAX_FIELD_LIST + 1])).is_none());
        assert_eq!(REGISTER_LIMIT_DEFAULT, 65536);
        assert_eq!(REGISTER_LIMIT_MAX, 1024 * 1024);
        assert!(field_refusal("c", "r", "observed.kind", "file").is_none());
        assert!(field_refusal("c", "r", "stdout", "command").is_none());
        assert!(field_refusal("c", "r", "stdout", "file").is_some());
        assert!(field_refusal("c", "r", "observed.kind", "command").is_some());
        assert!(field_refusal("c", "r", "observed", "file").is_some());
        let m = model(
            "version: 1
resources:
  - id: d
    type: directory
    with: { path: /etc/app }
  - id: o
    type: directory
    with: { path: /srv/x }
  - id: k
    type: package
    with: { name: tmux, state: present }
  - id: f
    type: file
    with: { path: /etc/app/f, content: x }
",
        );
        let f = res(&m, "f");
        assert!(stale_by(res(&m, "d"), f));
        assert!(!stale_by(res(&m, "o"), f));
        assert!(stale_by(res(&m, "k"), f));
        // A producer without a path: any earlier change.
        assert!(stale_by(res(&m, "o"), res(&m, "k")));
        // Every Core type the shape check knows can declare a register.
        for t in CORE_TYPES {
            assert!(!fields(t).is_empty());
        }
        let mut with = BTreeMap::new();
        with.insert("register_limit_bytes".to_string(), Value::Int(1024));
        assert!(check_register_limit(&with, "c").is_err());
        with.insert("register".to_string(), Value::Str("r".into()));
        assert!(check_register_limit(&with, "c").is_ok());
    }
}
