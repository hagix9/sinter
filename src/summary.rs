//! The closing summary of `plan`, `apply` and `audit` in text form
//! (v1.23.0 P1-B): per host how many resources ended in which state, then
//! which ones, then one overall result.
//!
//! It is built only from the reports the run already made and from the
//! resources' static names; nothing is observed for it. JSON documents and
//! the MCP server do not use it. A sensitive resource appears by type and id
//! only, as in the report above it. Every state is written as a word; colour
//! only repeats it.

use crate::audit::{AuditReport, AuditResourceStatus};
use crate::backup::{BackupReport, BackupStatus};
use crate::checks::CheckStatus;
use crate::diff::sanitize_line;
use crate::engine::RunReport;
use crate::model::FrozenResource;
use crate::owed::Fate;
use crate::result::{Change, Disposition, Execution, HandlerOutcomeState, ResourceResult};
use crate::style::{paint, Tone};
use std::collections::BTreeMap;
use std::fmt::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Plan,
    Apply,
    Audit,
}

/// The one state a resource is counted in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    Ok,
    /// Plan: apply would change it. Apply: it was changed.
    Changed,
    /// It may change (plan) or may have changed (apply): not known.
    Possible,
    /// Audit: the target differs from the recipe.
    Drift,
    /// Audit: a declared check found the running state not as declared.
    Unhealthy,
    Failed,
    /// Nothing could be established.
    Unverified,
    /// Left out by its condition or by the operator.
    Skipped,
    /// Not reached: something before it stopped the run.
    NotRun,
}

const STATES: [State; 9] = [
    State::Ok,
    State::Changed,
    State::Possible,
    State::Drift,
    State::Unhealthy,
    State::Failed,
    State::Unverified,
    State::Skipped,
    State::NotRun,
];

impl State {
    fn word(self, c: Command) -> &'static str {
        match self {
            State::Ok => "OK",
            State::Changed if c == Command::Plan => "WILL CHANGE",
            State::Changed => "CHANGED",
            State::Possible => "POSSIBLE",
            State::Drift => "DRIFT",
            State::Unhealthy => "UNHEALTHY",
            State::Failed => "FAILED",
            State::Unverified => "UNVERIFIED",
            State::Skipped => "SKIPPED",
            State::NotRun => "NOT RUN",
        }
    }

    fn total_word(self, c: Command) -> &'static str {
        match self {
            State::Ok => "OK",
            State::Changed if c == Command::Plan => "Will change",
            State::Changed => "Changed",
            State::Possible => "Possible",
            State::Drift => "Drift",
            State::Unhealthy => "Unhealthy",
            State::Failed => "Failed",
            State::Unverified => "Unverified",
            State::Skipped => "Skipped",
            State::NotRun => "Not run",
        }
    }

    fn tone(self) -> Tone {
        match self {
            State::Ok => Tone::Good,
            State::Changed | State::Possible | State::Drift | State::Unverified => Tone::Warn,
            State::Failed | State::Unhealthy => Tone::Bad,
            State::Skipped | State::NotRun => Tone::Neutral,
        }
    }

    /// The columns a command always shows; the others appear when used.
    fn always(self, c: Command) -> bool {
        matches!(
            (self, c),
            (State::Ok | State::Failed, _)
                | (State::Changed, Command::Plan | Command::Apply)
                | (State::Possible, Command::Plan)
                | (State::Drift, Command::Audit)
        )
    }
}

/// What a resource is called in the lists: its type and the thing it manages.
pub type Names = BTreeMap<String, String>;

/// The names of a model's resources, by resource id. A sensitive resource
/// (also one that only reads a sensitive value) keeps its id: its path or
/// name may come from that value.
pub fn names(resources: &[FrozenResource]) -> Names {
    resources
        .iter()
        .filter(|r| !r.sensitive && !r.derived_sensitive)
        .filter_map(|r| {
            let what = [&r.path, &r.package_name, &r.service_name, &r.account_name]
                .into_iter()
                .flatten()
                .next()?;
            Some((r.id.clone(), what.clone()))
        })
        .collect()
}

fn label(names: &Names, type_: &str, id: &str, sensitive: bool) -> String {
    let what = names.get(id).filter(|_| !sensitive);
    format!(
        "{}: {}",
        sanitize_line(type_),
        sanitize_line(what.map_or(id, String::as_str))
    )
}

/// How one execution (a recipe on a host) ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum End {
    Done,
    Unhealthy,
    Drift,
    NotRun,
    Failed,
    Indeterminate,
}

/// One execution.
#[derive(Debug, Clone)]
pub struct Entry {
    pub host: String,
    pub end: End,
    pub items: Vec<(State, String)>,
    /// Handlers: apply ran them, or plan expects them to run.
    pub handlers: Vec<String>,
    /// Handlers a stopped apply did not run.
    pub handlers_left: Vec<String>,
    /// Not run, and recorded on the host: the next apply makes up for them.
    pub handlers_owed: Vec<String>,
    /// Why there is no report.
    pub error: Option<String>,
    pub backup: Option<BackupReport>,
}

fn state_of(r: &ResourceResult, c: Command) -> State {
    match r.disposition {
        Disposition::SkippedByCondition => State::Skipped,
        Disposition::GuardSatisfied => State::Ok,
        Disposition::BlockedByDependency | Disposition::BlockedByFailFast => State::NotRun,
        Disposition::Normal => match (r.execution, r.change) {
            (Execution::Failed, _) => State::Failed,
            (Execution::Indeterminate, _) => State::Unverified,
            (_, Change::Possible) => State::Possible,
            // A plan that cannot tell (a command, a value known only later).
            _ if r.unknown && c == Command::Plan => State::Possible,
            _ if r.unknown => State::Unverified,
            (Execution::NotRun, _) => State::NotRun,
            (Execution::Succeeded, Change::Changed) => State::Changed,
            (Execution::Succeeded, Change::None) => State::Ok,
        },
    }
}

impl Entry {
    fn bare(host: &str, end: End) -> Entry {
        Entry {
            host: host.to_string(),
            end,
            items: Vec::new(),
            handlers: Vec::new(),
            handlers_left: Vec::new(),
            handlers_owed: Vec::new(),
            error: None,
            backup: None,
        }
    }

    pub fn of_run(host: &str, command: Command, names: &Names, r: &RunReport) -> Entry {
        use crate::engine::AggregateStatus as A;
        let mut e = Entry::bare(
            host,
            match r.status {
                A::Success => End::Done,
                A::Indeterminate => End::Indeterminate,
                A::PlanError | A::ApplyFailed => End::Failed,
            },
        );
        for x in &r.resources {
            e.items.push((
                state_of(x, command),
                label(names, &x.type_, &x.id, x.sensitive),
            ));
        }
        for h in &r.handlers_run {
            let name = format!("handler: {}", sanitize_line(&h.id));
            match h.state {
                HandlerOutcomeState::Succeeded => e.handlers.push(name),
                HandlerOutcomeState::Failed => e.items.push((State::Failed, name)),
                HandlerOutcomeState::Indeterminate => e.items.push((State::Unverified, name)),
                HandlerOutcomeState::NotRun => e.handlers_left.push(name),
            }
        }
        for h in &r.handlers_pending {
            let name = format!("handler: {}", sanitize_line(h));
            if command == Command::Plan {
                e.handlers.push(name);
            } else if r.handlers_owed.as_ref().is_some_and(|o| o.is_owed(h)) {
                e.handlers_owed.push(name);
            } else {
                e.handlers_left.push(name);
            }
        }
        // Of an earlier run, and this one did not make up for it.
        if command == Command::Apply {
            for i in r.handlers_owed.iter().flat_map(|o| &o.entries) {
                let Some(h) = i.handler.as_ref().filter(|_| i.fate == Fate::Kept) else {
                    continue;
                };
                let known =
                    r.handlers_pending.contains(h) || r.handlers_run.iter().any(|x| x.id == *h);
                let name = format!("handler: {}", sanitize_line(h));
                if !known && !e.handlers_left.contains(&name) {
                    e.handlers_left.push(name);
                }
            }
        }
        for m in &r.manager_reloads {
            use crate::result::Verification as V;
            let name = "systemd: daemon-reload".to_string();
            if m.execution == Execution::Failed || m.verification == V::Failed {
                e.items.push((State::Failed, name));
            } else if m.execution == Execution::Indeterminate
                || (command == Command::Apply && m.verification == V::Unknown)
            {
                e.items.push((State::Unverified, name));
            }
        }
        e.backup = r.backup.clone();
        e
    }

    pub fn of_audit(host: &str, names: &Names, r: &AuditReport) -> Entry {
        let mut e = Entry::bare(
            host,
            if r.errors() > 0 {
                End::Indeterminate
            } else if r.summary.drifted > 0 {
                End::Drift
            } else if r.count_checks(CheckStatus::Unhealthy) > 0 {
                End::Unhealthy
            } else {
                End::Done
            },
        );
        for x in &r.resources {
            let s = match x.status {
                AuditResourceStatus::Compliant => State::Ok,
                AuditResourceStatus::Drift => State::Drift,
                AuditResourceStatus::NotAuditable => State::Unverified,
                AuditResourceStatus::NotApplicable => State::Skipped,
                AuditResourceStatus::Error => State::Failed,
            };
            e.items
                .push((s, label(names, &x.type_, &x.id, x.sensitive)));
        }
        for c in &r.checks {
            let s = match c.status {
                CheckStatus::Pass => State::Ok,
                CheckStatus::Unhealthy => State::Unhealthy,
                CheckStatus::NotConfirmed => State::Unverified,
                CheckStatus::Error => State::Failed,
            };
            e.items.push((
                s,
                format!("check {}: {}", c.kind, sanitize_line(&c.subject)),
            ));
        }
        e
    }

    /// An execution that ended with an error instead of a report.
    pub fn of_error(host: &str, err: &crate::error::SinterError) -> Entry {
        let mut e = Entry::bare(
            host,
            if err.kind == crate::error::ErrorKind::Indeterminate {
                End::Indeterminate
            } else {
                End::Failed
            },
        );
        e.error = Some(sanitize_line(&err.message));
        e.backup = err.backup.as_deref().cloned();
        e
    }

    pub fn not_run(host: &str) -> Entry {
        Entry::bare(host, End::NotRun)
    }
}

/// The executions of one host, in the order they were given.
fn by_host(entries: &[Entry]) -> Vec<(&str, Vec<&Entry>)> {
    let mut out: Vec<(&str, Vec<&Entry>)> = Vec::new();
    for e in entries {
        match out.iter_mut().find(|(h, _)| *h == e.host) {
            Some((_, v)) => v.push(e),
            None => out.push((&e.host, vec![e])),
        }
    }
    out
}

fn count(entries: &[&Entry], s: State) -> usize {
    entries
        .iter()
        .flat_map(|e| &e.items)
        .filter(|(x, _)| *x == s)
        .count()
}

/// Whether a check could not be confirmed.
fn open_check(entries: &[&Entry]) -> bool {
    entries.iter().any(|e| {
        e.items
            .iter()
            .any(|(s, l)| *s == State::Unverified && l.starts_with("check "))
    })
}

/// The word for a set of executions. Drift and an abnormal running state are
/// both named when both were found.
fn result_word(c: Command, entries: &[&Entry]) -> (&'static str, Tone) {
    match worst(entries.iter().copied()) {
        End::Drift if count(entries, State::Unhealthy) > 0 => ("DRIFT, UNHEALTHY", Tone::Bad),
        End::Done if c == Command::Audit && open_check(entries) => {
            ("NO DRIFT, NOT ALL CONFIRMED", Tone::Warn)
        }
        e => end_word(c, e),
    }
}

fn end_word(c: Command, e: End) -> (&'static str, Tone) {
    match (e, c) {
        (End::Unhealthy, _) => ("UNHEALTHY", Tone::Bad),
        (End::Done, Command::Plan) => ("PLANNED", Tone::Good),
        (End::Done, Command::Apply) => ("SUCCESS", Tone::Good),
        (End::Done, Command::Audit) => ("NO DRIFT", Tone::Good),
        (End::Drift, _) => ("DRIFT", Tone::Warn),
        (End::NotRun, _) => ("NOT RUN", Tone::Warn),
        (End::Failed, _) => ("FAILED", Tone::Bad),
        (End::Indeterminate, _) => ("INDETERMINATE", Tone::Bad),
    }
}

/// The most serious end. A host with a recipe that was not run never counts
/// as done; a failure or an unknown outcome weighs more.
fn worst<'a>(entries: impl IntoIterator<Item = &'a Entry>) -> End {
    entries
        .into_iter()
        .map(|e| e.end)
        .max()
        .unwrap_or(End::Done)
}

/// The summary, ending with its result line, with everything it has.
pub fn render(command: Command, entries: &[Entry], color: bool) -> String {
    render_detail(command, entries, color, 2)
}

/// [`render`] at a detail level of plan and apply (v1.24.0 B2). Below level 2
/// the backups are one line of counts, and only when one was made, is
/// planned or failed; a failed backup is listed in full at every level.
pub fn render_detail(command: Command, entries: &[Entry], color: bool, level: u8) -> String {
    let mut out = String::new();
    let hosts = by_host(entries);
    let all: Vec<&Entry> = entries.iter().collect();
    let title = match command {
        Command::Plan => "PLAN",
        Command::Apply => "APPLY",
        Command::Audit => "AUDIT",
    };
    render_backups(&hosts, color, level, &mut out);
    let _ = writeln!(out, "== Sinter {title} SUMMARY ==");
    let columns: Vec<State> = STATES
        .into_iter()
        .filter(|s| s.always(command) || count(&all, *s) > 0)
        .collect();
    let shown: Vec<String> = hosts.iter().map(|(h, _)| sanitize_line(h)).collect();
    let hw = shown
        .iter()
        .map(|h| h.chars().count())
        .max()
        .unwrap_or(0)
        .max(4);
    let _ = write!(out, "{:<hw$}", "HOST");
    for s in &columns {
        let _ = write!(out, "  {:>4}", s.word(command));
    }
    out.push_str("  RESULT\n");
    for ((_, es), name) in hosts.iter().zip(&shown) {
        let _ = write!(out, "{name:<hw$}");
        // Without any report there is nothing to count: a dash, never a zero.
        let known = es.iter().any(|e| !e.items.is_empty() || e.end == End::Done);
        for s in &columns {
            let n = count(es, *s);
            let w = s.word(command).len().max(4);
            let cell = if known { n.to_string() } else { "-".into() };
            let pad = " ".repeat(w.saturating_sub(cell.len()));
            let _ = write!(out, "  {pad}{}", paint(&cell, s.tone(), color && n > 0));
        }
        let (word, tone) = result_word(command, es);
        let _ = writeln!(out, "  {}", paint(word, tone, color));
    }

    let unverified_check = open_check(&all);
    let lists: [(State, &str); 6] = [
        (
            State::Changed,
            if command == Command::Plan {
                "RESOURCES THAT WILL CHANGE"
            } else {
                "CHANGED RESOURCES"
            },
        ),
        (
            State::Possible,
            if command == Command::Plan {
                "POSSIBLE CHANGES"
            } else {
                "POSSIBLY CHANGED RESOURCES"
            },
        ),
        (State::Drift, "DRIFTED RESOURCES"),
        (State::Unhealthy, "UNHEALTHY CHECKS"),
        (State::Failed, "FAILED RESOURCES"),
        (
            State::Unverified,
            // A check is not a resource; without one the heading is unchanged.
            if unverified_check {
                "NOT VERIFIED"
            } else {
                "UNVERIFIED RESOURCES"
            },
        ),
    ];
    for (s, title) in lists {
        let pick = |e: &Entry| -> Vec<String> {
            e.items
                .iter()
                .filter(|(x, _)| *x == s)
                .map(|(_, l)| l.clone())
                .collect()
        };
        list(&hosts, title, s.tone(), color, pick, &mut out);
    }
    let run = if command == Command::Plan {
        "HANDLERS THAT WILL RUN"
    } else {
        "HANDLERS RUN"
    };
    let warn = Tone::Warn;
    list(&hosts, run, warn, color, |e| e.handlers.clone(), &mut out);
    list(
        &hosts,
        "HANDLERS NOT RUN (the next apply makes up for them)",
        warn,
        color,
        |e| e.handlers_owed.clone(),
        &mut out,
    );
    list(
        &hosts,
        "HANDLERS NOT RUN (the next apply does not repeat them by itself)",
        warn,
        color,
        |e| e.handlers_left.clone(),
        &mut out,
    );
    list(
        &hosts,
        "ERRORS",
        Tone::Bad,
        color,
        |e| e.error.iter().cloned().collect(),
        &mut out,
    );

    let end = worst(entries);
    let (word, tone) = result_word(command, &all);
    let done = hosts
        .iter()
        .filter(|(_, es)| {
            matches!(
                worst(es.iter().copied()),
                End::Done | End::Drift | End::Unhealthy
            )
        })
        .count();
    let note = match (command, end) {
        (Command::Plan, End::Done) => " (nothing was changed)".to_string(),
        (_, End::Failed | End::Indeterminate | End::NotRun) if hosts.len() > 1 => {
            format!(" ({done} of {} hosts completed)", hosts.len())
        }
        _ => String::new(),
    };
    let _ = writeln!(out, "\nRESULT: {}{note}", paint(word, tone, color));
    let _ = write!(out, "Hosts: {}", hosts.len());
    for s in &columns {
        let _ = write!(out, " / {}: {}", s.total_word(command), count(&all, *s));
    }
    // A run that ended without a report has no resource to count.
    let errors = entries.iter().filter(|e| e.error.is_some()).count();
    if errors > 0 {
        let _ = write!(out, " / Errors: {errors}");
    }
    out.push('\n');
    out
}

fn list(
    hosts: &[(&str, Vec<&Entry>)],
    title: &str,
    tone: Tone,
    color: bool,
    pick: impl Fn(&Entry) -> Vec<String>,
    out: &mut String,
) {
    let per: Vec<(&str, Vec<String>)> = hosts
        .iter()
        .map(|(h, es)| (*h, es.iter().flat_map(|e| pick(e)).collect::<Vec<_>>()))
        .filter(|(_, v)| !v.is_empty())
        .collect();
    let n: usize = per.iter().map(|(_, v)| v.len()).sum();
    if n == 0 {
        return;
    }
    let _ = writeln!(out, "\n{} ({n})", paint(title, tone, color));
    for (h, v) in per {
        let _ = writeln!(out, "{}", sanitize_line(h));
        for x in v {
            let _ = writeln!(out, "  {x}");
        }
    }
}

/// The word of a backup entry (v1.23.0 P1-C).
pub fn backup_word(s: BackupStatus) -> (&'static str, Tone) {
    match s {
        BackupStatus::Planned => ("PLANNED", Tone::Info),
        BackupStatus::BackedUp => ("BACKED UP", Tone::Info),
        BackupStatus::Updated => ("UPDATED", Tone::Info),
        BackupStatus::Unchanged => ("UNCHANGED", Tone::Good),
        BackupStatus::Absent => ("ABSENT", Tone::Neutral),
        BackupStatus::Failed => ("FAILED", Tone::Bad),
        BackupStatus::NotRun | BackupStatus::Skipped => ("SKIPPED", Tone::Neutral),
    }
}

fn render_backups(hosts: &[(&str, Vec<&Entry>)], color: bool, level: u8, out: &mut String) {
    let with: Vec<(&str, Vec<&BackupReport>)> = hosts
        .iter()
        .map(|(h, es)| (*h, es.iter().filter_map(|e| e.backup.as_ref()).collect()))
        .filter(|(_, b): &(&str, Vec<&BackupReport>)| b.iter().any(|b| !b.entries.is_empty()))
        .collect();
    if with.is_empty() {
        return;
    }
    let any = |s: &[BackupStatus]| {
        with.iter()
            .flat_map(|(_, b)| b)
            .flat_map(|b| &b.entries)
            .any(|e| s.contains(&e.status))
    };
    // An entry that was not reached means that the backup step stopped.
    let full = level > 1 || any(&[BackupStatus::Failed, BackupStatus::NotRun]);
    if !full
        && !any(&[
            BackupStatus::Planned,
            BackupStatus::BackedUp,
            BackupStatus::Updated,
        ])
    {
        return;
    }
    if full {
        out.push_str("== BACKUP SUMMARY ==\n");
    }
    for (h, reports) in with.iter().filter(|_| full) {
        let _ = writeln!(out, "{}", sanitize_line(h));
        let mut stores: Vec<&str> = Vec::new();
        let mut previous: Vec<&str> = Vec::new();
        for b in reports {
            for e in &b.entries {
                let (word, tone) = backup_word(e.status);
                let _ = writeln!(
                    out,
                    "  {}{} {}{}",
                    paint(word, tone, color),
                    " ".repeat(9usize.saturating_sub(word.len())),
                    sanitize_line(&e.path),
                    if e.encrypted { " (encrypted)" } else { "" }
                );
                if let Some(n) = &e.note {
                    let _ = writeln!(out, "            {}", sanitize_line(n));
                }
                previous.extend(e.previous.as_deref());
            }
            // Where this run saved: its directories, or for a plan the ones
            // apply would use.
            let planned = b.entries.iter().filter_map(|e| e.store.as_ref());
            let dirs: Vec<&String> = if b.directories.is_empty() {
                planned.collect()
            } else {
                b.directories.iter().collect()
            };
            for d in dirs {
                if !stores.contains(&d.as_str()) {
                    stores.push(d);
                }
            }
        }
        for (title, v) in [("Store", &stores), ("Previous backup", &previous)] {
            if !v.is_empty() {
                let _ = writeln!(out, "  {title}:");
                for x in v {
                    let _ = writeln!(out, "    {}", sanitize_line(x));
                }
            }
        }
    }
    let n = |s: &[BackupStatus]| {
        with.iter()
            .flat_map(|(_, b)| b)
            .flat_map(|b| &b.entries)
            .filter(|e| s.contains(&e.status))
            .count()
    };
    use BackupStatus as B;
    out.push_str("Backup result:");
    if n(&[B::Planned]) > 0 {
        let _ = write!(out, " Planned: {} /", n(&[B::Planned]));
    }
    let _ = writeln!(
        out,
        " New: {} / Updated: {} / Unchanged: {} / Absent: {} / Failed: {} / Skipped: {}\n",
        n(&[B::BackedUp]),
        n(&[B::Updated]),
        n(&[B::Unchanged]),
        n(&[B::Absent]),
        n(&[B::Failed]),
        n(&[B::NotRun, B::Skipped])
    );
}
