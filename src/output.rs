use crate::audit::AuditReport;
use crate::diff::sanitize_line;
use crate::engine::{AggregateStatus, RunReport};
use crate::result::DiffBody;
use crate::result::*;
use crate::style;
use std::io::Write;

pub struct RenderOptions {
    pub verbose: bool,
    pub format: OutputFormat,
    /// Paint fixed status tokens with ANSI color. Only honored by the `text`
    /// format; the CLI sets it from [`crate::style::stdout_color`]. JSON output
    /// ignores it unconditionally.
    pub color: bool,
}

impl RenderOptions {
    /// The detail level of a caller that only knows `verbose`.
    fn level(&self) -> u8 {
        if self.verbose {
            2
        } else {
            0
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Text,
    Json,
}

pub fn render_plan(
    report: &RunReport,
    opts: &RenderOptions,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    match opts.format {
        OutputFormat::Text => render_text(report, opts, "PLAN", opts.level(), Head::Plain, out),
        OutputFormat::Json => render_json(report, "plan", out),
    }
}

pub fn render_apply(
    report: &RunReport,
    opts: &RenderOptions,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    match opts.format {
        OutputFormat::Text => render_text(report, opts, "APPLY", opts.level(), Head::Plain, out),
        OutputFormat::Json => render_json(report, "apply", out),
    }
}

/// [`render_plan`] at a detail level (v1.24.0 B2): 0 is the normal output, 1
/// `--detail`, 2 `--full-detail` and `--verbose`. Only the text has levels.
/// `head` says where the header line names the host.
pub fn render_plan_detail(
    report: &RunReport,
    opts: &RenderOptions,
    level: u8,
    head: Head<'_>,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    match opts.format {
        OutputFormat::Text => render_text(report, opts, "PLAN", level, head, out),
        OutputFormat::Json => render_json(report, "plan", out),
    }
}

/// [`render_apply`] at a detail level, as [`render_plan_detail`].
pub fn render_apply_detail(
    report: &RunReport,
    opts: &RenderOptions,
    level: u8,
    head: Head<'_>,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    match opts.format {
        OutputFormat::Text => render_text(report, opts, "APPLY", level, head, out),
        OutputFormat::Json => render_json(report, "apply", out),
    }
}

/// The header line of one report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Head<'a> {
    /// The caller names no host.
    Plain,
    /// The host stands on the header line.
    Host(&'a str),
    /// The caller already printed a line with the recipe and the host: the
    /// report repeats its own header only at level 2.
    Printed,
}

/// Render an Audit report. The text form is [`AuditReport::render_text`]
/// with every line sanitized before it reaches the terminal; the JSON form is
/// an explicitly built, minimal machine-readable document — no `Serialize` is
/// derived on the internal audit model, so it stays free to evolve.
pub fn render_audit(
    report: &AuditReport,
    opts: &RenderOptions,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    render_audit_detail(report, opts, 0, out)
}

/// [`render_audit`] at a detail level (`--detail`, `--full-detail`, v1.23.0). Only the text
/// form has levels: the JSON document is the same at each.
pub fn render_audit_detail(
    report: &AuditReport,
    opts: &RenderOptions,
    level: u8,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    match opts.format {
        OutputFormat::Text => {
            for line in report.render_detail(level).lines() {
                // Color is applied strictly after sanitization and only to a
                // leading Sinter status token (or the aggregate status value).
                let clean = sanitize_line(line);
                let painted = match clean.strip_prefix("status: ") {
                    Some(v) => format!("status: {}", style::status(v, opts.color)),
                    None => style::leading_token(&clean, opts.color),
                };
                writeln!(out, "{}", painted)?;
            }
            Ok(())
        }
        OutputFormat::Json => {
            let doc = audit_report_json(report);
            writeln!(out, "{}", serde_json::to_string_pretty(&doc).unwrap())
        }
    }
}

/// The machine-readable audit document (`sinter audit --format json`).
pub fn audit_report_json(report: &AuditReport) -> serde_json::Value {
    use serde_json::json;
    let resources: Vec<serde_json::Value> = report
        .resources
        .iter()
        .map(|r| {
            let details: Vec<serde_json::Value> = r
                .details
                .iter()
                .map(|d| {
                    json!({
                        "dimension": d.dimension,
                        "observed": d.observed,
                        "desired": d.desired,
                    })
                })
                .collect();
            json!({
                "id": r.id,
                "type": r.type_,
                "origin": r.origin,
                "status": match r.status {
                    crate::audit::AuditResourceStatus::Compliant => "compliant",
                    crate::audit::AuditResourceStatus::Drift => "drift",
                    crate::audit::AuditResourceStatus::NotAuditable => "not_auditable",
                    crate::audit::AuditResourceStatus::NotApplicable => "not_applicable",
                    crate::audit::AuditResourceStatus::Error => "error",
                },
                "sensitive": r.sensitive,
                "loop_index": r.loop_index,
                "reason": r.reason,
                "details": details,
            })
        })
        .collect();
    let s = &report.summary;
    let mut doc = json!({
        "mode": "audit",
        "status": report.aggregate_label(),
        "summary": {
            "total": s.total,
            "compliant": s.compliant,
            "drifted": s.drifted,
            "not_auditable": s.not_auditable,
            "not_applicable": s.not_applicable,
            "errors": s.errors,
        },
        "resources": resources,
    });
    // F4 §11.2: the facts' records (absent only from hand-built reports).
    if let Some(f) = &report.facts {
        doc["fact_records"] = f.records_json();
        // v1.18.0 F3 (design §10.4): present only when the recipe declares
        // probes; no sensitive value (content, sha256) is ever written.
        if !f.probes.is_empty() {
            doc["probe_records"] = f.probes.records_json();
        }
    }
    if let Some((list, counts)) = audit_checks_json(report) {
        doc["checks"] = list;
        doc["check_summary"] = counts;
    }
    // v1.22.0 P2D-F04: only when a program some resources need is missing.
    if !report.target_notices.is_empty() {
        doc["target_notices"] =
            serde_json::Value::Array(report.target_notices.iter().map(|n| n.to_json()).collect());
    }
    doc
}

/// The checks of an audit and their counts (v1.23.0). `None` without any: the
/// document is then what it was before.
pub(crate) fn audit_checks_json(
    report: &AuditReport,
) -> Option<(serde_json::Value, serde_json::Value)> {
    use crate::checks::CheckStatus as S;
    use serde_json::json;
    if report.checks.is_empty() {
        return None;
    }
    let list = report
        .checks
        .iter()
        .map(|c| {
            json!({
                "name": c.name,
                "type": c.kind,
                "declared": c.declared,
                "status": c.status.json(),
                "subject": c.subject,
                "expected": c.expected,
                "observed": c.observed,
                "reason": c.reason,
            })
        })
        .collect();
    let counts = json!({
        "total": report.checks.len(),
        "pass": report.count_checks(S::Pass),
        "unhealthy": report.count_checks(S::Unhealthy),
        "not_confirmed": report.count_checks(S::NotConfirmed),
        "errors": report.count_checks(S::Error),
    });
    Some((list, counts))
}

/// A plan note that says the change needs root privilege the run does not
/// have (FS-0d). Every such note starts with `needs root:`; they are only
/// produced in plan, and only when the run is neither root nor `--sudo`.
pub(crate) fn is_privilege_note(note: &str) -> bool {
    note.starts_with("needs root:")
}

/// A note that files were left on the target (a staging directory or a
/// validation tree; #84 A4): shown without --verbose, like a privilege note,
/// because the Owner must remove them before the next apply.
pub(crate) fn is_leftover_note(note: &str) -> bool {
    note.starts_with("left on the target")
}

/// The text shown for one note of a resource, or `None` when it is hidden.
/// LED-024: a `needs root` note is shown without --verbose; it is what
/// explains a plan whose apply would fail for lack of privilege. #84 A4: so
/// is a note that files were left on the target. Other notes stay
/// verbose-only. A sensitive resource never shows a note's details.
fn note_line(n: &str, sensitive: bool, verbose: bool) -> Option<String> {
    let privilege = is_privilege_note(n);
    let leftover = is_leftover_note(n);
    if !verbose && !privilege && !leftover {
        return None;
    }
    Some(if sensitive {
        if privilege {
            "needs root (details redacted)".to_string()
        } else if leftover {
            "left on the target (paths redacted; the next apply refuses until they are removed)"
                .to_string()
        } else {
            "<redacted>".to_string()
        }
    } else {
        sanitize_line(n)
    })
}

fn render_text(
    report: &RunReport,
    opts: &RenderOptions,
    header: &str,
    level: u8,
    head: Head<'_>,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    match head {
        Head::Host(h) => writeln!(out, "== Sinter {} == {}", header, sanitize_line(h))?,
        Head::Printed if level < 2 => {}
        _ => writeln!(out, "== Sinter {} ==", header)?,
    }
    if level > 0 {
        writeln!(
            out,
            "target facts: hostname={} os={} family={} version={} arch={}",
            sanitize_line(&report.facts.hostname),
            sanitize_line(&report.facts.os_name),
            sanitize_line(&report.facts.os_family),
            sanitize_line(&report.facts.os_version),
            sanitize_line(&report.facts.arch)
        )?;
    }
    if let Some(line) = install_weak_deps_host_line(report) {
        // An option the run could not follow is not a detail.
        let split = install_weak_deps_split(report);
        let took = !split.applied.is_empty() || !split.nothing.is_empty();
        if level > 0 || !split.not_applied.is_empty() || !took {
            writeln!(out, "{}", line)?;
        }
    }
    // v1.22.0 P2C-F01: once per target, before the resources, when a
    // program some of them need is missing there.
    for n in &report.target_notices {
        writeln!(out, "note: {}", sanitize_line(&n.text()))?;
    }
    writeln!(out)?;

    if let Some(b) = report.backup.as_ref().filter(|b| shows_backups(b, level)) {
        render_backup_text(b, opts, level, out)?;
        writeln!(out)?;
    }

    let mut last_reason = String::new();
    for r in &report.resources {
        let status = match human_status(r) {
            // A plan changes nothing: its word says what apply would do.
            "CHANGED" if header == "PLAN" => "WILL CHANGE",
            // It cannot tell: a command, or a value known only later.
            "?" if header == "PLAN" => "POSSIBLE",
            s => s,
        };
        let status = style::status(status, opts.color);
        let reason = if r.sensitive {
            r.reason.as_ref().map(|_| "<redacted>".to_string())
        } else {
            r.reason.clone()
        };
        let what = format!("{}  {} [{}]", status, sanitize_line(&r.id), r.type_);
        let reason = sanitize_line(&reason.unwrap_or_default());
        // What a failure blocks repeats the reason of the failure.
        let repeats = r.disposition == Disposition::BlockedByFailFast && reason == last_reason;
        if level > 1 {
            writeln!(
                out,
                "{} {}/{} {}",
                what,
                if r.unknown { "unknown" } else { "known" },
                r.disposition.label(),
                reason
            )?;
        } else if reason.is_empty() || (level == 0 && (is_quiet(r) || repeats)) {
            writeln!(out, "{}", what)?;
        } else {
            writeln!(out, "{} {}", what, reason)?;
        }
        last_reason = reason;
        if let Some(d) = r.diff.as_ref().filter(|_| level > 0) {
            match &d.body {
                DiffBody::Redacted => {
                    writeln!(out, "    diff: redacted")?;
                }
                DiffBody::Summary { current, desired } => {
                    if r.sensitive {
                        writeln!(out, "    diff: redacted")?;
                    } else {
                        writeln!(out, "    current: {}", sanitize_line(current))?;
                        writeln!(out, "    desired: {}", sanitize_line(desired))?;
                    }
                }
                DiffBody::Text { removed, added } => {
                    for line in removed {
                        writeln!(out, "    - {}", sanitize_line(line))?;
                    }
                    for line in added {
                        writeln!(out, "    + {}", sanitize_line(line))?;
                    }
                }
            }
        }
        for n in &r.notes {
            if let Some(line) = note_line(n, r.sensitive, level > 1) {
                writeln!(out, "    note: {}", line)?;
            }
        }
        // MIG-R1-FINAL R3-01: typed public warnings, built only from fixed
        // wording and validated fields, are shown without --verbose and are
        // not redacted, also for a sensitive resource. Free-form notes above
        // keep their redaction whatever their text looks like.
        for w in &r.warnings {
            writeln!(out, "    note: {}", sanitize_line(&w.text()))?;
        }
        if let Some(o) = report.install_options.get(&r.id).filter(|_| level > 0) {
            for line in install_option_lines(o) {
                writeln!(out, "    {}", line)?;
            }
        }
        // v1.22.0 Phase 2-D (OD-V0-1): what a package install also changes.
        // Built from validated names and fixed wording; a sensitive
        // resource's names are `[redacted]`.
        if let Some(fx) = report.package_effects.get(&(r.id.clone(), r.loop_index)) {
            let lines = if level > 0 {
                fx.text_lines()
            } else {
                fx.notable_lines()
            };
            for line in lines {
                writeln!(out, "    {}", sanitize_line(&line))?;
            }
        }
    }

    // v1.22.0 (DESIGN §1.6): every allowance the run used, one line each,
    // and the half-present ones; nothing when there are none.
    if !report.allowances.is_empty() || !report.allowance_notes.is_empty() {
        writeln!(out)?;
        for a in &report.allowances {
            writeln!(out, "{}", a.text(&report.facts.hostname))?;
        }
        for n in &report.allowance_notes {
            writeln!(out, "note: {}", sanitize_line(n))?;
        }
    }

    if !report.handlers_run.is_empty() {
        writeln!(out)?;
        writeln!(out, "handlers:")?;
        for h in &report.handlers_run {
            let reason = if h.sensitive {
                h.reason.as_ref().map(|_| "<redacted>".to_string())
            } else {
                h.reason.clone()
            };
            // A handler that is not a service handler has no unit to show: its
            // type stands in the same place.
            let service = if h.sensitive {
                "<redacted>".to_string()
            } else if h.kind == crate::ir::HandlerKind::Service {
                sanitize_line(&h.service)
            } else {
                h.kind.label().to_string()
            };
            writeln!(
                out,
                "  {:?}  {} -> {} {} {}",
                h.state,
                sanitize_line(&h.id),
                h.action,
                service,
                sanitize_line(&reason.unwrap_or_default())
            )?;
        }
    }
    // In a plan the closing summary lists the handlers that will run.
    let owed = |h: &String| {
        let r = report.handlers_owed.as_ref();
        header != "PLAN" && r.is_some_and(|o| o.is_owed(h))
    };
    let (later, by_hand): (Vec<&String>, Vec<&String>) =
        report.handlers_pending.iter().partition(|h| owed(h));
    for (ids, what) in [
        (later, "not run; the next apply makes up for them"),
        (
            by_hand,
            if header == "PLAN" {
                "apply will run them"
            } else {
                "not run, and the next apply does not run them unless the resource changes again: do what they do by hand"
            },
        ),
    ] {
        if ids.is_empty() || (level == 0 && header == "PLAN") {
            continue;
        }
        writeln!(out)?;
        writeln!(
            out,
            "pending handlers ({what}): {}",
            ids.iter()
                .map(|s| sanitize_line(s))
                .collect::<Vec<_>>()
                .join(", ")
        )?;
    }

    let owed = report.handlers_owed.as_ref();
    let owed = owed.map(|o| o.lines(&report.handlers_pending));
    if let Some(lines) = owed.filter(|l| !l.is_empty()) {
        writeln!(out)?;
        writeln!(out, "handlers owed since an earlier change:")?;
        for l in lines {
            writeln!(out, "  {}", sanitize_line(&l))?;
        }
    }

    // One that worked or is planned is a detail; one that failed, or was left
    // out by a stopped run, is not.
    let reloads: Vec<_> = report
        .manager_reloads
        .iter()
        .filter(|m| level > 0 || !matches!(manager_reload_status(m), "CHANGED" | "?"))
        .collect();
    if !reloads.is_empty() {
        writeln!(out)?;
        writeln!(out, "manager reloads (systemd daemon-reload):")?;
        for m in reloads {
            let reason = if m.sensitive {
                m.reason.as_ref().map(|_| "<redacted>".to_string())
            } else {
                m.reason.clone()
            };
            writeln!(
                out,
                "  {}  {} trigger={} causes=[{}]{} execution={} change={} verification={}{}",
                manager_reload_status(m),
                m.phase.label(),
                m.trigger.label(),
                m.causes
                    .iter()
                    .map(|c| sanitize_line(c))
                    .collect::<Vec<_>>()
                    .join(", "),
                match &m.consumer {
                    Some(c) => format!(" consumer={}", sanitize_line(c)),
                    None => String::new(),
                },
                m.execution.label(),
                m.change.label(),
                m.verification.label(),
                match reason {
                    Some(r) => format!(" {}", sanitize_line(&r)),
                    None => String::new(),
                }
            )?;
        }
    }

    // The closing summary of the command has these counts and the result.
    if level < 2 {
        return Ok(());
    }
    writeln!(out)?;
    let changed = report
        .resources
        .iter()
        .filter(|r| r.change == Change::Changed)
        .count();
    let possible = report
        .resources
        .iter()
        .filter(|r| {
            // A plan counts here what its lines call POSSIBLE.
            r.change == Change::Possible || (header == "PLAN" && human_status(r) == "?")
        })
        .count();
    let failed = report.resources.iter().filter(|r| r.is_failure()).count();
    let indeterminate = report
        .resources
        .iter()
        .filter(|r| r.is_indeterminate())
        .count();
    writeln!(
        out,
        "summary: {} changed, {} possible, {} failed, {} indeterminate, {} total",
        changed,
        possible,
        failed,
        indeterminate,
        report.resources.len()
    )?;
    writeln!(
        out,
        "status: {}",
        style::status(aggregate_label(report.status), opts.color)
    )?;
    Ok(())
}

/// Whether the normal output leaves the reason of this result out: nothing
/// happens to the resource and nothing is open about it.
fn is_quiet(r: &ResourceResult) -> bool {
    matches!(human_status(r).trim_end(), "ok" | "skip" | "guard")
        && !matches!(r.verification, Verification::Failed | Verification::Unknown)
}

/// Whether the normal output left something out that `-d` or `-dd` shows and
/// a reader may want: a diff, where a backup went, package effects, or the
/// notes of a resource that failed.
pub fn leaves_out_details(report: &RunReport) -> bool {
    report.resources.iter().any(|r| {
        let diff = r.diff.as_ref().is_some_and(|d| match d.body {
            DiffBody::Redacted => false,
            DiffBody::Summary { .. } => !r.sensitive,
            DiffBody::Text { .. } => true,
        });
        let notes = !r.sensitive
            && (r.is_failure() || r.is_indeterminate())
            && r.notes.iter().any(|n| note_line(n, false, false).is_none());
        diff || notes
    }) || !report.package_effects.is_empty()
        || report.backup.as_ref().is_some_and(|b| shows_backups(b, 1))
}

/// Which backup entries a level lists: none in the normal output (the closing
/// summary counts them), the ones something happens to at level 1.
fn lists_backup(e: &crate::backup::BackupEntry, level: u8) -> bool {
    use crate::backup::BackupStatus as B;
    match level {
        0 => false,
        1 => !matches!(e.status, B::Unchanged | B::Absent | B::Skipped),
        _ => true,
    }
}

fn shows_backups(b: &crate::backup::BackupReport, level: u8) -> bool {
    level > 1 || b.entries.iter().any(|e| lists_backup(e, level))
}

/// Backup lines: paths, kinds and store locations only — never content.
fn render_backup_text(
    b: &crate::backup::BackupReport,
    opts: &RenderOptions,
    level: u8,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    match (&b.run_id, &b.directory) {
        (Some(id), Some(dir)) => writeln!(
            out,
            "backup: run {} -> {}",
            sanitize_line(id),
            sanitize_line(dir)
        )?,
        (Some(id), None) if !b.directories.is_empty() => writeln!(
            out,
            "backup: run {} -> {}",
            sanitize_line(id),
            sanitize_line(&b.directories.join(", "))
        )?,
        _ if b
            .entries
            .iter()
            .all(|e| e.status == crate::backup::BackupStatus::Skipped) =>
        {
            writeln!(out, "backup: nothing is backed up in this partial run")?
        }
        _ => writeln!(out, "backup: planned (nothing is copied during plan)")?,
    }
    for e in b.entries.iter().filter(|e| lists_backup(e, level)) {
        let detail = match (e.status, e.kind, &e.destination) {
            (crate::backup::BackupStatus::BackedUp, Some(k), Some(d)) => {
                format!("[{}] -> {}", k, sanitize_line(d))
            }
            (crate::backup::BackupStatus::Updated, k, Some(d)) => format!(
                "[{}] UPDATED -> {}{}",
                k.unwrap_or("?"),
                sanitize_line(d),
                e.previous
                    .as_deref()
                    .map(|p| format!(" (the last one is now {})", sanitize_line(p)))
                    .unwrap_or_default()
            ),
            (crate::backup::BackupStatus::Unchanged, k, Some(d)) => format!(
                "[{}] UNCHANGED, the same as {}",
                k.unwrap_or("?"),
                sanitize_line(d)
            ),
            (crate::backup::BackupStatus::Planned, _, Some(d)) => {
                format!(
                    "[planned] -> {} (kept only if it changed)",
                    sanitize_line(d)
                )
            }
            (crate::backup::BackupStatus::Absent, _, _) => {
                "[absent] nothing to back up".to_string()
            }
            (crate::backup::BackupStatus::Failed, _, _) => "[failed]".to_string(),
            (crate::backup::BackupStatus::NotRun, _, _) => "[not_run]".to_string(),
            (crate::backup::BackupStatus::Skipped, _, _) => {
                "[skipped] SKIPPED_BY_USER: nothing that runs needs this backup".to_string()
            }
            (_, _, _) => match &e.store {
                Some(s) => format!("[planned] -> {}", sanitize_line(s)),
                None => "[planned]".to_string(),
            },
        };
        writeln!(
            out,
            "{}  {} {}",
            style::status("BACKUP", opts.color),
            sanitize_line(&e.path),
            if e.encrypted {
                format!("{detail} (encrypted)")
            } else {
                detail
            }
        )?;
    }
    Ok(())
}

/// The `backup` object of plan/apply documents (paths, statuses, kinds and
/// locations only).
pub fn backup_json(b: &crate::backup::BackupReport) -> serde_json::Value {
    serde_json::json!({
        "run_id": b.run_id,
        "directory": b.directory,
        "directories": b.directories,
        "entries": b.entries.iter().map(|e| {
            let mut v = serde_json::json!({
                "path": e.path,
                "status": e.status.label(),
                "kind": e.kind,
                "destination": e.destination,
                "store": e.store,
            });
            // Only a skipped entry carries a reason: documents of runs
            // without exclusions keep their shape.
            if e.status == crate::backup::BackupStatus::Skipped {
                v["reason"] = serde_json::Value::from(crate::skips::REASON);
            }
            if e.encrypted {
                v["encrypted"] = serde_json::Value::Bool(true);
            }
            for (k, x) in [("previous", &e.previous), ("note", &e.note)] {
                if let Some(x) = x {
                    v[k] = serde_json::Value::from(x.as_str());
                }
            }
            v
        }).collect::<Vec<_>>(),
    })
}

fn aggregate_label(status: AggregateStatus) -> &'static str {
    match status {
        AggregateStatus::Success => "success",
        AggregateStatus::PlanError => "plan_error",
        AggregateStatus::ApplyFailed => "apply_failed",
        AggregateStatus::Indeterminate => "indeterminate",
    }
}

fn render_json(report: &RunReport, mode: &str, out: &mut dyn Write) -> std::io::Result<()> {
    let doc = run_report_json(report, mode);
    writeln!(out, "{}", serde_json::to_string_pretty(&doc).unwrap())?;
    Ok(())
}

/// The machine-readable plan/apply document (`--format json`).
pub fn run_report_json(report: &RunReport, mode: &str) -> serde_json::Value {
    use serde_json::json;
    let resources: Vec<serde_json::Value> = report
        .resources
        .iter()
        .map(|r| {
            let diff = if r.sensitive {
                match &r.diff {
                    None => serde_json::Value::Null,
                    Some(_) => json!({"type": "redacted"}),
                }
            } else {
                match &r.diff {
                    None => serde_json::Value::Null,
                    Some(d) => match &d.body {
                        DiffBody::Redacted => json!({"type": "redacted"}),
                        DiffBody::Summary { current, desired } => json!({
                            "type": "summary",
                            "current": current,
                            "desired": desired
                        }),
                        DiffBody::Text { removed, added } => json!({
                            "type": "text",
                            "removed": removed,
                            "added": added
                        }),
                    },
                }
            };
            let mut v = json!({
                "id": r.id,
                "type": r.type_,
                "origin": r.origin,
                "execution": r.execution.label(),
                "change": r.change.label(),
                "verification": r.verification.label(),
                "disposition": r.disposition.label(),
                "reason": if r.sensitive { serde_json::Value::String("<redacted>".to_string()) } else { serde_json::json!(r.reason) },
                "unknown": r.unknown,
                "sensitive": r.sensitive,
                "loop_index": r.loop_index,
                "diff": diff,
                "notes": if r.sensitive { serde_json::json!(r.notes.iter().map(|_| "<redacted>").collect::<Vec<_>>()) } else { serde_json::json!(r.notes) },
            });
            // MIG-R1-FINAL R3-01: only when present, so other results keep
            // their shape; never redacted (typed, validated fields only).
            if !r.warnings.is_empty() {
                v["warnings"] = serde_json::Value::Array(
                    r.warnings.iter().map(|w| w.to_json()).collect(),
                );
            }
            // v1.19.0 C (M-03): only when a `groups_absent` removal did not
            // end verified, so other results keep their shape. The command
            // result and the re-observed membership are separate fields; the
            // group name is redacted for a sensitive resource.
            if !r.membership_removals.is_empty() {
                v["groups_absent_observation"] = serde_json::Value::Array(
                    r.membership_removals
                        .iter()
                        .map(|m| {
                            json!({
                                "group": if r.sensitive { "<redacted>".to_string() } else { sanitize_line(&m.group) },
                                "command": m.command.label(),
                                "observed": m.observed.label(),
                            })
                        })
                        .collect(),
                );
            }
            // v1.22.0 P2A-01, P2A-07: only for a package resource with an
            // install-resolution option, so other results keep their shape.
            if let Some(o) = report.install_options.get(&r.id) {
                if let Some(u) = &o.install_weak_deps {
                    v["install_weak_deps"] = u.to_json();
                }
                if let Some(u) = &o.install_recommends {
                    v["install_recommends"] = u.to_json();
                }
            }
            // v1.22.0 Phase 2-D (OD-V0-1): only for a package resource that
            // installs, so other results keep their shape.
            if let Some(fx) = report.package_effects.get(&(r.id.clone(), r.loop_index)) {
                v["package_side_effects"] = fx.to_json();
            }
            // v1.18.0 W1 (design §12.3): only for a resource whose `when`
            // was evaluated, so other results keep their shape.
            if let Some(c) = report.conditions.get(&r.id) {
                let mut c = c.clone();
                c.sensitive = c.sensitive || r.sensitive;
                v["condition"] = c.to_json();
            }
            v
        })
        .collect();
    let handlers: Vec<serde_json::Value> = report
        .handlers_run
        .iter()
        .map(|h| {
            let reason = if h.sensitive {
                h.reason.as_ref().map(|_| "<redacted>".to_string())
            } else {
                h.reason.clone()
            };
            let mut v = json!({
                "id": h.id,
                "type": h.kind.label(),
                "service": if h.sensitive { "<redacted>".to_string() } else { sanitize_line(&h.service) },
                "action": h.action,
                "state": format!("{:?}", h.state),
                "reason": reason,
            });
            // Only a plugin handler has provenance; other handler types keep
            // their keys unchanged.
            if let Some(p) = &h.provenance {
                v["provenance"] = json!(if h.sensitive { "<redacted>".to_string() } else { sanitize_line(p) });
            }
            v
        })
        .collect();
    let mut doc = json!({
        "mode": mode,
        "status": match report.status {
            AggregateStatus::Success => "success",
            AggregateStatus::PlanError => "plan_error",
            AggregateStatus::ApplyFailed => "apply_failed",
            AggregateStatus::Indeterminate => "indeterminate",
        },
        "facts": {
            "hostname": report.facts.hostname,
            "os_name": report.facts.os_name,
            "os_family": report.facts.os_family,
            "os_version": report.facts.os_version,
            "arch": report.facts.arch,
        },
        "fact_records": report.facts.records_json(),
        "resources": resources,
        "handlers": handlers,
        "handlers_pending": report.handlers_pending,
        "manager_reloads": manager_reloads_json(report),
    });
    // v1.18.0 F3 (design §10.4): only when the recipe declares probes, so
    // other documents are unchanged; never a sensitive value.
    if !report.facts.probes.is_empty() {
        doc["probe_records"] = report.facts.probes.records_json();
    }
    // Present only when the recipe declares backups, so documents for
    // recipes without a backup section are unchanged.
    if let Some(b) = &report.backup {
        doc["backup"] = backup_json(b);
    }
    // v1.22.0 P2A-01: only with --install-weak-deps, so other documents are
    // unchanged: per resource of this host, whether it took the value.
    if let Some(v) = report.install_weak_deps_cli {
        let s = install_weak_deps_split(report);
        doc["install_weak_deps"] = json!({
            "command_line": v,
            "applied_to": s.applied,
            "nothing_to_install": s.nothing,
            "not_applied": s.not_applied.iter().map(|(id, why)| json!({"id": id, "reason": why})).collect::<Vec<_>>(),
        });
    }
    // v1.22.0 (DESIGN §1.6): only when an allowance was used or is half
    // present, so other documents are unchanged.
    if !report.allowances.is_empty() {
        doc["allowances"] = serde_json::Value::Array(
            report
                .allowances
                .iter()
                .map(|a| a.to_json(&report.facts.hostname))
                .collect(),
        );
    }
    if !report.allowance_notes.is_empty() {
        doc["allowance_notes"] = json!(report.allowance_notes);
    }
    // v1.25.0: only when there is something to say about the host lock.
    if let Some(o) = report.handlers_owed.as_ref().filter(|o| o.notable()) {
        doc["handlers_owed"] = o.to_json();
    }
    if let Some(l) = report.host_lock.as_ref().filter(|l| l.notable()) {
        doc["host_lock"] = l.to_json();
    }
    // v1.22.0 P2C-F01: only when a program some resources need is missing,
    // so other documents are unchanged.
    if !report.target_notices.is_empty() {
        doc["target_notices"] =
            serde_json::Value::Array(report.target_notices.iter().map(|n| n.to_json()).collect());
    }
    doc
}

/// The resources of one host's run, split by what `--install-weak-deps` did
/// for them (v1.22.0 P2A-01). Ids in run order.
struct WeakDepsSplit {
    applied: Vec<String>,
    nothing: Vec<String>,
    /// (id, reason code): `apt_target` or `plugin_type`.
    not_applied: Vec<(String, &'static str)>,
}

fn install_weak_deps_split(report: &RunReport) -> WeakDepsSplit {
    let mut s = WeakDepsSplit {
        applied: Vec::new(),
        nothing: Vec::new(),
        not_applied: Vec::new(),
    };
    for r in &report.resources {
        let Some(u) = report
            .install_options
            .get(&r.id)
            .and_then(|o| o.install_weak_deps.as_ref())
        else {
            continue;
        };
        if u.source != InstallOptionSource::CommandLine {
            continue;
        }
        match u.status {
            InstallOptionStatus::Applies => s.applied.push(r.id.clone()),
            InstallOptionStatus::NothingToInstall => s.nothing.push(r.id.clone()),
            InstallOptionStatus::NotAppliedAptTarget => {
                s.not_applied.push((r.id.clone(), "apt_target"))
            }
            InstallOptionStatus::NotAppliedPluginType => {
                s.not_applied.push((r.id.clone(), "plugin_type"))
            }
        }
    }
    s
}

/// The one text line per host that says which package resources
/// `--install-weak-deps` applies to and which not (v1.22.0 P2A-01). `None`
/// without the option.
fn install_weak_deps_host_line(report: &RunReport) -> Option<String> {
    let v = report.install_weak_deps_cli?;
    let s = install_weak_deps_split(report);
    let ids = |v: &[String]| {
        v.iter()
            .map(|i| sanitize_line(i))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut parts = Vec::new();
    if !s.applied.is_empty() {
        parts.push(format!("applies to {}", ids(&s.applied)));
    }
    if !s.nothing.is_empty() {
        parts.push(format!(
            "no effect (nothing to install): {}",
            ids(&s.nothing)
        ));
    }
    if !s.not_applied.is_empty() {
        let list = s
            .not_applied
            .iter()
            .map(|(id, why)| {
                format!(
                    "{} ({})",
                    sanitize_line(id),
                    match *why {
                        "apt_target" => "APT target, use install_recommends",
                        _ => "plugin type",
                    }
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        parts.push(format!("not applied: {}", list));
    }
    if parts.is_empty() {
        parts.push("no package resource of this host took it".to_string());
    }
    Some(format!("--install-weak-deps={}: {}", v, parts.join("; ")))
}

/// The per-resource lines of a package's install-resolution options
/// (v1.22.0 P2A-01, P2A-07). A recipe value is always shown; a command-line
/// value only where it overrides a different recipe value (the host line
/// lists the rest), and a value that is not applied only in the host line.
fn install_option_lines(o: &PackageInstallOptions) -> Vec<String> {
    let mut out = Vec::new();
    for (key, u) in [
        ("install_weak_deps", &o.install_weak_deps),
        ("install_recommends", &o.install_recommends),
    ] {
        let Some(u) = u else { continue };
        let Some(v) = u.effective else { continue };
        if !u.status.applied() {
            continue;
        }
        let from = match (u.source, u.recipe) {
            (InstallOptionSource::Recipe, _) => "recipe".to_string(),
            (InstallOptionSource::CommandLine, Some(r)) if r != v => {
                format!("--install-weak-deps, overrides the recipe's {}", r)
            }
            (InstallOptionSource::CommandLine, _) => continue,
        };
        let effect = if u.status == InstallOptionStatus::NothingToInstall {
            "; no effect: nothing to install"
        } else {
            ""
        };
        out.push(format!("{}: {} ({}){}", key, v, from, effect));
    }
    out
}

/// One-token status of a manager maintenance operation, in the vocabulary
/// resources use (`?` unknown, `CHANGED`, `FAILED`, `INDET`, `----` not run).
fn manager_reload_status(m: &crate::manager::ManagerReloadResult) -> &'static str {
    if m.unknown {
        return "?";
    }
    match m.execution {
        Execution::NotRun => {
            if m.verification == Verification::Failed {
                "FAILED"
            } else if m.verification == Verification::Unknown {
                "INDET"
            } else {
                "----"
            }
        }
        Execution::Succeeded => {
            if m.verification == Verification::Failed {
                "FAILED"
            } else if m.verification == Verification::Unknown {
                "INDET"
            } else {
                "CHANGED"
            }
        }
        Execution::Failed => "FAILED",
        Execution::Indeterminate => "INDET",
    }
}

/// The `manager_reloads` array of plan/apply documents. Unit names, paths and
/// stderr never appear; a sensitive cause or consumer redacts the reason.
pub fn manager_reloads_json(report: &RunReport) -> Vec<serde_json::Value> {
    use serde_json::json;
    report
        .manager_reloads
        .iter()
        .map(|m| {
            json!({
                "phase": m.phase.label(),
                "trigger": m.trigger.label(),
                "causes": m.causes,
                "consumer": m.consumer,
                "execution": m.execution.label(),
                "change": m.change.label(),
                "verification": m.verification.label(),
                "unknown": m.unknown,
                "sensitive": m.sensitive,
                "reason": if m.sensitive {
                    m.reason.as_ref().map(|_| "<redacted>".to_string())
                } else {
                    m.reason.clone()
                },
            })
        })
        .collect()
}

fn human_status(r: &ResourceResult) -> &'static str {
    if r.unknown {
        return "?";
    }
    match r.disposition {
        Disposition::SkippedByCondition => "skip",
        Disposition::GuardSatisfied => "guard",
        Disposition::BlockedByDependency => "blocked",
        Disposition::BlockedByFailFast => "blocked",
        Disposition::Normal => match r.execution {
            Execution::NotRun => "----",
            Execution::Succeeded => match r.change {
                Change::None => "ok  ",
                Change::Changed => "CHANGED",
                Change::Possible => "POSSIBLE",
            },
            Execution::Failed => "FAILED",
            Execution::Indeterminate => "INDET",
        },
    }
}

#[cfg(test)]
mod note_tests {
    use super::note_line;

    /// #84 A4: files left on the target are reported without --verbose,
    /// with their paths for an ordinary resource and without them for a
    /// sensitive one; other notes stay verbose-only.
    #[test]
    fn leftover_notes_are_shown_without_verbose() {
        let n = "left on the target (the next apply refuses until it is removed): /etc/app/.sinter-vtree.x";
        assert_eq!(note_line(n, false, false).as_deref(), Some(n));
        let red = note_line(n, true, false).unwrap();
        assert!(red.starts_with("left on the target"), "{red}");
        assert!(!red.contains("/etc/app"), "{red}");
        assert_eq!(note_line("plain detail", false, false), None);
        assert_eq!(
            note_line("plain detail", false, true).as_deref(),
            Some("plain detail")
        );
        assert_eq!(
            note_line("plain detail", true, true).as_deref(),
            Some("<redacted>")
        );
        assert_eq!(
            note_line("needs root: x", true, false).as_deref(),
            Some("needs root (details redacted)")
        );
    }
}
