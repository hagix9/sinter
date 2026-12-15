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
        OutputFormat::Text => render_text(report, opts, "PLAN", out),
        OutputFormat::Json => render_json(report, "plan", out),
    }
}

pub fn render_apply(
    report: &RunReport,
    opts: &RenderOptions,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    match opts.format {
        OutputFormat::Text => render_text(report, opts, "APPLY", out),
        OutputFormat::Json => render_json(report, "apply", out),
    }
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
    match opts.format {
        OutputFormat::Text => {
            for line in report.render_text().lines() {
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
    doc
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
    out: &mut dyn Write,
) -> std::io::Result<()> {
    writeln!(out, "== Sinter {} ==", header)?;
    writeln!(
        out,
        "target facts: hostname={} os={} family={} version={} arch={}",
        sanitize_line(&report.facts.hostname),
        sanitize_line(&report.facts.os_name),
        sanitize_line(&report.facts.os_family),
        sanitize_line(&report.facts.os_version),
        sanitize_line(&report.facts.arch)
    )?;
    writeln!(out)?;

    if let Some(b) = &report.backup {
        render_backup_text(b, opts, out)?;
        writeln!(out)?;
    }

    for r in &report.resources {
        let status = style::status(human_status(r), opts.color);
        let reason = if r.sensitive {
            r.reason.as_ref().map(|_| "<redacted>".to_string())
        } else {
            r.reason.clone()
        };
        writeln!(
            out,
            "{}  {} [{}] {}/{} {}",
            status,
            sanitize_line(&r.id),
            r.type_,
            if r.unknown { "unknown" } else { "known" },
            r.disposition.label(),
            sanitize_line(&reason.unwrap_or_default())
        )?;
        if let Some(d) = &r.diff {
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
            if let Some(line) = note_line(n, r.sensitive, opts.verbose) {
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
    if !report.handlers_pending.is_empty() {
        writeln!(out)?;
        writeln!(
            out,
            "pending handlers (not run): {}",
            report
                .handlers_pending
                .iter()
                .map(|s| sanitize_line(s))
                .collect::<Vec<_>>()
                .join(", ")
        )?;
    }

    if !report.manager_reloads.is_empty() {
        writeln!(out)?;
        writeln!(out, "manager reloads (systemd daemon-reload):")?;
        for m in &report.manager_reloads {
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

    writeln!(out)?;
    let changed = report
        .resources
        .iter()
        .filter(|r| r.change == Change::Changed)
        .count();
    let possible = report
        .resources
        .iter()
        .filter(|r| r.change == Change::Possible)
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

/// Backup lines: paths, kinds and store locations only — never content.
fn render_backup_text(
    b: &crate::backup::BackupReport,
    opts: &RenderOptions,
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
    for e in &b.entries {
        let detail = match (e.status, e.kind, &e.destination) {
            (crate::backup::BackupStatus::BackedUp, Some(k), Some(d)) => {
                format!("[{}] -> {}", k, sanitize_line(d))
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
            detail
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
    doc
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
