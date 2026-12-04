//! Effect probes of plugin reload handlers (plugin-platform §6.7, §7.2;
//! Owner decision OD-P5; threat model TP-21; audit C-1).
//!
//! A plugin reload handler succeeds only when a product-specific probe shows
//! that the new configuration took effect: the PoC measured `systemctl
//! reload nginx` exiting 0 with the unit still active while the daemon kept
//! the old configuration (§6.6 T6). Probes are **Core code**, not plugin
//! data, and add no program to any plugin-visible allow-list: each probe
//! kind runs Core-fixed, read-only argv commands ([`ProbeCommand`], DESIGN
//! §20: absolute program, no shell, baseline environment, every value one
//! argv element). Plugin data selects a probe kind and its typed parameters
//! only (from the OS profile and the rendered configuration).
//!
//! The decision ([`decide_worker_generation`]) is a pure function over two
//! observations, so every criterion and every failure mode is tested without
//! a host. Anything not parseable is `reload_unknown`, never success.

use super::reason::ReasonCode;
use crate::executor::{Completion, Output};

/// The probe kinds this Sinter implements (`requires_core`
/// `probe.worker_generation@1` once a plugin is registered with it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeKind {
    /// Master process unchanged, a worker generation started after the
    /// handler, the old generation drained (Nginx; measured in PoC T5/T6).
    WorkerGeneration,
}

impl ProbeKind {
    pub fn id(self) -> &'static str {
        match self {
            ProbeKind::WorkerGeneration => "worker_generation",
        }
    }
    pub fn from_id(s: &str) -> Option<ProbeKind> {
        match s {
            "worker_generation" => Some(ProbeKind::WorkerGeneration),
            _ => None,
        }
    }
}

/// Bounds of the probe's typed parameters (profile data is checked against
/// them when it is verified).
pub const MAX_DEADLINE_SECS: u64 = 60;
pub const MAX_DRAIN_SECS: u64 = 300;
/// Bytes of new error-log text the probe reads at most.
pub const MAX_LOG_BYTES: u64 = 64 * 1024;

/// Typed parameters of `worker_generation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerGenerationParams {
    /// The pidfile the OS profile names.
    pub profile_pidfile: String,
    /// The pidfile the rendered/observed configuration names (`pid`), if any.
    pub rendered_pidfile: Option<String>,
    /// The error log, when the profile names one.
    pub error_log: Option<String>,
    /// Seconds after the handler within which a new generation must appear.
    pub deadline_secs: u64,
    /// Extra seconds an old generation may take to drain.
    pub drain_secs: u64,
}

impl WorkerGenerationParams {
    /// Check the parameters (absolute normal-form paths, bounded times).
    pub fn check(&self) -> Result<(), String> {
        let path_ok = super::fields::path_syntax_ok;
        if !path_ok(&self.profile_pidfile)
            || self
                .rendered_pidfile
                .as_deref()
                .is_some_and(|p| !path_ok(p))
            || self.error_log.as_deref().is_some_and(|p| !path_ok(p))
        {
            return Err("probe paths must be absolute normal-form paths".to_string());
        }
        if !(1..=MAX_DEADLINE_SECS).contains(&self.deadline_secs)
            || self.drain_secs > MAX_DRAIN_SECS
        {
            return Err(format!(
                "probe deadline 1..={} s and drain allowance 0..={} s",
                MAX_DEADLINE_SECS, MAX_DRAIN_SECS
            ));
        }
        Ok(())
    }

    /// Criterion 1: the pidfile comes from the rendered `pid` directive **and**
    /// the OS profile; when they differ the probe cannot decide.
    pub fn pidfile(&self) -> Result<&str, Verdict> {
        match &self.rendered_pidfile {
            Some(r) if *r != self.profile_pidfile => Err(Verdict::Unknown(format!(
                "the pidfile of the configuration ({}) differs from the OS profile's ({})",
                r, self.profile_pidfile
            ))),
            _ => Ok(&self.profile_pidfile),
        }
    }
}

/// A Core-fixed, read-only probe command. Only the constructors build it, so
/// its argv is always one of the shapes below; `TargetFs` checks the shape
/// again before dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeCommand {
    program: &'static str,
    args: Vec<String>,
}

pub const PS: &str = "/usr/bin/ps";
pub const TAIL: &str = "/usr/bin/tail";
pub const MATCHPATHCON: &str = "/usr/sbin/matchpathcon";
const PS_FORMAT: &str = "pid=,ppid=,etimes=";

impl ProbeCommand {
    /// `/usr/bin/ps -o pid=,ppid=,etimes= -p <pid>`.
    pub fn ps_pid(pid: u32) -> ProbeCommand {
        ProbeCommand {
            program: PS,
            args: vec!["-o".into(), PS_FORMAT.into(), "-p".into(), pid.to_string()],
        }
    }
    /// `/usr/bin/ps -o pid=,ppid=,etimes= --ppid <pid>`.
    pub fn ps_children(pid: u32) -> ProbeCommand {
        ProbeCommand {
            program: PS,
            args: vec![
                "-o".into(),
                PS_FORMAT.into(),
                "--ppid".into(),
                pid.to_string(),
            ],
        }
    }
    /// `/usr/bin/tail -c <n> -- <log>` (n ≤ [`MAX_LOG_BYTES`]).
    pub fn tail_bytes(n: u64, log: &str) -> Option<ProbeCommand> {
        ((1..=MAX_LOG_BYTES).contains(&n) && super::fields::path_syntax_ok(log)).then(|| {
            ProbeCommand {
                program: TAIL,
                args: vec!["-c".into(), n.to_string(), "--".into(), log.to_string()],
            }
        })
    }
    /// `/usr/sbin/matchpathcon -n -- <path>` (policy default label, §6.5).
    pub fn matchpathcon(path: &str) -> Option<ProbeCommand> {
        super::fields::path_syntax_ok(path).then(|| ProbeCommand {
            program: MATCHPATHCON,
            args: vec!["-n".into(), "--".into(), path.to_string()],
        })
    }
    pub fn program(&self) -> &str {
        self.program
    }
    pub fn args(&self) -> &[String] {
        &self.args
    }
}

/// Whether `program`/`args` is exactly one of the probe command shapes.
pub fn is_probe_shape(program: &str, args: &[String]) -> bool {
    let num = |s: &str| !s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit());
    match (program, args) {
        (PS, [o, f, sel, pid]) => {
            o == "-o" && f == PS_FORMAT && (sel == "-p" || sel == "--ppid") && num(pid)
        }
        (TAIL, [c, n, dd, path]) => {
            c == "-c"
                && num(n)
                && n.parse::<u64>()
                    .is_ok_and(|v| (1..=MAX_LOG_BYTES).contains(&v))
                && dd == "--"
                && super::fields::path_syntax_ok(path)
        }
        (MATCHPATHCON, [n, dd, path]) => {
            n == "-n" && dd == "--" && super::fields::path_syntax_ok(path)
        }
        _ => false,
    }
}

/// One `ps` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcRow {
    pub pid: u32,
    pub ppid: u32,
    /// Seconds since the process started.
    pub etimes: u64,
}

/// Parse a `ps -o pid=,ppid=,etimes=` answer strictly: exit 0 with rows of
/// three decimal fields, or exit 1 with no output (no such process). Every
/// other answer is unknown.
pub fn parse_ps(out: &Output) -> Result<Vec<ProcRow>, String> {
    if out.stdout_truncated {
        return Err("the process listing was truncated".to_string());
    }
    let text = std::str::from_utf8(&out.stdout)
        .map_err(|_| "the process listing is not text".to_string())?;
    match out.completion {
        Completion::Exited(1) if text.trim().is_empty() => return Ok(Vec::new()),
        Completion::Exited(0) => {}
        _ => return Err("the process listing did not complete".to_string()),
    }
    let mut rows = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_ascii_whitespace().collect();
        let num = |s: &str| -> Option<u64> {
            (!s.is_empty() && s.len() <= 12 && s.bytes().all(|b| b.is_ascii_digit()))
                .then(|| s.parse().ok())
                .flatten()
        };
        match f.as_slice() {
            [p, pp, e] => {
                let (Some(p), Some(pp), Some(e)) = (num(p), num(pp), num(e)) else {
                    return Err("a process listing line is not numeric".to_string());
                };
                let (Ok(p), Ok(pp)) = (u32::try_from(p), u32::try_from(pp)) else {
                    return Err("a process id is out of range".to_string());
                };
                rows.push(ProcRow {
                    pid: p,
                    ppid: pp,
                    etimes: e,
                });
            }
            [] => return Err("an empty process listing line".to_string()),
            _ => return Err("a process listing line does not have three fields".to_string()),
        }
    }
    if rows.is_empty() {
        return Err("exit 0 without a process".to_string());
    }
    Ok(rows)
}

/// A pidfile: decimal digits (no sign, no leading zero), an optional final
/// newline, a value above 1. Anything else is unknown.
pub fn parse_pidfile(bytes: &[u8]) -> Result<u32, String> {
    let t = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    if t.is_empty() || t.len() > 10 || !t.iter().all(u8::is_ascii_digit) || t[0] == b'0' {
        return Err("the pidfile does not hold one process id".to_string());
    }
    std::str::from_utf8(t)
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|p| *p > 1)
        .ok_or_else(|| "the pidfile does not hold one process id".to_string())
}

/// Whether new error-log bytes contain an `[emerg]` or `[alert]` line.
pub fn log_has_emergency(bytes: &[u8]) -> bool {
    String::from_utf8_lossy(bytes)
        .lines()
        .any(|l| l.contains("[emerg]") || l.contains("[alert]"))
}

/// What the probe saw before the handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Before {
    pub master: u32,
    pub workers: Vec<ProcRow>,
    /// Error-log size, when the log could be read safely.
    pub log_size: Option<u64>,
}

/// What the probe saw at one poll after the handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct After {
    /// The pidfile's process id; `None` when the pidfile is gone.
    pub pidfile_master: Option<u32>,
    /// The master's row; `None` when no such process.
    pub master: Option<ProcRow>,
    pub workers: Vec<ProcRow>,
    /// Whole seconds since the handler was dispatched (controller clock).
    pub since_handler_secs: u64,
    /// The new error-log bytes; `None` when the criterion was skipped.
    pub new_log: Option<Vec<u8>>,
    /// Why the log criterion was skipped (a note), when it was.
    pub log_skipped: Option<String>,
}

/// The outcome of one decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The new configuration took effect.
    Effective,
    /// Not decided yet: poll again (only before the final poll).
    Pending,
    /// `reload_failed`: the master changed or is gone (service stopped).
    Failed(String),
    /// `reload_not_effective`: the old configuration is still serving.
    NotEffective(String),
    /// `reload_unknown`: the probe could not decide.
    Unknown(String),
}

impl Verdict {
    /// The reason code of a non-success verdict.
    pub fn code(&self) -> Option<ReasonCode> {
        match self {
            Verdict::Effective | Verdict::Pending => None,
            Verdict::Failed(_) => Some(ReasonCode::ReloadFailed),
            Verdict::NotEffective(_) => Some(ReasonCode::ReloadNotEffective),
            Verdict::Unknown(_) => Some(ReasonCode::ReloadUnknown),
        }
    }

    /// `<code>: <message>` for a result reason.
    pub fn reason(&self) -> Option<String> {
        let m = match self {
            Verdict::Effective | Verdict::Pending => return None,
            Verdict::Failed(m) | Verdict::NotEffective(m) | Verdict::Unknown(m) => m,
        };
        self.code().map(|c| c.msg(m))
    }
}

/// The `worker_generation` decision (§6.7 criteria 2–4). `last` is the final
/// poll (deadline plus drain allowance reached). Notes collect what the
/// result must say (for example a skipped log criterion).
pub fn decide_worker_generation(
    before: &Before,
    after: &After,
    last: bool,
    notes: &mut Vec<String>,
) -> Verdict {
    // A missing or changed master: the service stopped or restarted.
    let Some(pm) = after.pidfile_master else {
        return Verdict::Failed(
            "the pidfile is gone after the handler: the service is not running".to_string(),
        );
    };
    if pm != before.master {
        return Verdict::Failed(format!(
            "the master process changed ({} -> {}) instead of reloading",
            before.master, pm
        ));
    }
    let Some(m) = after.master else {
        return Verdict::Failed(
            "the master process is gone after the handler: the service is not running".to_string(),
        );
    };
    if m.pid != before.master || after.workers.iter().any(|w| w.ppid != m.pid) {
        return Verdict::Unknown("the process listing is inconsistent".to_string());
    }
    // Criterion 4: no [emerg]/[alert] in the new log bytes; never decides
    // success alone.
    match (&after.new_log, &after.log_skipped) {
        (Some(bytes), _) if log_has_emergency(bytes) => {
            return Verdict::NotEffective(
                "the error log has an [emerg] or [alert] line written after the handler"
                    .to_string(),
            )
        }
        (None, Some(why)) => {
            let n = format!("error-log criterion skipped: {}", why);
            if !notes.contains(&n) {
                notes.push(n);
            }
        }
        _ => {}
    }
    // Criterion 3: a worker started after the handler (a process id the
    // first observation did not list **and** an elapsed time shorter than the
    // time since the handler), and the old generation drained.
    let old_pids: Vec<u32> = before.workers.iter().map(|w| w.pid).collect();
    let new = after
        .workers
        .iter()
        .filter(|w| !old_pids.contains(&w.pid) && w.etimes < after.since_handler_secs)
        .count();
    let old_left = after
        .workers
        .iter()
        .filter(|w| old_pids.contains(&w.pid) || w.etimes >= after.since_handler_secs)
        .count();
    if new >= 1 && old_left == 0 {
        return Verdict::Effective;
    }
    if !last {
        return Verdict::Pending;
    }
    if new == 0 {
        Verdict::NotEffective(
            "no worker started after the handler: the old configuration is still serving"
                .to_string(),
        )
    } else {
        Verdict::NotEffective(format!(
            "{} worker(s) of the old generation did not drain within the deadline and drain allowance",
            old_left
        ))
    }
}

/// Bytes of the error log written since `before_size` to read with `tail`,
/// or why the criterion is skipped (rotation, nothing new, too much).
pub fn new_log_window(before_size: Option<u64>, now_size: Option<u64>) -> Result<u64, String> {
    match (before_size, now_size) {
        (Some(b), Some(n)) if n > b => Ok((n - b).min(MAX_LOG_BYTES)),
        (Some(b), Some(n)) if n == b => Err("no new error-log bytes".to_string()),
        (Some(_), Some(_)) => Err("the error log shrank (rotated?)".to_string()),
        _ => Err("the error log could not be read safely".to_string()),
    }
}

/// The target side of a probe run: read-only observations, the controller
/// clock and a bounded wait. Implemented for `TargetFs` and by fakes.
pub trait ProbeTarget {
    /// The pidfile's bytes (`None`: absent), read through the trusted,
    /// non-following reader.
    fn read_small(&mut self, path: &str) -> Result<Option<Vec<u8>>, String>;
    /// The size of a regular file (`None`: absent or not safely readable).
    fn file_size(&mut self, path: &str) -> Option<u64>;
    /// One fixed probe command.
    fn probe(&mut self, cmd: &ProbeCommand) -> Result<Output, String>;
    /// Seconds on the controller clock (monotonic within a run).
    fn clock_secs(&mut self) -> u64;
    /// Wait (bounded: the runner never asks for more than the interval).
    fn wait(&mut self, secs: u64);
}

/// Seconds between polls.
pub const POLL_SECS: u64 = 1;

fn ps<T: ProbeTarget>(t: &mut T, cmd: ProbeCommand) -> Result<Vec<ProcRow>, Verdict> {
    let out = t.probe(&cmd).map_err(Verdict::Unknown)?;
    parse_ps(&out).map_err(Verdict::Unknown)
}

fn pidfile_master<T: ProbeTarget>(t: &mut T, path: &str) -> Result<Option<u32>, Verdict> {
    match t.read_small(path).map_err(Verdict::Unknown)? {
        None => Ok(None),
        Some(b) => parse_pidfile(&b).map(Some).map_err(Verdict::Unknown),
    }
}

/// What the handler did: `Ok` when it exited with a listed success code;
/// otherwise the verdict to report (`reload_failed` for a refused handler,
/// `reload_unknown` for one whose completion is unknown).
pub type HandlerResult = Result<(), Verdict>;

/// Run `worker_generation` around one handler (§6.7): observe before, run the
/// handler, then poll every [`POLL_SECS`] until the decision is made or the
/// deadline plus drain allowance is reached. Returns the verdict and the
/// notes the result must carry. Never `Pending`, never success on anything
/// not parseable.
pub fn run_worker_generation<T: ProbeTarget>(
    t: &mut T,
    params: &WorkerGenerationParams,
    handler: impl FnOnce(&mut T) -> HandlerResult,
) -> (Verdict, Vec<String>) {
    let mut notes = Vec::new();
    if let Err(e) = params.check() {
        return (Verdict::Unknown(e), notes);
    }
    let pidfile = match params.pidfile() {
        Ok(p) => p.to_string(),
        Err(v) => return (v, notes),
    };
    // Before the handler.
    let master =
        match pidfile_master(t, &pidfile) {
            Ok(Some(m)) => m,
            Ok(None) => return (
                Verdict::Unknown(
                    "the pidfile is absent before the handler: there is no running master to probe"
                        .to_string(),
                ),
                notes,
            ),
            Err(v) => return (v, notes),
        };
    match ps(t, ProbeCommand::ps_pid(master)) {
        Ok(rows) if rows.len() == 1 && rows[0].pid == master => {}
        Ok(_) => {
            return (
                Verdict::Unknown(format!(
                    "the pidfile names {}, which is not a running process before the handler",
                    master
                )),
                notes,
            )
        }
        Err(v) => return (v, notes),
    }
    let workers = match ps(t, ProbeCommand::ps_children(master)) {
        Ok(w) => w,
        Err(v) => return (v, notes),
    };
    let log_size = params.error_log.as_deref().and_then(|l| t.file_size(l));
    let before = Before {
        master,
        workers,
        log_size,
    };
    // The handler.
    let start = t.clock_secs();
    if let Err(v) = handler(t) {
        return (v, notes);
    }
    // Poll.
    let limit = params.deadline_secs + params.drain_secs;
    loop {
        let since = t.clock_secs().saturating_sub(start);
        let last = since >= limit;
        let pm = match pidfile_master(t, &pidfile) {
            Ok(p) => p,
            Err(v) => return (v, notes),
        };
        let m = match pm {
            Some(p) => match ps(t, ProbeCommand::ps_pid(p)) {
                Ok(rows) => rows.into_iter().find(|r| r.pid == p),
                Err(v) => return (v, notes),
            },
            None => None,
        };
        let workers = match m {
            Some(r) => match ps(t, ProbeCommand::ps_children(r.pid)) {
                Ok(w) => w,
                Err(v) => return (v, notes),
            },
            None => Vec::new(),
        };
        let (new_log, log_skipped) = match params.error_log.as_deref() {
            None => (None, Some("the OS profile names no error log".to_string())),
            Some(log) => {
                let now = t.file_size(log);
                match new_log_window(before.log_size, now) {
                    Ok(n) => match ProbeCommand::tail_bytes(n, log)
                        .ok_or_else(|| "not a log the probe may read".to_string())
                        .and_then(|c| t.probe(&c))
                    {
                        Ok(out)
                            if matches!(out.completion, Completion::Exited(0))
                                && !out.stdout_truncated =>
                        {
                            (Some(out.stdout), None)
                        }
                        Ok(_) => (None, Some("the error log could not be read".to_string())),
                        Err(e) => (None, Some(e)),
                    },
                    Err(why) => (None, Some(why)),
                }
            }
        };
        let after = After {
            pidfile_master: pm,
            master: m,
            workers,
            since_handler_secs: since,
            new_log,
            log_skipped,
        };
        match decide_worker_generation(&before, &after, last, &mut notes) {
            Verdict::Pending => t.wait(POLL_SECS),
            v => return (v, notes),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exited(code: i32, s: &str) -> Output {
        Output {
            completion: Completion::Exited(code),
            stdout: s.as_bytes().to_vec(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    fn row(pid: u32, ppid: u32, etimes: u64) -> ProcRow {
        ProcRow { pid, ppid, etimes }
    }

    fn before() -> Before {
        Before {
            master: 100,
            workers: vec![row(101, 100, 500), row(102, 100, 500)],
            log_size: Some(1000),
        }
    }

    fn after(workers: Vec<ProcRow>, since: u64) -> After {
        After {
            pidfile_master: Some(100),
            master: Some(row(100, 1, 600)),
            workers,
            since_handler_secs: since,
            new_log: Some(b"2026/12/04 [notice] 1#1: signal process started\n".to_vec()),
            log_skipped: None,
        }
    }

    fn d(a: &After, last: bool) -> Verdict {
        decide_worker_generation(&before(), a, last, &mut Vec::new())
    }

    #[test]
    fn a_new_generation_with_the_old_drained_is_effective() {
        let a = after(vec![row(201, 100, 1), row(202, 100, 1)], 3);
        assert_eq!(d(&a, false), Verdict::Effective);
        assert_eq!(d(&a, true), Verdict::Effective);
    }

    #[test]
    fn a_changed_or_missing_master_is_reload_failed() {
        let mut a = after(vec![row(201, 300, 1)], 3);
        a.pidfile_master = Some(300);
        a.master = Some(row(300, 1, 1));
        let v = d(&a, false);
        assert_eq!(v.code(), Some(ReasonCode::ReloadFailed), "{v:?}");
        let mut a = after(vec![], 3);
        a.pidfile_master = None;
        assert_eq!(d(&a, false).code(), Some(ReasonCode::ReloadFailed));
        let mut a = after(vec![], 3);
        a.master = None;
        let v = d(&a, false);
        assert!(v.reason().unwrap().starts_with("reload_failed: "), "{v:?}");
    }

    #[test]
    fn only_old_workers_is_not_effective() {
        let a = after(vec![row(101, 100, 503), row(102, 100, 503)], 3);
        assert_eq!(
            d(&a, false),
            Verdict::Pending,
            "not decided before the deadline"
        );
        assert_eq!(d(&a, true).code(), Some(ReasonCode::ReloadNotEffective));
    }

    #[test]
    fn a_worker_restarted_by_a_crash_is_not_a_new_generation() {
        // New process id, but it started before the handler (elapsed 10 s, handler 3 s
        // ago): a crash restart, not a reload. The other old worker is still there.
        let a = after(vec![row(150, 100, 10), row(102, 100, 503)], 3);
        assert_eq!(d(&a, true).code(), Some(ReasonCode::ReloadNotEffective));
        // Same process ids as before with a small elapsed time (impossible, but not
        // counted either: the pid was listed before).
        let a = after(vec![row(101, 100, 1)], 3);
        assert_eq!(d(&a, true).code(), Some(ReasonCode::ReloadNotEffective));
        // Started in the same second as the handler: not proven to be after it.
        let a = after(vec![row(201, 100, 0)], 0);
        assert_eq!(d(&a, true).code(), Some(ReasonCode::ReloadNotEffective));
    }

    #[test]
    fn an_old_generation_that_does_not_drain_is_not_effective_at_the_last_poll() {
        let a = after(vec![row(201, 100, 1), row(101, 100, 503)], 3);
        assert_eq!(d(&a, false), Verdict::Pending);
        let v = d(&a, true);
        assert_eq!(v.code(), Some(ReasonCode::ReloadNotEffective));
        assert!(v.reason().unwrap().contains("did not drain"));
    }

    #[test]
    fn the_log_criterion_never_decides_success_alone() {
        let mut a = after(vec![row(201, 100, 1)], 3);
        a.new_log = Some(
            b"2026/12/04 [emerg] 1#1: bind() to 127.0.0.1:22 failed (13: Permission denied)\n"
                .to_vec(),
        );
        assert_eq!(d(&a, false).code(), Some(ReasonCode::ReloadNotEffective));
        a.new_log = Some(b"x [alert] y\n".to_vec());
        assert_eq!(d(&a, false).code(), Some(ReasonCode::ReloadNotEffective));
        // Unreadable log: skipped and noted; the process criteria still decide.
        let mut a = after(vec![row(101, 100, 503)], 3);
        a.new_log = None;
        a.log_skipped = Some("the error log could not be read safely".into());
        let mut notes = Vec::new();
        let v = decide_worker_generation(&before(), &a, true, &mut notes);
        assert_eq!(v.code(), Some(ReasonCode::ReloadNotEffective));
        assert_eq!(
            notes,
            vec!["error-log criterion skipped: the error log could not be read safely".to_string()]
        );
        let mut a = after(vec![row(201, 100, 1)], 3);
        a.new_log = None;
        a.log_skipped = Some("x".into());
        assert_eq!(d(&a, false), Verdict::Effective);
    }

    #[test]
    fn an_inconsistent_listing_is_unknown() {
        let a = after(vec![row(201, 999, 1)], 3);
        assert_eq!(d(&a, false).code(), Some(ReasonCode::ReloadUnknown));
        let mut a = after(vec![row(201, 100, 1)], 3);
        a.master = Some(row(555, 1, 1));
        assert_eq!(d(&a, false).code(), Some(ReasonCode::ReloadUnknown));
    }

    #[test]
    fn a_pidfile_mismatch_is_unknown() {
        let p = WorkerGenerationParams {
            profile_pidfile: "/run/nginx.pid".into(),
            rendered_pidfile: Some("/var/run/nginx.pid".into()),
            error_log: None,
            deadline_secs: 5,
            drain_secs: 0,
        };
        assert_eq!(
            p.pidfile().unwrap_err().code(),
            Some(ReasonCode::ReloadUnknown)
        );
        let mut ok = p.clone();
        ok.rendered_pidfile = Some("/run/nginx.pid".into());
        assert_eq!(ok.pidfile().unwrap(), "/run/nginx.pid");
        ok.rendered_pidfile = None;
        assert!(ok.check().is_ok());
        for bad in [
            WorkerGenerationParams {
                deadline_secs: 0,
                ..ok.clone()
            },
            WorkerGenerationParams {
                deadline_secs: 61,
                ..ok.clone()
            },
            WorkerGenerationParams {
                drain_secs: 301,
                ..ok.clone()
            },
            WorkerGenerationParams {
                profile_pidfile: "run/x".into(),
                ..ok.clone()
            },
            WorkerGenerationParams {
                error_log: Some("/var/log/../x".into()),
                ..ok.clone()
            },
        ] {
            assert!(bad.check().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn ps_answers_are_parsed_strictly() {
        assert_eq!(
            parse_ps(&exited(0, "  100     1   600\n  101   100     5\n")).unwrap(),
            vec![row(100, 1, 600), row(101, 100, 5)]
        );
        assert_eq!(parse_ps(&exited(1, "")).unwrap(), vec![]);
        for bad in [
            exited(0, ""),
            exited(0, "100 1\n"),
            exited(0, "100 1 600 x\n"),
            exited(0, "100 1 -5\n"),
            exited(0, "a b c\n"),
            exited(0, "100 1 600\n\n"),
            exited(1, "100 1 600\n"),
            exited(2, ""),
            exited(0, "99999999999 1 1\n"),
        ] {
            assert!(
                parse_ps(&bad).is_err(),
                "{:?}",
                String::from_utf8_lossy(&bad.stdout)
            );
        }
        let mut t = exited(0, "100 1 600\n");
        t.stdout_truncated = true;
        assert!(parse_ps(&t).is_err());
        let mut s = exited(0, "");
        s.completion = Completion::Signaled(9);
        assert!(parse_ps(&s).is_err());
    }

    #[test]
    fn pidfiles_and_log_windows() {
        assert_eq!(parse_pidfile(b"1234\n").unwrap(), 1234);
        assert_eq!(parse_pidfile(b"1234").unwrap(), 1234);
        for bad in [
            &b""[..],
            b"\n",
            b"0",
            b"1",
            b"01",
            b"-5",
            b"12 34",
            b"1234\n\n",
            b"99999999999",
            b"12a",
        ] {
            assert!(parse_pidfile(bad).is_err(), "{:?}", bad);
        }
        assert_eq!(new_log_window(Some(10), Some(30)).unwrap(), 20);
        assert_eq!(
            new_log_window(Some(0), Some(10_000_000)).unwrap(),
            MAX_LOG_BYTES
        );
        assert!(new_log_window(Some(30), Some(10)).is_err());
        assert!(new_log_window(Some(30), Some(30)).is_err());
        assert!(new_log_window(None, Some(30)).is_err());
    }

    #[test]
    fn probe_commands_have_fixed_shapes() {
        let c = ProbeCommand::ps_pid(100);
        assert_eq!(
            (c.program(), c.args()),
            (
                PS,
                &[
                    "-o".to_string(),
                    "pid=,ppid=,etimes=".into(),
                    "-p".into(),
                    "100".into()
                ][..]
            )
        );
        assert!(is_probe_shape(c.program(), c.args()));
        let c = ProbeCommand::ps_children(100);
        assert!(is_probe_shape(c.program(), c.args()));
        let c = ProbeCommand::tail_bytes(512, "/var/log/nginx/error.log").unwrap();
        assert!(is_probe_shape(c.program(), c.args()));
        assert!(ProbeCommand::tail_bytes(0, "/x").is_none());
        assert!(ProbeCommand::tail_bytes(MAX_LOG_BYTES + 1, "/x").is_none());
        assert!(ProbeCommand::tail_bytes(5, "x").is_none());
        let c = ProbeCommand::matchpathcon("/etc/nginx/conf.d/sinter-a.conf").unwrap();
        assert!(is_probe_shape(c.program(), c.args()));
        assert!(ProbeCommand::matchpathcon("/etc/../x").is_none());
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        for (p, a) in [
            (PS, s(&["-o", "pid=,ppid=,etimes=", "-p", "1;id"])),
            (PS, s(&["-e"])),
            (PS, s(&["-o", "pid=,comm=", "-p", "1"])),
            (TAIL, s(&["-f", "/var/log/x"])),
            (TAIL, s(&["-c", "999999999", "--", "/x"])),
            (TAIL, s(&["-c", "5", "/x", "--"])),
            ("/bin/ps", s(&["-o", "pid=,ppid=,etimes=", "-p", "1"])),
            (MATCHPATHCON, s(&["-n", "/x"])),
            ("/usr/bin/systemctl", s(&["reload", "nginx"])),
        ] {
            assert!(!is_probe_shape(p, &a), "{p} {a:?}");
        }
        assert_eq!(
            ProbeKind::from_id("worker_generation"),
            Some(ProbeKind::WorkerGeneration)
        );
        assert_eq!(ProbeKind::WorkerGeneration.id(), "worker_generation");
        assert!(ProbeKind::from_id("pgrep").is_none());
    }

    // ---------------------------------------------------------------
    // the runner, against a scripted target
    // ---------------------------------------------------------------

    struct PT {
        clock: u64,
        pidfile: Option<Vec<u8>>,
        /// (pid, etimes base) of the master; children by clock.
        master_rows: Option<ProcRow>,
        children: Box<dyn FnMut(u64) -> Vec<ProcRow>>,
        log: Vec<u8>,
        log_growth: Vec<u8>,
        ps_fail: bool,
        cmds: Vec<String>,
        waits: u64,
    }

    impl ProbeTarget for PT {
        fn read_small(&mut self, _p: &str) -> Result<Option<Vec<u8>>, String> {
            Ok(self.pidfile.clone())
        }
        fn file_size(&mut self, _p: &str) -> Option<u64> {
            Some(self.log.len() as u64)
        }
        fn probe(&mut self, cmd: &ProbeCommand) -> Result<Output, String> {
            assert!(is_probe_shape(cmd.program(), cmd.args()));
            self.cmds
                .push(format!("{} {}", cmd.program(), cmd.args().join(" ")));
            if cmd.program() == TAIL {
                let n: usize = cmd.args()[1].parse().unwrap();
                let s = self.log.len().saturating_sub(n);
                return Ok(exited(0, std::str::from_utf8(&self.log[s..]).unwrap()));
            }
            if self.ps_fail {
                return Ok(Output {
                    completion: Completion::Signaled(9),
                    ..exited(0, "")
                });
            }
            let rows: Vec<ProcRow> = if cmd.args()[2] == "-p" {
                self.master_rows.into_iter().collect()
            } else {
                (self.children)(self.clock)
            };
            if rows.is_empty() {
                return Ok(exited(1, ""));
            }
            let text: String = rows
                .iter()
                .map(|r| format!("{} {} {}\n", r.pid, r.ppid, r.etimes))
                .collect();
            Ok(exited(0, &text))
        }
        fn clock_secs(&mut self) -> u64 {
            self.clock
        }
        fn wait(&mut self, secs: u64) {
            assert_eq!(secs, POLL_SECS);
            self.clock += secs;
            self.waits += 1;
            let g = std::mem::take(&mut self.log_growth);
            self.log.extend(g);
        }
    }

    fn params() -> WorkerGenerationParams {
        WorkerGenerationParams {
            profile_pidfile: "/run/nginx.pid".into(),
            rendered_pidfile: None,
            error_log: Some("/var/log/nginx/error.log".into()),
            deadline_secs: 5,
            drain_secs: 3,
        }
    }

    fn pt(children: Box<dyn FnMut(u64) -> Vec<ProcRow>>) -> PT {
        PT {
            clock: 100,
            pidfile: Some(b"500\n".to_vec()),
            master_rows: Some(row(500, 1, 9000)),
            children,
            log: b"old line\n".to_vec(),
            log_growth: Vec::new(),
            ps_fail: false,
            cmds: Vec::new(),
            waits: 0,
        }
    }

    #[test]
    fn runner_reports_effective_after_a_new_generation_and_drain() {
        // Before (clock 100): old workers 501/502. Handler at 100. From
        // clock 102 a new worker 600 (etimes 1) and old ones gone.
        let mut t = pt(Box::new(|c| {
            if c < 102 {
                vec![row(501, 500, 9000), row(502, 500, 9000)]
            } else {
                vec![row(600, 500, c - 101)]
            }
        }));
        t.log_growth = b"notice: reconfiguring\n".to_vec();
        let mut ran = false;
        let (v, notes) = run_worker_generation(&mut t, &params(), |_| {
            ran = true;
            Ok(())
        });
        assert!(ran);
        assert_eq!(v, Verdict::Effective, "{:?}", notes);
        assert_eq!(t.waits, 2);
        assert!(t
            .cmds
            .iter()
            .all(|c| c.starts_with(PS) || c.starts_with(TAIL)));
    }

    #[test]
    fn runner_reports_not_effective_when_nothing_changes() {
        let mut t = pt(Box::new(|_| vec![row(501, 500, 9000)]));
        let (v, notes) = run_worker_generation(&mut t, &params(), |_| Ok(()));
        assert_eq!(v.code(), Some(ReasonCode::ReloadNotEffective), "{:?}", v);
        // Polled until deadline + drain, never beyond.
        assert_eq!(t.waits, 8);
        assert!(notes.iter().any(|n| n.contains("no new error-log bytes")));
    }

    #[test]
    fn runner_reports_an_emergency_line_as_not_effective() {
        let mut t = pt(Box::new(|c| {
            if c < 101 {
                vec![row(501, 500, 9000)]
            } else {
                vec![row(600, 500, 0)]
            }
        }));
        t.log_growth = b"[emerg] bind() failed\n".to_vec();
        let (v, _) = run_worker_generation(&mut t, &params(), |_| Ok(()));
        assert_eq!(v.code(), Some(ReasonCode::ReloadNotEffective), "{:?}", v);
    }

    #[test]
    fn runner_failure_paths_are_never_success() {
        // Handler refused: its verdict, no polling.
        let mut t = pt(Box::new(|_| vec![row(501, 500, 9000)]));
        let (v, _) = run_worker_generation(&mut t, &params(), |_| {
            Err(Verdict::Failed("handler exit 1".into()))
        });
        assert_eq!(v.code(), Some(ReasonCode::ReloadFailed));
        assert_eq!(t.waits, 0);
        // Master gone after the handler.
        let mut t = pt(Box::new(|_| vec![row(501, 500, 9000)]));
        let (v, _) = run_worker_generation(&mut t, &params(), |t| {
            t.pidfile = None;
            Ok(())
        });
        assert_eq!(v.code(), Some(ReasonCode::ReloadFailed));
        // Master replaced (restart instead of reload).
        let mut t = pt(Box::new(|_| vec![row(701, 700, 0)]));
        let (v, _) = run_worker_generation(&mut t, &params(), |t| {
            t.pidfile = Some(b"700\n".to_vec());
            t.master_rows = Some(row(700, 1, 0));
            Ok(())
        });
        assert_eq!(v.code(), Some(ReasonCode::ReloadFailed));
        // No pidfile before, a garbage pidfile, ps lost: unknown.
        let mut t = pt(Box::new(|_| vec![]));
        t.pidfile = None;
        let (v, _) = run_worker_generation(&mut t, &params(), |_| panic!("handler ran"));
        assert_eq!(v.code(), Some(ReasonCode::ReloadUnknown));
        let mut t = pt(Box::new(|_| vec![]));
        t.pidfile = Some(b"-1\n".to_vec());
        let (v, _) = run_worker_generation(&mut t, &params(), |_| panic!("handler ran"));
        assert_eq!(v.code(), Some(ReasonCode::ReloadUnknown));
        let mut t = pt(Box::new(|_| vec![]));
        t.ps_fail = true;
        let (v, _) = run_worker_generation(&mut t, &params(), |_| panic!("handler ran"));
        assert_eq!(v.code(), Some(ReasonCode::ReloadUnknown));
        // The pidfile names a process that is not running.
        let mut t = pt(Box::new(|_| vec![]));
        t.master_rows = None;
        let (v, _) = run_worker_generation(&mut t, &params(), |_| panic!("handler ran"));
        assert_eq!(v.code(), Some(ReasonCode::ReloadUnknown));
        // Bad parameters and a pidfile mismatch: unknown before anything.
        let mut p = params();
        p.deadline_secs = 0;
        let mut t = pt(Box::new(|_| vec![]));
        let (v, _) = run_worker_generation(&mut t, &p, |_| panic!("handler ran"));
        assert_eq!(v.code(), Some(ReasonCode::ReloadUnknown));
        assert!(t.cmds.is_empty());
        let mut p = params();
        p.rendered_pidfile = Some("/var/run/other.pid".into());
        let (v, _) = run_worker_generation(&mut t, &p, |_| panic!("handler ran"));
        assert_eq!(v.code(), Some(ReasonCode::ReloadUnknown));
    }

    #[test]
    fn runner_without_an_error_log_notes_the_skipped_criterion() {
        let mut p = params();
        p.error_log = None;
        let mut t = pt(Box::new(|c| {
            if c < 101 {
                vec![row(501, 500, 9000)]
            } else {
                vec![row(600, 500, 0)]
            }
        }));
        let (v, notes) = run_worker_generation(&mut t, &p, |_| Ok(()));
        assert_eq!(v, Verdict::Effective);
        assert!(notes
            .iter()
            .any(|n| n.contains("error-log criterion skipped")));
    }
}
