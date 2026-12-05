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
    /// v1.18.0 P4 (Apache httpd graceful restart, measured on Rocky Linux 10
    /// with httpd 2.4.63): the same process criteria with the parent named
    /// by its command name (a stale pidfile is left behind when the parent
    /// exits), Apache's error-log notice and levels, a settle time before an
    /// `emerg`/`alert` line decides (the parent may still exit), and the
    /// pidfile modification time as a second load criterion (the parent
    /// rewrites the pidfile for every configuration generation it starts).
    ChildGeneration,
}

impl ProbeKind {
    pub fn id(self) -> &'static str {
        match self {
            ProbeKind::WorkerGeneration => "worker_generation",
            ProbeKind::ChildGeneration => "child_generation",
        }
    }
    pub fn from_id(s: &str) -> Option<ProbeKind> {
        match s {
            "worker_generation" => Some(ProbeKind::WorkerGeneration),
            "child_generation" => Some(ProbeKind::ChildGeneration),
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
/// `child_generation`: seconds after the handler during which an
/// `emerg`/`alert` line of this restart does not decide yet. Measured
/// (P4, WA-10): when a graceful restart cannot bind a new `Listen`, httpd
/// logs `[mpm_event:alert] ... no listening sockets available, shutting
/// down` and the parent exits shortly after; the probe waits so that the
/// outcome is `reload_failed` (the service stopped), not
/// `reload_not_effective` (the old configuration still serving).
pub const CHILD_SETTLE_SECS: u64 = 3;

/// Whether `s` is a process command name the probe may compare with
/// (`ps -o comm=`): 1..=15 bytes of lowercase letters, digits, `.`, `_`, `-`.
pub fn process_name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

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
    /// The probe kind (log dialect, settle time, load criteria).
    pub kind: ProbeKind,
    /// The master's command name: when set, a process is the master only if
    /// its `ps -o comm=` is exactly this name (a stale pidfile naming a
    /// reused process id is not the master; AUDIT-P3 L-2 re-evaluated).
    pub process: Option<String>,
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
        if self.process.as_deref().is_some_and(|p| !process_name_ok(p)) {
            return Err("the probe's process name is not a plain command name".to_string());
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
pub const DATE: &str = "/usr/bin/date";
/// v1.18.0 P4-R1: `systemctl show` of fixed properties (OD-A1, OD-A4).
pub const SYSTEMCTL: &str = "/usr/bin/systemctl";
/// v1.18.0 P4-R1: `ss -H -l -t -n` (the listening TCP sockets; the `Listen`
/// precheck). EL ships it in `/usr/sbin`, Ubuntu in `/usr/bin`.
pub const SS_SBIN: &str = "/usr/sbin/ss";
pub const SS_BIN: &str = "/usr/bin/ss";
/// The properties `systemctl show` is asked for (one fixed list).
pub const SHOW_PROPERTIES: &str = "LoadState,ActiveState,SubState,Result,InvocationID,MainPID,ExecMainPID,ExecMainCode,ExecMainStatus,NRestarts,FragmentPath,DropInPaths,ExecStart,ExecReload,Environment,EnvironmentFiles,RootDirectory,RootImage";
const PS_FORMAT: &str = "pid=,ppid=,etimes=";
const PS_FORMAT_COMM: &str = "pid=,ppid=,etimes=,comm=";

impl ProbeCommand {
    /// `/usr/bin/ps -o pid=,ppid=,etimes= -p <pid>`.
    pub fn ps_pid(pid: u32) -> ProbeCommand {
        ProbeCommand {
            program: PS,
            args: vec!["-o".into(), PS_FORMAT.into(), "-p".into(), pid.to_string()],
        }
    }
    /// `/usr/bin/ps -o pid=,ppid=,etimes=,comm= -p <pid>` (v1.18.0 P4: the
    /// master check of a probe with a process name).
    pub fn ps_pid_named(pid: u32) -> ProbeCommand {
        ProbeCommand {
            program: PS,
            args: vec![
                "-o".into(),
                PS_FORMAT_COMM.into(),
                "-p".into(),
                pid.to_string(),
            ],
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
    /// `/usr/bin/tail -c +<from> -- <log>`: every byte from the 1-based
    /// offset `from` to the end of the file, so bytes appended while the
    /// probe reads cannot push the recorded size out of the window (audit
    /// P2 M-3). The caller bounds what it accepts ([`MAX_LOG_BYTES`]).
    pub fn tail_from(from: u64, log: &str) -> Option<ProbeCommand> {
        (from >= 1 && super::fields::path_syntax_ok(log)).then(|| ProbeCommand {
            program: TAIL,
            args: vec![
                "-c".into(),
                format!("+{}", from),
                "--".into(),
                log.to_string(),
            ],
        })
    }
    /// `/usr/sbin/matchpathcon -n -- <path>` (policy default label, §6.5).
    pub fn matchpathcon(path: &str) -> Option<ProbeCommand> {
        super::fields::path_syntax_ok(path).then(|| ProbeCommand {
            program: MATCHPATHCON,
            args: vec!["-n".into(), "--".into(), path.to_string()],
        })
    }
    /// `/usr/bin/date -u +%s`: the target clock in seconds since the epoch
    /// (the load check compares target times only, never the controller's).
    pub fn date_epoch() -> ProbeCommand {
        ProbeCommand {
            program: DATE,
            args: vec!["-u".into(), "+%s".into()],
        }
    }
    /// `/usr/bin/systemctl show --property=<SHOW_PROPERTIES> -- <unit>`
    /// (v1.18.0 P4-R1; read-only).
    pub fn systemctl_show(unit: &str) -> Option<ProbeCommand> {
        crate::plugin::osprofile::unit_ok(unit).then(|| ProbeCommand {
            program: SYSTEMCTL,
            args: vec![
                "show".into(),
                format!("--property={}", SHOW_PROPERTIES),
                "--".into(),
                unit.to_string(),
            ],
        })
    }
    /// `/usr/bin/systemctl show-environment` (v1.18.0 P4-R1, AUDIT-P4R1
    /// M-1; read-only): the manager environment systemd passes to every
    /// service and expands `$VAR` in its commands from.
    pub fn systemctl_show_environment() -> ProbeCommand {
        ProbeCommand {
            program: SYSTEMCTL,
            args: vec!["show-environment".into()],
        }
    }
    /// Whether the answer may hold secrets (the manager environment's
    /// values): the transport then treats it as sensitive.
    pub fn is_sensitive(&self) -> bool {
        self.program == SYSTEMCTL && self.args.len() == 1 && self.args[0] == "show-environment"
    }
    /// `<ss> -H -l -t -n` (v1.18.0 P4-R1; read-only), `<ss>` one of the
    /// two fixed paths.
    pub fn ss_listening(program: &str) -> Option<ProbeCommand> {
        let program = match program {
            SS_SBIN => SS_SBIN,
            SS_BIN => SS_BIN,
            _ => return None,
        };
        Some(ProbeCommand {
            program,
            args: vec!["-H".into(), "-l".into(), "-t".into(), "-n".into()],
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
            o == "-o"
                && ((f == PS_FORMAT && (sel == "-p" || sel == "--ppid"))
                    || (f == PS_FORMAT_COMM && sel == "-p"))
                && num(pid)
        }
        (TAIL, [c, n, dd, path]) => {
            c == "-c"
                && n.strip_prefix('+').is_some_and(|d| {
                    !d.is_empty()
                        && d.len() <= 20
                        && d.bytes().all(|b| b.is_ascii_digit())
                        && d.parse::<u64>().is_ok_and(|v| v >= 1)
                })
                && dd == "--"
                && super::fields::path_syntax_ok(path)
        }
        (MATCHPATHCON, [n, dd, path]) => {
            n == "-n" && dd == "--" && super::fields::path_syntax_ok(path)
        }
        (DATE, [u, f]) => u == "-u" && f == "+%s",
        (SYSTEMCTL, [show, prop, dd, unit]) => {
            show == "show"
                && prop.strip_prefix("--property=") == Some(SHOW_PROPERTIES)
                && dd == "--"
                && crate::plugin::osprofile::unit_ok(unit)
        }
        (SS_SBIN | SS_BIN, [h, l, t, n]) => h == "-H" && l == "-l" && t == "-t" && n == "-n",
        (SYSTEMCTL, [se]) => se == "show-environment",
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

/// Parse a `ps -o pid=,ppid=,etimes=,comm= -p <pid>` answer strictly: exit 0
/// with one row of three decimal fields and a command name (the rest of the
/// line, trimmed), or exit 1 with no output. Every other answer is unknown.
pub fn parse_ps_named(out: &Output) -> Result<Vec<(ProcRow, String)>, String> {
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
        let mut rest = line.trim_start();
        let mut nums = [0u64; 3];
        for n in nums.iter_mut() {
            let end = rest.find([' ', '\t']).unwrap_or(rest.len());
            let f = &rest[..end];
            if f.is_empty() || f.len() > 12 || !f.bytes().all(|b| b.is_ascii_digit()) {
                return Err("a process listing line is not numeric".to_string());
            }
            *n = f
                .parse()
                .map_err(|_| "a process listing line is not numeric".to_string())?;
            rest = rest[end..].trim_start();
        }
        let comm = rest.trim_end();
        if comm.is_empty() {
            return Err("a process listing line has no command name".to_string());
        }
        let (Ok(p), Ok(pp)) = (u32::try_from(nums[0]), u32::try_from(nums[1])) else {
            return Err("a process id is out of range".to_string());
        };
        rows.push((
            ProcRow {
                pid: p,
                ppid: pp,
                etimes: nums[2],
            },
            comm.to_string(),
        ));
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

/// Parse a `date -u +%s` answer strictly: exit 0, one line of decimal
/// digits.
pub fn parse_epoch(out: &Output) -> Result<i64, String> {
    if out.stdout_truncated || !matches!(out.completion, Completion::Exited(0)) {
        return Err("the target clock could not be read".to_string());
    }
    let t = out.stdout.strip_suffix(b"\n").unwrap_or(&out.stdout);
    if t.is_empty() || t.len() > 12 || !t.iter().all(u8::is_ascii_digit) {
        return Err("the target clock answer is not a number of seconds".to_string());
    }
    std::str::from_utf8(t)
        .ok()
        .and_then(|s| s.parse::<i64>().ok())
        .ok_or_else(|| "the target clock answer is not a number of seconds".to_string())
}

/// Seconds since the epoch (rounded down) of a coreutils `%y` timestamp
/// (`YYYY-MM-DD HH:MM:SS[.frac] [+-]HHMM`, the form the observation
/// contract accepts). `None` for anything else.
pub fn timestamp_epoch(s: &str) -> Option<i64> {
    let (date, rest) = s.split_once(' ')?;
    let (time, zone) = rest.split_once(' ')?;
    let num = |x: &str, n: usize| -> Option<i64> {
        (x.len() == n && x.bytes().all(|b| b.is_ascii_digit()))
            .then(|| x.parse().ok())
            .flatten()
    };
    let d: Vec<&str> = date.split('-').collect();
    let [y, mo, da] = d.as_slice() else {
        return None;
    };
    let (y, mo, da) = (num(y, 4)?, num(mo, 2)?, num(da, 2)?);
    let whole = time.split_once('.').map_or(time, |(w, f)| {
        if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
            ""
        } else {
            w
        }
    });
    let t: Vec<&str> = whole.split(':').collect();
    let [h, mi, se] = t.as_slice() else {
        return None;
    };
    let (h, mi, se) = (num(h, 2)?, num(mi, 2)?, num(se, 2)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&da) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let (sign, z) = match zone.as_bytes().first()? {
        b'+' => (1, &zone[1..]),
        b'-' => (-1, &zone[1..]),
        _ => return None,
    };
    let z = num(z, 4)?;
    let offset = sign * ((z / 100) * 3600 + (z % 100) * 60);
    // Days from civil (proleptic Gregorian), 1970-01-01 = 0.
    let yy = if mo <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + da - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + h * 3600 + mi * 60 + se - offset)
}

/// Whether the running service has loaded a published file (DESIGN §38.18,
/// the cross-run gap after a failed reload, Caddy review H-1 / F-C1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadState {
    /// Every current child of the master started at or after the file's
    /// modification second (the file is not refuted as loaded; a window of
    /// about two seconds around the publication cannot be resolved).
    Loaded,
    /// The oldest current child of the master started before the file was
    /// last modified: the running service still runs a configuration read
    /// before the publication (an earlier reload failed, was not effective
    /// or never ran).
    NotLoaded {
        generation_start: i64,
        file_mtime: i64,
    },
    /// No running master (the configuration is read at start): no pidfile,
    /// or (a probe with a process name) a stale pidfile naming `stale_pid`,
    /// which is no process of that name. httpd leaves its pidfile behind
    /// when the parent exits after a failed graceful restart (P4 WA-10).
    NotRunning { stale_pid: Option<u32> },
    /// Anything not decidable; never treated as loaded.
    Unknown(String),
}

impl LoadState {
    pub fn describe(&self) -> String {
        match self {
            LoadState::Loaded => "loaded (the running worker generation started after the file was published)".to_string(),
            LoadState::NotLoaded { generation_start, file_mtime } => format!(
                "not loaded: the running worker generation started {} s before the file was last modified; an earlier reload failed, was not effective or did not run",
                file_mtime - generation_start
            ),
            LoadState::NotRunning { stale_pid: None } => "not checked: no running master (the pidfile is absent); the service reads the file when it starts".to_string(),
            LoadState::NotRunning { stale_pid: Some(p) } => format!("not checked: no running master (the pidfile names {}, which is not a running process of the service: the service stopped without removing it); the service reads the file when it starts", p),
            LoadState::Unknown(why) => format!("unknown: {}", why),
        }
    }
}

/// Read-only check (plan, apply and audit) whether the running master's
/// current worker generation started after `mtime` (the `%y` modification
/// time of the published file). Target times only: `date -u +%s` minus the
/// largest `etimes` of the master's children is the start of the oldest
/// child. A worker restarted by a crash keeps the other children's ages, so
/// a single respawn does not look like a reload (only all children
/// respawning would); a file modification time set back by hand (`cp -p`,
/// `touch -d`) can hide a pending reload. Both are documented limits.
pub fn load_state<T: ProbeTarget>(t: &mut T, pidfile: &str, mtime: &str) -> LoadState {
    load_state_for(t, pidfile, mtime, ProbeKind::WorkerGeneration, None)
}

/// [`load_state`] for a probe kind and master process name (v1.18.0 P4).
/// With a process name, a pidfile whose process id is no running process
/// of that name is a stale pidfile: [`LoadState::NotRunning`]. For
/// [`ProbeKind::ChildGeneration`] the file is also not loaded when the
/// pidfile was last written before the file was modified: httpd rewrites
/// its pidfile when it starts a configuration generation (start or graceful
/// restart, measured on Rocky Linux 10), while its children can be replaced
/// without a restart (idle-server maintenance), so the child ages alone
/// could look newer than the configuration they run.
pub fn load_state_for<T: ProbeTarget>(
    t: &mut T,
    pidfile: &str,
    mtime: &str,
    kind: ProbeKind,
    process: Option<&str>,
) -> LoadState {
    let Some(file_mtime) = timestamp_epoch(mtime) else {
        return LoadState::Unknown("the file's modification time is not understood".into());
    };
    let master = match pidfile_master(t, pidfile) {
        Ok(Some(m)) => m,
        Ok(None) => return LoadState::NotRunning { stale_pid: None },
        Err(v) => return LoadState::Unknown(v.reason().unwrap_or_default()),
    };
    match master_row(t, master, process) {
        Ok(Some(_)) => {}
        Ok(None) if process.is_some() => {
            return LoadState::NotRunning {
                stale_pid: Some(master),
            }
        }
        Ok(None) => {
            return LoadState::Unknown(format!(
                "the pidfile names {}, which is not a running process",
                master
            ))
        }
        Err(v) => return LoadState::Unknown(v.reason().unwrap_or_default()),
    }
    let children = match ps(t, ProbeCommand::ps_children(master)) {
        Ok(c) if !c.is_empty() => c,
        Ok(_) => return LoadState::Unknown("the master has no worker process".into()),
        Err(v) => return LoadState::Unknown(v.reason().unwrap_or_default()),
    };
    if children.iter().any(|c| c.ppid != master) {
        return LoadState::Unknown("the worker listing names another parent".into());
    }
    let now = match t
        .probe(&ProbeCommand::date_epoch())
        .and_then(|o| parse_epoch(&o))
    {
        Ok(n) => n,
        Err(e) => return LoadState::Unknown(e),
    };
    let oldest = children.iter().map(|c| c.etimes).max().unwrap_or(0);
    let Ok(oldest) = i64::try_from(oldest) else {
        return LoadState::Unknown("a worker age is out of range".into());
    };
    let mut generation_start = now - oldest;
    if kind == ProbeKind::ChildGeneration {
        let written = match t.file_mtime(pidfile) {
            Ok(Some(m)) => m,
            Ok(None) => {
                return LoadState::Unknown("the pidfile disappeared during the check".into())
            }
            Err(e) => return LoadState::Unknown(format!("the pidfile's time: {}", e)),
        };
        let Some(written) = timestamp_epoch(&written) else {
            return LoadState::Unknown("the pidfile's modification time is not understood".into());
        };
        generation_start = generation_start.min(written);
    }
    // Both values are whole seconds rounded down: the start is certainly
    // before the modification only when it is a whole second earlier.
    if generation_start < file_mtime {
        LoadState::NotLoaded {
            generation_start,
            file_mtime,
        }
    } else {
        LoadState::Loaded
    }
}

/// Whether new error-log bytes contain an `[emerg]` or `[alert]` line
/// written by the latest reconfiguration.
///
/// The master handles one reconfiguration at a time and logs the notice
/// `reconfiguring` (the whole message) when it starts one. A failed
/// reconfiguration that is still retrying `bind()` (5 tries, 500 ms apart)
/// keeps writing `[emerg]` lines after an earlier probe has decided; those
/// lines precede the next `reconfiguring` notice. So when the new bytes hold
/// that notice, only the lines after the last one count (P3 real-host
/// measurement: the OD-P4 restore reload was reported not effective from the
/// first reload's late retries). Without the notice (log level above
/// `notice`, or the reconfiguration started before the bytes read) every
/// line counts. The signal line (`signal 1 (SIGHUP) received from N,
/// reconfiguring`) is written asynchronously and is not the notice. This
/// criterion never decides success alone.
pub fn log_has_emergency(bytes: &[u8]) -> bool {
    emergency_in(bytes) != Emergency::None
}

/// The `[emerg]`/`[alert]` lines of new error-log bytes (see
/// [`log_has_emergency`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Emergency {
    /// None that counts.
    None,
    /// After the latest `reconfiguring` notice: this reconfiguration's.
    Scoped,
    /// No notice in the bytes: the lines may be the late retries of an
    /// earlier reconfiguration (AUDIT-P3 L-1), so the runner decides on
    /// them only at its last poll and never reports success before.
    Unscoped,
}

pub fn emergency_in(bytes: &[u8]) -> Emergency {
    let text = String::from_utf8_lossy(bytes);
    let lines: Vec<&str> = text.lines().collect();
    let is_notice = |l: &str| l.contains(" [notice] ") && l.trim_end().ends_with(": reconfiguring");
    let is_emerg = |l: &&str| l.contains("[emerg]") || l.contains("[alert]");
    match lines.iter().rposition(|l| is_notice(l)) {
        Some(from) if lines[from..].iter().any(is_emerg) => Emergency::Scoped,
        Some(_) => Emergency::None,
        None if lines.iter().any(is_emerg) => Emergency::Unscoped,
        None => Emergency::None,
    }
}

/// [`emergency_in`] for a probe kind. `child_generation` (Apache httpd):
/// the notice that starts a restart is `AH00493: SIGUSR1 received.` (the
/// graceful restart; measured), and a level is written as `[module:level]`
/// (`[mpm_event:alert]`, `[:emerg]`, `[core:emerg]`), so a line counts when
/// it holds `:emerg]` or `:alert]`.
pub fn emergency_in_for(kind: ProbeKind, bytes: &[u8]) -> Emergency {
    match kind {
        ProbeKind::WorkerGeneration => emergency_in(bytes),
        ProbeKind::ChildGeneration => {
            let text = String::from_utf8_lossy(bytes);
            let lines: Vec<&str> = text.lines().collect();
            let is_notice =
                |l: &str| l.contains(":notice] ") && l.contains(" AH00493: SIGUSR1 received.");
            let is_emerg = |l: &&str| l.contains(":emerg]") || l.contains(":alert]");
            match lines.iter().rposition(|l| is_notice(l)) {
                Some(from) if lines[from..].iter().any(is_emerg) => Emergency::Scoped,
                Some(_) => Emergency::None,
                None if lines.iter().any(is_emerg) => Emergency::Unscoped,
                None => Emergency::None,
            }
        }
    }
}

/// Size and identity of the error log (not following a final symbolic
/// link, parents trusted).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogStat {
    pub size: u64,
    pub dev: u64,
    pub ino: u64,
}

/// What the probe saw before the handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Before {
    pub master: u32,
    pub workers: Vec<ProcRow>,
    /// Error-log size and identity, when the log could be read safely.
    pub log: Option<LogStat>,
}

/// What the probe saw at one poll after the handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct After {
    /// The pidfile's process id; `None` when the pidfile is gone.
    pub pidfile_master: Option<u32>,
    /// The master's row; `None` when no such process.
    pub master: Option<ProcRow>,
    pub workers: Vec<ProcRow>,
    /// Whole seconds since the handler was dispatched (controller clock),
    /// read **after** the worker listing of this poll returned, so that a
    /// worker started after the handler never has a larger elapsed time
    /// (both are rounded down; P3 real-host finding, see
    /// [`decide_worker_generation`]).
    pub since_handler_secs: u64,
    /// The new error-log bytes; `None` when the criterion was skipped.
    pub new_log: Option<Vec<u8>>,
    /// Why the log criterion was skipped (a note), when it was.
    pub log_skipped: Option<String>,
    /// Why the new error-log bytes could not be read completely (rotated,
    /// truncated, more than [`MAX_LOG_BYTES`], a failed or short read). An
    /// `[emerg]` line may be among the bytes not read, so the process
    /// criteria alone never make this poll `Effective` (audit P2 M-3).
    pub log_uncertain: Option<String>,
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
    decide_generation(ProbeKind::WorkerGeneration, before, after, last, notes)
}

/// [`decide_worker_generation`] for a probe kind (v1.18.0 P4). For
/// [`ProbeKind::ChildGeneration`] the error log is read with Apache's
/// notice and levels, and an `emerg`/`alert` line of this restart decides
/// only after [`CHILD_SETTLE_SECS`] (or at the last poll), so a parent that
/// exits after it is `reload_failed`.
pub fn decide_generation(
    kind: ProbeKind,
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
        (Some(bytes), _) if emergency_in_for(kind, bytes) != Emergency::None => {
            let found = emergency_in_for(kind, bytes);
            if found == Emergency::Scoped
                && kind == ProbeKind::ChildGeneration
                && after.since_handler_secs < CHILD_SETTLE_SECS
                && !last
            {
                let n = "error-log emerg/alert after the restart notice: waiting for the parent to settle (it may exit)".to_string();
                if !notes.contains(&n) {
                    notes.push(n);
                }
                return Verdict::Pending;
            }
            if found == Emergency::Unscoped && !last {
                // Possibly an earlier reconfiguration's late retries: wait
                // for this one's notice (or the last poll); never success.
                let n = "error-log [emerg]/[alert] without a reconfiguring notice yet: waiting"
                    .to_string();
                if !notes.contains(&n) {
                    notes.push(n);
                }
                return Verdict::Pending;
            }
            return Verdict::NotEffective(
                "the error log has an [emerg] or [alert] line written after the handler, and the master is still running"
                    .to_string(),
            );
        }
        (None, Some(why)) => {
            let n = format!("error-log criterion skipped: {}", why);
            if !notes.contains(&n) {
                notes.push(n);
            }
        }
        _ => {}
    }
    if let Some(why) = &after.log_uncertain {
        let n = format!("error-log criterion not decided: {}", why);
        if !notes.contains(&n) {
            notes.push(n);
        }
    }
    // Criterion 3: a worker started after the handler (a process id the
    // first observation did not list **and** an elapsed time not longer than
    // the time since the handler), and the old generation drained.
    //
    // Both times are whole seconds rounded down, and `since_handler_secs`
    // is read after the listing returned: for a worker started after the
    // handler, floor(listing - start) <= floor(clock - handler) <=
    // floor(clock) - floor(handler), so its `etimes` is never larger. The
    // P2 rule (strictly shorter) reported real nginx reloads as not
    // effective whenever the reload fell in the same rounded second, which
    // then repeats at every poll (P3 real-host measurement). A worker with
    // a new process id that started before the handler can pass only if it
    // was started in the instant between the first listing and the handler,
    // and success still needs every old process id gone.
    let old_pids: Vec<u32> = before.workers.iter().map(|w| w.pid).collect();
    let new = after
        .workers
        .iter()
        .filter(|w| !old_pids.contains(&w.pid) && w.etimes <= after.since_handler_secs)
        .count();
    let old_left = after
        .workers
        .iter()
        .filter(|w| old_pids.contains(&w.pid) || w.etimes > after.since_handler_secs)
        .count();
    if new >= 1 && old_left == 0 {
        if let Some(why) = &after.log_uncertain {
            return Verdict::Unknown(format!(
                "a new worker generation is running, but the error log written since the handler could not be read completely ({}); the reload is not confirmed",
                why
            ));
        }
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

/// The error-log criterion's reading at one poll.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogRead {
    /// Every byte written since the recorded size (and possibly a few more).
    Bytes(Vec<u8>),
    /// The criterion is skipped and noted (no log recorded before the
    /// handler, or nothing new): the design's "skipped and noted".
    Skipped(String),
    /// New bytes exist but could not be read completely: never success.
    Uncertain(String),
}

/// Read the error-log bytes written since `before` (plugin-platform §6.7
/// criterion 4): `tail -c +<size+1>` reads from the recorded size to the end,
/// and the log's size and identity are checked before and after the read.
/// A rotated, replaced or truncated log, more than [`MAX_LOG_BYTES`] of new
/// text, or a failed or short read is [`LogRead::Uncertain`], never a
/// silently shortened window (audit P2 M-3).
pub fn read_new_log<T: ProbeTarget>(t: &mut T, log: &str, before: Option<LogStat>) -> LogRead {
    let Some(b) = before else {
        return LogRead::Skipped(
            "the error log could not be read safely before the handler".to_string(),
        );
    };
    let same = |s: &LogStat| s.dev == b.dev && s.ino == b.ino;
    let Some(n1) = t.log_stat(log) else {
        return LogRead::Uncertain(
            "the error log is gone or no longer safely readable after the handler (rotated?)"
                .to_string(),
        );
    };
    if !same(&n1) {
        return LogRead::Uncertain(
            "the error log was replaced after the handler (rotated?)".to_string(),
        );
    }
    if n1.size < b.size {
        return LogRead::Uncertain(
            "the error log shrank after the handler (truncated or rotated)".to_string(),
        );
    }
    if n1.size == b.size {
        return LogRead::Skipped("no new error-log bytes".to_string());
    }
    let too_much = || {
        LogRead::Uncertain(format!(
            "more than {} bytes of error-log text were written since the handler; the probe does not read that much",
            MAX_LOG_BYTES
        ))
    };
    let expected = n1.size - b.size;
    if expected > MAX_LOG_BYTES {
        return too_much();
    }
    let Some(cmd) = b
        .size
        .checked_add(1)
        .and_then(|from| ProbeCommand::tail_from(from, log))
    else {
        return LogRead::Uncertain("not a log the probe may read".to_string());
    };
    let out = match t.probe(&cmd) {
        Ok(o) => o,
        Err(e) => return LogRead::Uncertain(format!("the error log could not be read: {}", e)),
    };
    if !matches!(out.completion, Completion::Exited(0)) || out.stdout_truncated {
        return LogRead::Uncertain("the error log could not be read completely".to_string());
    }
    let got = out.stdout.len() as u64;
    if got > MAX_LOG_BYTES {
        return too_much();
    }
    if got < expected {
        return LogRead::Uncertain(
            "the read returned fewer bytes than were written since the handler (truncated or rotated during the read)"
                .to_string(),
        );
    }
    match t.log_stat(log) {
        Some(n2) if same(&n2) && n2.size >= b.size + got => LogRead::Bytes(out.stdout),
        _ => LogRead::Uncertain(
            "the error log was replaced, truncated or became unreadable during the read"
                .to_string(),
        ),
    }
}

/// The target side of a probe run: read-only observations, the controller
/// clock and a bounded wait. Implemented for `TargetFs` and by fakes.
pub trait ProbeTarget {
    /// The pidfile's bytes (`None`: absent), read through the trusted,
    /// non-following reader.
    fn read_small(&mut self, path: &str) -> Result<Option<Vec<u8>>, String>;
    /// Size and identity of a regular file, not following a final symbolic
    /// link (`None`: absent, not a regular file or not safely readable).
    fn log_stat(&mut self, path: &str) -> Option<LogStat>;
    /// The `%y` modification time of a regular file, not following a final
    /// symbolic link (`None`: absent). v1.18.0 P4: the pidfile criterion of
    /// [`ProbeKind::ChildGeneration`]; a target without it cannot decide.
    fn file_mtime(&mut self, _path: &str) -> Result<Option<String>, String> {
        Err("the modification time cannot be read on this target".to_string())
    }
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

/// The row of process `pid` when it is running (and, with a process name,
/// has exactly that command name); `None` otherwise.
fn master_row<T: ProbeTarget>(
    t: &mut T,
    pid: u32,
    process: Option<&str>,
) -> Result<Option<ProcRow>, Verdict> {
    match process {
        None => {
            let rows = ps(t, ProbeCommand::ps_pid(pid))?;
            Ok((rows.len() == 1 && rows[0].pid == pid).then(|| rows[0]))
        }
        Some(name) => {
            let out = t
                .probe(&ProbeCommand::ps_pid_named(pid))
                .map_err(Verdict::Unknown)?;
            let rows = parse_ps_named(&out).map_err(Verdict::Unknown)?;
            Ok(match rows.as_slice() {
                [(r, comm)] if r.pid == pid && comm == name => Some(*r),
                [(r, _)] if r.pid == pid => None,
                [] => None,
                _ => {
                    return Err(Verdict::Unknown(
                        "the process listing is inconsistent".to_string(),
                    ))
                }
            })
        }
    }
}

/// The running master named by the pidfile, if any (read-only; the restore
/// of OD-P4 checks it before asking the service to reload again).
pub fn running_master<T: ProbeTarget>(t: &mut T, pidfile: &str) -> Result<Option<u32>, String> {
    running_master_named(t, pidfile, None)
}

/// [`running_master`] with the master's command name (a stale pidfile
/// naming a reused process id is no running master).
pub fn running_master_named<T: ProbeTarget>(
    t: &mut T,
    pidfile: &str,
    process: Option<&str>,
) -> Result<Option<u32>, String> {
    let m = match pidfile_master(t, pidfile) {
        Ok(Some(m)) => m,
        Ok(None) => return Ok(None),
        Err(v) => return Err(v.reason().unwrap_or_default()),
    };
    match master_row(t, m, process) {
        Ok(Some(_)) => Ok(Some(m)),
        Ok(None) => Ok(None),
        Err(v) => Err(v.reason().unwrap_or_default()),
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
    let process = params.process.as_deref();
    match master_row(t, master, process) {
        Ok(Some(_)) => {}
        Ok(None) => {
            return (
                Verdict::Unknown(format!(
                    "the pidfile names {}, which is not a running process{} before the handler",
                    master,
                    process.map(|p| format!(" named {}", p)).unwrap_or_default()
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
    let log = params.error_log.as_deref().and_then(|l| t.log_stat(l));
    let before = Before {
        master,
        workers,
        log,
    };
    // The handler.
    let start = t.clock_secs();
    if let Err(v) = handler(t) {
        return (v, notes);
    }
    // Poll.
    let limit = params.deadline_secs + params.drain_secs;
    loop {
        let last = t.clock_secs().saturating_sub(start) >= limit;
        let pm = match pidfile_master(t, &pidfile) {
            Ok(p) => p,
            Err(v) => return (v, notes),
        };
        let m = match pm {
            Some(p) => match process {
                None => match ps(t, ProbeCommand::ps_pid(p)) {
                    Ok(rows) => rows.into_iter().find(|r| r.pid == p),
                    Err(v) => return (v, notes),
                },
                Some(_) => match master_row(t, p, process) {
                    Ok(r) => r,
                    Err(v) => return (v, notes),
                },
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
        // After the listing returned (see `After::since_handler_secs`).
        let since = t.clock_secs().saturating_sub(start);
        let (new_log, log_skipped, log_uncertain) = match params.error_log.as_deref() {
            None => (
                None,
                Some("the OS profile names no error log".to_string()),
                None,
            ),
            Some(log) => match read_new_log(t, log, before.log) {
                LogRead::Bytes(b) => (Some(b), None, None),
                LogRead::Skipped(why) => (None, Some(why), None),
                LogRead::Uncertain(why) => (None, None, Some(why)),
            },
        };
        let after = After {
            pidfile_master: pm,
            master: m,
            workers,
            since_handler_secs: since,
            new_log,
            log_skipped,
            log_uncertain,
        };
        match decide_generation(params.kind, &before, &after, last, &mut notes) {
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
            log: Some(LogStat {
                size: 1000,
                dev: 1,
                ino: 2,
            }),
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
            log_uncertain: None,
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
        // A new process id whose elapsed time is longer than the time since
        // the handler started before it: not a new generation.
        let a = after(vec![row(201, 100, 4)], 3);
        assert_eq!(d(&a, true).code(), Some(ReasonCode::ReloadNotEffective));
    }

    #[test]
    fn a_worker_started_in_the_same_rounded_second_as_the_handler_is_new() {
        // P3 real-host finding: both times are rounded down, so a worker
        // started right after the handler can show the same whole seconds
        // at every poll. Equal is new; one second more is not.
        let a = after(vec![row(201, 100, 0)], 0);
        assert_eq!(d(&a, false), Verdict::Effective);
        let a = after(vec![row(201, 100, 131), row(202, 100, 131)], 131);
        assert_eq!(d(&a, true), Verdict::Effective);
        let a = after(vec![row(201, 100, 132)], 131);
        assert_eq!(d(&a, false), Verdict::Pending);
        let v = d(&a, true);
        assert_eq!(v.code(), Some(ReasonCode::ReloadNotEffective), "{v:?}");
        // The old process ids must still all be gone.
        let a = after(vec![row(201, 100, 3), row(102, 100, 503)], 3);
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
        // AUDIT-P3 L-1: without a reconfiguring notice the line may be an
        // earlier reconfiguration's late retry: pending (never success,
        // although a new generation runs) until the last poll.
        assert_eq!(d(&a, false), Verdict::Pending);
        assert_eq!(d(&a, true).code(), Some(ReasonCode::ReloadNotEffective));
        a.new_log = Some(b"x [alert] y\n".to_vec());
        assert_eq!(d(&a, false), Verdict::Pending);
        assert_eq!(d(&a, true).code(), Some(ReasonCode::ReloadNotEffective));
        // With this reconfiguration's notice before it: decided at once.
        a.new_log = Some(b"t [notice] 1#1: reconfiguring\nt [emerg] 1#1: bind() failed\n".to_vec());
        assert_eq!(d(&a, false).code(), Some(ReasonCode::ReloadNotEffective));
        // Late retries before the notice, nothing after it: the process
        // criteria decide.
        a.new_log = Some(
            b"t [emerg] 1#1: still could not bind()\nt [notice] 1#1: reconfiguring\n".to_vec(),
        );
        assert_eq!(d(&a, false), Verdict::Effective);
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
            kind: ProbeKind::WorkerGeneration,
            process: None,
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
        let c = ProbeCommand::tail_from(1001, "/var/log/nginx/error.log").unwrap();
        assert_eq!(
            c.args(),
            &[
                "-c".to_string(),
                "+1001".into(),
                "--".into(),
                "/var/log/nginx/error.log".into()
            ][..]
        );
        assert!(is_probe_shape(c.program(), c.args()));
        let c = ProbeCommand::tail_from(u64::MAX, "/x").unwrap();
        assert!(is_probe_shape(c.program(), c.args()));
        assert!(ProbeCommand::tail_from(0, "/x").is_none());
        assert!(ProbeCommand::tail_from(5, "x").is_none());
        let c = ProbeCommand::matchpathcon("/etc/nginx/conf.d/sinter-a.conf").unwrap();
        assert!(is_probe_shape(c.program(), c.args()));
        assert!(ProbeCommand::matchpathcon("/etc/../x").is_none());
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        for (p, a) in [
            (PS, s(&["-o", "pid=,ppid=,etimes=", "-p", "1;id"])),
            (PS, s(&["-e"])),
            (PS, s(&["-o", "pid=,comm=", "-p", "1"])),
            (TAIL, s(&["-f", "/var/log/x"])),
            // a count of trailing bytes (the window that shifts with appends)
            (TAIL, s(&["-c", "512", "--", "/x"])),
            (TAIL, s(&["-c", "+0", "--", "/x"])),
            (TAIL, s(&["-c", "+", "--", "/x"])),
            (TAIL, s(&["-c", "+-5", "--", "/x"])),
            (TAIL, s(&["-c", "++5", "--", "/x"])),
            (TAIL, s(&["-c", "+99999999999999999999999", "--", "/x"])),
            (TAIL, s(&["-c", "+5", "/x", "--"])),
            (TAIL, s(&["-c", "+5", "--", "x"])),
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
        /// The log's inode (a change models rotation).
        log_ino: u64,
        /// Bytes another writer appends between the size check and `tail`.
        append_during_read: Vec<u8>,
        /// Replace the log by a new empty file just before `tail` opens it.
        rotate_during_read: bool,
        /// Truncate the log to this size right after `tail` read it.
        truncate_after_read: Option<usize>,
        tail_truncated: bool,
        ps_fail: bool,
        /// Seconds the clock advances while a children listing runs (a slow
        /// target): the rows are computed at the advanced clock.
        ps_latency: u64,
        cmds: Vec<String>,
        waits: u64,
    }

    impl ProbeTarget for PT {
        fn read_small(&mut self, _p: &str) -> Result<Option<Vec<u8>>, String> {
            Ok(self.pidfile.clone())
        }
        fn log_stat(&mut self, _p: &str) -> Option<LogStat> {
            Some(LogStat {
                size: self.log.len() as u64,
                dev: 7,
                ino: self.log_ino,
            })
        }
        fn probe(&mut self, cmd: &ProbeCommand) -> Result<Output, String> {
            assert!(is_probe_shape(cmd.program(), cmd.args()));
            self.cmds
                .push(format!("{} {}", cmd.program(), cmd.args().join(" ")));
            if cmd.program() == TAIL {
                let extra = std::mem::take(&mut self.append_during_read);
                self.log.extend(extra);
                if std::mem::take(&mut self.rotate_during_read) {
                    self.log.clear();
                    self.log_ino += 1;
                }
                let from: usize = cmd.args()[1].strip_prefix('+').unwrap().parse().unwrap();
                let s = (from - 1).min(self.log.len());
                let mut o = exited(0, std::str::from_utf8(&self.log[s..]).unwrap());
                o.stdout_truncated = self.tail_truncated;
                if let Some(n) = self.truncate_after_read.take() {
                    self.log.truncate(n);
                }
                return Ok(o);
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
                self.clock += self.ps_latency;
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
            kind: ProbeKind::WorkerGeneration,
            process: None,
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
            log_ino: 40,
            append_during_read: Vec::new(),
            rotate_during_read: false,
            truncate_after_read: None,
            tail_truncated: false,
            ps_fail: false,
            ps_latency: 0,
            cmds: Vec::new(),
            waits: 0,
        }
    }

    #[test]
    fn runner_reads_the_handler_clock_after_the_listing() {
        // P3 real-host finding: the worker listing takes time. Each children
        // listing advances the clock by one second and the rows are computed
        // then. The first listing (clock 100 -> 101) shows old workers
        // 501/502; the handler (clock 101) starts the new worker 600 at once.
        // Its elapsed time is one second more than a clock read before the
        // listing, and equal to one read after it.
        let mut t = pt(Box::new(|c| {
            if c <= 101 {
                vec![row(501, 500, 9000), row(502, 500, 9000)]
            } else {
                vec![row(600, 500, c - 101)]
            }
        }));
        t.ps_latency = 1;
        let (v, notes) = run_worker_generation(&mut t, &params(), |_| Ok(()));
        assert_eq!(v, Verdict::Effective, "{:?}", notes);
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
    fn only_the_latest_reconfiguration_counts_for_emergency_lines() {
        // Real nginx (P3): the first reload's late bind() retries are logged
        // before the master starts the next reconfiguration.
        let late = b"2026/12/05 10:48:29 [emerg] 10#10: bind() to 0.0.0.0:8009 failed (98: Address already in use)\n\
2026/12/05 10:48:29 [emerg] 10#10: still could not bind()\n\
2026/12/05 10:48:31 [notice] 10#10: signal 1 (SIGHUP) received from 19, reconfiguring\n\
2026/12/05 10:48:31 [notice] 10#10: reconfiguring\n\
2026/12/05 10:48:31 [notice] 10#10: start worker process 20\n";
        assert!(!log_has_emergency(late));
        // An [emerg] after the latest notice still counts.
        let mut again = late.to_vec();
        again.extend_from_slice(b"2026/12/05 10:48:31 [emerg] 10#10: bind() failed\n");
        assert!(log_has_emergency(&again));
        // The asynchronous signal line is not the notice.
        let signal_only = b"2026/12/05 [emerg] 10#10: still could not bind()\n\
2026/12/05 [notice] 10#10: signal 1 (SIGHUP) received from 19, reconfiguring\n";
        assert!(log_has_emergency(signal_only));
        // Without any notice every line counts.
        assert!(log_has_emergency(b"x [alert] y\n"));
        // A notice before the [emerg] of the same reconfiguration.
        assert!(log_has_emergency(
            b"a [notice] 1#1: reconfiguring\nb [emerg] 1#1: bind() failed\n"
        ));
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

    /// A target whose workers change to a new generation right after the
    /// handler (criterion 3 alone would say `Effective`).
    fn new_generation() -> PT {
        pt(Box::new(|c| {
            if c < 101 {
                vec![row(501, 500, 9000)]
            } else {
                vec![row(600, 500, 0)]
            }
        }))
    }

    const EMERG: &[u8] = b"2026/12/05 [emerg] 1#1: bind() failed (13: Permission denied)\n";

    #[test]
    fn m3_an_emergency_line_is_found_although_the_log_grows_during_the_read() {
        // Audit P2 M-3 PoC (a): [emerg] after the handler, then 200 bytes
        // appended between the size check and the read. `tail -c +N` reads
        // from the recorded size, so the line stays in the window.
        let mut t = new_generation();
        let (v, notes) = run_worker_generation(&mut t, &params(), |t| {
            t.log.extend_from_slice(EMERG);
            t.append_during_read = vec![b'y'; 200];
            Ok(())
        });
        assert_eq!(
            v.code(),
            Some(ReasonCode::ReloadNotEffective),
            "{v:?} {notes:?}"
        );
        assert!(v.reason().unwrap().contains("[emerg]"));
        // Only appends during the read, no [emerg]: still decided from all of
        // the new bytes.
        let mut t = new_generation();
        let (v, notes) = run_worker_generation(&mut t, &params(), |t| {
            t.log.extend_from_slice(b"notice: reconfiguring\n");
            t.append_during_read = b"notice: more\n".to_vec();
            Ok(())
        });
        assert_eq!(v, Verdict::Effective, "{notes:?}");
        assert!(notes.is_empty(), "{notes:?}");
    }

    #[test]
    fn m3_more_new_log_than_the_cap_is_never_effective() {
        // Audit P2 M-3 PoC (b): [emerg] followed by 70 KiB of new log text.
        let mut t = new_generation();
        let (v, notes) = run_worker_generation(&mut t, &params(), |t| {
            t.log.extend_from_slice(EMERG);
            t.log.extend_from_slice(&vec![b'z'; 70 * 1024]);
            Ok(())
        });
        assert_eq!(v.code(), Some(ReasonCode::ReloadUnknown), "{v:?}");
        assert!(v.reason().unwrap().contains("not confirmed"));
        assert!(
            notes.iter().any(|n| n.contains("more than 65536 bytes")),
            "{notes:?}"
        );
        // Nothing was read past the cap: no tail ran.
        assert!(!t.cmds.iter().any(|c| c.starts_with(TAIL)), "{:?}", t.cmds);
        // Exactly at the cap: read and decided.
        let mut t = new_generation();
        let (v, _) = run_worker_generation(&mut t, &params(), |t| {
            t.log.extend_from_slice(&vec![b'z'; MAX_LOG_BYTES as usize]);
            Ok(())
        });
        assert_eq!(v, Verdict::Effective);
        // Below the cap at the size check, beyond it after appends during the
        // read: not decided.
        let mut t = new_generation();
        let (v, notes) = run_worker_generation(&mut t, &params(), |t| {
            t.log.extend_from_slice(b"x\n");
            t.append_during_read = vec![b'z'; MAX_LOG_BYTES as usize];
            Ok(())
        });
        assert_eq!(v.code(), Some(ReasonCode::ReloadUnknown), "{v:?} {notes:?}");
        // A capture the executor truncated: not decided.
        let mut t = new_generation();
        t.tail_truncated = true;
        let (v, _) = run_worker_generation(&mut t, &params(), |t| {
            t.log.extend_from_slice(b"x\n");
            Ok(())
        });
        assert_eq!(v.code(), Some(ReasonCode::ReloadUnknown), "{v:?}");
    }

    #[test]
    fn m3_a_rotated_or_truncated_log_is_never_effective() {
        // Rotated after the handler (new inode, bigger than before).
        let mut t = new_generation();
        let (v, notes) = run_worker_generation(&mut t, &params(), |t| {
            t.log_ino += 1;
            t.log = vec![b'n'; 4000];
            Ok(())
        });
        assert_eq!(v.code(), Some(ReasonCode::ReloadUnknown), "{v:?}");
        assert!(notes.iter().any(|n| n.contains("replaced")), "{notes:?}");
        // Truncated after the handler (same inode, smaller).
        let mut t = new_generation();
        let (v, _) = run_worker_generation(&mut t, &params(), |t| {
            t.log.truncate(2);
            Ok(())
        });
        assert_eq!(v.code(), Some(ReasonCode::ReloadUnknown), "{v:?}");
        // Gone after the handler.
        struct Gone(PT, bool);
        impl ProbeTarget for Gone {
            fn read_small(&mut self, p: &str) -> Result<Option<Vec<u8>>, String> {
                self.0.read_small(p)
            }
            fn log_stat(&mut self, p: &str) -> Option<LogStat> {
                if self.1 {
                    None
                } else {
                    self.0.log_stat(p)
                }
            }
            fn probe(&mut self, c: &ProbeCommand) -> Result<Output, String> {
                self.0.probe(c)
            }
            fn clock_secs(&mut self) -> u64 {
                self.0.clock_secs()
            }
            fn wait(&mut self, s: u64) {
                self.0.wait(s)
            }
        }
        let mut g = Gone(new_generation(), false);
        let (v, _) = run_worker_generation(&mut g, &params(), |g| {
            g.1 = true;
            Ok(())
        });
        assert_eq!(v.code(), Some(ReasonCode::ReloadUnknown), "{v:?}");
        // Rotated between the size check and the read (tail opens the new,
        // empty file: a short read).
        let mut t = new_generation();
        let (v, notes) = run_worker_generation(&mut t, &params(), |t| {
            t.log.extend_from_slice(EMERG);
            t.rotate_during_read = true;
            Ok(())
        });
        assert_eq!(v.code(), Some(ReasonCode::ReloadUnknown), "{v:?}");
        assert!(notes.iter().any(|n| n.contains("fewer bytes")), "{notes:?}");
        // Truncated right after the read (the size check after the read).
        let mut t = new_generation();
        t.truncate_after_read = Some(0);
        let (v, notes) = run_worker_generation(&mut t, &params(), |t| {
            t.log.extend_from_slice(b"notice\n");
            Ok(())
        });
        assert_eq!(v.code(), Some(ReasonCode::ReloadUnknown), "{v:?}");
        assert!(
            notes.iter().any(|n| n.contains("during the read")),
            "{notes:?}"
        );
    }

    #[test]
    fn m3_an_undecided_log_never_turns_failure_into_success_and_keeps_failures() {
        // Not decided + old generation still serving: not effective (the
        // process criteria still decide failures), with the note.
        let mut t = pt(Box::new(|_| vec![row(501, 500, 9000)]));
        let (v, notes) = run_worker_generation(&mut t, &params(), |t| {
            t.log.extend_from_slice(&vec![b'z'; 70 * 1024]);
            Ok(())
        });
        assert_eq!(v.code(), Some(ReasonCode::ReloadNotEffective), "{v:?}");
        assert!(notes
            .iter()
            .any(|n| n.starts_with("error-log criterion not decided")));
        // decide_worker_generation directly.
        let mut a = after(vec![row(201, 100, 1)], 3);
        a.new_log = None;
        a.log_uncertain = Some("rotated".into());
        assert_eq!(d(&a, false).code(), Some(ReasonCode::ReloadUnknown));
        assert_eq!(d(&a, true).code(), Some(ReasonCode::ReloadUnknown));
        // The skipped (design: noted) cases still let the process criteria
        // decide: no log before the handler.
        let mut t = new_generation();
        struct NoLogBefore(PT, bool);
        impl ProbeTarget for NoLogBefore {
            fn read_small(&mut self, p: &str) -> Result<Option<Vec<u8>>, String> {
                self.0.read_small(p)
            }
            fn log_stat(&mut self, p: &str) -> Option<LogStat> {
                if self.1 {
                    self.0.log_stat(p)
                } else {
                    None
                }
            }
            fn probe(&mut self, c: &ProbeCommand) -> Result<Output, String> {
                self.0.probe(c)
            }
            fn clock_secs(&mut self) -> u64 {
                self.0.clock_secs()
            }
            fn wait(&mut self, s: u64) {
                self.0.wait(s)
            }
        }
        t.log.clear();
        let mut n = NoLogBefore(t, false);
        let (v, notes) = run_worker_generation(&mut n, &params(), |n| {
            n.1 = true;
            Ok(())
        });
        assert_eq!(v, Verdict::Effective);
        assert!(notes
            .iter()
            .any(|n| n.contains("skipped: the error log could not be read safely before")));
    }

    // -----------------------------------------------------------------------
    // v1.18.0 P3: the read-only load check (H-1 / F-C1)
    // -----------------------------------------------------------------------

    #[test]
    fn timestamps_and_the_target_clock_are_parsed_strictly() {
        assert_eq!(
            timestamp_epoch("1970-01-01 00:00:00.000000000 +0000"),
            Some(0)
        );
        assert_eq!(timestamp_epoch("1970-01-01 09:00:00 +0900"), Some(0));
        assert_eq!(timestamp_epoch("1969-12-31 19:00:00.999 -0500"), Some(0));
        // 2026-12-05T00:00:00Z = 1795*86400 days... checked against a known value.
        assert_eq!(
            timestamp_epoch("2026-12-05 09:00:00.123456789 +0900"),
            Some(1_796_428_800)
        );
        assert_eq!(
            timestamp_epoch("2000-02-29 00:00:00 +0000"),
            Some(951_782_400)
        );
        for bad in [
            "",
            "2026-12-05",
            "2026-12-05 09:00:00",
            "2026-13-05 09:00:00 +0000",
            "2026-12-05 24:00:00 +0000",
            "2026-12-05 09:00:00 0900",
            "2026-12-05 09:00:00. +0000",
            "26-12-05 09:00:00 +0000",
            "2026-12-05 09:00 +0000",
        ] {
            assert_eq!(timestamp_epoch(bad), None, "{}", bad);
        }
        assert_eq!(parse_epoch(&exited(0, "1796428800\n")), Ok(1_796_428_800));
        for (code, out) in [
            (0, ""),
            (0, "-1\n"),
            (0, "12 3\n"),
            (1, "5\n"),
            (0, "1e9\n"),
        ] {
            assert!(parse_epoch(&exited(code, out)).is_err(), "{:?}", out);
        }
        let d = ProbeCommand::date_epoch();
        assert!(is_probe_shape(d.program(), d.args()));
        assert!(!is_probe_shape(DATE, &["+%s".to_string()]));
        assert!(!is_probe_shape(DATE, &["-u".to_string(), "-s".to_string()]));
    }

    struct LoadT {
        pidfile: Option<Vec<u8>>,
        answers: std::collections::VecDeque<Output>,
    }
    impl ProbeTarget for LoadT {
        fn read_small(&mut self, _p: &str) -> Result<Option<Vec<u8>>, String> {
            Ok(self.pidfile.clone())
        }
        fn log_stat(&mut self, _p: &str) -> Option<LogStat> {
            None
        }
        fn probe(&mut self, _c: &ProbeCommand) -> Result<Output, String> {
            self.answers
                .pop_front()
                .ok_or_else(|| "no answer".to_string())
        }
        fn clock_secs(&mut self) -> u64 {
            0
        }
        fn wait(&mut self, _s: u64) {}
    }

    fn load(pidfile: Option<&str>, answers: Vec<Output>) -> LoadState {
        let mut t = LoadT {
            pidfile: pidfile.map(|p| p.as_bytes().to_vec()),
            answers: answers.into(),
        };
        // mtime = 1000 (epoch seconds).
        load_state(&mut t, "/run/nginx.pid", "1970-01-01 00:16:40.500 +0000")
    }

    #[test]
    fn the_load_check_decides_only_what_the_target_clock_proves() {
        let m = || exited(0, "100 1 9000\n");
        let w = |age: u64| exited(0, &format!("101 100 {}\n102 100 5\n", age));
        let now = |t: i64| exited(0, &format!("{}\n", t));
        // Oldest worker started at 1100 - 101 = 999 < 1000: not loaded.
        assert_eq!(
            load(Some("100\n"), vec![m(), w(101), now(1100)]),
            LoadState::NotLoaded {
                generation_start: 999,
                file_mtime: 1000
            }
        );
        // Started at 1000 (same second): not refuted, loaded.
        assert_eq!(
            load(Some("100\n"), vec![m(), w(100), now(1100)]),
            LoadState::Loaded
        );
        // No pidfile: no running master.
        assert_eq!(
            load(None, vec![]),
            LoadState::NotRunning { stale_pid: None }
        );
        // Everything undecidable is Unknown, never Loaded.
        for (pf, answers) in [
            (Some("x\n"), vec![]),
            (Some("100\n"), vec![exited(1, "")]),
            (Some("100\n"), vec![exited(0, "200 1 5\n")]),
            (Some("100\n"), vec![m(), exited(1, "")]),
            (Some("100\n"), vec![m(), exited(0, "101 7 5\n")]),
            (Some("100\n"), vec![m(), w(5), exited(1, "")]),
            (Some("100\n"), vec![m(), w(5), exited(0, "soon\n")]),
            (Some("100\n"), vec![m(), exited(0, "garbage\n")]),
        ] {
            let st = load(pf, answers.clone());
            assert!(matches!(st, LoadState::Unknown(_)), "{:?} {:?}", pf, st);
        }
        let mut t = LoadT {
            pidfile: Some(b"100\n".to_vec()),
            answers: vec![m(), w(5), now(10)].into(),
        };
        assert!(matches!(
            load_state(&mut t, "/run/nginx.pid", "not a time"),
            LoadState::Unknown(_)
        ));
    }

    // -----------------------------------------------------------------------
    // v1.18.0 P4: child_generation (Apache httpd graceful restart)
    // -----------------------------------------------------------------------

    /// Error-log lines of the real WA-10 measurement (Rocky Linux 10, httpd
    /// 2.4.63; host and ports replaced): the graceful notice, then the bind
    /// failure and the parent's exit.
    const WA10_LOG: &str = "[Sat Dec 05 07:17:01.100000 2026] [mpm_event:notice] [pid 100:tid 100] AH00493: SIGUSR1 received.  Doing graceful restart\n(98)Address already in use: AH00072: make_sock: could not bind to address [::]:8009\n[Sat Dec 05 07:17:01.200000 2026] [mpm_event:alert] [pid 100:tid 100] no listening sockets available, shutting down\n[Sat Dec 05 07:17:01.200000 2026] [:emerg] [pid 100:tid 100] AH00019: Unable to open logs, exiting\n";
    const GRACEFUL_OK: &str = "[Sat Dec 05 07:16:01.100000 2026] [mpm_event:notice] [pid 100:tid 100] AH00493: SIGUSR1 received.  Doing graceful restart\n[Sat Dec 05 07:16:01.200000 2026] [mpm_event:notice] [pid 100:tid 100] AH00489: Apache/2.4.63 configured -- resuming normal operations\n";

    #[test]
    fn p4_the_apache_log_dialect_scopes_emerg_and_alert_to_the_last_graceful_notice() {
        let k = ProbeKind::ChildGeneration;
        assert_eq!(emergency_in_for(k, WA10_LOG.as_bytes()), Emergency::Scoped);
        assert_eq!(emergency_in_for(k, GRACEFUL_OK.as_bytes()), Emergency::None);
        // A failure of an earlier restart followed by a clean one: scoped
        // to the last notice, nothing counts.
        let both = format!("{}{}", WA10_LOG, GRACEFUL_OK);
        assert_eq!(emergency_in_for(k, both.as_bytes()), Emergency::None);
        // Without the notice: unscoped.
        let lone = "[x] [core:emerg] [pid 1] AH00020: something\n";
        assert_eq!(emergency_in_for(k, lone.as_bytes()), Emergency::Unscoped);
        // The nginx rules do not read Apache's levels, and the reverse.
        assert_eq!(emergency_in(WA10_LOG.as_bytes()), Emergency::None);
        let ng = "2026/12/04 [notice] 1#1: reconfiguring\n2026/12/04 [emerg] 1#1: bind() failed\n";
        assert_eq!(emergency_in_for(k, ng.as_bytes()), Emergency::None);
        assert_eq!(
            emergency_in_for(ProbeKind::WorkerGeneration, ng.as_bytes()),
            Emergency::Scoped
        );
    }

    fn dk(a: &After, last: bool) -> Verdict {
        decide_generation(
            ProbeKind::ChildGeneration,
            &before(),
            a,
            last,
            &mut Vec::new(),
        )
    }

    #[test]
    fn p4_an_apache_emerg_waits_for_the_parent_to_settle_then_decides() {
        // WA-10: the alert line is there, the parent still runs: pending
        // during the settle time, then reload_not_effective if it still runs.
        let mut a = after(vec![row(101, 100, 501)], 1);
        a.new_log = Some(WA10_LOG.as_bytes().to_vec());
        assert_eq!(dk(&a, false), Verdict::Pending);
        a.since_handler_secs = CHILD_SETTLE_SECS;
        assert!(matches!(dk(&a, false), Verdict::NotEffective(_)));
        // At the last poll it decides at once.
        a.since_handler_secs = 1;
        assert!(matches!(dk(&a, true), Verdict::NotEffective(_)));
        // The parent exited (stale pidfile, no such process): reload_failed,
        // whatever the log says.
        let mut gone = a.clone();
        gone.master = None;
        gone.workers.clear();
        assert!(matches!(dk(&gone, false), Verdict::Failed(_)));
        // The nginx kind decides a scoped emerg at once (unchanged).
        let mut n = after(vec![row(101, 100, 501)], 1);
        n.new_log =
            Some(b"2026/12/04 [notice] 1#1: reconfiguring\n2026/12/04 [emerg] 1#1: x\n".to_vec());
        assert!(matches!(d(&n, false), Verdict::NotEffective(_)));
        // A clean graceful restart with a new generation is effective.
        let mut ok = after(vec![row(201, 100, 0), row(202, 100, 0)], 1);
        ok.new_log = Some(GRACEFUL_OK.as_bytes().to_vec());
        assert_eq!(dk(&ok, false), Verdict::Effective);
    }

    #[test]
    fn p4_the_named_ps_shape_and_parser_are_strict() {
        let c = ProbeCommand::ps_pid_named(4242);
        assert!(is_probe_shape(c.program(), c.args()));
        assert_eq!(c.args()[1], "pid=,ppid=,etimes=,comm=");
        // Only with -p, never with --ppid.
        let bad: Vec<String> = ["-o", "pid=,ppid=,etimes=,comm=", "--ppid", "1"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(!is_probe_shape(PS, &bad));
        let rows = parse_ps_named(&exited(0, "    100       1    9000 httpd\n")).unwrap();
        assert_eq!(rows, vec![(row(100, 1, 9000), "httpd".to_string())]);
        let rows = parse_ps_named(&exited(0, "100 1 5 my prog\n")).unwrap();
        assert_eq!(rows[0].1, "my prog");
        assert!(parse_ps_named(&exited(1, "")).unwrap().is_empty());
        for bad in ["100 1 9000\n", "x 1 2 httpd\n", "", "100 1\n"] {
            assert!(parse_ps_named(&exited(0, bad)).is_err(), "{:?}", bad);
        }
        assert!(parse_ps_named(&exited(2, "")).is_err());
        assert!(process_name_ok("httpd") && process_name_ok("apache2"));
        for bad in ["", "Httpd", "a b", "abcdefghijklmnop", "a/b"] {
            assert!(!process_name_ok(bad), "{:?}", bad);
        }
    }

    struct NamedT {
        pidfile: Option<Vec<u8>>,
        pid_mtime: Option<String>,
        answers: std::collections::VecDeque<Output>,
    }
    impl ProbeTarget for NamedT {
        fn read_small(&mut self, _p: &str) -> Result<Option<Vec<u8>>, String> {
            Ok(self.pidfile.clone())
        }
        fn log_stat(&mut self, _p: &str) -> Option<LogStat> {
            None
        }
        fn file_mtime(&mut self, _p: &str) -> Result<Option<String>, String> {
            Ok(self.pid_mtime.clone())
        }
        fn probe(&mut self, c: &ProbeCommand) -> Result<Output, String> {
            assert!(is_probe_shape(c.program(), c.args()));
            self.answers
                .pop_front()
                .ok_or_else(|| "no answer".to_string())
        }
        fn clock_secs(&mut self) -> u64 {
            0
        }
        fn wait(&mut self, _s: u64) {}
    }

    fn load_named(pid_mtime: Option<&str>, answers: Vec<Output>) -> LoadState {
        let mut t = NamedT {
            pidfile: Some(b"100\n".to_vec()),
            pid_mtime: pid_mtime.map(str::to_string),
            answers: answers.into(),
        };
        // The file's mtime = 1000.
        load_state_for(
            &mut t,
            "/run/httpd/httpd.pid",
            "1970-01-01 00:16:40.500 +0000",
            ProbeKind::ChildGeneration,
            Some("httpd"),
        )
    }

    #[test]
    fn p4_the_apache_load_check_needs_the_master_by_name_and_a_newer_pidfile() {
        let m = |comm: &str| exited(0, &format!("100 1 9000 {}\n", comm));
        let w = |age: u64| exited(0, &format!("101 100 {}\n", age));
        let now = exited(0, "1100\n");
        let after = Some("1970-01-01 00:16:45.000 +0000");
        let before = Some("1970-01-01 00:16:30.000 +0000");
        // Children younger, pidfile rewritten after the file: loaded.
        assert_eq!(
            load_named(after, vec![m("httpd"), w(50), now.clone()]),
            LoadState::Loaded
        );
        // Children younger, pidfile older than the file: not loaded (the
        // children were replaced without a restart).
        assert!(matches!(
            load_named(before, vec![m("httpd"), w(50), now.clone()]),
            LoadState::NotLoaded {
                generation_start: 990,
                file_mtime: 1000
            }
        ));
        // A stale pidfile: no such process, or another program.
        for ans in [exited(1, ""), m("bash")] {
            assert_eq!(
                load_named(after, vec![ans]),
                LoadState::NotRunning {
                    stale_pid: Some(100)
                }
            );
        }
        // The pidfile time unreadable: unknown, never loaded.
        let mut t = NamedT {
            pidfile: Some(b"100\n".to_vec()),
            pid_mtime: None,
            answers: vec![m("httpd"), w(50), now].into(),
        };
        assert!(matches!(
            load_state_for(
                &mut t,
                "/run/httpd/httpd.pid",
                "1970-01-01 00:16:40.500 +0000",
                ProbeKind::ChildGeneration,
                Some("httpd")
            ),
            LoadState::Unknown(_)
        ));
        // running_master_named: a stale pidfile is no master.
        let mut t = NamedT {
            pidfile: Some(b"100\n".to_vec()),
            pid_mtime: None,
            answers: vec![m("python3")].into(),
        };
        assert_eq!(
            running_master_named(&mut t, "/run/httpd/httpd.pid", Some("httpd")),
            Ok(None)
        );
    }
}
