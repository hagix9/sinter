//! Runtime checks of the Apache plugin (v1.18.0 P4-R1; `apache-p4r1.md`
//! §4, §6): the configuration Sinter validates must be the configuration the
//! service reads (OD-A4), and the unit facts the safe start after a restore
//! decides on (OD-A1).
//!
//! Everything here is read-only and static: `systemctl show` with one fixed
//! argv (the read-only probe channel), the held-descriptor reader for the
//! environment files, `readlink` for links. No shell evaluation, no
//! sourcing: an environment file is accepted only when every line matches a
//! small fixed grammar, and anything else refuses (`path_refused`).

use super::osprofile::{EnvFormat, OsProfile, ServiceSpec};
use super::probe::{ProbeCommand, ProbeTarget};
use super::publish::PublishTarget;
use super::reason::ReasonCode;
use crate::executor::Completion;
use std::collections::BTreeMap;

fn refuse(m: impl AsRef<str>) -> String {
    ReasonCode::PathRefused.msg(m.as_ref())
}

/// The unit facts of one `systemctl show` read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitState {
    pub props: BTreeMap<String, String>,
}

impl UnitState {
    pub fn get(&self, k: &str) -> &str {
        self.props.get(k).map(String::as_str).unwrap_or("")
    }
    pub fn active(&self) -> &str {
        self.get("ActiveState")
    }
    pub fn invocation(&self) -> &str {
        self.get("InvocationID")
    }
    pub fn main_pid(&self) -> u32 {
        self.get("MainPID").parse().unwrap_or(0)
    }
    pub fn exec_main_pid(&self) -> u32 {
        self.get("ExecMainPID").parse().unwrap_or(0)
    }
    /// Running: `active` / `running` with a main process.
    pub fn running(&self) -> bool {
        self.active() == "active" && self.get("SubState") == "running" && self.main_pid() > 0
    }
    /// Not in a transition (`reloading`, `activating`, `deactivating`, ...).
    pub fn settled(&self) -> bool {
        matches!(self.active(), "active" | "failed" | "inactive")
    }
    /// The summary written to the handler provenance (no secret: unit
    /// states and process ids).
    pub fn describe(&self) -> String {
        format!(
            "{}/{} result={} main={} exec_main={} code={} status={} restarts={}",
            self.active(),
            self.get("SubState"),
            self.get("Result"),
            self.main_pid(),
            self.exec_main_pid(),
            self.get("ExecMainCode"),
            self.get("ExecMainStatus"),
            self.get("NRestarts")
        )
    }
}

/// The asked properties `systemctl show` leaves out when they are empty
/// (measured on the six targets: `EnvironmentFiles` is not printed when the
/// unit has none). A missing one reads as empty: for each of them the empty
/// value is either what the profile expects (no environment file, drop-in or
/// root directory) or a mismatch that refuses (ExecStart, ExecReload,
/// Environment). The state properties are always printed and must be there.
const SHOW_MAY_OMIT_EMPTY: &[&str] = &[
    "EnvironmentFiles",
    "DropInPaths",
    "RootDirectory",
    "RootImage",
    "Environment",
    "ExecStart",
    "ExecReload",
];

/// Parse `systemctl show` output: one `Key=Value` line per asked property,
/// each at most once; only the properties of [`SHOW_MAY_OMIT_EMPTY`] may be
/// missing (read as empty). Anything else refuses.
pub fn parse_show(out: &[u8]) -> Result<UnitState, String> {
    let text = std::str::from_utf8(out).map_err(|_| refuse("systemctl show printed non-UTF-8"))?;
    let mut props = BTreeMap::new();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            return Err(refuse(
                "systemctl show printed a line that is not Key=Value",
            ));
        };
        if !super::probe::SHOW_PROPERTIES.split(',').any(|p| p == k) {
            return Err(refuse(format!(
                "systemctl show printed a property that was not asked ({})",
                crate::diff::sanitize_line(k)
            )));
        }
        if props.insert(k.to_string(), v.to_string()).is_some() {
            return Err(refuse("systemctl show printed a property twice"));
        }
    }
    for p in super::probe::SHOW_PROPERTIES.split(',') {
        if !props.contains_key(p) {
            if SHOW_MAY_OMIT_EMPTY.contains(&p) {
                props.insert(p.to_string(), String::new());
            } else {
                return Err(refuse(format!("systemctl show did not print {}", p)));
            }
        }
    }
    Ok(UnitState { props })
}

/// The `argv[]` text of an `ExecStart` / `ExecReload` value that holds
/// exactly one command: `{ path=<p> ; argv[]=<argv> ; ignore_errors=no ; ... }`.
/// `None` for an empty value. More than one command, `ignore_errors=yes` or
/// another shape refuses.
pub fn exec_argv(v: &str) -> Result<Option<String>, String> {
    if v.is_empty() {
        return Ok(None);
    }
    if v.matches('{').count() != 1 || v.matches('}').count() != 1 {
        return Err(refuse(
            "the unit has more than one command (or an unexpected form)",
        ));
    }
    let inner = v
        .strip_prefix("{ ")
        .and_then(|r| r.split_once(" }").map(|(a, _)| a))
        .ok_or_else(|| refuse("the unit's command has an unexpected form"))?;
    let mut argv = None;
    let mut ignore = None;
    for part in inner.split(" ; ") {
        if let Some(a) = part.strip_prefix("argv[]=") {
            argv = Some(a.to_string());
        } else if let Some(i) = part.strip_prefix("ignore_errors=") {
            ignore = Some(i.to_string());
        }
    }
    match (argv, ignore.as_deref()) {
        (Some(a), Some("no")) => Ok(Some(a)),
        _ => Err(refuse("the unit's command has an unexpected form")),
    }
}

/// OD-A4: the unit as systemd loaded it equals the profile's expectation.
pub fn check_unit(u: &UnitState, svc: &ServiceSpec, unit: &str) -> Result<(), String> {
    let mismatch = |what: &str| {
        refuse(format!(
            "{} of {} is not what the OS profile expects; Sinter cannot show that the configuration it validates is the one the service reads",
            what, unit
        ))
    };
    if u.get("LoadState") != "loaded" {
        return Err(refuse(format!("{} is not loaded", unit)));
    }
    if u.get("FragmentPath") != svc.fragment {
        return Err(mismatch("the unit file (FragmentPath)"));
    }
    if !u.get("DropInPaths").is_empty() {
        return Err(refuse(format!(
            "{} has systemd drop-ins ({}); a drop-in can change ExecStart, ExecReload or the environment, so Sinter refuses (remove it or manage the service without the plugin)",
            unit,
            crate::diff::sanitize_line(u.get("DropInPaths"))
        )));
    }
    if exec_argv(u.get("ExecStart"))?.as_deref() != Some(svc.exec_start.as_str()) {
        return Err(mismatch("ExecStart"));
    }
    if exec_argv(u.get("ExecReload"))?.as_deref() != Some(svc.exec_reload.as_str()) {
        return Err(mismatch("ExecReload"));
    }
    if u.get("Environment") != svc.environment.join(" ") {
        return Err(mismatch("Environment"));
    }
    if !u.get("EnvironmentFiles").is_empty() {
        return Err(mismatch("EnvironmentFiles"));
    }
    if !u.get("RootDirectory").is_empty() || !u.get("RootImage").is_empty() {
        return Err(mismatch("RootDirectory / RootImage"));
    }
    Ok(())
}

fn name_ok(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// OD-A4, EL: `/etc/sysconfig/httpd` read statically. Every line is blank,
/// a comment or `NAME=VALUE` (VALUE unquoted without space, `$`, backquote
/// or backslash, or quoted with `"` / `'` without `$`, backquote or
/// backslash). `OPTIONS` must be empty. Anything else refuses.
pub fn check_sysconfig(bytes: &[u8], path: &str) -> Result<(), String> {
    let text = std::str::from_utf8(bytes).map_err(|_| refuse(format!("{} is not UTF-8", path)))?;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = || {
            refuse(format!(
                "{} line {} is not a plain NAME=VALUE assignment; Sinter reads the file statically and never sources it",
                path,
                i + 1
            ))
        };
        let (name, value) = line.split_once('=').ok_or_else(bad)?;
        if !name_ok(name) {
            return Err(bad());
        }
        let unq = if let Some(q) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
            q
        } else if let Some(q) = value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')) {
            q
        } else {
            if value.contains(char::is_whitespace) || value.contains(['"', '\'']) {
                return Err(bad());
            }
            value
        };
        if unq.contains(['$', '`', '\\', '"', '\'']) || unq.chars().any(char::is_control) {
            return Err(bad());
        }
        if name == "OPTIONS" && !unq.is_empty() {
            return Err(refuse(format!(
                "{} sets OPTIONS (line {}); options the validator would not see could change the configuration the service reads, so Sinter refuses (OD-A4)",
                path,
                i + 1
            )));
        }
    }
    Ok(())
}

/// The variables of the Ubuntu envvars file Sinter accepts.
const ENVVARS_NAMES: &[&str] = &[
    "APACHE_RUN_USER",
    "APACHE_RUN_GROUP",
    "APACHE_PID_FILE",
    "APACHE_RUN_DIR",
    "APACHE_LOCK_DIR",
    "APACHE_LOG_DIR",
    "LANG",
];

/// The package's multi-instance block (trimmed lines, in order).
const SUFFIX_BLOCK: &[&str] = &[
    "if [ \"${APACHE_CONFDIR##/etc/apache2-}\" != \"${APACHE_CONFDIR}\" ] ; then",
    "SUFFIX=\"-${APACHE_CONFDIR##/etc/apache2-}\"",
    "else",
    "SUFFIX=",
    "fi",
];

/// OD-A4, Ubuntu: the envvars file read statically (never sourced). Every
/// line is blank, a comment, `unset HOME`, a line of the package's `SUFFIX`
/// block (in order, once), `export NAME=VALUE` for a name of
/// [`ENVVARS_NAMES`] (VALUE of `[A-Za-z0-9._/:-]` with an optional literal
/// `$SUFFIX`, which is empty because `APACHE_CONFDIR` is the default, checked
/// on the unit) or `export LANG`. Returns the `APACHE_*` values.
pub fn parse_envvars(bytes: &[u8], path: &str) -> Result<BTreeMap<String, String>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| refuse(format!("{} is not UTF-8", path)))?;
    let mut out = BTreeMap::new();
    let mut block = 0usize;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let bad = || {
            refuse(format!(
                "{} line {} is not one of the forms Sinter reads statically (it never sources the file); for example APACHE_ARGUMENTS, other variables, sourcing or command substitution refuse (OD-A4)",
                path,
                i + 1
            ))
        };
        if line.is_empty() || line.starts_with('#') || line == "unset HOME" || line == "export LANG"
        {
            continue;
        }
        // The block's lines, in order, once.
        if block < SUFFIX_BLOCK.len() && line == SUFFIX_BLOCK[block] {
            block += 1;
            continue;
        }
        if SUFFIX_BLOCK.contains(&line) {
            return Err(bad());
        }
        let Some(assign) = line.strip_prefix("export ") else {
            return Err(bad());
        };
        let (name, value) = assign.split_once('=').ok_or_else(bad)?;
        if !ENVVARS_NAMES.contains(&name) {
            return Err(bad());
        }
        let v = value.replace("$SUFFIX", "");
        if !v
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b':' | b'-'))
        {
            return Err(bad());
        }
        if out.insert(name.to_string(), v).is_some() {
            return Err(refuse(format!("{} sets {} twice", path, name)));
        }
    }
    if block != 0 && block != SUFFIX_BLOCK.len() {
        return Err(refuse(format!("{}: the SUFFIX block is incomplete", path)));
    }
    out.remove("LANG");
    Ok(out)
}

/// The listening TCP ports of `ss -H -l -t -n` output (column 4, the part
/// after the last `:`). A line that is not understood refuses.
pub fn parse_ss_ports(out: &[u8]) -> Result<Vec<u32>, String> {
    let text = std::str::from_utf8(out).map_err(|_| refuse("ss printed non-UTF-8"))?;
    let mut ports = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let port = cols
            .get(3)
            .and_then(|a| a.rsplit_once(':'))
            .and_then(|(_, p)| p.parse::<u32>().ok())
            .ok_or_else(|| refuse("ss printed a line Sinter does not understand"))?;
        ports.push(port);
    }
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

/// Read the unit facts (`systemctl show`, fixed argv, read-only).
pub fn read_unit<T: ProbeTarget>(t: &mut T, unit: &str) -> Result<UnitState, String> {
    let cmd = ProbeCommand::systemctl_show(unit)
        .ok_or_else(|| refuse(format!("{} is not a unit name", unit)))?;
    let out = t
        .probe(&cmd)
        .map_err(|e| ReasonCode::ObserveFailed.msg(format!("systemctl show {}: {}", unit, e)))?;
    if out.completion != Completion::Exited(0) || out.stdout_truncated {
        return Err(ReasonCode::ObserveFailed
            .msg(format!("systemctl show {} did not answer completely", unit)));
    }
    parse_show(&out.stdout)
}

/// The variable names a command line expands (`$NAME`, `${NAME}`).
fn expanded_names(cmd: &str) -> Vec<String> {
    let b = cmd.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'$' {
            let (start, braced) = if b.get(i + 1) == Some(&b'{') {
                (i + 2, true)
            } else {
                (i + 1, false)
            };
            let mut j = start;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                j += 1;
            }
            if j > start && (!braced || b.get(j) == Some(&b'}')) {
                out.push(cmd[start..j].to_string());
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
    out
}

/// AUDIT-P4R1 M-1 (OD-A4): the names of the manager environment
/// (`systemctl show-environment`) that would change what the service reads.
/// systemd expands `$VAR` in `ExecStart` / `ExecReload` from the unit's
/// environment *and* the manager's (`systemctl set-environment`,
/// `DefaultEnvironment=`, `systemd.setenv=`), and passes the manager's to
/// the service, where `apache2ctl` reads `APACHE_*`. Refused when the
/// manager sets a variable a command of the profile expands, or, for a
/// profile whose command is the package's wrapper, any `APACHE_*`
/// variable. Only names are parsed; values are never shown (they may hold
/// secrets). An answer that is not one `NAME=...` per line refuses.
pub fn check_manager_env(out: &[u8], svc: &ServiceSpec, unit: &str) -> Result<(), String> {
    let text = std::str::from_utf8(out)
        .map_err(|_| refuse("systemctl show-environment printed text Sinter cannot read"))?;
    let mut watched = expanded_names(&svc.exec_start);
    watched.extend(expanded_names(&svc.exec_reload));
    for line in text.lines() {
        let name = line
            .split_once('=')
            .map(|(n, _)| n)
            .filter(|n| name_ok(n))
            .ok_or_else(|| {
                refuse("systemctl show-environment printed a line Sinter does not understand")
            })?;
        let hit = watched.iter().any(|w| w == name)
            || (svc.wrapper.is_some() && name.starts_with("APACHE_"));
        if hit {
            return Err(refuse(format!(
                "the systemd manager environment sets {} (systemctl set-environment, DefaultEnvironment= or systemd.setenv=); {} would read it, so the configuration the service reads may differ from the one Sinter validates (OD-A4); remove it with systemctl unset-environment {}",
                name, unit, name
            )));
        }
    }
    Ok(())
}

/// Read and check the manager environment (fixed argv, read-only).
pub fn read_manager_env<T: ProbeTarget>(
    t: &mut T,
    svc: &ServiceSpec,
    unit: &str,
) -> Result<(), String> {
    let out = t
        .probe(&ProbeCommand::systemctl_show_environment())
        .map_err(|e| ReasonCode::ObserveFailed.msg(format!("systemctl show-environment: {}", e)))?;
    if out.completion != Completion::Exited(0) || out.stdout_truncated {
        return Err(
            ReasonCode::ObserveFailed.msg("systemctl show-environment did not answer completely")
        );
    }
    check_manager_env(&out.stdout, svc, unit)
}

/// Read the listening TCP ports (`ss`, fixed argv, read-only).
pub fn read_listening<T: ProbeTarget>(t: &mut T, program: &str) -> Result<Vec<u32>, String> {
    let cmd = ProbeCommand::ss_listening(program)
        .ok_or_else(|| refuse("the OS profile names no ss program Sinter may run"))?;
    let out = t
        .probe(&cmd)
        .map_err(|e| ReasonCode::ObserveFailed.msg(format!("ss: {}", e)))?;
    if out.completion != Completion::Exited(0) || out.stdout_truncated {
        return Err(ReasonCode::ObserveFailed.msg("ss did not answer completely"));
    }
    parse_ss_ports(&out.stdout)
}

/// OD-A4: everything that decides what configuration the service reads,
/// checked against the OS profile. Returns the unit facts (OD-A1 keeps them
/// as the state before the apply). A profile without a `service` table
/// (nginx) is not checked here.
pub fn check_runtime<T: ProbeTarget + PublishTarget>(
    t: &mut T,
    profile: &OsProfile,
    unit: &str,
    pidfile: &str,
) -> Result<Option<UnitState>, String> {
    if profile.service.is_none() {
        return Ok(None);
    }
    let u = read_unit(t, unit)?;
    check_runtime_state(t, profile, unit, pidfile, &u)?;
    Ok(Some(u))
}

/// [`check_runtime`] on unit facts already read: also run again just
/// before an OD-A1 start (AUDIT-P4R1 M-2), so a drop-in, an environment
/// file, a link or the manager environment that changed during the apply
/// keeps the service stopped.
pub fn check_runtime_state<T: ProbeTarget + PublishTarget>(
    t: &mut T,
    profile: &OsProfile,
    unit: &str,
    pidfile: &str,
    u: &UnitState,
) -> Result<(), String> {
    let Some(svc) = profile.service.as_ref() else {
        return Ok(());
    };
    check_unit(u, svc, unit)?;
    read_manager_env(t, svc, unit)?;
    if let Some((path, fmt)) = &svc.env_file {
        let bytes = ProbeTarget::read_small(t, path)
            .map_err(|e| ReasonCode::ObserveFailed.msg(format!("{}: {}", path, e)))?;
        match (fmt, bytes) {
            (EnvFormat::Sysconfig, None) => {}
            (EnvFormat::Sysconfig, Some(b)) => check_sysconfig(&b, path)?,
            (EnvFormat::Envvars, None) => {
                return Err(refuse(format!(
                    "{} does not exist; the service wrapper reads it",
                    path
                )))
            }
            (EnvFormat::Envvars, Some(b)) => {
                let vars = parse_envvars(&b, path)?;
                if vars != profile.defines {
                    return Err(refuse(format!(
                        "the APACHE_* variables of {} are not the OS profile's; the validator would read the configuration with other values than the service (OD-A4)",
                        path
                    )));
                }
            }
        }
    }
    let link = |t: &mut T, l: &str| {
        PublishTarget::link_text(t, l)
            .map_err(|e| ReasonCode::ObserveFailed.msg(format!("{}: {}", l, e.msg)))
    };
    if let Some((l, text)) = &svc.wrapper {
        if link(t, l)?.as_deref() != Some(text.as_str()) {
            return Err(refuse(format!(
                "{} is not the package's link to {}",
                l, text
            )));
        }
    }
    for (from, to) in &svc.aliases {
        if link(t, from)?.as_deref() != Some(to.as_str()) {
            return Err(refuse(format!(
                "{} is not a link to {}; the profile's pidfile alias does not hold",
                from, to
            )));
        }
    }
    // A PidFile anywhere in the included files (which Sinter does not scan)
    // would move the pidfile: when the unit runs, the profile's pidfile must
    // name systemd's main process.
    if u.running() {
        let pid = ProbeTarget::read_small(t, pidfile)
            .map_err(|e| ReasonCode::ObserveFailed.msg(format!("{}: {}", pidfile, e)))?
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.trim().parse::<u32>().ok());
        if pid != Some(u.main_pid()) {
            return Err(refuse(format!(
                "{} is running but {} does not name its main process; the service may use another PidFile (in a file Sinter does not scan), so the effect probe would watch the wrong process",
                unit, pidfile
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn show(over: &[(&str, &str)]) -> Vec<u8> {
        let mut m: BTreeMap<&str, String> = super::super::probe::SHOW_PROPERTIES
            .split(',')
            .map(|k| (k, String::new()))
            .collect();
        m.insert("LoadState", "loaded".into());
        m.insert("ActiveState", "active".into());
        m.insert("SubState", "running".into());
        m.insert("MainPID", "100".into());
        m.insert(
            "FragmentPath",
            "/usr/lib/systemd/system/httpd.service".into(),
        );
        m.insert("ExecStart", "{ path=/usr/sbin/httpd ; argv[]=/usr/sbin/httpd $OPTIONS -DFOREGROUND ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }".into());
        m.insert("ExecReload", "{ path=/usr/sbin/httpd ; argv[]=/usr/sbin/httpd $OPTIONS -k graceful ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }".into());
        m.insert("Environment", "LANG=C".into());
        for (k, v) in over {
            m.insert(k, v.to_string());
        }
        m.iter()
            .map(|(k, v)| format!("{}={}\n", k, v))
            .collect::<String>()
            .into_bytes()
    }

    fn svc() -> ServiceSpec {
        ServiceSpec {
            fragment: "/usr/lib/systemd/system/httpd.service".into(),
            exec_start: "/usr/sbin/httpd $OPTIONS -DFOREGROUND".into(),
            exec_reload: "/usr/sbin/httpd $OPTIONS -k graceful".into(),
            environment: vec!["LANG=C".into()],
            env_file: None,
            wrapper: None,
            aliases: vec![],
        }
    }

    #[test]
    fn od_a4_the_unit_must_be_the_profiles() {
        let u = parse_show(&show(&[])).unwrap();
        check_unit(&u, &svc(), "httpd.service").unwrap();
        assert!(u.running());
        let cases: Vec<(&str, &str, &str)> = vec![
            ("DropInPaths", "/etc/systemd/system/httpd.service.d/o.conf", "drop-ins"),
            ("Environment", "LANG=C OPTIONS=-DX", "Environment"),
            ("EnvironmentFiles", "/etc/sysconfig/httpd (ignore_errors=yes)", "EnvironmentFiles"),
            ("ExecStart", "{ path=/usr/sbin/httpd ; argv[]=/usr/sbin/httpd -f /srv/x.conf -DFOREGROUND ; ignore_errors=no ; x }", "ExecStart"),
            ("ExecStart", "{ path=/usr/sbin/httpd ; argv[]=/usr/sbin/httpd $OPTIONS -DFOREGROUND ; ignore_errors=no ; x } ; { path=/bin/true ; argv[]=/bin/true ; ignore_errors=no ; x }", "more than one"),
            ("ExecStart", "{ path=/usr/sbin/httpd ; argv[]=/usr/sbin/httpd $OPTIONS -DFOREGROUND ; ignore_errors=yes ; x }", "unexpected"),
            ("ExecReload", "{ path=/usr/sbin/httpd ; argv[]=/usr/sbin/httpd -d /srv -k graceful ; ignore_errors=no ; x }", "ExecReload"),
            ("FragmentPath", "/etc/systemd/system/httpd.service", "FragmentPath"),
            ("RootDirectory", "/srv/chroot", "RootDirectory"),
            ("LoadState", "not-found", "not loaded"),
        ];
        for (k, v, want) in cases {
            let u = parse_show(&show(&[(k, v)])).unwrap();
            let e = check_unit(&u, &svc(), "httpd.service").unwrap_err();
            assert!(e.starts_with("path_refused"), "{k}: {e}");
            assert!(e.contains(want), "{k}: {e}");
        }
        // Unknown or repeated properties, missing ones.
        assert!(parse_show(b"Foo=1\n").is_err());
        let mut twice = show(&[]);
        twice.extend_from_slice(b"MainPID=1\n");
        assert!(parse_show(&twice).is_err());
        assert!(parse_show(b"LoadState=loaded\n").is_err());
        // P4-R1 real-host first failure: systemd leaves EnvironmentFiles out
        // when the unit has none (measured); it reads as empty. A missing
        // state property still refuses.
        let no_envfiles: Vec<u8> = String::from_utf8(show(&[]))
            .unwrap()
            .lines()
            .filter(|l| !l.starts_with("EnvironmentFiles="))
            .map(|l| format!("{}\n", l))
            .collect::<String>()
            .into_bytes();
        let u = parse_show(&no_envfiles).unwrap();
        assert_eq!(u.get("EnvironmentFiles"), "");
        check_unit(&u, &svc(), "httpd.service").unwrap();
        for state in [
            "InvocationID",
            "MainPID",
            "ActiveState",
            "ExecMainPID",
            "Result",
            "NRestarts",
        ] {
            let cut: Vec<u8> = String::from_utf8(show(&[]))
                .unwrap()
                .lines()
                .filter(|l| !l.starts_with(&format!("{}=", state)))
                .map(|l| format!("{}\n", l))
                .collect::<String>()
                .into_bytes();
            assert!(parse_show(&cut).unwrap_err().contains(state), "{state}");
        }
        // Without ExecStart the unit does not match the profile.
        let no_exec: Vec<u8> = String::from_utf8(show(&[]))
            .unwrap()
            .lines()
            .filter(|l| !l.starts_with("ExecStart="))
            .map(|l| format!("{}\n", l))
            .collect::<String>()
            .into_bytes();
        let u = parse_show(&no_exec).unwrap();
        assert!(check_unit(&u, &svc(), "httpd.service").is_err());
    }

    #[test]
    fn od_a4_sysconfig_options_must_be_empty() {
        let p = "/etc/sysconfig/httpd";
        check_sysconfig(b"# c\n\nLANG=C\nOPTIONS=\nOPTIONS=\"\"\n", p).unwrap();
        for bad in [
            &b"OPTIONS=-DX\n"[..],
            b"OPTIONS=\"-f /srv/x.conf\"\n",
            b"OPTIONS='-d /srv'\n",
            b". /etc/other\n",
            b"export OPTIONS=\n",
            b"X=$(id)\n",
            b"X=`id`\n",
            b"X=a b\n",
            b"source /x\n",
        ] {
            let e = check_sysconfig(bad, p).unwrap_err();
            assert!(
                e.starts_with("path_refused"),
                "{:?}: {e}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    const ENVVARS_2604: &str = "# envvars\n\n# this won't be correct after changing uid\nunset HOME\n\n# for supporting multiple apache2 instances\nif [ \"${APACHE_CONFDIR##/etc/apache2-}\" != \"${APACHE_CONFDIR}\" ] ; then\n\tSUFFIX=\"-${APACHE_CONFDIR##/etc/apache2-}\"\nelse\n\tSUFFIX=\nfi\n\nexport APACHE_RUN_USER=www-data\nexport APACHE_RUN_GROUP=www-data\nexport APACHE_PID_FILE=/run/apache2$SUFFIX/apache2.pid\nexport APACHE_RUN_DIR=/run/apache2$SUFFIX\nexport APACHE_LOCK_DIR=/run/lock/apache2$SUFFIX\nexport APACHE_LOG_DIR=/var/log/apache2$SUFFIX\n\nexport LANG=C.UTF-8\n# export LANG=C\n#. /etc/default/locale\n\nexport LANG\n#export APACHE_ARGUMENTS=''\n";

    #[test]
    fn od_a4_envvars_is_read_statically() {
        let v = parse_envvars(ENVVARS_2604.as_bytes(), "/etc/apache2/envvars").unwrap();
        assert_eq!(v["APACHE_PID_FILE"], "/run/apache2/apache2.pid");
        assert_eq!(v["APACHE_RUN_DIR"], "/run/apache2");
        assert_eq!(v.len(), 6);
        for add in [
            "export APACHE_ARGUMENTS='-f /srv/x.conf'\n",
            "export APACHE_ARGUMENTS=-DX\n",
            ". /etc/default/locale\n",
            "export APACHE_RUN_DIR=$(mktemp -d)\n",
            "export APACHE_LOG_DIR=`id`\n",
            "export APACHE_CONFDIR=/srv\n",
            "APACHE_ULIMIT_MAX_FILES='ulimit -n 65536'\n",
            "export APACHE_RUN_USER=root\nexport APACHE_RUN_USER=www-data\n",
            "fi\n",
        ] {
            let text = format!("{}{}", ENVVARS_2604, add);
            let e = parse_envvars(text.as_bytes(), "/etc/apache2/envvars").unwrap_err();
            assert!(e.starts_with("path_refused"), "{add:?}: {e}");
        }
    }

    #[test]
    fn ss_ports_and_exec_forms() {
        let out = b"LISTEN 0      511          0.0.0.0:80        0.0.0.0:*\nLISTEN 0      4096   127.0.0.53%lo:53        0.0.0.0:*\nLISTEN 0      511             [::]:80           [::]:*\nLISTEN 0 128 *:8081 *:*\n";
        assert_eq!(parse_ss_ports(out).unwrap(), vec![53, 80, 8081]);
        assert!(parse_ss_ports(b"garbage\n").is_err());
        assert_eq!(exec_argv("").unwrap(), None);
        assert_eq!(
            exec_argv("{ path=/usr/sbin/apachectl ; argv[]=/usr/sbin/apachectl start ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }").unwrap().unwrap(),
            "/usr/sbin/apachectl start"
        );
    }
}
