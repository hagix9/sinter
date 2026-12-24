//! Declared running-state checks of `sinter audit` (v1.23.0; DESIGN §1.7,
//! §72).
//!
//! * The entry recipe declares them under `checks:`; plan and apply read the
//!   declaration and do nothing with it. The types are a closed enum: there is
//!   none that runs a command, and no recipe value is ever a program, an
//!   option or shell text.
//! * Every check is one or a few fixed read-only observations on the target.
//!   `dns`, `tcp` and `http` send traffic, only to the declared destination,
//!   once, with a time limit; nothing is probed that is not declared, and no
//!   port or address is assumed.
//! * The outcomes are kept apart: as declared (`PASS`), established not to
//!   be as declared (`UNHEALTHY`), and could not be established
//!   (`NOT_CONFIRMED`: no permission, a missing program, a failed or
//!   unreadable observation). The last is never shown as good. `ERROR` is an
//!   observation that could not be sent at all, like a lost connection.
//! * `UNHEALTHY` needs an observation that worked and says so. That a program
//!   failed, or that something was not in an answer that may be incomplete,
//!   is no such observation.
//! * [`stale_configuration`] needs no declaration: it compares the time of a
//!   file with the last start or reload of the service it notifies (FR-038).
//!   Times are not proof, so it never says `UNHEALTHY`.
//! * No response body, header or process argument is kept or shown; a value
//!   built from a sensitive variable is refused when the recipe is loaded.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Instant;

use crate::diff::sanitize_line;
use crate::engine::Engine;
use crate::error::{Result, SinterError};
use crate::executor::{Completion, Output};
use crate::plugin::probe::timestamp_epoch;
use crate::value::Value;

/// Most checks one recipe may declare.
pub const MAX_CHECKS: usize = 64;
/// No check starts after this many seconds of checking.
pub const BUDGET_SECS: u64 = 180;
/// The largest time limit a `dns`, `tcp` or `http` check may declare.
pub const MAX_TIMEOUT_SECS: u32 = 60;
const DEFAULT_TIMEOUT_SECS: u32 = 10;
/// Most listening processes whose service is looked up for one check.
const MAX_HOLDERS: usize = 64;

/// The whole program of a `tcp` check: open a connection, send nothing, close
/// it. The destination arrives as `$1` and `$2`, never inside the text.
pub(crate) const TCP_SCRIPT: &str = r#"exec 3<>"/dev/tcp/$1/$2""#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Unhealthy,
    NotConfirmed,
    Error,
}

impl CheckStatus {
    pub fn label(self) -> &'static str {
        match self {
            CheckStatus::Pass => "PASS",
            CheckStatus::Unhealthy => "UNHEALTHY",
            CheckStatus::NotConfirmed => "NOT_CONFIRMED",
            CheckStatus::Error => "ERROR",
        }
    }
    pub fn json(self) -> &'static str {
        match self {
            CheckStatus::Pass => "pass",
            CheckStatus::Unhealthy => "unhealthy",
            CheckStatus::NotConfirmed => "not_confirmed",
            CheckStatus::Error => "error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    /// The declared name; for a finding of Sinter's own, the service.
    pub name: String,
    pub kind: &'static str,
    /// Declared in the recipe. `false`: [`stale_configuration`].
    pub declared: bool,
    pub status: CheckStatus,
    /// What is checked, in one word (`443/tcp`, `/data`, a URL).
    pub subject: String,
    pub expected: String,
    pub observed: String,
    /// Why it is not `PASS`.
    pub reason: Option<String>,
    /// More that was observed anyway (`PID`, `Latency`).
    pub extra: Vec<(&'static str, String)>,
}

/// One declaration as written: the name, type and keys are checked, the
/// values are resolved when the model is frozen (variables may form them).
#[derive(Debug, Clone)]
pub struct CheckDecl {
    pub name: String,
    pub kind: &'static str,
    pub fields: BTreeMap<String, Value>,
    pub origin: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckSpec {
    pub name: String,
    pub what: What,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum What {
    Port {
        port: u16,
        udp: bool,
        address: Option<IpAddr>,
        service: Option<String>,
    },
    Process {
        program: String,
    },
    Mount {
        path: String,
        fstype: Option<String>,
        options: Vec<String>,
    },
    Interface {
        name: String,
        address: Option<IpAddr>,
    },
    Dns {
        name: String,
        addresses: Vec<IpAddr>,
        timeout: u32,
    },
    Tcp {
        host: String,
        port: u16,
        timeout: u32,
    },
    Http {
        url: String,
        status: u16,
        timeout: u32,
    },
}

/// Type, required keys, optional keys (closed).
const TYPES: &[(&str, &[&str], &[&str])] = &[
    ("port", &["port"], &["protocol", "address", "service"]),
    ("process", &["program"], &[]),
    ("mount", &["path"], &["fstype", "options"]),
    ("interface", &["name"], &["address"]),
    ("dns", &["name"], &["addresses", "timeout_seconds"]),
    ("tcp", &["host", "port"], &["timeout_seconds"]),
    ("http", &["url"], &["status", "timeout_seconds"]),
];

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && !n.as_bytes()[0].is_ascii_digit()
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Parse the top-level `checks:` map (document level).
pub fn parse_decls(v: &Value, origin: &str) -> Result<Vec<CheckDecl>> {
    let bad = |why: String| SinterError::schema(format!("{origin}: checks: {why}"));
    let map = v
        .as_map()
        .ok_or_else(|| bad("must be a map of check names".into()))?;
    if map.len() > MAX_CHECKS {
        return Err(bad(format!(
            "{} checks are declared; at most {MAX_CHECKS} are allowed",
            map.len()
        )));
    }
    let mut out = Vec::new();
    for (name, decl) in map {
        if !valid_name(name) {
            return Err(bad(format!(
                "invalid check name {:?} (letters, digits and _, not starting with a digit, at most 64 characters)",
                sanitize_line(name)
            )));
        }
        let bad = |why: String| SinterError::schema(format!("{origin}: check {name}: {why}"));
        let m = decl
            .as_map()
            .ok_or_else(|| bad("must be a map with type".into()))?;
        let known = || TYPES.iter().map(|t| t.0).collect::<Vec<_>>().join(", ");
        let Some(Value::Str(t)) = m.get("type") else {
            return Err(bad(format!("type is required (one of: {})", known())));
        };
        let Some((kind, required, optional)) = TYPES.iter().find(|x| x.0 == t.as_str()) else {
            return Err(bad(format!(
                "unknown check type {:?} (closed set: {}); a check never runs a command",
                sanitize_line(t),
                known()
            )));
        };
        let mut fields = BTreeMap::new();
        for (k, v) in m.iter().filter(|(k, _)| k.as_str() != "type") {
            if !required.contains(&k.as_str()) && !optional.contains(&k.as_str()) {
                return Err(bad(format!(
                    "unknown field {:?} for a {kind} check (allowed: type, {})",
                    sanitize_line(k),
                    [*required, *optional].concat().join(", ")
                )));
            }
            fields.insert(k.clone(), v.clone());
        }
        if let Some(k) = required.iter().find(|k| !fields.contains_key(**k)) {
            return Err(bad(format!("missing required field {k}")));
        }
        out.push(CheckDecl {
            name: name.clone(),
            kind,
            fields,
            origin: origin.to_string(),
        });
    }
    Ok(out)
}

fn host_ok(h: &str) -> bool {
    h.parse::<IpAddr>().is_ok()
        || (!h.is_empty()
            && h.len() <= 253
            && !h.starts_with(['-', '.'])
            && h.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')))
}

/// A plain `http(s)://host[:port][/path][?query]`: printable ASCII, no user
/// name or password, no fragment.
fn url_ok(u: &str) -> std::result::Result<(), &'static str> {
    let rest = u
        .strip_prefix("https://")
        .or_else(|| u.strip_prefix("http://"))
        .ok_or("url must start with http:// or https://")?;
    if u.len() > 2048 || !u.bytes().all(|b| (0x21..=0x7e).contains(&b)) || u.contains(['\\', '"']) {
        return Err("url must be printable ASCII without spaces, at most 2048 characters");
    }
    if u.contains('#') {
        return Err("url may not have a fragment");
    }
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.contains('@') {
        return Err("url may not hold a user name or a password");
    }
    let (host, port) = match authority.strip_prefix('[') {
        Some(r) => {
            let (h, p) = r.split_once(']').ok_or("url has an invalid host")?;
            if h.parse::<std::net::Ipv6Addr>().is_err() {
                return Err("url has an invalid host");
            }
            (h, p)
        }
        None => match authority.split_once(':') {
            Some((h, _)) => (h, &authority[h.len()..]),
            None => (authority, ""),
        },
    };
    let port_ok = port.is_empty()
        || port.strip_prefix(':').is_some_and(|p| {
            p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n > 0)
        });
    if !host_ok(host) || !port_ok {
        return Err("url has an invalid host or port");
    }
    Ok(())
}

/// The URL as shown: a query may carry a token, so it is left out.
fn shown_url(u: &str) -> String {
    match u.split_once('?') {
        Some((a, _)) => format!("{a}?..."),
        None => u.to_string(),
    }
}

/// Resolve one declaration. `value` turns a raw value into its static value
/// (variables allowed; facts, registers and sensitive values refused).
pub fn resolve(
    d: &CheckDecl,
    value: &mut dyn FnMut(&str, &Value) -> Result<Value>,
) -> Result<CheckSpec> {
    let bad = |why: String| SinterError::schema(format!("{}: check {}: {why}", d.origin, d.name));
    let mut f = BTreeMap::new();
    for (k, raw) in &d.fields {
        f.insert(k.as_str(), value(k, raw)?);
    }
    let text = |k: &str| -> Result<Option<String>> {
        match f.get(k) {
            None => Ok(None),
            Some(Value::Str(s)) if !s.is_empty() && !s.chars().any(char::is_control) => {
                Ok(Some(s.clone()))
            }
            Some(_) => Err(bad(format!("{k} must be a non-empty string"))),
        }
    };
    let need = |k: &str| -> Result<String> {
        text(k)?.ok_or_else(|| bad(format!("missing required field {k}")))
    };
    let number = |k: &str, low: i64, high: i64| -> Result<Option<i64>> {
        let n = match f.get(k) {
            None => return Ok(None),
            Some(Value::Int(n)) => Some(*n),
            // A variable given on the command line is a string.
            Some(Value::Str(s)) => s.parse::<i64>().ok(),
            Some(_) => None,
        };
        match n {
            Some(n) if (low..=high).contains(&n) => Ok(Some(n)),
            _ => Err(bad(format!("{k} must be an integer from {low} to {high}"))),
        }
    };
    let texts = |k: &str| -> Result<Vec<String>> {
        match f.get(k) {
            None => Ok(Vec::new()),
            Some(Value::List(l)) if l.len() <= 32 => l
                .iter()
                .map(|v| match v {
                    Value::Str(s) if !s.is_empty() && !s.chars().any(char::is_control) => {
                        Ok(s.clone())
                    }
                    _ => Err(bad(format!("{k} must be a list of strings"))),
                })
                .collect(),
            Some(_) => Err(bad(format!("{k} must be a list of at most 32 strings"))),
        }
    };
    let ip = |k: &str, s: &str| -> Result<IpAddr> {
        s.parse()
            .map_err(|_| bad(format!("{k} must be an IP address")))
    };
    let path = |k: &str| -> Result<String> {
        let p = need(k)?;
        crate::paths::validate_path(&p).map_err(|e| bad(format!("{k}: {}", e.message)))?;
        Ok(p)
    };
    let port = || -> Result<u16> {
        let n =
            number("port", 1, 65535)?.ok_or_else(|| bad("missing required field port".into()))?;
        Ok(n as u16)
    };
    let timeout = || -> Result<u32> {
        Ok(number("timeout_seconds", 1, i64::from(MAX_TIMEOUT_SECS))?
            .map_or(DEFAULT_TIMEOUT_SECS, |n| n as u32))
    };
    let host = |k: &str| -> Result<String> {
        let h = need(k)?;
        if !host_ok(&h) {
            return Err(bad(format!("{k} must be a host name or an IP address")));
        }
        Ok(h)
    };
    let what = match d.kind {
        "port" => What::Port {
            port: port()?,
            udp: match text("protocol")?.as_deref() {
                None | Some("tcp") => false,
                Some("udp") => true,
                Some(_) => return Err(bad("protocol must be tcp or udp".into())),
            },
            address: text("address")?.map(|a| ip("address", &a)).transpose()?,
            service: match text("service")? {
                Some(s) if s.len() <= 256 && !s.starts_with('-') && !s.contains(['/', ' ']) => {
                    Some(s)
                }
                Some(_) => return Err(bad("service must be a unit name".into())),
                None => None,
            },
        },
        "process" => What::Process {
            program: path("program")?,
        },
        "mount" => What::Mount {
            path: path("path")?,
            fstype: text("fstype")?,
            options: texts("options")?,
        },
        "interface" => What::Interface {
            name: match need("name")? {
                n if n.len() <= 15 && !n.starts_with(['-', '.']) && !n.contains(['/', ' ']) => n,
                _ => return Err(bad("name must be an interface name".into())),
            },
            address: text("address")?.map(|a| ip("address", &a)).transpose()?,
        },
        "dns" => What::Dns {
            name: host("name")?,
            addresses: texts("addresses")?
                .iter()
                .map(|a| ip("addresses", a))
                .collect::<Result<_>>()?,
            timeout: timeout()?,
        },
        "tcp" => What::Tcp {
            host: host("host")?,
            port: port()?,
            timeout: timeout()?,
        },
        _ => {
            let url = need("url")?;
            url_ok(&url).map_err(|e| bad(e.into()))?;
            What::Http {
                url,
                status: number("status", 100, 599)?.unwrap_or(200) as u16,
                timeout: timeout()?,
            }
        }
    };
    Ok(CheckSpec {
        name: d.name.clone(),
        what,
    })
}

impl What {
    pub fn kind(&self) -> &'static str {
        match self {
            What::Port { .. } => "port",
            What::Process { .. } => "process",
            What::Mount { .. } => "mount",
            What::Interface { .. } => "interface",
            What::Dns { .. } => "dns",
            What::Tcp { .. } => "tcp",
            What::Http { .. } => "http",
        }
    }

    fn subject(&self) -> String {
        match self {
            What::Port {
                port, udp, address, ..
            } => {
                let p = format!("{port}/{}", if *udp { "udp" } else { "tcp" });
                match address {
                    Some(a) => format!("{a} {p}"),
                    None => p,
                }
            }
            What::Process { program } => program.clone(),
            What::Mount { path, .. } => path.clone(),
            What::Interface { name, .. } | What::Dns { name, .. } => name.clone(),
            What::Tcp { host, port, .. } => format!("{host} {port}"),
            What::Http { url, .. } => shown_url(url),
        }
    }

    fn expected(&self) -> String {
        let join = |v: &[IpAddr]| {
            v.iter()
                .map(|a| a.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        match self {
            What::Port { service, .. } => match service {
                Some(s) => format!("listening, by {s}"),
                None => "listening".into(),
            },
            What::Process { .. } => "running".into(),
            What::Mount {
                fstype, options, ..
            } => {
                let mut v = vec!["mounted".to_string()];
                v.extend(fstype.iter().cloned());
                v.extend(options.iter().cloned());
                v.join(", ")
            }
            What::Interface { address, .. } => match address {
                Some(a) => format!("up, {a}"),
                None => "up".into(),
            },
            What::Dns { addresses, .. } if addresses.is_empty() => "resolves".into(),
            What::Dns { addresses, .. } => format!("resolves to {}", join(addresses)),
            What::Tcp { .. } => "accepts a connection".into(),
            What::Http { status, .. } => format!("HTTP {status}"),
        }
    }
}

/// What an observation showed.
struct Seen {
    status: CheckStatus,
    observed: String,
    reason: Option<String>,
    extra: Vec<(&'static str, String)>,
}

impl Seen {
    fn judged(ok: bool, observed: impl Into<String>) -> Seen {
        Seen {
            status: if ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Unhealthy
            },
            observed: observed.into(),
            reason: None,
            extra: Vec::new(),
        }
    }
    fn unknown(why: impl Into<Unseen>) -> Seen {
        let why = why.into();
        Seen {
            status: why.status(),
            observed: "not known".into(),
            reason: Some(why.why),
            extra: Vec::new(),
        }
    }
    fn why(mut self, why: impl Into<String>) -> Seen {
        self.reason = Some(why.into());
        self
    }
}

/// Why an observation shows nothing.
struct Unseen {
    why: String,
    /// It never ran to an end that Sinter knows: the connection or the
    /// transport failed, not the program.
    lost: bool,
}

impl Unseen {
    fn status(&self) -> CheckStatus {
        if self.lost {
            CheckStatus::Error
        } else {
            CheckStatus::NotConfirmed
        }
    }
}

impl From<String> for Unseen {
    fn from(why: String) -> Unseen {
        Unseen { why, lost: false }
    }
}

impl From<&str> for Unseen {
    fn from(why: &str) -> Unseen {
        why.to_string().into()
    }
}

/// The output, else that the observation could not be made at all. A program
/// that a local run cannot start is the same finding as exit 126 or 127 over
/// SSH: it is not available.
fn sent(program: &str, out: Result<Output>) -> std::result::Result<Output, Unseen> {
    out.map_err(|e| {
        if e.message.starts_with("failed to start ") {
            return format!("{program} is not available on the target").into();
        }
        Unseen {
            why: format!("{program} could not be run on the target, or its result was lost"),
            lost: true,
        }
    })
}

/// The text of a complete answer (exit 0, not cut off), else why not.
fn complete(program: &str, out: Result<Output>) -> std::result::Result<String, Unseen> {
    let out = sent(program, out)?;
    let code = finished(program, &out)?;
    if code != 0 {
        return Err(format!("{program} failed (exit {code})").into());
    }
    String::from_utf8(out.stdout)
        .map_err(|_| format!("{program} answered text Sinter cannot read").into())
}

/// The exit code of a program that ran to its end with its whole answer.
fn finished(program: &str, out: &Output) -> std::result::Result<i32, Unseen> {
    let why = match out.completion {
        Completion::Exited(126 | 127) => format!("{program} is not available on the target"),
        // Killed by someone else: `timeout` ends its programs with SIGTERM,
        // which they obey (124).
        Completion::Exited(137) => format!("{program} was killed"),
        Completion::Exited(_) if out.stdout_truncated => {
            format!("the answer of {program} is too long")
        }
        Completion::Exited(c) => return Ok(c),
        _ => format!("{program} did not finish"),
    };
    Err(why.into())
}

/// A listening socket of `ss -H -l -n -p`.
#[derive(Debug, PartialEq, Eq)]
struct Listener {
    /// `None`: every address.
    address: Option<IpAddr>,
    shown: String,
    port: u16,
    /// `(program name, pid)`; empty when `ss` may not tell.
    holders: Vec<(String, u32)>,
}

fn parse_listeners(text: &str) -> Option<Vec<Listener>> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let shown = l.split_whitespace().nth(3)?;
            let (a, p) = shown.rsplit_once(':')?;
            // `[::1]`, `127.0.0.53%lo`, `*`.
            let a = a.trim_matches(['[', ']']).split('%').next()?;
            let a = a.trim_end_matches(']');
            let address = match a {
                "*" => None,
                // An IPv4 address of an IPv6 socket is that IPv4 address.
                a => match a.parse::<IpAddr>().ok()?.to_canonical() {
                    a if a.is_unspecified() => None,
                    a => Some(a),
                },
            };
            let mut holders = Vec::new();
            if let Some((_, u)) = l.split_once("users:(") {
                for part in u.split("(\"").skip(1) {
                    let (name, rest) = part.split_once("\",pid=")?;
                    let pid = rest.split([',', ')']).next()?.parse().ok()?;
                    holders.push((name.to_string(), pid));
                }
            }
            Some(Listener {
                address,
                shown: shown.to_string(),
                port: p.parse().ok()?,
                holders,
            })
        })
        .collect()
}

/// `Key=value` lines of `systemctl show`.
fn properties(text: &str) -> BTreeMap<&str, &str> {
    text.lines().filter_map(|l| l.split_once('=')).collect()
}

/// `Thu 2026-12-24 10:41:34 UTC`, as printed with `TZ=UTC`.
fn unit_time(s: &str) -> Option<i64> {
    let v: Vec<&str> = s.split(' ').collect();
    match v.as_slice() {
        [_, date, time, "UTC"] => timestamp_epoch(&format!("{date} {time} +0000")),
        _ => None,
    }
}

/// Whether the process whose `/proc/<pid>/cgroup` is `text` belongs to the
/// unit with control group `group`.
fn in_group(text: &str, group: &str) -> bool {
    text.lines().any(|l| {
        let mut f = l.splitn(3, ':');
        let (Some(_), Some(c), Some(p)) = (f.next(), f.next(), f.next()) else {
            return false;
        };
        (c.is_empty() || c == "name=systemd")
            && p.strip_prefix(group)
                .is_some_and(|r| r.is_empty() || r.starts_with('/'))
    })
}

/// Take every declared check, in the order of their names.
pub(crate) fn run(engine: &mut Engine) -> Vec<CheckResult> {
    let started = Instant::now();
    let specs = engine.model.checks.clone();
    // The checks observe as the run itself, not as the owner of some tree.
    engine.fs.clear_identity();
    let mut out = Vec::new();
    for s in &specs {
        let seen = if started.elapsed().as_secs() >= BUDGET_SECS {
            Seen::unknown(format!(
                "not started: the checks before it took {BUDGET_SECS} seconds"
            ))
        } else {
            observe(engine, &s.what)
        };
        out.push(CheckResult {
            name: s.name.clone(),
            kind: s.what.kind(),
            declared: true,
            status: seen.status,
            subject: s.what.subject(),
            expected: s.what.expected(),
            observed: seen.observed,
            reason: seen.reason,
            extra: seen.extra,
        });
    }
    out
}

fn observe(e: &mut Engine, w: &What) -> Seen {
    let seen = match w {
        What::Port {
            port,
            udp,
            address,
            service,
        } => port_check(e, *port, *udp, *address, service.as_deref()),
        What::Process { program } => process_check(e, program),
        What::Mount {
            path,
            fstype,
            options,
        } => mount_check(e, path, fstype.as_deref(), options),
        What::Interface { name, address } => interface_check(e, name, *address),
        What::Dns {
            name,
            addresses,
            timeout,
        } => dns_check(e, name, addresses, *timeout),
        What::Tcp {
            host,
            port,
            timeout,
        } => tcp_check(e, host, *port, *timeout),
        What::Http {
            url,
            status,
            timeout,
        } => http_check(e, url, *status, *timeout),
    };
    seen.unwrap_or_else(Seen::unknown)
}

type Observed = std::result::Result<Seen, Unseen>;

fn port_check(
    e: &mut Engine,
    port: u16,
    udp: bool,
    address: Option<IpAddr>,
    service: Option<&str>,
) -> Observed {
    let ss = e.risk_ss_program().ok_or(
        "ss (package iproute or iproute2) was not found, or is not a plain program of root",
    )?;
    let kind = if udp { "-u" } else { "-t" };
    let out = sent(
        "ss",
        e.fs.check_observe(ss, &["-H", "-l", "-n", "-p", kind]),
    )?;
    let complained = !out.stderr.is_empty();
    let text = complete("ss", Ok(out))?;
    let all = parse_listeners(&text).ok_or("ss answered text Sinter does not understand")?;
    let mine: Vec<Listener> = all
        .into_iter()
        .filter(|l| {
            l.port == port
                && match (address, l.address) {
                    (Some(a), Some(b)) => a == b,
                    // Every address includes this one, of either family
                    // unless the socket names its own.
                    (Some(a), None) => {
                        !(l.shown.starts_with("0.0.0.0:") && a.is_ipv6())
                            && !(l.shown.starts_with("[::]:") && a.is_ipv4())
                    }
                    (None, _) => true,
                }
        })
        .collect();
    if mine.is_empty() {
        // ss ends with 0 also when it could not read the sockets.
        if complained {
            return Err("ss reported an error, so its list may not be complete".into());
        }
        return Ok(Seen::judged(false, "not listening"));
    }
    let mut at: Vec<&str> = mine.iter().map(|l| l.shown.as_str()).collect();
    at.sort_unstable();
    at.dedup();
    let mut holders: Vec<(String, u32)> = mine.iter().flat_map(|l| l.holders.clone()).collect();
    holders.sort_by_key(|h| h.1);
    holders.dedup();
    let mut names: Vec<String> = holders.iter().map(|h| sanitize_line(&h.0)).collect();
    names.sort_unstable();
    names.dedup();
    let by = if names.is_empty() {
        String::new()
    } else {
        format!(" ({})", names.join(", "))
    };
    let mut seen = Seen::judged(true, format!("listening{by}"));
    seen.extra.push(("Address", at.join(", ")));
    if !holders.is_empty() {
        let pids: Vec<String> = holders.iter().take(8).map(|h| h.1.to_string()).collect();
        let more = if holders.len() > 8 { ", ..." } else { "" };
        seen.extra
            .push(("PID", format!("{}{more}", pids.join(", "))));
    }
    let Some(unit) = service else {
        return Ok(seen);
    };
    // Something listens; whether it is the declared service is asked next.
    let unknown = |mut s: Seen, why: String| {
        s.status = CheckStatus::NotConfirmed;
        s.why(why)
    };
    if mine.iter().any(|l| l.holders.is_empty()) {
        return Ok(unknown(
            seen,
            format!("which process listens is not known without root (--sudo), so it cannot be compared with {unit}"),
        ));
    }
    if holders.len() > MAX_HOLDERS {
        return Ok(unknown(seen, "too many processes listen on it".into()));
    }
    let show = complete(
        "systemctl",
        e.fs.check_observe(
            "/usr/bin/systemctl",
            &["show", "--property=ControlGroup", "--", unit],
        ),
    )?;
    let group = *properties(&show)
        .get("ControlGroup")
        .ok_or("systemctl answered text Sinter does not understand")?;
    if group.is_empty() || group == "/" {
        seen.status = CheckStatus::Unhealthy;
        return Ok(seen.why(format!("{unit} has no running process")));
    }
    let (mut inside, mut manager) = (0, false);
    for (_, pid) in &holders {
        let file = format!("/proc/{pid}/cgroup");
        let text = complete(
            "cat",
            e.fs.check_observe("/usr/bin/cat", &["--", file.as_str()]),
        )
        .map_err(|u| Unseen {
            why: format!("the service of process {pid} could not be read"),
            ..u
        })?;
        if in_group(&text, group) {
            inside += 1;
        } else if *pid == 1 {
            // systemd holds the socket of a unit it starts on demand.
            manager = true;
        } else {
            seen.status = CheckStatus::Unhealthy;
            return Ok(seen.why(format!("process {pid} listens and is not part of {unit}")));
        }
    }
    if inside == 0 && manager {
        return Ok(unknown(
            seen,
            format!("systemd itself listens (socket activation); {unit} has not taken the socket"),
        ));
    }
    Ok(seen)
}

fn process_check(e: &mut Engine, program: &str) -> Observed {
    // `/proc/<pid>/exe` names the file after every link.
    let out = sent(
        "readlink",
        e.fs.check_observe("/usr/bin/readlink", &["-e", "--", program]),
    )?;
    let real = match finished("readlink", &out)? {
        0 => String::from_utf8_lossy(&out.stdout)
            .trim_end_matches('\n')
            .to_string(),
        // The file is gone; a process may still run it under this name.
        _ => program.to_string(),
    };
    // A process may end meanwhile and, without root, most cannot be read, so
    // the exit code says nothing.
    let out = sent(
        "find",
        e.fs.check_observe(
            "/usr/bin/find",
            &[
                "/proc",
                "-maxdepth",
                "2",
                "-path",
                "/proc/[0-9]*/exe",
                "-printf",
                "%h %l\\n",
            ],
        ),
    )?;
    finished("find", &out)?;
    let text = String::from_utf8_lossy(&out.stdout);
    let gone = format!("{real} (deleted)");
    let (mut pids, mut old) = (Vec::new(), 0);
    for l in text.lines() {
        let Some((d, exe)) = l.split_once(' ') else {
            continue;
        };
        if exe == real || exe == gone {
            old += usize::from(exe == gone);
            pids.push(d.trim_start_matches("/proc/").to_string());
        }
    }
    if pids.is_empty() {
        if !e.fs.runs_as_root() {
            return Err(
                "without root (--sudo) the programs of other accounts' processes cannot be read"
                    .into(),
            );
        }
        // Ended processes and kernel threads have no file; anything else that
        // could not be read may be the program.
        let unread = String::from_utf8_lossy(&out.stderr).lines().any(|l| {
            !l.ends_with(": No such file or directory") && !l.ends_with(": No such process")
        });
        if unread || out.stderr_truncated || !text.lines().any(|l| l.contains(" /")) {
            return Err("the programs of some processes could not be read".into());
        }
        return Ok(Seen::judged(false, "not running"));
    }
    let mut seen = Seen::judged(true, "running");
    let shown = pids.len().min(8);
    let more = if pids.len() > shown { ", ..." } else { "" };
    seen.extra
        .push(("PID", format!("{}{more}", pids[..shown].join(", "))));
    if old > 0 {
        seen.extra.push((
            "Note",
            format!(
                "{old} of {} run a file that was replaced or removed since they started",
                pids.len()
            ),
        ));
    }
    Ok(seen)
}

fn mount_check(e: &mut Engine, path: &str, fstype: Option<&str>, options: &[String]) -> Observed {
    let table = e
        .mount_table()
        .map_err(|c| format!("/proc/self/mountinfo could not be read ({c})"))?;
    // The last mount on a path is the one in use.
    let Some(found) = table.into_iter().rev().find(|m| m.mount_point == path) else {
        return Ok(Seen::judged(false, "not mounted"));
    };
    let (source, have, mut opts) = (found.source, found.fstype, found.options);
    // The file system has options of its own. One that the kernel made
    // read-only after an error is `rw` as a mount and `ro` there.
    let of_fs = found.super_options;
    if of_fs.iter().any(|o| o == "ro") {
        opts.iter_mut()
            .filter(|o| *o == "rw")
            .for_each(|o| *o = "ro".into());
    }
    let of_fs: Vec<String> = of_fs
        .into_iter()
        .filter(|o| o != "rw" && !opts.contains(o))
        .collect();
    let missing: Vec<&str> = options
        .iter()
        .map(String::as_str)
        .filter(|o| !opts.iter().chain(&of_fs).any(|x| x == o))
        .collect();
    let ok = fstype.is_none_or(|t| t == have) && missing.is_empty();
    let mut seen = Seen::judged(ok, format!("{have}, {}", opts.join(",")));
    seen.extra.push(("Source", source));
    if !of_fs.is_empty() {
        seen.extra.push(("Options", of_fs.join(",")));
    }
    if !missing.is_empty() {
        seen = seen.why(format!("missing option: {}", missing.join(", ")));
    }
    Ok(seen)
}

/// An interface of `ip -j addr show`, as far as a check reads it.
#[derive(Debug, PartialEq, Eq)]
struct Link {
    state: String,
    addresses: Vec<IpAddr>,
}

/// The interface `name` in a whole answer of `ip -j addr show`, which lists
/// every interface, also one without an address. `Ok(None)`: it is not there.
fn find_link(text: &str, name: &str) -> std::result::Result<Option<Link>, Unseen> {
    let odd = || Unseen::from("ip answered text Sinter does not understand");
    let all: Vec<serde_json::Value> = serde_json::from_str(text).map_err(|_| odd())?;
    let mut any = false;
    for l in &all {
        let Some(have) = l["ifname"].as_str() else {
            continue;
        };
        any = true;
        let alias = l["altnames"]
            .as_array()
            .is_some_and(|a| a.iter().any(|n| n == name));
        if have != name && !alias {
            continue;
        }
        return Ok(Some(Link {
            state: l["operstate"]
                .as_str()
                .ok_or_else(odd)?
                .to_ascii_lowercase(),
            addresses: l["addr_info"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|a| a["local"].as_str()?.parse().ok())
                .collect(),
        }));
    }
    // There is always a loopback: an empty list is no answer.
    if any {
        Ok(None)
    } else {
        Err(odd())
    }
}

fn interface_check(e: &mut Engine, name: &str, address: Option<IpAddr>) -> Observed {
    let mut look = || -> std::result::Result<Option<Link>, Unseen> {
        let text = complete(
            "ip",
            e.fs.check_observe("/usr/sbin/ip", &["-j", "addr", "show"]),
        )?;
        find_link(&text, name)
    };
    let judge = |l: &Option<Link>| {
        let Some(l) = l else {
            return Seen::judged(false, "no such interface");
        };
        // Loopback and some virtual interfaces have no carrier to report.
        let up = l.state == "up" || (l.state == "unknown" && !l.addresses.is_empty());
        let ok = up && address.is_none_or(|a| l.addresses.contains(&a));
        let mut shown = vec![sanitize_line(&l.state)];
        shown.extend(l.addresses.iter().map(|a| a.to_string()));
        Seen::judged(ok, shown.join(", "))
    };
    let first = look()?;
    let seen = judge(&first);
    if seen.status == CheckStatus::Pass || look()? == first {
        return Ok(seen);
    }
    // It is coming up, going down or being replaced.
    Err("the interface changed while it was observed".into())
}

/// The program that ends an observation on the target after its time limit.
fn limited(e: &mut Engine, secs: u32, argv: &[&str]) -> Result<Output> {
    let secs = secs.to_string();
    let mut v = vec!["-k", "2", secs.as_str()];
    v.extend(argv);
    e.fs.check_observe("/usr/bin/timeout", &v)
}

fn dns_check(e: &mut Engine, name: &str, want: &[IpAddr], secs: u32) -> Observed {
    let out = sent(
        "getent",
        limited(e, secs, &["/usr/bin/getent", "ahosts", name]),
    )?;
    match finished("getent", &out)? {
        0 => {}
        2 => return Ok(Seen::judged(false, "not resolved")),
        124 => {
            return Ok(Seen::judged(false, "no answer").why(format!("no answer within {secs} s")))
        }
        c => return Err(format!("getent failed (exit {c})").into()),
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut have: Vec<IpAddr> = text
        .lines()
        .filter_map(|l| l.split_whitespace().next()?.parse().ok())
        .collect();
    have.sort_unstable();
    have.dedup();
    if have.is_empty() {
        return Err("getent answered text Sinter does not understand".into());
    }
    let shown: Vec<String> = have.iter().map(|a| a.to_string()).collect();
    let missing: Vec<&IpAddr> = want.iter().filter(|a| !have.contains(a)).collect();
    let mut seen = Seen::judged(
        missing.is_empty(),
        format!("resolved ({})", shown.join(", ")),
    );
    // getent leaves out the addresses of a family the host itself does not
    // use, so their absence shows nothing.
    if !missing.is_empty()
        && missing
            .iter()
            .all(|a| !have.iter().any(|h| h.is_ipv4() == a.is_ipv4()))
    {
        seen.status = CheckStatus::NotConfirmed;
        seen = seen.why(format!(
            "no {} address was given; a host without {0} is not told of any",
            if missing[0].is_ipv4() { "IPv4" } else { "IPv6" }
        ));
    }
    Ok(seen)
}

fn tcp_check(e: &mut Engine, host: &str, port: u16, secs: u32) -> Observed {
    let port = port.to_string();
    let out = sent(
        "bash",
        limited(
            e,
            secs,
            &["/usr/bin/bash", "-c", TCP_SCRIPT, "sinter", host, &port],
        ),
    )?;
    let why = match finished("bash or timeout", &out)? {
        0 => return Ok(Seen::judged(true, "connected")),
        124 => {
            return Ok(Seen::judged(false, "no answer").why(format!("no answer within {secs} s")))
        }
        _ => String::from_utf8_lossy(&out.stderr).into_owned(),
    };
    // Bash's own fixed texts only; the rest of its message is not repeated.
    for (text, says) in [
        ("Connection refused", "connection refused"),
        ("No route to host", "no route to the host"),
        ("Network is unreachable", "network unreachable"),
        ("Name or service not known", "the name does not resolve"),
        (
            "Temporary failure in name resolution",
            "the name does not resolve",
        ),
        ("Connection timed out", "no answer"),
    ] {
        if why.contains(text) {
            return Ok(Seen::judged(false, says));
        }
    }
    Err("the connection failed for a reason Sinter does not recognise".into())
}

fn http_check(e: &mut Engine, url: &str, want: u16, secs: u32) -> Observed {
    let t = secs.to_string();
    // One GET: no configuration file, proxy, redirect or retry; the body is
    // thrown away on the target; certificates are verified.
    let out = limited(
        e,
        secs + 2,
        &[
            "/usr/bin/curl",
            "-q",
            "--silent",
            "--globoff",
            "--proto",
            "=http,https",
            "--noproxy",
            "*",
            "--max-time",
            &t,
            "--user-agent",
            "sinter-audit",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code} %{time_total}",
            "--",
            url,
        ],
    );
    let out = sent("curl", out)?;
    let code = finished("curl", &out)?;
    let text = String::from_utf8_lossy(&out.stdout);
    let (status, time) = text.trim().split_once(' ').unwrap_or(("", ""));
    let status: u16 = status.parse().unwrap_or(0);
    let bad = |s: &str| Ok(Seen::judged(false, s));
    match code {
        0 if status != 0 => {
            let mut seen = Seen::judged(status == want, format!("HTTP {status}"));
            if let Ok(s) = time.parse::<f64>() {
                seen.extra
                    .push(("Latency", format!("{:.0} ms", s * 1000.0)));
            }
            Ok(seen)
        }
        6 => bad("the name does not resolve"),
        7 => bad("no connection"),
        28 | 124 => {
            Ok(Seen::judged(false, "no complete answer")
                .why(format!("not complete within {secs} s")))
        }
        35 => bad("the TLS handshake failed"),
        51 | 60 => bad("the certificate was not accepted"),
        8 | 52 | 56 => bad("no valid HTTP answer"),
        c => Err(format!("curl failed (exit {c})").into()),
    }
}

/// FR-038: a file that a `service` handler is notified for, written after the
/// service last started (`restart`) or last changed state (`reload`; systemd
/// records a reload it carried out). The service may still run what it read
/// before. Only an active service and only files this audit observed; when
/// nothing is newer nothing is reported, which is no proof either.
pub(crate) fn stale_configuration(e: &mut Engine) -> Vec<CheckResult> {
    use crate::ir::{HandlerAction, HandlerKind};
    // (unit, restart) -> files as (shown, written at)
    let mut watch: BTreeMap<(String, bool), Vec<(String, i64)>> = BTreeMap::new();
    let mut hidden = Vec::new();
    for r in &e.model.resources {
        let written = r
            .path
            .as_ref()
            .and_then(|p| e.fs.audit_stats.get(p))
            .filter(|s| s.kind == crate::targetfs::ObjKind::File)
            .and_then(|s| timestamp_epoch(&s.mtime));
        let Some(written) = written else { continue };
        if !matches!(
            r.type_.as_str(),
            "file" | "template" | "file_merge" | "ini_file"
        ) {
            continue;
        }
        let shown = if r.sensitive || r.derived_sensitive {
            r.id.clone()
        } else {
            r.path.clone().unwrap_or_default()
        };
        for h in &r.notify {
            let Some(h) = e.model.handler_index.get(h).map(|i| &e.model.handlers[*i]) else {
                continue;
            };
            if h.kind != HandlerKind::Service {
                continue;
            }
            if h.sensitive {
                hidden.push(h.service.clone());
            }
            let files = watch
                .entry((h.service.clone(), h.action == HandlerAction::Restart))
                .or_default();
            if !files.iter().any(|f| f.0 == shown) {
                files.push((shown.clone(), written));
            }
        }
    }
    e.fs.clear_identity();
    let mut out = Vec::new();
    for ((unit, restart), files) in watch {
        let name = if hidden.contains(&unit) {
            "[redacted]".to_string()
        } else {
            sanitize_line(&unit)
        };
        let shown = complete(
            "systemctl",
            e.fs.check_observe(
                "/usr/bin/systemctl",
                &[
                    "show",
                    "--property=ActiveState,ActiveEnterTimestamp,StateChangeTimestamp",
                    "--",
                    &unit,
                ],
            ),
        );
        let mut status = CheckStatus::NotConfirmed;
        let (since, reason, observed) = match &shown {
            Err(u) => {
                status = u.status();
                (None, u.why.clone(), "not known")
            }
            Ok(t) => {
                let p = properties(t);
                // Not running: it reads the files when it starts.
                if !matches!(p.get("ActiveState"), Some(&"active") | Some(&"reloading")) {
                    continue;
                }
                let key = if restart {
                    "ActiveEnterTimestamp"
                } else {
                    "StateChangeTimestamp"
                };
                (
                    p.get(key).and_then(|s| unit_time(s)),
                    "when the service last started or reloaded is not known".to_string(),
                    "not known",
                )
            }
        };
        let (reason, observed) = match since {
            None => (reason, observed.to_string()),
            Some(t) => {
                let newer: Vec<&str> = files
                    .iter()
                    .filter(|f| f.1 > t)
                    .map(|f| f.0.as_str())
                    .collect();
                if newer.is_empty() {
                    continue;
                }
                let did = if restart { "start" } else { "start or reload" };
                (
                    format!(
                        "{} was written after the last {did} of the service, so it may still run the earlier configuration; {} it unless that was done another way",
                        newer.iter().map(|f| sanitize_line(f)).collect::<Vec<_>>().join(", "),
                        if restart { "restart" } else { "reload" }
                    ),
                    format!("{} newer than the last {did}", if newer.len() == 1 { "a file is" } else { "files are" }),
                )
            }
        };
        out.push(CheckResult {
            name: name.clone(),
            kind: "loaded_config",
            declared: false,
            status,
            subject: name,
            expected: "the service has read its present files".into(),
            observed,
            reason: Some(reason),
            extra: Vec::new(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::SinterError;

    /// The same finding wherever audit runs: a program that is not there is
    /// "not confirmed", a connection that is not there an error.
    #[test]
    fn a_missing_program_is_not_a_lost_observation() {
        let status = |e| sent("ip", Err(e)).err().unwrap().status();
        let local = SinterError::apply("failed to start /usr/sbin/ip: No such file or directory");
        assert_eq!(status(local), CheckStatus::NotConfirmed);
        let gone = SinterError::connect("the connection was closed");
        assert_eq!(status(gone), CheckStatus::Error);
    }
}
