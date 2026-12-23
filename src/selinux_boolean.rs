//! `selinux_boolean`: one SELinux boolean, its running value and (with
//! `persist`, the default) its persistent value, changed with `setsebool`.
//!
//! Everything here is pure: the name grammar, the declared spec, the fixed
//! argv of the change and the strict parsers of what is observed:
//!
//! - the running value: `getsebool -a` (every line `NAME --> on|off`,
//!   optionally followed by ` pending: on|off`), read-only, any user;
//! - the policy type: `SELINUXTYPE=` in `/etc/selinux/config`;
//! - the store root: a `store-root` other than `/var/lib/selinux` in
//!   `/etc/selinux/semanage.conf` is refused (not supported);
//! - the persistent value: the local customization in the policy store,
//!   `/var/lib/selinux/<type>/active/booleans.local` (`NAME=0|1` lines, as
//!   libsemanage writes them).
//!
//! The persistent value Sinter can read is the local customization only.
//! The policy's own default for a boolean without a local customization is
//! not read (that needs `semanage boolean -l`, a Python tool that is not
//! always installed, or parsing the binary policy): such a boolean counts as
//! "no local setting", which differs from every declared persistent value,
//! so the first apply writes one with `setsebool -P` even when the default
//! already matches. The engine part (`selinux_boolean_engine`) observes and
//! changes.

use std::collections::BTreeMap;

use crate::error::{Result, SinterError};
use crate::value::Value;

/// `with` fields of a `selinux_boolean`.
pub const FIELDS: &[&str] = &["name", "value", "persist"];

/// Reports the SELinux mode.
pub const GETENFORCE: &str = "/usr/sbin/getenforce";
/// Reads the running values (read-only).
pub const GETSEBOOL: &str = "/usr/sbin/getsebool";
/// The one program that changes a boolean.
pub const SETSEBOOL: &str = "/usr/sbin/setsebool";

/// Names the loaded policy type (`SELINUXTYPE=`).
pub const SELINUX_CONFIG: &str = "/etc/selinux/config";
/// libsemanage's configuration; only its `store-root` is read.
pub const SEMANAGE_CONF: &str = "/etc/selinux/semanage.conf";
/// The only policy store root Sinter reads.
pub const STORE_ROOT: &str = "/var/lib/selinux";

/// Longest accepted boolean name, in bytes.
pub const MAX_NAME: usize = 128;

/// Seconds `setsebool` (runtime only) may take.
pub const RUNTIME_TIMEOUT_SECS: u64 = 60;
/// Seconds `setsebool -P` may take: it rebuilds and reloads the policy,
/// which takes tens of seconds on a small host.
pub const PERSIST_TIMEOUT_SECS: u64 = 300;

/// Carried by a plan and apply result that changes a persistent value.
pub const PERSIST_NOTE: &str = "setsebool -P writes a local customization to the policy store and rebuilds and reloads the policy, which can take a minute or more; the persistent value Sinter compares is that local customization (booleans.local): the policy's own default is not read, so a boolean without a local customization counts as different once even when the default already matches";

/// Carried by a plan and apply result of `persist: false`.
pub const RUNTIME_NOTE: &str = "persist: false changes the running value only; it returns to the persistent value at the next boot or policy reload, and the persistent value is neither read nor changed";

/// Whether `s` has the shape of a boolean name: an ASCII letter, then
/// letters, digits and `_`, at most [`MAX_NAME`] bytes. It can never be an
/// option, a path or an assignment.
pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NAME
        && s.as_bytes()[0].is_ascii_alphabetic()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// A fully checked `selinux_boolean` declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeboolSpec {
    pub name: String,
    pub value: bool,
    /// Also the persistent value (`setsebool -P`).
    pub persist: bool,
}

fn bad(ctx: &str, msg: &str) -> SinterError {
    SinterError::schema(format!("{}: selinux_boolean {}", ctx, msg))
}

fn literal_bool(
    with: &BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
    default: Option<bool>,
) -> Result<bool> {
    match with.get(key) {
        None | Some(Value::Null) => match default {
            Some(d) => Ok(d),
            None => Err(bad(
                ctx,
                &format!("{} is required (a literal true or false)", key),
            )),
        },
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(bad(
            ctx,
            &format!(
                "{} must be a literal boolean (true or false), so what the resource does is visible in the recipe",
                key
            ),
        )),
    }
}

fn name_error(ctx: &str, redact: bool) -> SinterError {
    if redact {
        bad(
            ctx,
            "name is not accepted (details withheld for a sensitive resource)",
        )
    } else {
        bad(
            ctx,
            "name is not a boolean name (an ASCII letter, then letters, digits and _, at most 128 bytes)",
        )
    }
}

impl SeboolSpec {
    /// Load-time check of the written `with` map (schema error, exit 2). A
    /// `name` that still holds an interpolation is judged once resolved.
    pub fn check_literals(with: &BTreeMap<String, Value>, ctx: &str, redact: bool) -> Result<()> {
        literal_bool(with, "value", ctx, None)?;
        literal_bool(with, "persist", ctx, Some(true))?;
        match with.get("name") {
            None | Some(Value::Null) => Err(bad(ctx, "name is required")),
            Some(Value::Str(s)) if crate::expressions::has_interpolation(s) => Ok(()),
            Some(Value::Str(s)) if valid_name(s) => Ok(()),
            Some(Value::Str(_)) => Err(name_error(ctx, redact)),
            Some(_) => Err(bad(ctx, "name must be a string")),
        }
    }

    /// The spec of an evaluated (or resolved) resource.
    pub fn from_values(vals: &BTreeMap<String, Value>, ctx: &str, redact: bool) -> Result<Self> {
        let value = literal_bool(vals, "value", ctx, None)?;
        let persist = literal_bool(vals, "persist", ctx, Some(true))?;
        let name = match vals.get("name") {
            Some(Value::Str(s)) if valid_name(s) => s.clone(),
            Some(Value::Str(_)) => return Err(name_error(ctx, redact)),
            _ => return Err(bad(ctx, "name must be a string")),
        };
        Ok(SeboolSpec {
            name,
            value,
            persist,
        })
    }

    /// The fixed argv of the change, after [`SETSEBOOL`]: `[-P] NAME on|off`.
    /// No `--`: the grammar excludes a leading `-`.
    pub fn set_args(&self) -> Vec<String> {
        let mut v = Vec::new();
        if self.persist {
            v.push("-P".to_string());
        }
        v.push(self.name.clone());
        v.push(on_off(self.value).to_string());
        v
    }
}

pub fn on_off(b: bool) -> &'static str {
    if b {
        "on"
    } else {
        "off"
    }
}

/// The running state of one boolean as `getsebool` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Running {
    pub current: bool,
    /// A pending value that differs from the current one (set but not
    /// committed).
    pub pending: Option<bool>,
}

impl Running {
    /// Whether the running value is `value` and nothing else is pending.
    pub fn is(&self, value: bool) -> bool {
        self.current == value && self.pending.is_none_or(|p| p == value)
    }

    pub fn describe(&self) -> String {
        match self.pending {
            Some(p) if p != self.current => {
                format!("{} (pending: {})", on_off(self.current), on_off(p))
            }
            _ => on_off(self.current).to_string(),
        }
    }
}

fn on_off_value(s: &str) -> Option<bool> {
    match s {
        "on" => Some(true),
        "off" => Some(false),
        _ => None,
    }
}

/// Parse the whole output of `getsebool -a`. Every line must be
/// `NAME --> on|off` or `NAME --> on|off pending: on|off` with a valid
/// name, and no name may repeat; anything else is an error, never a value.
pub fn parse_getsebool(text: &str) -> std::result::Result<BTreeMap<String, Running>, String> {
    let mut out = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let fields: Vec<&str> = line.split(' ').collect();
        let (name, current, pending) = match fields.as_slice() {
            [name, "-->", cur] => (*name, *cur, None),
            [name, "-->", cur, "pending:", p] => (*name, *cur, Some(*p)),
            _ => return Err(format!("line {} is not in the form NAME --> on|off", n)),
        };
        if !valid_name(name) {
            return Err(format!("line {} does not start with a boolean name", n));
        }
        let current = on_off_value(current)
            .ok_or_else(|| format!("line {} has a value other than on or off", n))?;
        let pending =
            match pending {
                None => None,
                Some(p) => Some(on_off_value(p).ok_or_else(|| {
                    format!("line {} has a pending value other than on or off", n)
                })?),
            };
        if out
            .insert(name.to_string(), Running { current, pending })
            .is_some()
        {
            return Err(format!("line {} repeats a boolean", n));
        }
    }
    if out.is_empty() {
        return Err("it lists no boolean".to_string());
    }
    Ok(out)
}

/// The policy type `SELINUXTYPE=` names in `/etc/selinux/config`: exactly
/// one such line, a value of `[A-Za-z0-9_-]`, 1 to 64 bytes, unquoted.
pub fn parse_policy_type(text: &str) -> std::result::Result<String, String> {
    let mut found: Option<String> = None;
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let Some((k, v)) = l.split_once('=') else {
            continue;
        };
        if k.trim() != "SELINUXTYPE" {
            continue;
        }
        let v = v.trim();
        if v.is_empty()
            || v.len() > 64
            || !v
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err("SELINUXTYPE is not a policy type name".to_string());
        }
        if found.replace(v.to_string()).is_some() {
            return Err("SELINUXTYPE is set more than once".to_string());
        }
    }
    found.ok_or_else(|| "SELINUXTYPE is not set".to_string())
}

/// Whether `/etc/selinux/semanage.conf` keeps the default store root. Only
/// a `store-root` key is looked at; its value must be `/var/lib/selinux`
/// (with or without a trailing `/`).
pub fn store_root_is_default(text: &str) -> bool {
    text.lines().all(|line| {
        let l = line.trim();
        if l.starts_with('#') {
            return true;
        }
        match l.split_once('=') {
            Some((k, v)) if k.trim() == "store-root" => {
                v.trim().trim_end_matches('/') == STORE_ROOT
            }
            _ => true,
        }
    })
}

/// The file of local boolean customizations of a policy type.
pub fn booleans_local(policy_type: &str) -> String {
    format!("{}/{}/active/booleans.local", STORE_ROOT, policy_type)
}

/// Parse `booleans.local`: `NAME=0|1` lines (spaces around the parts
/// allowed), blank lines and `#` comments. A repeated name or any other
/// line is an error.
pub fn parse_booleans_local(text: &str) -> std::result::Result<BTreeMap<String, bool>, String> {
    let mut out = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let Some((k, v)) = l.split_once('=') else {
            return Err(format!("line {} is not NAME=0 or NAME=1", n));
        };
        let k = k.trim();
        if !valid_name(k) {
            return Err(format!("line {} does not start with a boolean name", n));
        }
        let v = match v.trim() {
            "1" => true,
            "0" => false,
            _ => return Err(format!("line {} has a value other than 0 or 1", n)),
        };
        if out.insert(k.to_string(), v).is_some() {
            return Err(format!("line {} repeats a boolean", n));
        }
    }
    Ok(out)
}

/// The persistent value as Sinter sees it (`None`: no local
/// customization).
pub fn describe_persistent(local: Option<bool>) -> String {
    match local {
        Some(v) => format!("{} (local setting)", on_off(v)),
        None => "no local setting (the policy default is not read)".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(pairs: &[(&str, Value)]) -> BTreeMap<String, Value> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect()
    }

    #[test]
    fn names() {
        let max = format!("a{}", "b".repeat(127));
        for ok in [
            "httpd_can_network_connect",
            "virt_use_nfs",
            "A1",
            "x",
            max.as_str(),
        ] {
            assert!(valid_name(ok), "{ok}");
        }
        let too_long = format!("a{}", "b".repeat(128));
        for bad in [
            "",
            "_x",
            "1x",
            "-P",
            "x-y",
            "x.y",
            "x y",
            "x=1",
            "x/y",
            "x\n",
            "ä",
            too_long.as_str(),
        ] {
            assert!(!valid_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn declarations() {
        let ok = with(&[
            ("name", Value::Str("httpd_can_network_connect".into())),
            ("value", Value::Bool(true)),
        ]);
        SeboolSpec::check_literals(&ok, "r", false).unwrap();
        let s = SeboolSpec::from_values(&ok, "r", false).unwrap();
        assert!(s.persist && s.value);
        assert_eq!(s.set_args(), ["-P", "httpd_can_network_connect", "on"]);
        let rt = with(&[
            ("name", Value::Str("virt_use_nfs".into())),
            ("value", Value::Bool(false)),
            ("persist", Value::Bool(false)),
        ]);
        let s = SeboolSpec::from_values(&rt, "r", false).unwrap();
        assert_eq!(s.set_args(), ["virt_use_nfs", "off"]);
        // An interpolated name is judged later.
        let later = with(&[
            ("name", Value::Str("{{ vars.b }}".into())),
            ("value", Value::Bool(true)),
        ]);
        SeboolSpec::check_literals(&later, "r", false).unwrap();
        for (w, want) in [
            (with(&[("value", Value::Bool(true))]), "name is required"),
            (
                with(&[("name", Value::Str("x".into()))]),
                "value is required",
            ),
            (
                with(&[
                    ("name", Value::Str("x".into())),
                    ("value", Value::Str("on".into())),
                ]),
                "literal boolean",
            ),
            (
                with(&[
                    ("name", Value::Str("x".into())),
                    ("value", Value::Str("{{ vars.v }}".into())),
                ]),
                "literal boolean",
            ),
            (
                with(&[
                    ("name", Value::Str("x".into())),
                    ("value", Value::Bool(true)),
                    ("persist", Value::Str("yes".into())),
                ]),
                "persist must be a literal boolean",
            ),
            (
                with(&[
                    ("name", Value::Str("-P".into())),
                    ("value", Value::Bool(true)),
                ]),
                "not a boolean name",
            ),
            (
                with(&[("name", Value::Int(1)), ("value", Value::Bool(true))]),
                "must be a string",
            ),
        ] {
            let e = SeboolSpec::check_literals(&w, "r", false)
                .unwrap_err()
                .message;
            assert!(e.contains(want), "{e}");
        }
        let secret = with(&[
            ("name", Value::Str("Synthetic name".into())),
            ("value", Value::Bool(true)),
        ]);
        let e = SeboolSpec::check_literals(&secret, "r", true)
            .unwrap_err()
            .message;
        assert!(e.contains("withheld") && !e.contains("Synthetic"), "{e}");
    }

    #[test]
    fn getsebool_output() {
        let m = parse_getsebool(
            "abrt_anon_write --> off\nhttpd_can_network_connect --> on\nvirt_use_nfs --> off pending: on\n",
        )
        .unwrap();
        assert_eq!(m.len(), 3);
        assert!(m["httpd_can_network_connect"].is(true));
        let p = m["virt_use_nfs"];
        assert!(!p.is(false) && !p.is(true));
        assert_eq!(p.describe(), "off (pending: on)");
        for bad in [
            "",
            "x --> maybe\n",
            "x -> on\n",
            "x --> on extra\n",
            "x --> on pending: maybe\n",
            "x  --> on\n",
            "-x --> on\n",
            "x --> on\nx --> off\n",
            "getsebool:  SELinux is disabled\n",
        ] {
            assert!(parse_getsebool(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn config_and_store() {
        assert_eq!(
            parse_policy_type("# c\nSELINUX=enforcing\nSELINUXTYPE=targeted\n").unwrap(),
            "targeted"
        );
        assert_eq!(parse_policy_type("SELINUXTYPE = mls\n").unwrap(), "mls");
        for bad in [
            "SELINUX=enforcing\n",
            "SELINUXTYPE=\n",
            "SELINUXTYPE=\"targeted\"\n",
            "SELINUXTYPE=../x\n",
            "SELINUXTYPE=targeted\nSELINUXTYPE=mls\n",
        ] {
            assert!(parse_policy_type(bad).is_err(), "{bad:?}");
        }
        assert!(store_root_is_default("module-store = direct\n"));
        assert!(store_root_is_default("store-root = /var/lib/selinux/\n"));
        assert!(store_root_is_default("# store-root = /srv\n"));
        assert!(!store_root_is_default("store-root=/srv/selinux\n"));
        assert_eq!(
            booleans_local("targeted"),
            "/var/lib/selinux/targeted/active/booleans.local"
        );
        let m = parse_booleans_local("# x\n\nhttpd_can_network_connect=1\n virt_use_nfs = 0\n")
            .unwrap();
        assert_eq!(m.get("httpd_can_network_connect"), Some(&true));
        assert_eq!(m.get("virt_use_nfs"), Some(&false));
        for bad in ["x\n", "x=on\n", "x=2\n", "x=1\nx=0\n", "-x=1\n"] {
            assert!(parse_booleans_local(bad).is_err(), "{bad:?}");
        }
        assert!(parse_booleans_local("").unwrap().is_empty());
        assert_eq!(describe_persistent(Some(true)), "on (local setting)");
        assert!(describe_persistent(None).contains("no local setting"));
    }
}
