//! OS profiles: first-party registry data that says on which operating
//! systems and architectures a format-2 type is supported, and the
//! per-OS paths, units and packages its later phases use
//! (plugin-platform §2 "Supported OS / arch", §3.1 layer 2).
//!
//! A profiles file is registry data: it is accepted only when its exact
//! bytes are listed in this Sinter's first-party data registry
//! ([`super::v2::V2Registry`]); there is no other trust path (discover-enroll
//! E-5). Selecting a profile is a pure, read-only lookup by facts, usable
//! outside plan and apply (E-2). "No profile matches" is an error of the
//! resource, never a refusal of the plugin (E-6).

use super::fields::path_syntax_ok;
use super::reason::ReasonCode;
use crate::error::Result;
use serde::Deserialize;
use std::collections::BTreeMap;

const MAX_PROFILES: usize = 16;
const MAX_TABLE_ENTRIES: usize = 32;
/// Architectures a profile may name (the values of `facts.arch`).
pub const ARCHES: &[&str] = &["x86_64", "aarch64", "ppc64le", "s390x"];

/// `kind = "os_profiles"` registry data file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsProfilesFile {
    pub format: u32,
    pub kind: String,
    pub id: String,
    pub profile: BTreeMap<String, ProfileDef>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileDef {
    /// `facts.os.family` (`redhat`, `debian`, ...).
    pub family: String,
    /// The distributions this profile is for: an allow list of the `ID` of
    /// `/etc/os-release` (`rocky`, `almalinux`, `rhel`, `ubuntu`, ...).
    /// Required and never empty: the family alone puts Fedora, Amazon Linux
    /// and CentOS Stream under `redhat` and Debian with Ubuntu.
    pub os_id: Vec<String>,
    /// Inclusive range of `facts.os.version_major`: `[min, max]`.
    pub version_major: Vec<u32>,
    /// v1.18.0 P4-R1 (AUDIT-P4R1 L-4): when given, the exact os-release
    /// `VERSION_ID` values the profile was measured on (`["24.04"]`); any
    /// other version in the major range (an interim `24.10`) does not
    /// match. Absent: the major range alone decides.
    #[serde(default)]
    pub version_id: Vec<String>,
    /// Supported architectures (`facts.arch`); at least one.
    pub arch: Vec<String>,
    #[serde(default)]
    pub paths: BTreeMap<String, String>,
    #[serde(default)]
    pub units: BTreeMap<String, String>,
    #[serde(default)]
    pub packages: BTreeMap<String, String>,
    /// v1.18.0 P4-R1: the catalog operation a type's logical operation uses
    /// on this OS (`check = "check_apache2"`). Verified against the type's
    /// catalog by the type (same class and role).
    #[serde(default)]
    pub ops: BTreeMap<String, String>,
    /// v1.18.0 P4-R1: short names (`process = "apache2"`): the master's
    /// command name of a `child_generation` probe.
    #[serde(default)]
    pub names: BTreeMap<String, String>,
    /// v1.18.0 P4-R1: product variables (`APACHE_RUN_DIR = "/run/apache2"`):
    /// `Define` lines of the staged main file and the values the statically
    /// parsed environment file must hold. Never a shell value.
    #[serde(default)]
    pub defines: BTreeMap<String, String>,
    /// v1.18.0 P4-R1: the unit as systemd must load it (runtime check,
    /// OD-A4) and the facts the safe start needs (OD-A1).
    #[serde(default)]
    pub service: Option<ServiceDef>,
    /// v1.18.0 P4-R1: TCP ports the product may bind under the SELinux
    /// policy's default port type (`http_port_t`). Empty: not checked (a
    /// profile without SELinux).
    #[serde(default)]
    pub selinux_ports: Vec<u32>,
}

/// `[profile.<name>.service]` (v1.18.0 P4-R1).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceDef {
    /// `FragmentPath` of the unit.
    pub fragment: String,
    /// The `argv[]` of the single `ExecStart` / `ExecReload` command, exactly
    /// as `systemctl show` prints it.
    pub exec_start: String,
    pub exec_reload: String,
    /// The unit's `Environment` assignments, in order.
    #[serde(default)]
    pub environment: Vec<String>,
    /// An environment file read statically (never sourced) and its grammar.
    #[serde(default)]
    pub env_file: Option<String>,
    #[serde(default)]
    pub env_format: Option<String>,
    /// A wrapper link and the exact text it must read
    /// (`["/usr/sbin/apachectl", "apache2ctl"]`).
    #[serde(default)]
    pub wrapper: Vec<String>,
    /// Path aliases a product value may use for a profile path, each a link
    /// whose text is checked at run time (`["/var/run", "/run"]`).
    #[serde(default)]
    pub aliases: Vec<Vec<String>>,
}

/// The grammar of a statically parsed environment file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvFormat {
    /// `NAME=VALUE` lines (`/etc/sysconfig/<unit>`).
    Sysconfig,
    /// The Debian-family apache2 `envvars` (a fixed subset of its lines).
    Envvars,
}

/// A verified `[profile.<name>.service]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    pub fragment: String,
    pub exec_start: String,
    pub exec_reload: String,
    pub environment: Vec<String>,
    pub env_file: Option<(String, EnvFormat)>,
    pub wrapper: Option<(String, String)>,
    pub aliases: Vec<(String, String)>,
}

/// One verified profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsProfile {
    pub name: String,
    pub family: String,
    /// Allowed os-release `ID` values (sorted, distinct, never empty).
    pub os_ids: Vec<String>,
    pub major_min: u32,
    pub major_max: u32,
    /// Exact `VERSION_ID` values (sorted, distinct); empty = any version in
    /// the major range.
    pub version_ids: Vec<String>,
    pub arch: Vec<String>,
    pub paths: BTreeMap<String, String>,
    pub units: BTreeMap<String, String>,
    pub packages: BTreeMap<String, String>,
    pub ops: BTreeMap<String, String>,
    pub names: BTreeMap<String, String>,
    pub defines: BTreeMap<String, String>,
    pub service: Option<ServiceSpec>,
    pub selinux_ports: Vec<u32>,
}

/// A define name: `[A-Z][A-Z0-9_]*`, at most 32 bytes.
pub fn define_name_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_uppercase()
        && b.iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_')
}

/// A define value: `[A-Za-z0-9._/:-]`, 1..=128 bytes (a path, a user or a
/// locale; never a quote, space, `$` or `#`).
pub fn define_value_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b':' | b'-'))
}

/// A `systemctl show` argv or assignment the profile expects: printable
/// ASCII, no `{`, `}`, `;` (the separators of the property syntax), 1..=256.
fn show_text_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.bytes()
            .all(|c| (0x20..0x7f).contains(&c) && !matches!(c, b'{' | b'}' | b';'))
        && !s.starts_with(' ')
        && !s.ends_with(' ')
}

fn verify_service(d: ServiceDef, ctx: &str, shown: &str) -> Result<ServiceSpec> {
    let e = |m: &str| bad(shown, format!("{}: service: {}", ctx, m));
    if !path_syntax_ok(&d.fragment) {
        return Err(e("fragment is a normal absolute path"));
    }
    if !show_text_ok(&d.exec_start) || !show_text_ok(&d.exec_reload) {
        return Err(e("exec_start and exec_reload are argv texts"));
    }
    if d.environment.len() > MAX_TABLE_ENTRIES
        || !d
            .environment
            .iter()
            .all(|a| show_text_ok(a) && !a.contains(' ') && a.contains('='))
    {
        return Err(e("environment is a list of NAME=VALUE without spaces"));
    }
    let env_file = match (d.env_file, d.env_format.as_deref()) {
        (None, None) => None,
        (Some(f), Some(fmt)) if path_syntax_ok(&f) => Some((
            f,
            match fmt {
                "sysconfig" => EnvFormat::Sysconfig,
                "envvars" => EnvFormat::Envvars,
                _ => return Err(e("env_format is sysconfig or envvars")),
            },
        )),
        _ => return Err(e("env_file (a path) and env_format go together")),
    };
    let wrapper = match d.wrapper.as_slice() {
        [] => None,
        [l, t]
            if path_syntax_ok(l)
                && super::fields::path_syntax_ok(&format!("/{}", t))
                && !t.contains('/') =>
        {
            Some((l.clone(), t.clone()))
        }
        _ => return Err(e("wrapper is [link path, link text (one name)]")),
    };
    let mut aliases = Vec::new();
    for a in &d.aliases {
        match a.as_slice() {
            [from, to] if path_syntax_ok(from) && path_syntax_ok(to) && from != to => {
                aliases.push((from.clone(), to.clone()))
            }
            _ => return Err(e("aliases are [link path, target path] pairs")),
        }
    }
    if aliases.len() > 4 {
        return Err(e("at most 4 aliases"));
    }
    Ok(ServiceSpec {
        fragment: d.fragment,
        exec_start: d.exec_start,
        exec_reload: d.exec_reload,
        environment: d.environment,
        env_file,
        wrapper,
        aliases,
    })
}

/// A verified profiles file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsProfiles {
    pub file: String,
    pub sha256: String,
    pub profiles: BTreeMap<String, OsProfile>,
}

/// The facts a selection reads (from [`crate::facts::Facts`]).
#[derive(Debug, Clone, Copy)]
pub struct HostFacts<'a> {
    /// The os-release `ID` exactly as the target printed it (may be empty).
    pub os_id: &'a str,
    pub family: &'a str,
    pub version: &'a str,
    pub arch: &'a str,
}

impl<'a> HostFacts<'a> {
    pub fn of(f: &'a crate::facts::Facts) -> HostFacts<'a> {
        HostFacts {
            os_id: &f.os_id,
            family: &f.os_family,
            version: &f.os_version,
            arch: &f.arch,
        }
    }
}

fn lower_ident(s: &str, max: usize) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= max
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// An os-release `ID`: lower-case `0-9 a-z . _ -` (os-release(5)), starting
/// with a letter or digit.
pub fn os_release_id_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
}

/// A systemd unit name with a unit suffix.
pub fn unit_ok(u: &str) -> bool {
    let suffix_ok = [".service", ".socket", ".timer", ".target", ".path"]
        .iter()
        .any(|s| u.ends_with(s) && u.len() > s.len());
    suffix_ok
        && u.len() <= 128
        && u.as_bytes()[0].is_ascii_alphanumeric()
        && u.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'@' | b'.' | b'_' | b'-' | b':'))
}

/// A package name as the package managers write it.
pub fn package_ok(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 128
        && p.as_bytes()[0].is_ascii_alphanumeric()
        && p.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'_' | b'-'))
}

fn bad(shown: &str, m: impl AsRef<str>) -> crate::error::SinterError {
    ReasonCode::PluginRefused.schema_error(format!("{}: {}", shown, m.as_ref()))
}

/// Verify a profiles file whose bytes the data registry pinned.
pub fn verify(bytes: &[u8], file: &str, sha256: &str, shown: &str) -> Result<OsProfiles> {
    let text = std::str::from_utf8(bytes).map_err(|_| bad(shown, "not valid UTF-8"))?;
    let f: OsProfilesFile = toml::from_str(text).map_err(|e| {
        bad(
            shown,
            format!(
                "invalid format: {}",
                e.message().lines().next().unwrap_or("")
            ),
        )
    })?;
    if f.format != 2 || f.kind != "os_profiles" {
        return Err(bad(shown, "not a format-2 os_profiles file"));
    }
    if !lower_ident(&f.id, 32) {
        return Err(bad(shown, "invalid id"));
    }
    if f.profile.is_empty() || f.profile.len() > MAX_PROFILES {
        return Err(bad(shown, format!("1..={} profiles", MAX_PROFILES)));
    }
    let mut profiles = BTreeMap::new();
    for (name, d) in f.profile {
        let ctx = format!("profile {}", name.escape_debug());
        if !lower_ident(&name, 32) {
            return Err(bad(shown, format!("{}: invalid profile name", ctx)));
        }
        if !lower_ident(&d.family, 32) {
            return Err(bad(shown, format!("{}: invalid family", ctx)));
        }
        let mut os_ids = d.os_id.clone();
        os_ids.sort();
        os_ids.dedup();
        if os_ids.is_empty()
            || os_ids.len() != d.os_id.len()
            || os_ids.len() > MAX_TABLE_ENTRIES
            || !os_ids.iter().all(|i| os_release_id_ok(i))
        {
            return Err(bad(
                shown,
                format!(
                    "{}: os_id is a non-empty list of distinct os-release ID values",
                    ctx
                ),
            ));
        }
        let (min, max) = match d.version_major.as_slice() {
            [a, b] if *a >= 1 && a <= b && *b <= 9999 => (*a, *b),
            _ => {
                return Err(bad(
                    shown,
                    format!(
                        "{}: version_major is [min, max] with 1 <= min <= max <= 9999",
                        ctx
                    ),
                ))
            }
        };
        let mut version_ids = d.version_id.clone();
        version_ids.sort();
        version_ids.dedup();
        if version_ids.len() != d.version_id.len()
            || version_ids.len() > MAX_TABLE_ENTRIES
            || !version_ids.iter().all(|v| {
                v.len() <= 16
                    && crate::facts::version_major(v)
                        .is_some_and(|m| m >= i64::from(min) && m <= i64::from(max))
            })
        {
            return Err(bad(
                shown,
                format!(
                    "{}: version_id is a list of distinct VERSION_ID values inside version_major",
                    ctx
                ),
            ));
        }
        let mut arch = d.arch.clone();
        arch.sort();
        arch.dedup();
        if arch.is_empty()
            || arch.len() != d.arch.len()
            || !arch.iter().all(|a| ARCHES.contains(&a.as_str()))
        {
            return Err(bad(
                shown,
                format!("{}: arch is a list of distinct values of {:?}", ctx, ARCHES),
            ));
        }
        for (table, entries, ok) in [
            ("paths", &d.paths, path_syntax_ok as fn(&str) -> bool),
            ("units", &d.units, unit_ok as fn(&str) -> bool),
            ("packages", &d.packages, package_ok as fn(&str) -> bool),
        ] {
            if entries.len() > MAX_TABLE_ENTRIES {
                return Err(bad(shown, format!("{}: too many {}", ctx, table)));
            }
            for (k, v) in entries {
                if !lower_ident(k, 32) || !ok(v) {
                    return Err(bad(
                        shown,
                        format!("{}: invalid {} entry {}", ctx, table, k),
                    ));
                }
            }
        }
        for (table, entries) in [("ops", &d.ops), ("names", &d.names)] {
            if entries.len() > MAX_TABLE_ENTRIES {
                return Err(bad(shown, format!("{}: too many {}", ctx, table)));
            }
            for (k, v) in entries {
                if !lower_ident(k, 32) || !lower_ident(v, 32) {
                    return Err(bad(
                        shown,
                        format!("{}: invalid {} entry {}", ctx, table, k),
                    ));
                }
            }
        }
        if d.defines.len() > MAX_TABLE_ENTRIES
            || !d
                .defines
                .iter()
                .all(|(k, v)| define_name_ok(k) && define_value_ok(v))
        {
            return Err(bad(
                shown,
                format!(
                    "{}: defines are NAME = value ([A-Z][A-Z0-9_]*, [A-Za-z0-9._/:-])",
                    ctx
                ),
            ));
        }
        let mut ports = d.selinux_ports.clone();
        ports.sort_unstable();
        ports.dedup();
        if ports.len() != d.selinux_ports.len()
            || ports.len() > 64
            || !ports.iter().all(|p| (1..=65535).contains(p))
        {
            return Err(bad(
                shown,
                format!("{}: selinux_ports are distinct ports 1..=65535", ctx),
            ));
        }
        let service = match d.service {
            Some(sd) => Some(verify_service(sd, &ctx, shown)?),
            None => None,
        };
        profiles.insert(
            name.clone(),
            OsProfile {
                name,
                family: d.family,
                os_ids,
                major_min: min,
                major_max: max,
                version_ids,
                arch,
                paths: d.paths,
                units: d.units,
                packages: d.packages,
                ops: d.ops,
                names: d.names,
                defines: d.defines,
                service,
                selinux_ports: ports,
            },
        );
    }
    // Two profiles that could match the same host would make the selection
    // depend on order: refused.
    let list: Vec<&OsProfile> = profiles.values().collect();
    for (i, a) in list.iter().enumerate() {
        for b in &list[i + 1..] {
            if a.family == b.family
                && a.os_ids.iter().any(|x| b.os_ids.contains(x))
                && a.major_min <= b.major_max
                && b.major_min <= a.major_max
                && a.arch.iter().any(|x| b.arch.contains(x))
            {
                return Err(bad(
                    shown,
                    format!("profiles {} and {} overlap", a.name, b.name),
                ));
            }
        }
    }
    Ok(OsProfiles {
        file: file.to_string(),
        sha256: sha256.to_string(),
        profiles,
    })
}

impl OsProfile {
    /// The catalog operation this OS uses for a type's logical operation.
    pub fn op<'a>(&'a self, logical: &'a str) -> &'a str {
        self.ops.get(logical).map(String::as_str).unwrap_or(logical)
    }

    /// Whether this profile matches the facts. A target without an
    /// os-release `ID`, or with one the profile does not list, never matches.
    pub fn matches(&self, f: HostFacts<'_>) -> bool {
        let Some(major) = crate::facts::version_major(f.version) else {
            return false;
        };
        !f.os_id.is_empty()
            && self.os_ids.iter().any(|i| i == f.os_id)
            && f.family == self.family
            && major >= i64::from(self.major_min)
            && major <= i64::from(self.major_max)
            && (self.version_ids.is_empty() || self.version_ids.iter().any(|v| v == f.version))
            && self.arch.iter().any(|a| a == f.arch)
    }
}

/// The OS support of one type: the profiles file and the names of the
/// profiles the type supports (all of them when the type names none).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsSupport {
    pub profiles: std::sync::Arc<OsProfiles>,
    pub names: Vec<String>,
}

impl OsSupport {
    pub fn supported(&self) -> impl Iterator<Item = &OsProfile> {
        self.names
            .iter()
            .filter_map(|n| self.profiles.profiles.get(n))
    }

    /// Select the one supported profile that matches the facts. Pure and
    /// read-only (E-2). The error is the resource's (E-6) and starts with
    /// `os_unsupported`; it names the facts and the supported profiles, which
    /// are not secret.
    pub fn select(&self, f: HostFacts<'_>) -> std::result::Result<&OsProfile, String> {
        let found: Vec<&OsProfile> = self.supported().filter(|p| p.matches(f)).collect();
        match found.as_slice() {
            [one] => Ok(one),
            [] => Err(ReasonCode::OsUnsupported.msg(format!(
                "no OS profile of this type matches the target (id {}, family {}, version {}, arch {}); supported: {}",
                crate::diff::sanitize_line(f.os_id),
                crate::diff::sanitize_line(f.family),
                crate::diff::sanitize_line(f.version),
                crate::diff::sanitize_line(f.arch),
                self.describe_supported()
            ))),
            _ => Err(ReasonCode::OsUnsupported.msg(
                "more than one OS profile matches the target; the selection would be ambiguous",
            )),
        }
    }

    /// `el9 (redhat almalinux/rhel/rocky 9..9, x86_64/aarch64), ...`.
    pub fn describe_supported(&self) -> String {
        self.supported()
            .map(|p| {
                let versions = if p.version_ids.is_empty() {
                    format!("{}..{}", p.major_min, p.major_max)
                } else {
                    p.version_ids.join("/")
                };
                format!(
                    "{} ({} {} {}, {})",
                    p.name,
                    p.family,
                    p.os_ids.join("/"),
                    versions,
                    p.arch.join("/")
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl super::fields::RootLookup for OsSupport {
    fn roots(&self, name: &str) -> Vec<String> {
        let mut out = Vec::new();
        for p in self.supported() {
            match p.paths.get(name) {
                Some(r) => out.push(r.clone()),
                // A supported profile without the root: no value is valid.
                None => return Vec::new(),
            }
        }
        out
    }
}
