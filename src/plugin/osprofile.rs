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
    /// Supported architectures (`facts.arch`); at least one.
    pub arch: Vec<String>,
    #[serde(default)]
    pub paths: BTreeMap<String, String>,
    #[serde(default)]
    pub units: BTreeMap<String, String>,
    #[serde(default)]
    pub packages: BTreeMap<String, String>,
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
    pub arch: Vec<String>,
    pub paths: BTreeMap<String, String>,
    pub units: BTreeMap<String, String>,
    pub packages: BTreeMap<String, String>,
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
        profiles.insert(
            name.clone(),
            OsProfile {
                name,
                family: d.family,
                os_ids,
                major_min: min,
                major_max: max,
                arch,
                paths: d.paths,
                units: d.units,
                packages: d.packages,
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
                format!(
                    "{} ({} {} {}..{}, {})",
                    p.name,
                    p.family,
                    p.os_ids.join("/"),
                    p.major_min,
                    p.major_max,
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
