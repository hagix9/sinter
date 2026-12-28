//! The administrator's API profile: `api.toml` in Sinter's configuration
//! directory (docs/design/v1.25.0/external-api-stage2.md §2, §5). A recipe
//! cannot choose a host, an account, a credential or a CA.

use super::answer::{Scope, Values};
use super::net::{self, Endpoint};
use super::ApiPlugin;
use crate::error::{Result, SinterError};
use crate::plugin::protect::{Ancestors, TrustedDir};
use crate::plugin::verify::without_values;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub(crate) const FILE: &str = "api.toml";
const MAX_BYTES: usize = 64 * 1024;
const MAX_CA_BYTES: usize = 1024 * 1024;
/// The one account of the AWS Emulator. AWS gives this number to nobody.
const EMULATOR_ACCOUNT: &str = "000000000000";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    api: BTreeMap<String, ProfileDef>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileDef {
    plugin: String,
    /// The SHA-256 of the catalog whose reads the administrator admits. It
    /// covers the definition of every operation of that file.
    attest_reads: String,
    hosts: BTreeSet<String>,
    #[serde(default)]
    bind: Values,
    auth: AuthDef,
    #[serde(default)]
    ca_file: Option<String>,
    /// The AWS Emulator on this machine; the only way to use `aws-sigv4`.
    #[serde(default)]
    emulator: Option<String>,
    /// The SHA-256 of the catalog whose writes the administrator admits, for
    /// `sinter apply` with an AWS Emulator (DESIGN §77.9).
    #[serde(default)]
    attest_writes: Option<String>,
    /// The second half of a delete; the recipe declares the first.
    #[serde(default)]
    allow_delete: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthDef {
    kind: String,
    read: String,
    #[serde(default)]
    write: Option<toml::Value>,
}

/// A company CA file: it replaces the built-in roots of this profile.
#[derive(Debug)]
pub(crate) struct Ca {
    pub path: String,
    pub sha256: String,
    pub certs: Vec<Vec<u8>>,
}

#[derive(Debug)]
pub(crate) struct Profile {
    pub name: String,
    pub plugin: String,
    pub attest_reads: String,
    pub hosts: BTreeSet<String>,
    pub bind: Values,
    /// The age file of the token, relative to the profile's directory.
    pub read: String,
    pub ca: Option<Ca>,
    /// Set exactly with `aws-sigv4`.
    pub emulator: Option<Endpoint>,
    /// Read only by `write.rs`.
    #[cfg_attr(not(feature = "api-emulator-write"), allow(dead_code))]
    pub attest_writes: Option<String>,
    #[cfg_attr(not(feature = "api-emulator-write"), allow(dead_code))]
    pub allow_delete: bool,
}

fn bad(name: &str, what: impl AsRef<str>) -> SinterError {
    SinterError::schema(format!("API profile {}: {}", name, what.as_ref()))
}

/// The protected-file reader speaks of plugins.
fn reworded(name: &str, e: SinterError) -> SinterError {
    let m = e.message.trim_start_matches("plugin: ");
    bad(
        name,
        m.replace("plugin root", "directory")
            .replace("not installed", "no such file"),
    )
}

pub(crate) fn name_ok(n: &str) -> bool {
    (1..=64).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Read one profile. `dir` and the file must belong to this user or root and
/// be writable by nobody else, like the plugin root.
pub(crate) fn read(dir: &Path, name: &str, ancestors: &Ancestors) -> Result<Profile> {
    if !name_ok(name) {
        return Err(SinterError::schema(
            "--api: a profile name has 1 to 64 letters, digits, '-' or '_'",
        ));
    }
    let re = |e| reworded(name, e);
    let d = TrustedDir::open_root(dir, ancestors).map_err(re)?;
    let f = d.read_file_nolink(FILE, MAX_BYTES).map_err(re)?;
    let text = std::str::from_utf8(&f.bytes).map_err(|_| bad(name, "the file is not UTF-8"))?;
    // The message of the parser alone: it names the key and shows no line.
    let mut file: File = toml::from_str(text)
        .map_err(|e| bad(name, format!("{}: {}", FILE, without_values(e.message()))))?;
    let p = file
        .api
        .remove(name)
        .ok_or_else(|| bad(name, format!("{} has no [api.{}]", FILE, name)))?;
    let emulator = match (p.auth.kind.as_str(), &p.emulator) {
        ("bearer", None) => None,
        ("aws-sigv4", Some(e)) => {
            Some(Endpoint::parse(e).map_err(|m| bad(name, format!("emulator: {}", m)))?)
        }
        ("aws-sigv4", None) => {
            return Err(bad(
                name,
                "auth.kind \"aws-sigv4\" needs emulator = \"https://127.0.0.1:PORT\": this Sinter reads from an AWS Emulator on this machine and never contacts AWS",
            ))
        }
        ("bearer", Some(_)) => {
            return Err(bad(name, "emulator is only for auth.kind \"aws-sigv4\""))
        }
        _ => {
            return Err(bad(
                name,
                "auth.kind: only \"bearer\" and, for an AWS Emulator, \"aws-sigv4\" are possible",
            ))
        }
    };
    if emulator.is_none() && (p.attest_writes.is_some() || p.allow_delete.is_some()) {
        return Err(bad(
            name,
            "attest_writes and allow_delete are only for an AWS Emulator (auth.kind \"aws-sigv4\"): this Sinter only reads from every other service",
        ));
    }
    if p.auth.write.is_some() {
        return Err(bad(
            name,
            "auth.write: this Sinter only reads with an API plugin; keep a token that can write out of the profile",
        ));
    }
    let ca = match &p.ca_file {
        None => None,
        Some(c) => Some(read_ca(name, c, ancestors)?),
    };
    Ok(Profile {
        name: name.to_string(),
        plugin: p.plugin,
        attest_reads: p.attest_reads,
        hosts: p.hosts,
        bind: p.bind,
        read: p.auth.read,
        ca,
        emulator,
        attest_writes: p.attest_writes,
        allow_delete: p.allow_delete.unwrap_or(false),
    })
}

fn read_ca(name: &str, path: &str, ancestors: &Ancestors) -> Result<Ca> {
    let why = |m: &str| bad(name, format!("ca_file: {}", m));
    let given = Path::new(path);
    if !given.is_absolute() {
        return Err(why("an absolute path is needed"));
    }
    // A distribution's bundle is often a link: follow it, then check the
    // real file and every directory above it.
    let real = std::fs::canonicalize(given).map_err(|e| why(&e.kind().to_string()))?;
    let (Some(dir), Some(file)) = (real.parent(), real.file_name().and_then(|f| f.to_str())) else {
        return Err(why("not a file"));
    };
    let re = |e| why(&reworded(name, e).message);
    let d = TrustedDir::open_root(dir, ancestors).map_err(re)?;
    let f = d
        .read_file_with(file, MAX_CA_BYTES, &mut || {})
        .map_err(re)?;
    Ok(Ca {
        path: path.to_string(),
        certs: net::ca_certificates(&f.bytes).map_err(|m| why(&m))?,
        sha256: f.sha256,
    })
}

impl Profile {
    /// Everything that can be checked against the plugin without reading the
    /// credential or contacting anything.
    pub fn check(&self, p: &ApiPlugin, catalog_sha256: &str) -> Result<()> {
        let bad = |m: String| bad(&self.name, m);
        if self.plugin != p.plugin.id {
            return Err(bad(format!(
                "it is for the plugin {}, and the recipe enables {}",
                self.plugin.escape_debug(),
                p.plugin.id
            )));
        }
        if self.attest_reads != catalog_sha256 {
            return Err(bad(format!(
                "attest_reads does not admit the reads of {}@{}: look at them with `sinter plugin describe`, and when they are as you want, write attest_reads = \"{}\"",
                p.plugin.id, p.plugin.version, catalog_sha256
            )));
        }
        let missing: Vec<&str> = p
            .plugin
            .requires_core
            .iter()
            .map(String::as_str)
            .filter(|c| {
                !super::CAPABILITIES
                    .iter()
                    .any(|k| k.execution && format!("{}@{}", k.name, k.version) == **c)
            })
            .collect();
        if !missing.is_empty() {
            return Err(bad(format!(
                "this Sinter can check {}@{} but not read with it: it has no execution of {}",
                p.plugin.id,
                p.plugin.version,
                missing.join(", ")
            )));
        }
        let api = &p.catalog.file.api;
        if (api.auth == "aws-sigv4") != self.emulator.is_some() {
            return Err(bad(format!(
                "auth.kind does not fit the plugin, which uses {}",
                api.auth
            )));
        }
        if self.emulator.is_some() {
            if self.bind.get("account").map(String::as_str) != Some(EMULATOR_ACCOUNT) {
                return Err(bad(format!(
                    "bind.account must be {}, the account of the AWS Emulator",
                    EMULATOR_ACCOUNT
                )));
            }
            if api
                .host
                .iter()
                .any(|h| h.signing_name.as_deref() != Some("s3"))
            {
                return Err(bad(
                    "this Sinter reads only S3 from an AWS Emulator".to_string()
                ));
            }
        }
        let binds = &p.catalog.binds;
        for (k, class) in binds {
            match self.bind.get(k) {
                Some(v) if class.accepts(v) => {}
                Some(_) => return Err(bad(format!("bind.{} is not {}", k, class.shown()))),
                None => return Err(bad(format!("bind.{} is missing ({})", k, class.shown()))),
            }
        }
        if let Some(k) = self.bind.keys().find(|k| !binds.contains_key(*k)) {
            return Err(bad(format!(
                "bind.{} is not a binding of the plugin",
                k.escape_debug()
            )));
        }
        let scope = Scope {
            binds: &self.bind,
            fields: &Values::new(),
        };
        let mut named = BTreeSet::new();
        for h in &p.catalog.file.api.host {
            let host = scope.fill(&h.name).map_err(&bad)?;
            // The rule of the file again, for the name that results.
            super::verify::host_name(&host, &BTreeMap::new())
                .map_err(|m| bad(format!("host {}: {}", h.id, m)))?;
            named.insert(host);
        }
        if named != self.hosts {
            return Err(bad(format!(
                "hosts must be exactly the hosts of the plugin: {}",
                named.into_iter().collect::<Vec<_>>().join(", ")
            )));
        }
        Ok(())
    }
}
