//! Plugin format 2 for external HTTPS APIs, Stage 1 (ADR 0012;
//! docs/design/v1.22.0/external-api-stage1-spec.md is normative).
//!
//! Stage 1 reads, checks and describes the files: these modules open no
//! socket, read no credential and render no request. A recipe that enables
//! such a plugin is refused while it is loaded ([`not_executable`]).
//!
//! Stage 2a (v1.25.0, docs/design/v1.25.0/external-api-stage2.md) is only in
//! a build with the cargo feature `api`: `validate`, `plan` and `audit` with
//! `--api PROFILE` read with GET and compare ([`run`]). No code sends
//! anything else. With `aws-sigv4` they reach only an AWS Emulator on this
//! machine, never AWS.
//!
//! The cargo feature `api-emulator-write` (v1.25.0 R2,
//! docs/design/v1.25.0/r2-cloud.md) adds `write`: `apply` for S3 buckets of
//! that emulator.

pub mod describe;
pub mod digest;
pub mod format;
pub mod value;
pub mod verify;

#[cfg(all(feature = "api", unix))]
pub(crate) mod answer;
#[cfg(all(feature = "api", unix))]
pub(crate) mod net;
#[cfg(all(feature = "api", unix))]
pub(crate) mod profile;
#[cfg(all(feature = "api", unix))]
pub mod run;
#[cfg(all(feature = "api", unix))]
pub(crate) mod sigv4;
#[cfg(all(feature = "api-emulator-write", unix))]
pub mod write;
#[cfg(all(feature = "api", unix))]
pub(crate) mod xml;

#[cfg(all(test, feature = "api", unix))]
mod aws_tests;
#[cfg(all(test, feature = "api", unix))]
mod run_tests;
#[cfg(test)]
mod store_tests;
#[cfg(test)]
mod tests;
#[cfg(all(test, feature = "api-emulator-write", unix))]
mod write_tests;

pub use describe::{ApiDescription, NOT_EXECUTABLE};
pub use verify::{check, ApiFiles, ApiPlugin, Problems};

use crate::error::SinterError;
use serde::Deserialize;

/// The file format number and transport of this plugin kind.
pub const FORMAT: u32 = 2;
pub const TRANSPORT: &str = "https";

/// A capability of Sinter an API plugin can need. `execution`: this Sinter
/// can read with it (never write).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capability {
    pub name: &'static str,
    pub version: u32,
    pub schema: bool,
    pub execution: bool,
}

const fn cap(name: &'static str, read: bool) -> Capability {
    Capability {
        name,
        version: 1,
        schema: true,
        execution: read && READS,
    }
}

/// Whether this Sinter was built with the cargo feature `api`: it can then
/// read with some API plugins (`--api`), and never write.
pub const READS: bool = cfg!(feature = "api");

/// What this Sinter knows (specification §3).
pub const CAPABILITIES: &[Capability] = &[
    cap("api.https", true),
    cap("api.auth.bearer", true),
    // Only from the AWS Emulator on this machine (`profile.rs`, `net.rs`).
    cap("api.auth.aws_sigv4", true),
    cap("api.body.json", true),
    cap("api.body.xml", true),
    cap("api.read_post", false),
    cap("api.list", true),
    cap("api.read_only", true),
    cap("api.within", true),
];

/// Names kept for a later version and refused today.
pub const RESERVED_CAPABILITIES: &[&str] = &["api.observed", "api.value.map", "api.value.list"];

/// Plugin ids kept for first-party use (specification §8).
pub const RESERVED_IDS: &[&str] = &["aws", "cloudflare"];

/// Why a new package with a reserved id is refused.
pub fn reserved_id(id: &str) -> Option<String> {
    RESERVED_IDS.contains(&id).then(|| {
        format!(
            "the id {} is reserved for a first-party plugin of Sinter; choose another id for this plugin, for example {}_api",
            id, id
        )
    })
}

/// The notice for a plugin with a reserved id that is already installed.
pub fn reserved_id_notice(id: &str) -> Option<String> {
    RESERVED_IDS.contains(&id).then(|| {
        format!(
            "the id {} is now reserved for a first-party plugin of Sinter; this installed version keeps working, but it cannot be updated under this id (ask its publisher for a package with another id, for example {}_api)",
            id, id
        )
    })
}

/// What the two data files say about their kind, read before anything else.
/// Values of an unexpected type read as absent; the full parse reports them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Header {
    pub format: Option<i64>,
    pub transport: bool,
}

pub fn header(bytes: &[u8]) -> Header {
    #[derive(Deserialize)]
    struct H {
        #[serde(default)]
        format: Option<toml::Value>,
        #[serde(default)]
        transport: Option<toml::Value>,
    }
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|t| toml::from_str::<H>(t).ok())
        .map(|h| Header {
            format: h.format.and_then(|v| v.as_integer()),
            transport: h.transport.is_some(),
        })
        .unwrap_or_default()
}

/// Whether a pinned plugin file is of this kind: format 2 with a
/// `transport`. (Format 2 without one is the first-party plugin format 2.)
pub fn is_api_plugin(bytes: &[u8]) -> bool {
    let h = header(bytes);
    h.format == Some(i64::from(FORMAT)) && h.transport
}

/// The refusal of a recipe that enables an installed, valid API plugin.
pub fn not_executable(id: &str, version: &str) -> SinterError {
    if READS {
        return SinterError::schema(format!(
            "plugin: {}@{} is an external API plugin (format 2, transport https). It is installed and its files are valid. This run has no HTTPS operations: only `sinter validate`, `plan` and `audit` with `--api PROFILE` read with such a plugin, from a recipe that has nothing else. Nothing was contacted and nothing was sent",
            id, version
        ));
    }
    SinterError::schema(format!(
        "plugin: {}@{} is an external API plugin (format 2, transport https). It is installed and its files are valid, but this Sinter has no HTTPS operations, so no recipe can use it yet. Nothing was contacted and nothing was sent. Remove it from `plugins:` to run the rest of the recipe",
        id, version
    ))
}
