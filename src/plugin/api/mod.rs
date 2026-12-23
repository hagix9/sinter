//! Plugin format 2 for external HTTPS APIs, Stage 1 (ADR 0012;
//! docs/design/v1.22.0/external-api-stage1-spec.md is normative).
//!
//! Stage 1 reads, checks and describes the files. Nothing in this module or
//! its callers opens a socket, reads a credential, renders a request or
//! contacts a host: there is no code for it. A recipe that enables such a
//! plugin is refused while it is loaded ([`not_executable`]).

pub mod describe;
pub mod digest;
pub mod format;
pub mod value;
pub mod verify;

#[cfg(test)]
mod store_tests;
#[cfg(test)]
mod tests;

pub use describe::{ApiDescription, NOT_EXECUTABLE};
pub use verify::{check, ApiFiles, ApiPlugin, Problems};

use crate::error::SinterError;
use serde::Deserialize;

/// The file format number and transport of this plugin kind.
pub const FORMAT: u32 = 2;
pub const TRANSPORT: &str = "https";

/// A capability of Sinter an API plugin can need. `execution` is false for
/// every one in Stage 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capability {
    pub name: &'static str,
    pub version: u32,
    pub schema: bool,
    pub execution: bool,
}

const fn cap(name: &'static str) -> Capability {
    Capability {
        name,
        version: 1,
        schema: true,
        execution: false,
    }
}

/// What this Sinter knows (specification §3).
pub const CAPABILITIES: &[Capability] = &[
    cap("api.https"),
    cap("api.auth.bearer"),
    cap("api.auth.aws_sigv4"),
    cap("api.body.json"),
    cap("api.body.xml"),
    cap("api.read_post"),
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
    SinterError::schema(format!(
        "plugin: {}@{} is an external API plugin (format 2, transport https). It is installed and its files are valid, but this Sinter has no HTTPS operations, so no recipe can use it yet. Nothing was contacted and nothing was sent. Remove it from `plugins:` to run the rest of the recipe",
        id, version
    ))
}
