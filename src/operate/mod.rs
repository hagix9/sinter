//! Tunnel apply: proposals (W1) and approved execution (W2), ADR 0005.
//!
//! Authority never comes from the tunnel (ADR 0005 §2). The tunnel side
//! (`sinter mcp --profile operate`, account `sinter-mcp`) can only write
//! requests. An approval is an OpenSSH SSH signature (`ssh-keygen -Y sign`,
//! namespace `sinter-approval@1`) over a canonical approval body whose
//! SHA-256 (digest v2, unkeyed; HMAC is never used here) binds the recipe,
//! the variables, every planned change, the targets, the executor, the
//! runner instance, the policy and the expiry. The approver CLI makes it from
//! a request it read once into memory and re-derived locally (§11 H-3). The
//! runner (`sinter runner`, account `sinter-runner`) reads only the approver's
//! snapshot, verifies the signature against a root-owned `allowed_signers`,
//! claims single use before any contact, re-plans every host read-only and
//! applies only the exact approved set.
//!
//! Modules:
//! - [`fsx`]: descriptor-based store file operations (no symlinks, exact
//!   modes, fsync);
//! - [`layout`]: the C-6 store layout table and its start-up check;
//! - [`accounts`]: the three accounts and their separation (§11 H-2, L-7);
//! - [`policy`]: `policy.toml`, `executor.toml`, operate classes and
//!   refusals (§5, §10 M-4, §11 M-2/M-4/M-7/M-8);
//! - [`plan`]: change records and digests v2;
//! - [`sshsig`]: strict SSHSIG parsing and `ssh-keygen -Y` calls;
//! - [`render`]: the one safe renderer (§10 M-5);
//! - [`ledger`]: hash-chained ledgers with fsync;
//! - [`request`]: requests (MCP side) and their strict reading;
//! - [`approve`]: the approver CLI (show, sign, signed cancel);
//! - [`runner`]: claim, preflight, apply, sweep, cancel;
//! - [`hostlock`]: the cross-store host lock of the runners (ADR 0007);
//! - [`runs`]: the run store and its views;
//! - [`tools`]: the operate MCP tools;
//! - [`init`]: `sinter runner init` and the systemd unit.

pub mod accounts;
pub mod approve;
pub mod fsx;
pub mod hostlock;
pub mod init;
pub mod layout;
pub mod ledger;
pub mod plan;
pub mod policy;
pub mod render;
pub mod request;
pub mod runner;
pub mod runs;
pub mod sshsig;
pub mod tools;

#[cfg(test)]
mod tests;

use crate::error::SinterError;

/// Signature namespace of approvals.
pub const NS_APPROVAL: &str = "sinter-approval@1";
/// Signature namespace of signed cancellations.
pub const NS_CANCEL: &str = "sinter-cancel@1";
/// Default store location (ADR 0005 §11 C-6).
pub const DEFAULT_STORE: &str = "/var/lib/sinter-apply";
/// The only `ssh-keygen` the runner and approver run (absolute, `env -i`).
pub const SSH_KEYGEN: &str = "/usr/bin/ssh-keygen";
/// Size cap of a request (ADR 0005 §10 M-1, N-5).
pub const MAX_REQUEST_BYTES: u64 = 1024 * 1024;
/// Size cap of a snapshot (request plus approval body).
pub const MAX_SNAPSHOT_BYTES: u64 = 2 * 1024 * 1024;
/// Clock skew accepted for a `created_at` in the future (§10 M-2).
pub const CLOCK_SKEW_SECS: u64 = 120;
/// Request schema (`/2` since v1.18.0 V1: the environment, its files and
/// each host's resolved-variables digest; `/3` since v1.18.0 AB1: each
/// record's `observed` binds the resource's applied digest and inputs
/// digest, and the resolved-variables digest is the typed
/// `sinter-resolved-vars/2`).
pub const REQUEST_SCHEMA: &str = "sinter-operate-request/3";
/// Request schemas of earlier versions, refused explicitly (no fallback).
pub const OLD_REQUEST_SCHEMAS: &[&str] = &["sinter-operate-request/1", "sinter-operate-request/2"];
/// Approval body schema (digest v2; `/3` since v1.18.0 V1: the environment,
/// `vars_digest` over the file list and each host's resolved-variables
/// digest; `/4` since v1.18.0 AB1: it binds requests of
/// [`REQUEST_SCHEMA`] `/3`, whose change digests cover the per-resource
/// applied content).
pub const APPROVAL_SCHEMA: &str = "sinter-approval/4";
/// Approval body schemas of earlier versions, refused explicitly.
pub const OLD_APPROVAL_SCHEMAS: &[&str] = &["sinter-approval/2", "sinter-approval/3"];
/// Signed cancellation schema.
pub const CANCEL_SCHEMA: &str = "sinter-cancel/1";
/// Snapshot schema.
pub const SNAPSHOT_SCHEMA: &str = "sinter-approval-snapshot/1";

/// The stem of a published environment file name
/// (`environment-<stem>.yaml|yml|toml`, v1.18.0 V1), or `None`.
pub fn environment_stem(name: &str) -> Option<&str> {
    let rest = name.strip_prefix("environment-")?;
    let stem = rest
        .strip_suffix(".yaml")
        .or_else(|| rest.strip_suffix(".yml"))
        .or_else(|| rest.strip_suffix(".toml"))?;
    crate::project::valid_environment_name(stem).then_some(stem)
}

pub(crate) fn err(msg: impl Into<String>) -> SinterError {
    SinterError::schema(format!("operate: {}", msg.into()))
}

/// SHA-256 (lowercase hex).
pub fn sha256_hex(b: &[u8]) -> String {
    crate::risk::approval::sha256_hex(b)
}

/// Canonical JSON (sorted keys, no whitespace).
pub fn canonical(v: &serde_json::Value) -> String {
    crate::risk::approval::canonical(v)
}

/// SHA-256 of the canonical JSON of `v`.
pub fn digest(v: &serde_json::Value) -> String {
    sha256_hex(canonical(v).as_bytes())
}

/// Seconds since the epoch (this process's own clock).
pub fn now() -> u64 {
    crate::risk::approval::now_secs()
}

/// 32 or 64 lowercase hex digits.
pub fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Effective uid of this process.
pub fn euid() -> u32 {
    // SAFETY: no preconditions.
    unsafe { libc::geteuid() }
}
