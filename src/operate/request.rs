//! Requests: written by `sinter mcp --profile operate`, read only by the
//! approver CLI (ADR 0005 §4.1, §10 M-1, N-5, §11 M-1).
//!
//! A request is untrusted input. It is read with `O_NOFOLLOW`, as a regular
//! file of at most 1 MiB with one link, owned by `sinter-mcp`, parsed into a
//! strict schema (unknown keys refused) and checked for consistency; no
//! error echoes its content. The runner never reads `requests/`.

use serde::{Deserialize, Serialize};
use serde_json::Value as J;

use super::err;
use super::fsx::{Dir, Kind};
use crate::error::Result;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TextFile {
    /// File name inside a published root.
    pub name: String,
    /// Exact UTF-8 text.
    pub text: String,
    /// SHA-256 (hex) of `text` (the normalized recipe hash).
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub id: String,
    #[serde(rename = "type")]
    pub type_: String,
    pub class: String,
    pub desired: J,
    pub observed: J,
    pub steps: Vec<J>,
    pub change_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HostPlan {
    pub host: String,
    pub model_digest: String,
    /// v1.18.0 V1: the resolved-variables digest of this host (unkeyed;
    /// DESIGN §19.6), recomputed by the approver and the runner.
    pub resolved_vars_digest: String,
    pub resources: Vec<Record>,
    pub handlers_pending: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub schema: String,
    pub request_id: String,
    pub created_at: u64,
    pub sinter_version: String,
    pub operation: String,
    pub recipe: TextFile,
    /// v1.18.0 V1: the environment the targets' policy names, if any.
    pub environment: Option<String>,
    /// v1.18.0 V1: the environment files, in the order the policy derives
    /// (`environment_common`, then the environment); empty without an
    /// environment.
    pub environment_files: Vec<TextFile>,
    pub vars: Option<TextFile>,
    pub targets: Vec<String>,
    pub hosts: Vec<HostPlan>,
    pub policy_digest: String,
}

/// A published file name: `[A-Za-z0-9._-]`, ending in .yaml/.yml/.toml.
pub fn file_name_ok(n: &str) -> bool {
    super::fsx::name_ok(n)
        && !n.starts_with('.')
        && (n.ends_with(".yaml") || n.ends_with(".yml") || n.ends_with(".toml"))
}

impl Request {
    pub fn to_json(&self) -> J {
        serde_json::to_value(self).expect("request serializes")
    }

    /// Canonical bytes (what is stored and snapshotted).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        super::canonical(&self.to_json()).into_bytes()
    }

    /// Internal consistency, before anything is rendered.
    pub fn check(&self) -> Result<()> {
        let bad = |why: &str| err(format!("request refused: {}", why));
        if super::OLD_REQUEST_SCHEMAS.contains(&self.schema.as_str()) {
            return Err(bad(
                "written by an older Sinter, before the per-resource binding of the applied content (v1.18.0 AB1); make a new request",
            ));
        }
        if self.schema != super::REQUEST_SCHEMA {
            return Err(bad("unknown schema"));
        }
        if !super::is_hex(&self.request_id, 32) {
            return Err(bad("invalid request id"));
        }
        if self.operation != "apply" {
            return Err(bad("unknown operation"));
        }
        if self.sinter_version != env!("CARGO_PKG_VERSION") {
            return Err(bad("made by another Sinter version"));
        }
        if !super::is_hex(&self.policy_digest, 64) {
            return Err(bad("invalid policy digest"));
        }
        match &self.environment {
            None if !self.environment_files.is_empty() => {
                return Err(bad("environment files without an environment"))
            }
            Some(e)
                if !crate::project::valid_environment_name(e)
                    || self.environment_files.is_empty()
                    || self.environment_files.len() > 2 =>
            {
                return Err(bad("invalid environment or environment files"))
            }
            _ => {}
        }
        for f in &self.environment_files {
            if super::environment_stem(&f.name).is_none() {
                return Err(bad("invalid environment file name"));
            }
        }
        // An environment file is never a request's variables file: only the
        // policy decides which environment a target gets.
        if self
            .vars
            .as_ref()
            .is_some_and(|v| v.name.starts_with("environment-"))
        {
            return Err(bad(
                "an environment file cannot be the variables file (the policy names a target's environment)",
            ));
        }
        for f in std::iter::once(&self.recipe)
            .chain(self.environment_files.iter())
            .chain(self.vars.iter())
        {
            if !file_name_ok(&f.name) || !super::is_hex(&f.sha256, 64) {
                return Err(bad("invalid recipe or variables file entry"));
            }
            if super::sha256_hex(f.text.as_bytes()) != f.sha256 {
                return Err(bad(&format!(
                    "the text of {} does not hash to its listed SHA-256",
                    f.name
                )));
            }
        }
        if self.targets.is_empty() || self.targets.len() != self.hosts.len() {
            return Err(bad("targets and host plans differ"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for (t, h) in self.targets.iter().zip(&self.hosts) {
            if !crate::targets::TargetRegistry::name_is_wellformed(t)
                || !seen.insert(t)
                || &h.host != t
            {
                return Err(bad("invalid or duplicate target"));
            }
            if !super::is_hex(&h.model_digest, 64) || !super::is_hex(&h.resolved_vars_digest, 64) {
                return Err(bad("invalid model or resolved-variables digest"));
            }
            let mut ids = std::collections::BTreeSet::new();
            for r in &h.resources {
                if !ids.insert(&r.id) || !super::is_hex(&r.change_digest, 64) {
                    return Err(bad("invalid or duplicate resource record"));
                }
                if r.class != "high" && r.class != "low" {
                    return Err(bad("invalid class"));
                }
            }
        }
        Ok(())
    }

    /// Whether any record is high-risk.
    pub fn high(&self) -> bool {
        self.hosts
            .iter()
            .any(|h| h.resources.iter().any(|r| r.class == "high"))
    }
}

/// Parse request bytes strictly. Errors never echo content.
pub fn parse(bytes: &[u8]) -> Result<Request> {
    let r: Request = serde_json::from_slice(bytes)
        .map_err(|_| err("request refused: it does not match the request schema"))?;
    r.check()?;
    Ok(r)
}

/// Read `requests/<id>.json` once (§10 N-5) and return the bytes and the
/// parsed request; the caller renders, digests and snapshots from these.
pub fn read(dir: &Dir, id: &str, mcp_uid: u32) -> Result<(Vec<u8>, Request)> {
    if !super::is_hex(id, 32) {
        return Err(err("a request id is 32 lowercase hex digits"));
    }
    let name = format!("{}.json", id);
    let (bytes, st) = dir.read(&name, super::MAX_REQUEST_BYTES)?;
    if st.kind != Kind::File
        || st.nlink != 1
        || st.uid != mcp_uid
        || st.mode != super::layout::REQUEST_FILE_MODE
    {
        return Err(err(format!(
            "{}/{}: not a request written by sinter-mcp (owner, mode or links differ)",
            dir.shown, name
        )));
    }
    let r = parse(&bytes)?;
    if r.request_id != id {
        return Err(err("request refused: its id differs from its file name"));
    }
    Ok((bytes, r))
}

/// Ids of the requests in `requests/`, oldest name order.
pub fn list_ids(dir: &Dir) -> Result<Vec<String>> {
    Ok(dir
        .list()?
        .into_iter()
        .filter_map(|n| n.strip_suffix(".json").map(str::to_string))
        .filter(|id| super::is_hex(id, 32))
        .collect())
}

/// Name of the withdrawal marker of a request.
pub fn withdrawn_name(id: &str) -> String {
    format!("{}.withdrawn", id)
}

/// Name of a tunnel cancel wish for a run.
pub fn cancel_wish_name(run_id: &str) -> String {
    format!("cancel-{}.wish", run_id)
}
