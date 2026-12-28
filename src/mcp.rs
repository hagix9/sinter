//! Read-only Sinter Core MCP adapter (stdio transport).
//!
//! This module exposes a minimal Model Context Protocol surface so an
//! external agent can inspect Sinter's authoritative core behavior: manifest
//! parsing/validation, platform classification, and planning. Every tool is
//! a thin adapter over existing library functions — no validation, platform,
//! or planning rule is duplicated here.
//!
//! The tool surface is read-only, and the host tools rely on a run-time check:
//!   - there is no apply/execute/install/remove tool, and none may be added
//!     without changing the registry allowlist test (eight tools, each
//!     annotated `readOnlyHint: true`);
//!   - `sinter_plan` runs against a scripted in-process `FakeTarget`
//!     (supplied facts), never SSH, never a real host;
//!   - `sinter_plan_host` and `sinter_audit_host` build their engine with
//!     `Mode::Plan`; the `TargetFs` of such an engine cannot produce a
//!     mutation permit, and every mutating operation needs one. That run-time
//!     check, not the absence of a tool alone, is what stops a change
//!     (`run_audit` also refuses an engine that could produce a permit);
//!     command resources are never executed. The boundary tests in
//!     `mcp_boundary_tests.rs` check the commands actually sent;
//!   - a host tool observes what the profile's SSH account (with its sudo
//!     setting) can read on the target; Sinter adds no further limit;
//!   - manifest content is written to a private temporary file solely so the
//!     existing `load_model` parser can process it, then deleted.
//!
//! Protocol: newline-delimited JSON-RPC 2.0 on stdin/stdout (MCP stdio
//! transport). stdout carries protocol frames only; diagnostics go to
//! stderr. Dual-era (ADR 0004): legacy revision 2025-03-26 (initialize,
//! ping, tools/list, tools/call) is served exactly as before; requests that
//! carry the 2026-07-28 `_meta` are served by `mcp_modern.rs`, which adds
//! server/discover and, when enabled, the Skills extension. The tool
//! surface is identical on both paths.

use crate::audit::run_audit;
use crate::document::{parse_document, Document};
use crate::engine::{Engine, Mode, RunOptions, RunReport, TargetSpec};
use crate::error::{ErrorKind, SinterError};
use crate::executor::FakeTarget;
use crate::facts::Facts;
use crate::model::load_model;
use crate::platform::PackageBackend;
use crate::targets::{TargetProfile, TargetRegistry};
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

/// MCP protocol revision this adapter implements.
const PROTOCOL_VERSION: &str = "2025-03-26";

/// Upper bound on accepted manifest text (defensive; recipes are small).
const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

/// Deterministic error categories surfaced to MCP clients.
fn category(kind: ErrorKind) -> &'static str {
    match kind {
        ErrorKind::Schema => "invalid_manifest",
        ErrorKind::Connect => "unavailable_operation",
        ErrorKind::Plan => "plan_error",
        ErrorKind::Apply => "unavailable_operation",
        ErrorKind::Indeterminate => "indeterminate",
        ErrorKind::Unknown => "internal_error",
    }
}

#[derive(Debug)]
struct ToolError {
    category: &'static str,
    kind: Option<&'static str>,
    message: String,
}

impl ToolError {
    fn invalid_request(msg: impl Into<String>) -> Self {
        Self {
            category: "invalid_request",
            kind: None,
            message: msg.into(),
        }
    }
    fn from_core(e: &SinterError) -> Self {
        Self {
            category: category(e.kind),
            kind: Some(kind_label(e.kind)),
            message: e.message.clone(),
        }
    }
    fn to_json(&self) -> Value {
        json!({ "error": { "category": self.category, "kind": self.kind, "message": self.message } })
    }
}

fn kind_label(kind: ErrorKind) -> &'static str {
    match kind {
        ErrorKind::Schema => "schema",
        ErrorKind::Connect => "connect",
        ErrorKind::Plan => "plan",
        ErrorKind::Apply => "apply",
        ErrorKind::Indeterminate => "indeterminate",
        ErrorKind::Unknown => "unknown",
    }
}

fn err_value(e: SinterError) -> ToolError {
    ToolError::from_core(&e)
}

/// Redact the staging directory inside a core diagnostic — tool output must
/// never expose physical local paths. The staged manifest itself keeps the
/// established logical name `recipe`; any other path under the stage becomes
/// `recipe:/<relative>` (e.g. `recipe:/missing.tpl`).
fn staged_error(e: SinterError, stage_dir: &Path) -> ToolError {
    let mut t = ToolError::from_core(&e);
    let dir = stage_dir.display().to_string();
    if t.message.contains(&dir) {
        t.message = t
            .message
            .replace(&format!("{dir}/recipe.yaml"), "recipe")
            .replace(&dir, "recipe:");
    }
    t
}

// ---------------------------------------------------------------------------
// Manifest staging
// ---------------------------------------------------------------------------

/// Private temporary directory holding one staged manifest so the existing
/// file-based `load_model` parser can run unchanged. Deleted on drop.
///
/// Security properties (F-01/F-08):
///   - the directory name comes from `tempfile`, i.e. OS-backed randomness
///     with O_EXCL-style exclusive creation — a pre-existing object is never
///     reused and the name is not practically predictable;
///   - the directory is private (0700 on Unix) and `recipe.yaml` is created
///     private (0600 on Unix) with create_new, so a pre-existing entry —
///     including a symlink — can never be opened or overwritten.
struct Stage {
    _dir: tempfile::TempDir,
    /// Canonicalized stage directory; diagnostics are redacted against this.
    canonical: PathBuf,
}

impl Stage {
    fn new() -> Result<Self, ToolError> {
        let dir = tempfile::Builder::new()
            .prefix("sinter-mcp-")
            .tempdir()
            .map_err(|e| ToolError {
                category: "internal_error",
                kind: None,
                // The full error names the directory on this controller.
                message: format!("cannot create staging directory: {}", e.kind()),
            })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).map_err(
                |e| ToolError {
                    category: "internal_error",
                    kind: None,
                    message: format!("cannot secure staging directory: {e}"),
                },
            )?;
        }
        // Canonicalize so staged paths match the canonicalized paths the
        // parser reports in diagnostics (staged_error replaces them).
        let canonical =
            std::fs::canonicalize(dir.path()).unwrap_or_else(|_| dir.path().to_path_buf());
        Ok(Self {
            _dir: dir,
            canonical,
        })
    }

    /// Write manifest content into the stage and return the entry path.
    /// Includes, if any, resolve relative to the staging directory; a
    /// manifest that references files not staged fails honestly.
    /// `create_new` refuses any pre-existing entry — a planted symlink is
    /// never followed.
    fn write_manifest(&self, manifest: &str) -> Result<PathBuf, ToolError> {
        let p = self.canonical.join("recipe.yaml");
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&p).map_err(|e| ToolError {
            category: "internal_error",
            kind: None,
            message: format!("cannot stage manifest: {e}"),
        })?;
        f.write_all(manifest.as_bytes()).map_err(|e| ToolError {
            category: "internal_error",
            kind: None,
            message: format!("cannot stage manifest: {e}"),
        })?;
        Ok(p)
    }
}

impl Stage {
    /// Delete the staged manifest and keep its path for redacting later
    /// diagnostics. A host tool does this before it contacts the target: the
    /// loaded model needs no file any more, and a server that is killed while
    /// a target answers slowly then leaves no manifest behind.
    fn finish(self) -> PathBuf {
        self.canonical.clone()
    }
}

fn stage_manifest(manifest: &str) -> Result<(Stage, PathBuf), ToolError> {
    if manifest.len() > MAX_MANIFEST_BYTES {
        return Err(ToolError::invalid_request(format!(
            "manifest exceeds {} byte limit",
            MAX_MANIFEST_BYTES
        )));
    }
    if manifest.trim().is_empty() {
        return Err(ToolError::invalid_request("manifest is empty"));
    }
    let stage = Stage::new()?;
    let path = stage.write_manifest(manifest)?;
    Ok((stage, path))
}

fn require_manifest(args: &Value) -> Result<&str, ToolError> {
    let m = args.get("manifest").and_then(Value::as_str);
    match m {
        Some(s) => Ok(s),
        None => Err(ToolError::invalid_request(
            "missing or invalid required string parameter \"manifest\"",
        )),
    }
}

// ---------------------------------------------------------------------------
// Named target resolution (C2)
// ---------------------------------------------------------------------------

/// Host tools accept exactly `manifest` + `target`. Any other parameter —
/// including connection-policy fields like host/user/port/identity/sudo —
/// is rejected outright: those belong to the administrator-owned profile
/// and must never be caller-controlled.
fn require_only(args: &Value, allowed: &[&str]) -> Result<(), ToolError> {
    if let Some(obj) = args.as_object() {
        for key in obj.keys() {
            if !allowed.contains(&key.as_str()) {
                return Err(ToolError::invalid_request(format!(
                    "unexpected parameter \"{key}\" (allowed: {})",
                    allowed.join(", ")
                )));
            }
        }
    }
    Ok(())
}

/// Resolve the opaque `target` argument to an immutable registry profile.
/// Unknown or malformed names fail closed — never interpreted as a hostname.
fn resolve_target<'a>(
    args: &Value,
    reg: &'a TargetRegistry,
) -> Result<(String, &'a TargetProfile), ToolError> {
    let name = args.get("target").and_then(Value::as_str).ok_or_else(|| {
        ToolError::invalid_request("missing or invalid required string parameter \"target\"")
    })?;
    if !TargetRegistry::name_is_wellformed(name) {
        return Err(ToolError::invalid_request("invalid target name"));
    }
    match reg.get(name) {
        Some(p) => Ok((name.to_string(), p)),
        None => Err(ToolError::invalid_request(format!(
            "unknown target \"{name}\""
        ))),
    }
}

/// Stage-path redaction plus profile confidentiality: administrator-owned
/// connection details (host, user, known_hosts, identity paths) are replaced
/// by `[target]` wherever an underlying diagnostic embedded them.
/// Replacement is overlap-safe: complete values are deduplicated and applied
/// longest-first, so a shorter value that is a prefix of a longer one cannot
/// leave residue like `[target]-admin`.
fn host_error(e: SinterError, stage_dir: &Path, profile: &TargetProfile) -> ToolError {
    let mut t = staged_error(e, stage_dir);
    let mut secrets: Vec<String> = vec![
        profile.spec.host.clone(),
        profile.spec.user.clone(),
        profile.spec.known_hosts.display().to_string(),
    ];
    secrets.extend(
        profile
            .spec
            .identity_files
            .iter()
            .map(|p| p.display().to_string()),
    );
    secrets.retain(|s| !s.is_empty());
    secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    secrets.dedup();
    for s in &secrets {
        t.message = if s.len() >= SHORT_SECRET_LEN {
            t.message.replace(s.as_str(), "[target]")
        } else {
            redact_bounded(&t.message, s)
        };
    }
    t
}

/// R1-N3: profile values shorter than this are only replaced at token
/// boundaries. A global substring rule would let a one- or two-character
/// configured value (e.g. `user = "u"`) mangle ordinary diagnostic words
/// such as "refused", while boundary matching still masks the value wherever
/// it is actually printed standalone.
const SHORT_SECRET_LEN: usize = 4;

pub(crate) fn redact_bounded(text: &str, needle: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find(needle) {
        let bounded_before = rest[..i]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_ascii_alphanumeric());
        let after = &rest[i + needle.len()..];
        let bounded_after = after
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_alphanumeric());
        if bounded_before && bounded_after {
            out.push_str(&rest[..i]);
            out.push_str("[target]");
        } else {
            // Embedded in a larger token: not the configured value being
            // printed — keep it and continue scanning after it.
            out.push_str(&rest[..i + needle.len()]);
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Built-in resource types that MCP manifests may not use, each with the
/// reason (v1.17.0 Phase 1b). Every other built-in type is offered because
/// its plan and audit send only observation commands: mutation needs a
/// permit a `Mode::Plan` engine cannot produce, and the observations of the
/// offered types are fixed-argv reads (`stat`, `readlink`, file reads,
/// `systemctl show`, `sysctl -n`, `locale -a`, the `nmcli ... connection
/// show` / `device` queries and NetworkManager's read-only D-Bus calls).
/// The boundary tests in `mcp_boundary_tests.rs` check each offered type on
/// the commands actually sent. A type stays here while its observation is
/// not provably free of side effects or would disclose more than the plan
/// output redacts.
const MCP_REFUSED_TYPES: &[(&str, &str)] = &[
    // DESIGN §42.4: `systemd-analyze calendar` must be confirmed read-only
    // from the systemd source and on every supported target first.
    (
        "systemd_timer",
        "its target-side calendar check is not confirmed read-only (DESIGN §42.4)",
    ),
    // Audit reports the current value of a managed key (and whether an exact
    // line is present) in any file the profile's account can read; MCP does
    // not redact audit details, so it would disclose file content.
    (
        "file_merge",
        "its plan and audit disclose the current content of a key or line in any \
         file the target account can read",
    ),
    // The same for the current value of a managed key of an INI file.
    (
        "ini_file",
        "its plan and audit disclose the current value of a managed key in any \
         file the target account can read",
    ),
    // `update-crypto-policies --show` is not confirmed read-only (DESIGN §53).
    (
        "crypto_policy",
        "its update-crypto-policies observation is not confirmed read-only on real hosts",
    ),
    // `hostnamectl` asks systemd-hostnamed over D-Bus, which starts that
    // service by bus activation when it is not running.
    (
        "hostname",
        "its hostnamectl observation can start systemd-hostnamed (D-Bus activation), \
         so it is not free of side effects",
    ),
    // DESIGN §62: that `modprobe -n` changes nothing on every OS is NOT PROVEN.
    (
        "kernel_module",
        "its modprobe dry run is not proven read-only on every supported OS",
    ),
    // DESIGN §57: `tuned-adm` talks to the TuneD daemon, and `tuned-adm verify`
    // (run by audit when requested) is not measured to be free of side effects.
    (
        "tuned",
        "its tuned-adm observation is not proven free of side effects",
    ),
    // v1.22.0: a new type is not offered over MCP before its own review;
    // its observation reads the SELinux policy store and `getsebool` is not
    // yet measured on every supported target.
    (
        "selinux_boolean",
        "it is not reviewed for MCP yet: its observation reads the SELinux policy store and is not measured on every supported target",
    ),
    // v1.25.0: as `selinux_boolean`.
    (
        "selinux_fcontext",
        "it is not reviewed for MCP yet: its observation reads the SELinux policy store and walks a file tree",
    ),
    (
        "selinux_port",
        "it is not reviewed for MCP yet: its observation reads the SELinux policy store and runs semanage",
    ),
];

/// The reason a built-in resource type is not offered over MCP, if it is not.
fn mcp_refused_type(type_: &str) -> Option<&'static str> {
    MCP_REFUSED_TYPES
        .iter()
        .find(|(t, _)| *t == type_)
        .map(|(_, why)| *why)
}

/// R2/R3: structural manifest-authority boundary for ALL MCP manifest
/// tools. Operates on the parsed `Document` produced by the same production
/// parser the CLI uses, so every spelling the grammar accepts — plain,
/// quoted, explicit or flow mapping keys, tagged scalars — is classified
/// identically.
///
/// Policy: an untrusted MCP manifest grants no controller filesystem
/// authority. `include:` (absolute, relative, nested — all forms) and any
/// resource `with.source` (file/template, absolute or relative) are
/// rejected, and so is any `content: { secret: … }` reference: a client-supplied
/// manifest must not be able to ask the gateway to decrypt a file it chooses.
/// The check runs on the parsed structure before `load_model`,
/// so no caller-selected controller path is ever opened: the only file
/// read is the private staged manifest Sinter itself created.
fn check_mcp_manifest_authority(doc: &Document) -> Result<(), ToolError> {
    // Resource Plugins are not available over MCP in v1.9.0 (DESIGN §38.12):
    // MCP can neither enable them nor choose a plugin root or trust file.
    if !doc.plugins.is_empty() {
        return Err(ToolError {
            category: "invalid_manifest",
            kind: Some("schema"),
            message: "MCP manifests may not use \"plugins:\" — Resource Plugins are \
                      not available over MCP"
                .to_string(),
        });
    }
    // v1.22.0 (DESIGN §1.5, §1.6): an administrator allowance comes only
    // from a person or program running the terminal CLI. An MCP or tunnel
    // manifest that declares one is refused by key, before load, and no MCP
    // or tunnel path can pass `--accept-risk`.
    if let Some(r) = doc.resources.iter().find(|r| !r.accept_risk.is_empty()) {
        return Err(accept_risk_refused(&r.id));
    }
    if !doc.includes.is_empty() {
        return Err(ToolError {
            category: "invalid_manifest",
            kind: Some("schema"),
            message: "MCP manifests may not use \"include:\" — controller-local \
                      file reads are not permitted over MCP"
                .to_string(),
        });
    }
    // v1.23.0: a check looks at processes and listeners and may contact
    // another host; no MCP profile says where it may, so it stays CLI-only.
    if !doc.checks.is_empty() {
        return Err(ToolError {
            category: "invalid_manifest",
            kind: Some("schema"),
            message: "checks are not available over MCP or the Tunnel (CLI-only); \
                      keep them in a recipe audited with sinter audit"
                .to_string(),
        });
    }
    // v1.18.0 F3 (design §10.6, OD-F2 (a)): a probe's `read` (content) and
    // `digest` (sha256) are CLI-only; over MCP and the Tunnel they are
    // refused before anything is loaded or contacted. Where probes may look
    // (`probe_paths`) is checked on the model ([`check_mcp_probe_scope`]).
    for p in &doc.probes {
        if p.read_max.is_some() || p.digest {
            return Err(ToolError {
                category: "invalid_manifest",
                kind: Some("schema"),
                message: format!(
                    "probe {}: read and digest are not available over MCP or the Tunnel \
                     (content and sha256 are CLI-only)",
                    p.name
                ),
            });
        }
    }
    for r in &doc.resources {
        if let Some(why) = mcp_refused_type(&r.type_) {
            return Err(ToolError {
                category: "invalid_manifest",
                kind: Some("schema"),
                message: format!(
                    "MCP manifests may not use the {} resource type yet — {}",
                    r.type_, why
                ),
            });
        }
        if r.with.contains_key("source") {
            return Err(ToolError {
                category: "invalid_manifest",
                kind: Some("schema"),
                message: "MCP manifests may not use \"source:\" — controller-local \
                          file reads are not permitted over MCP"
                    .to_string(),
            });
        }
        if r.type_ == "file" && crate::fetch::declares(&r.with) {
            return Err(ToolError {
                category: "invalid_manifest",
                kind: Some("schema"),
                message: "MCP manifests may not use \"url:\" of a file — a caller may not choose \
                          which server the managed host contacts"
                    .to_string(),
            });
        }
        if r.type_ == "directory" && crate::unpack::declares(&r.with) {
            return Err(ToolError {
                category: "invalid_manifest",
                kind: Some("schema"),
                message: "MCP manifests may not use \"archive:\" of a directory".to_string(),
            });
        }
        // These read the shadow record, which no MCP tool does.
        if r.type_ == "user" {
            if let Some(k) = ["password_locked", "password_aging", "expires"]
                .iter()
                .find(|k| r.with.contains_key(**k))
            {
                return Err(ToolError {
                    category: "invalid_manifest",
                    kind: Some("schema"),
                    message: format!(
                        "MCP manifests may not use {k} of a user — the password database \
                         (shadow) is not read over MCP; use sinter plan, apply and audit"
                    ),
                });
            }
        }
        // Any map-valued `content`, `password_hash` or `password_verifier` is a
        // secret reference (or malformed); all are refused. The reference text
        // is not echoed.
        if ["content", "password_hash", "password_verifier"]
            .iter()
            .any(|k| matches!(r.with.get(*k), Some(crate::value::Value::Map(_))))
        {
            return Err(ToolError {
                category: "invalid_manifest",
                kind: Some("schema"),
                message: "MCP manifests may not reference encrypted secrets \
                          (content / password_hash / password_verifier: { secret: … }) — decryption is not permitted over MCP"
                    .to_string(),
            });
        }
    }
    Ok(())
}

/// v1.22.0 (DESIGN §1.6): the refusal of a manifest resource that declares
/// `accept_risk`.
fn accept_risk_refused(id: &str) -> ToolError {
    ToolError {
        category: "invalid_manifest",
        kind: Some("schema"),
        message: format!(
            "resource {}: MCP and tunnel manifests may not use \"accept_risk:\" — an \
             administrator allowance is given only with sinter plan / sinter apply on the \
             terminal (--accept-risk), never over MCP or the tunnel",
            crate::diff::sanitize_line(id)
        ),
    }
}

/// The MCP boundary again on the loaded model (plugin-platform §6.1.1,
/// audit condition C-3): defence in depth after [`check_mcp_manifest_authority`].
/// MCP's loader has no plugin root, so no plugin can be loaded and no
/// resource expanded there; should a future path still produce one, a model
/// with plugins, a plugin type or any resource that carries a plugin origin
/// record is refused.
fn check_mcp_model_authority(model: &crate::model::Model) -> Result<(), ToolError> {
    let refuse = |message: String| ToolError {
        category: "invalid_manifest",
        kind: Some("schema"),
        message,
    };
    if model.plugins.is_some() {
        return Err(refuse(
            "MCP manifests may not use Resource Plugins — they are not available over MCP"
                .to_string(),
        ));
    }
    for r in &model.resources {
        if !r.accept_risk.is_empty() {
            return Err(accept_risk_refused(&r.id));
        }
        if let Some(o) = &r.plugin_origin {
            return Err(refuse(o.refusal(&r.id)));
        }
        if crate::plugin::run::is_plugin_type(&r.type_) {
            return Err(refuse(format!(
                "{}: Resource Plugin type {} is not available over MCP",
                r.id, r.type_
            )));
        }
    }
    Ok(())
}

/// v1.18.0 F3 (design §10.6, OD-F2 (a)): where a recipe's probes may look
/// over MCP. `None` (the canned `plan` tool) refuses every probe; for
/// `plan_host` / `audit_host` it is the target profile's `probe_paths`
/// (empty by default: no probe). Paths the policy always refuses are refused,
/// and a probe value may be read only in a `when` (values never reach an MCP
/// output). Before any contact.
fn check_mcp_probe_scope(
    model: &crate::model::Model,
    probe_paths: Option<&[String]>,
) -> Result<(), ToolError> {
    let why = crate::probes::mcp_refusals(model, probe_paths);
    if why.is_empty() {
        return Ok(());
    }
    Err(ToolError {
        category: "invalid_manifest",
        kind: Some("schema"),
        message: why.join("; "),
    })
}

/// The same boundary for recipes requested through the operate profile
/// (ADR 0005): published recipes get no more authority than any MCP
/// manifest. Returns the refusal message only.
pub(crate) fn check_operate_manifest(doc: &Document) -> Result<(), String> {
    check_mcp_manifest_authority(doc).map_err(|e| e.message)
}

/// The single MCP manifest boundary every manifest-consuming tool passes
/// through: structural parse of the staged file (the only permitted
/// controller read), then the authority policy. Callers invoke
/// `load_model` only after this returns Ok, so no caller-selected
/// controller path can be probed, read, or expanded.
fn check_staged_manifest(path: &Path, stage: &Stage) -> Result<(), ToolError> {
    let doc = parse_document(path).map_err(|e| staged_error(e, &stage.canonical))?;
    check_mcp_manifest_authority(&doc)
}

// ---------------------------------------------------------------------------
// Tool implementations — thin adapters over authoritative core entry points
// ---------------------------------------------------------------------------

fn tool_get_version() -> Result<Value, ToolError> {
    Ok(json!({
        "name": "sinter",
        "version": env!("CARGO_PKG_VERSION"),
        "readOnly": true,
    }))
}

fn tool_classify_platform(args: &Value) -> Result<Value, ToolError> {
    let os_release = args
        .get("os_release")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            ToolError::invalid_request(
                "missing or invalid required string parameter \"os_release\"",
            )
        })?;
    if os_release.len() > 64 * 1024 {
        return Err(ToolError::invalid_request(
            "os_release exceeds 64 KiB limit",
        ));
    }
    let facts = Facts::from_observed(
        args.get("hostname")
            .and_then(Value::as_str)
            .unwrap_or("supplied-host")
            .to_string(),
        os_release,
        args.get("arch")
            .and_then(Value::as_str)
            .unwrap_or("x86_64")
            .to_string(),
    )
    .map_err(err_value)?;
    let backend = PackageBackend::for_os_family(&facts.os_family);
    Ok(json!({
        "os_name": facts.os_name,
        "os_family": facts.os_family,
        "os_version": facts.os_version,
        "arch": facts.arch,
        "package_backend": backend.map(|b| b.label()),
        // "manageable" = core can drive a package backend for this family.
        // Acceptance-test status is release evidence, not core data.
        "manageable": backend.is_some(),
    }))
}

fn tool_validate_manifest(args: &Value) -> Result<Value, ToolError> {
    let manifest = require_manifest(args)?;
    let (stage, path) = stage_manifest(manifest)?;
    // Parse errors remain `valid: false` diagnostics (the C1 contract); only
    // an authority-policy violation is a hard tool error.
    let doc = match parse_document(&path) {
        Ok(d) => d,
        Err(e) => {
            return Ok(json!({
                "valid": false,
                "diagnostics": [staged_error(e, &stage.canonical).to_json()["error"]],
            }))
        }
    };
    check_mcp_manifest_authority(&doc)?;
    match load_model(&path) {
        Ok(model) => {
            check_mcp_model_authority(&model)?;
            let mut out = json!({
                "valid": true,
                "resources": model.resources.len(),
                "handlers": model.handlers.len(),
                "vars": model.vars.len(),
            });
            add_warnings(&mut out, &model.warnings);
            Ok(out)
        }
        Err(e) => Ok(json!({
            "valid": false,
            "diagnostics": [staged_error(e, &stage.canonical).to_json()["error"]],
        })),
    }
}

/// The load warnings `sinter validate` shows, in the same form (v1.20.0):
/// `warnings` only when there are any, at most [`MAX_VALIDATE_WARNINGS`], and
/// `warnings_omitted` with the number of the others.
fn add_warnings(doc: &mut Value, warnings: &[String]) {
    if warnings.is_empty() {
        return;
    }
    let shown: Vec<String> = warnings
        .iter()
        .take(crate::model::MAX_VALIDATE_WARNINGS)
        .map(|w| crate::diff::sanitize_line(w).to_string())
        .collect();
    let omitted = warnings.len() - shown.len();
    doc["warnings"] = json!(shown);
    if omitted > 0 {
        doc["warnings_omitted"] = json!(omitted);
    }
}

fn tool_inspect_manifest(args: &Value) -> Result<Value, ToolError> {
    let manifest = require_manifest(args)?;
    let (stage, path) = stage_manifest(manifest)?;
    check_staged_manifest(&path, &stage)?;
    let model = load_model(&path).map_err(|e| staged_error(e, &stage.canonical))?;
    check_mcp_model_authority(&model)?;
    let resources: Vec<Value> = model
        .resources
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "type": r.type_,
                "sensitive": r.sensitive || r.derived_sensitive,
                "depends_on": r.depends_on,
                "notify": r.notify,
                "has_when": r.when.is_some(),
                "loop_item": r.loop_item.is_some() || r.loop_index.is_some(),
            })
        })
        .collect();
    let handlers: Vec<Value> = model
        .handlers
        .iter()
        .map(|h| json!({ "id": h.id, "service": h.service, "sensitive": h.sensitive }))
        .collect();
    let vars: Vec<Value> = model
        .vars
        .values()
        .map(|v| json!({ "name": v.name, "sensitive": v.sensitive }))
        .collect();
    Ok(json!({
        "resources": resources,
        "handlers": handlers,
        "vars": vars,
        "counts": {
            "resources": model.resources.len(),
            "handlers": model.handlers.len(),
            "vars": model.vars.len(),
        },
    }))
}

fn tool_plan(args: &Value) -> Result<Value, ToolError> {
    let manifest = require_manifest(args)?;
    let target_name = args.get("target").and_then(Value::as_str).ok_or_else(|| {
        ToolError::invalid_request("missing or invalid required string parameter \"target\"")
    })?;
    // Supplied-facts planning only: each name selects a canned in-process
    // target snapshot. No SSH, no real host, no mutation (Mode::Plan).
    let fake = match target_name {
        "ubuntu2404" => FakeTarget::ubuntu2404(),
        "ubuntu2604" => FakeTarget::ubuntu2604(),
        "rocky9" => FakeTarget::rocky9(),
        "rocky10" => FakeTarget::rocky10(),
        other => {
            return Err(ToolError::invalid_request(format!(
                "unknown target \"{other}\" (supported: ubuntu2404, ubuntu2604, rocky9, rocky10)"
            )))
        }
    };
    let sudo = args.get("sudo").and_then(Value::as_bool).unwrap_or(false);
    let (stage, path) = stage_manifest(manifest)?;
    check_staged_manifest(&path, &stage)?;
    let model = load_model(&path).map_err(|e| staged_error(e, &stage.canonical))?;
    check_mcp_model_authority(&model)?;
    check_mcp_probe_scope(&model, None)?;
    let opts = RunOptions {
        mode: Mode::Plan,
        sudo,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(fake),
    };
    let engine = Engine::new(model, opts).map_err(|e| staged_error(e, &stage.canonical))?;
    let report = engine
        .run()
        .map_err(|e| staged_error(e, &stage.canonical))?;
    let mut out = plan_report_json(&report, false);
    out["mode"] = json!("plan");
    out["target"] = json!(target_name);
    Ok(out)
}

/// Shared RunReport → MCP JSON mapping for both plan surfaces. One
/// serialization path — no MCP-specific planning logic.
///
/// `redact_content` (F-02): for real-host output, a textual diff may carry
/// the observed target file body and/or the desired body — the caller's
/// `sensitive` flag must NOT control whether remote content is disclosed.
/// Host tools therefore collapse every `DiffBody::Text` to `Redacted`,
/// independent of resource sensitivity. Metadata-only `Summary` diffs
/// (mode/owner/state changes) remain visible.
pub(crate) fn plan_report_json(report: &RunReport, redact_content: bool) -> Value {
    let resources: Vec<Value> = report
        .resources
        .iter()
        .map(|r| {
            let mut v = json!({
                "id": r.id,
                "type": r.type_,
                "execution": r.execution.label(),
                "change": r.change.label(),
                "verification": r.verification.label(),
                "disposition": r.disposition.label(),
                "reason": r.reason,
                "unknown": r.unknown,
                "sensitive": r.sensitive,
                "diff": r.diff.as_ref().map(|d| match &d.body {
                    crate::result::DiffBody::Text { .. } if redact_content => {
                        json!({ "kind": "redacted" })
                    }
                    crate::result::DiffBody::Text { removed, added } => json!({
                        "kind": "text", "removed": removed, "added": added,
                    }),
                    crate::result::DiffBody::Summary { current, desired } => json!({
                        "kind": "summary", "current": current, "desired": desired,
                    }),
                    crate::result::DiffBody::Redacted => json!({ "kind": "redacted" }),
                }),
            });
            // v1.18.0 W1 (design §12.3): the condition record (result,
            // reason code, names; never a value), only where a `when` was
            // evaluated.
            if let Some(c) = report.conditions.get(&r.id) {
                let mut c = c.clone();
                c.sensitive = c.sensitive || r.sensitive;
                v["condition"] = c.to_json();
            }
            // v1.22.0 P2A-01, P2A-07: the recipe's install-resolution option
            // (a literal of the manifest, never host content), only where a
            // package resource has one. MCP has no command-line value.
            if let Some(o) = report.install_options.get(&r.id) {
                if let Some(u) = &o.install_weak_deps {
                    v["install_weak_deps"] = u.to_json();
                }
                if let Some(u) = &o.install_recommends {
                    v["install_recommends"] = u.to_json();
                }
            }
            // v1.22.0 Phase 2-D (OD-V0-1): what a package install also
            // changes, the same member as the CLI JSON report.
            if let Some(fx) = report.package_effects.get(&(r.id.clone(), r.loop_index)) {
                v["package_side_effects"] = fx.to_json();
            }
            v
        })
        .collect();
    let mut out = json!({
        "status": match report.status {
            crate::engine::AggregateStatus::Success => "success",
            crate::engine::AggregateStatus::PlanError => "plan_error",
            crate::engine::AggregateStatus::ApplyFailed => "apply_failed",
            crate::engine::AggregateStatus::Indeterminate => "indeterminate",
        },
        "facts": {
            "hostname": report.facts.hostname,
            "os_name": report.facts.os_name,
            "os_family": report.facts.os_family,
            "os_version": report.facts.os_version,
            "arch": report.facts.arch,
        },
        "fact_records": if redact_content {
            withhold_fact_values(report.facts.records_json())
        } else {
            report.facts.records_json()
        },
        "resources": resources,
        "handlers_pending": report.handlers_pending,
        "manager_reloads": crate::output::manager_reloads_json(report),
    });
    // v1.25.0: only an apply has them (the runner's report; a plan here takes
    // no lock and reads no record). What a client gets has no free text.
    if let Some(l) = report.host_lock.as_ref().filter(|l| l.notable()) {
        out["host_lock"] = l.to_json();
        if redact_content {
            out["host_lock"]["reason"] = Value::Null;
        }
    }
    if let Some(o) = report.handlers_owed.as_ref().filter(|o| o.notable()) {
        out["handlers_owed"] = o.to_json();
        if redact_content {
            out["handlers_owed"]["reason"] = Value::Null;
            for e in out["handlers_owed"]["entries"]
                .as_array_mut()
                .into_iter()
                .flatten()
            {
                e["reason"] = Value::Null;
            }
        }
    }
    // v1.22.0 P2C-F01: only when a program some resources need is missing,
    // so other documents are unchanged; never the SSH address.
    if !report.target_notices.is_empty() {
        out["target_notices"] = Value::Array(
            report
                .target_notices
                .iter()
                .map(|n| n.with_address_withheld().to_json())
                .collect(),
        );
    }
    out
}

/// The facts whose value a real-host MCP output never shows (v1.18.0 R0,
/// Owner decision OD-2 plan A, 2026-12-06): `boot.id`, a per-boot unique
/// identifier. `kernel.version` and `uptime_seconds` are shown as before.
const WITHHELD_FACTS: [crate::facts::FactName; 1] = [crate::facts::FactName::BootId];

/// v1.18.0 R0 (OD-2 plan A): the `fact_records` of a real-host MCP output
/// (`sinter_plan_host`, the Tunnel run result `sinter_get_run` reads): the
/// value of every withheld fact is removed and `"value_withheld": true`
/// is set; its name, source, generation, status (and the cause of an
/// unavailable fact) stay. No digest or other derived value replaces it.
/// Only this output changes: the facts the run holds, the CLI documents,
/// SR1's host identity and the approval digests are computed from the
/// collected records, never from this array. Idempotent (a run result
/// stored by an earlier build is masked again when it is read).
pub(crate) fn withhold_fact_values(mut records: Value) -> Value {
    if let Value::Array(entries) = &mut records {
        for e in entries.iter_mut() {
            let withheld = e
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| WITHHELD_FACTS.iter().any(|f| f.path() == n));
            if let (true, Value::Object(m)) = (withheld, e) {
                if m.remove("value").is_some()
                    || m.get("status").and_then(Value::as_str) == Some("ok")
                {
                    m.insert("value_withheld".into(), Value::Bool(true));
                }
            }
        }
    }
    records
}

// ---------------------------------------------------------------------------
// C2 tools — named-target read-only observation
// ---------------------------------------------------------------------------

/// Opaque profile names only — never connection details.
fn tool_list_targets(reg: &TargetRegistry) -> Result<Value, ToolError> {
    Ok(json!({ "targets": reg.names() }))
}

/// Plan a recipe against a preconfigured named SSH target. Read-only by
/// construction: Mode::Plan on a read-only TargetFs — mutation permits are
/// unobtainable and command resources never execute.
fn tool_plan_host(args: &Value, reg: &TargetRegistry) -> Result<Value, ToolError> {
    require_only(args, &["manifest", "target"])?;
    let manifest = require_manifest(args)?;
    let (stage, path) = stage_manifest(manifest)?;
    // Structural parse of the staged manifest (the only permitted controller
    // read), then the authority policy — before target resolution and before
    // the production loader, which post-policy can only touch the staged
    // file again.
    check_staged_manifest(&path, &stage)?;
    let (name, profile) = resolve_target(args, reg)?;
    let model = load_model(&path).map_err(|e| staged_error(e, &stage.canonical))?;
    check_mcp_model_authority(&model)?;
    check_mcp_probe_scope(&model, Some(&profile.probe_paths))?;
    let staged_at = stage.finish();
    let opts = RunOptions {
        mode: Mode::Plan,
        sudo: profile.sudo,
        target: TargetSpec {
            ssh: Some(profile.spec.clone()),
        },
        verbose: false,
        fault: None,
        fake_target: host_fake_target(),
    };
    let mut engine = Engine::new(model, opts).map_err(|e| host_error(e, &staged_at, profile))?;
    observe_host_engine(&mut engine);
    let report = engine
        .run()
        .map_err(|e| host_error(e, &staged_at, profile))?;
    observe_host_commands(&report.commands);
    // F-02: host boundary — file/template content never crosses to the
    // caller, regardless of the manifest's own sensitivity flags.
    let mut out = plan_report_json(&report, true);
    out["mode"] = json!("plan");
    out["target"] = json!(name);
    Ok(out)
}

/// Audit a named SSH target against a recipe via the production audit path:
/// Plan-mode (read-only) engine construction, then `run_audit`, which also
/// refuses any engine that could produce a mutation permit.
fn tool_audit_host(args: &Value, reg: &TargetRegistry) -> Result<Value, ToolError> {
    require_only(args, &["manifest", "target"])?;
    let manifest = require_manifest(args)?;
    let (stage, path) = stage_manifest(manifest)?;
    check_staged_manifest(&path, &stage)?;
    let (name, profile) = resolve_target(args, reg)?;
    let model = load_model(&path).map_err(|e| staged_error(e, &stage.canonical))?;
    check_mcp_model_authority(&model)?;
    check_mcp_probe_scope(&model, Some(&profile.probe_paths))?;
    let staged_at = stage.finish();
    let opts = RunOptions {
        mode: Mode::Plan,
        sudo: profile.sudo,
        target: TargetSpec {
            ssh: Some(profile.spec.clone()),
        },
        verbose: false,
        fault: None,
        fake_target: host_fake_target(),
    };
    // Re-audit N-01: an audit takes no backup and is not refused by the
    // backup secret boundary.
    let mut engine =
        Engine::new(model.for_audit(), opts).map_err(|e| host_error(e, &staged_at, profile))?;
    observe_host_engine(&mut engine);
    let report = run_audit(engine).map_err(|e| host_error(e, &staged_at, profile))?;
    observe_host_commands(&report.commands);
    let resources: Vec<Value> = report
        .resources
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "type": r.type_,
                "status": r.status.label(),
                "sensitive": r.sensitive,
                "details": r.details.iter().map(|d| json!({
                    "dimension": d.dimension,
                    "observed": d.observed,
                    "desired": d.desired,
                })).collect::<Vec<Value>>(),
                "reason": r.reason,
                "loop_index": r.loop_index,
            })
        })
        .collect();
    let s = &report.summary;
    let mut out = json!({
        "status": report.aggregate_label(),
        "target": name,
        "resources": resources,
        "summary": {
            "total": s.total,
            "compliant": s.compliant,
            "drifted": s.drifted,
            "not_auditable": s.not_auditable,
            "not_applicable": s.not_applicable,
            "errors": s.errors,
        },
    });
    // Only Sinter's own findings can be here: declared checks are refused.
    if let Some((list, counts)) = crate::output::audit_checks_json(&report) {
        out["checks"] = list;
        out["check_summary"] = counts;
    }
    // v1.22.0 P2D-F04: as in a plan, never the SSH address.
    if !report.target_notices.is_empty() {
        out["target_notices"] = Value::Array(
            report
                .target_notices
                .iter()
                .map(|n| n.with_address_withheld().to_json())
                .collect(),
        );
    }
    Ok(out)
}

// Test support for the host tools (tests only). In a build, the host tools
// always connect over SSH (`fake_target: None`) and observe nothing; the unit
// tests substitute a scripted target and read the engine's mode, whether it
// could produce a mutation permit, and the commands it sent.
#[cfg(not(test))]
fn host_fake_target() -> Option<FakeTarget> {
    None
}

#[cfg(not(test))]
fn observe_host_engine(_engine: &mut Engine) {}

#[cfg(not(test))]
fn observe_host_commands(_commands: &[crate::executor::CommandRecord]) {}

#[cfg(test)]
fn host_fake_target() -> Option<FakeTarget> {
    boundary_tests::take_fake()
}

#[cfg(test)]
fn observe_host_engine(engine: &mut Engine) {
    boundary_tests::record_engine(engine);
}

#[cfg(test)]
fn observe_host_commands(commands: &[crate::executor::CommandRecord]) {
    boundary_tests::record_commands(commands);
}

// ---------------------------------------------------------------------------
// Registry + protocol
// ---------------------------------------------------------------------------

/// The complete C1+C2 tool surface. The allowlist test in tests/mcp.rs
/// asserts this exact set — no mutation-capable tool may ever appear here.
pub fn tool_names() -> Vec<&'static str> {
    vec![
        "sinter_get_version",
        "sinter_classify_platform",
        "sinter_validate_manifest",
        "sinter_inspect_manifest",
        "sinter_plan",
        "sinter_list_targets",
        "sinter_plan_host",
        "sinter_audit_host",
    ]
}

fn tools() -> Vec<Value> {
    let mut tools = vec![
        json!({
            "name": "sinter_get_version",
            "description": "Return the Sinter version and read-only capability statement.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
        }),
        json!({
            "name": "sinter_classify_platform",
            "description": "Classify a target platform from its /etc/os-release content using Sinter's authoritative platform model (family detection, package-backend selection).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "os_release": { "type": "string", "description": "Raw /etc/os-release content." },
                    "arch": { "type": "string", "description": "Machine architecture (default x86_64)." },
                    "hostname": { "type": "string", "description": "Optional hostname label." }
                },
                "required": ["os_release"],
                "additionalProperties": false
            },
        }),
        json!({
            "name": "sinter_validate_manifest",
            "description": "Validate a Sinter recipe (YAML or TOML) with the authoritative parser/validator. Returns valid plus structured diagnostics. Never applies anything.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "manifest": { "type": "string", "description": "Full recipe text (YAML or TOML)." }
                },
                "required": ["manifest"],
                "additionalProperties": false
            },
        }),
        json!({
            "name": "sinter_inspect_manifest",
            "description": "Return deterministic structural facts about a recipe: resource identities, types, dependencies, notifications, sensitivity flags, handlers, and variables. Values are never returned.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "manifest": { "type": "string", "description": "Full recipe text (YAML or TOML)." }
                },
                "required": ["manifest"],
                "additionalProperties": false
            },
        }),
        json!({
            "name": "sinter_plan",
            "description": "Plan a recipe against a supplied-facts target snapshot (canned in-process platforms: ubuntu2404, ubuntu2604, rocky9, rocky10). Pure: no SSH, no real host, no mutation — Mode::Plan only.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "manifest": { "type": "string", "description": "Full recipe text (YAML or TOML)." },
                    "target": {
                        "type": "string",
                        "enum": ["ubuntu2404", "ubuntu2604", "rocky9", "rocky10"],
                        "description": "Supplied-facts target snapshot name."
                    },
                    "sudo": { "type": "boolean", "description": "Model passwordless sudo (default false)." }
                },
                "required": ["manifest", "target"],
                "additionalProperties": false
            },
        }),
        json!({
            "name": "sinter_list_targets",
            "description": "List the opaque names of administrator-configured SSH target profiles. Returns names only — never connection details.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
        }),
        json!({
            "name": "sinter_plan_host",
            "description": "Plan a recipe against a named administrator-configured SSH target. Read-only observation only (Mode::Plan): no mutation, no command-resource execution. The target is an opaque profile name — connection details cannot be supplied.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "manifest": { "type": "string", "description": "Full recipe text (YAML or TOML)." },
                    "target": { "type": "string", "description": "Named target profile from sinter_list_targets." }
                },
                "required": ["manifest", "target"],
                "additionalProperties": false
            },
        }),
        json!({
            "name": "sinter_audit_host",
            "description": "Audit whether a named administrator-configured SSH target currently satisfies a recipe. Read-only: no mutation, no command-resource execution. The target is an opaque profile name — connection details cannot be supplied.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "manifest": { "type": "string", "description": "Full recipe text (YAML or TOML)." },
                    "target": { "type": "string", "description": "Named target profile from sinter_list_targets." }
                },
                "required": ["manifest", "target"],
                "additionalProperties": false
            },
        }),
    ];
    // The whole tool surface is read-only by design (no apply/execute/install
    // tool exists), so every tool carries the same MCP annotations: nothing
    // outside the conversation is changed, nothing is destroyed, and host
    // access is bounded to administrator-configured named targets rather than
    // the open world.
    for tool in &mut tools {
        tool["annotations"] = json!({
            "readOnlyHint": true,
            "destructiveHint": false,
            "openWorldHint": false,
        });
    }
    tools
}

/// Every tool name `sinter mcp` can serve: the eight read-only tools and
/// the operate tools (for validating `--allow-tools` and `[mcp] tools`).
pub fn all_tool_names() -> Vec<&'static str> {
    let mut v = tool_names();
    v.extend_from_slice(crate::operate::tools::NAMES);
    v
}

/// Tool allowlist of a server (ADR 0007 `--allow-tools`); `None`: all tools.
pub type ToolAllowlist = std::collections::BTreeSet<String>;

/// Parse `--allow-tools`: at least one name, every name a tool `sinter mcp`
/// has, none twice. An unknown name stops start-up (fail closed).
pub fn parse_allowlist(names: &[String]) -> Result<ToolAllowlist, SinterError> {
    let known = all_tool_names();
    let mut out = ToolAllowlist::new();
    if names.is_empty() || names.iter().any(|n| n.is_empty()) {
        return Err(SinterError::schema(
            "--allow-tools needs at least one tool name",
        ));
    }
    for n in names {
        if !known.contains(&n.as_str()) {
            return Err(SinterError::schema(
                "--allow-tools names a tool sinter mcp does not have",
            ));
        }
        if !out.insert(n.clone()) {
            return Err(SinterError::schema("--allow-tools names a tool twice"));
        }
    }
    Ok(out)
}

/// The tool list of a server: the eight read-only tools, plus the operate
/// tools when the operate profile is active (ADR 0005 §4.1), narrowed to the
/// allowlist when one is set (ADR 0007).
pub(crate) fn tools_for(
    operate: Option<&crate::operate::tools::OperateContext>,
    allow: Option<&ToolAllowlist>,
) -> Vec<Value> {
    let mut t = tools();
    if operate.is_some() {
        t.extend(crate::operate::tools::definitions());
    }
    if let Some(a) = allow {
        t.retain(|d| d["name"].as_str().is_some_and(|n| a.contains(n)));
    }
    t
}

/// Whether `name` is a tool of this server: a tool it has and, with an
/// allowlist, one that the allowlist names. Checked on every call, so a
/// tool that is not listed cannot be called either.
pub(crate) fn tool_known(
    operate: Option<&crate::operate::tools::OperateContext>,
    allow: Option<&ToolAllowlist>,
    name: &str,
) -> bool {
    (tool_names().contains(&name)
        || (operate.is_some() && crate::operate::tools::NAMES.contains(&name)))
        && allow.is_none_or(|a| a.contains(name))
}

/// Call a tool of this server.
fn call_tool_state(
    name: &str,
    args: &Value,
    reg: &TargetRegistry,
    operate: Option<&crate::operate::tools::OperateContext>,
) -> Result<Value, ToolError> {
    match operate {
        Some(ctx) if crate::operate::tools::NAMES.contains(&name) => {
            crate::operate::tools::call(ctx, reg, name, args).map_err(|e| ToolError {
                category: e.category,
                kind: None,
                message: e.message,
            })
        }
        _ => call_tool(name, args, reg),
    }
}

fn call_tool(name: &str, args: &Value, reg: &TargetRegistry) -> Result<Value, ToolError> {
    match name {
        "sinter_get_version" => tool_get_version(),
        "sinter_classify_platform" => tool_classify_platform(args),
        "sinter_validate_manifest" => tool_validate_manifest(args),
        "sinter_inspect_manifest" => tool_inspect_manifest(args),
        "sinter_plan" => tool_plan(args),
        "sinter_list_targets" => tool_list_targets(reg),
        "sinter_plan_host" => tool_plan_host(args, reg),
        "sinter_audit_host" => tool_audit_host(args, reg),
        _ => Err(ToolError::invalid_request(format!("unknown tool: {name}"))),
    }
}

fn result_text(v: &Value) -> Value {
    json!({
        "content": [{ "type": "text", "text": serde_json::to_string_pretty(v).unwrap_or_default() }],
        "isError": false,
    })
}

fn result_error(e: &ToolError) -> Value {
    json!({
        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&e.to_json()).unwrap_or_default() }],
        "isError": true,
    })
}

/// Handle one decoded JSON-RPC message. Returns Some(response) for requests,
/// None for notifications.
#[cfg(test)]
fn handle(msg: &Value, reg: &TargetRegistry) -> Option<Value> {
    handle_with(msg, reg, None, None)
}

fn handle_with(
    msg: &Value,
    reg: &TargetRegistry,
    operate: Option<&crate::operate::tools::OperateContext>,
    allow: Option<&ToolAllowlist>,
) -> Option<Value> {
    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let is_request = id.is_some();

    let response = |result: Value| {
        id.clone()
            .map(|i| json!({ "jsonrpc": "2.0", "id": i, "result": result }))
    };
    let error = |code: i64, message: &str| {
        id.clone().map(
            |i| json!({ "jsonrpc": "2.0", "id": i, "error": { "code": code, "message": message } }),
        )
    };

    match method {
        "initialize" => response(json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": { "name": "sinter-mcp", "version": env!("CARGO_PKG_VERSION") },
        })),
        "ping" => response(json!({})),
        "tools/list" => response(json!({ "tools": tools_for(operate, allow) })),
        // Without an id nobody gets the answer: such a message calls nothing,
        // as on the modern path.
        "tools/call" if !is_request => None,
        "tools/call" => {
            let params = msg.get("params").cloned().unwrap_or(Value::Null);
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            if name.is_empty() || !tool_known(operate, allow, name) {
                return error(-32602, "invalid params: unknown or missing tool name");
            }
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            if !args.is_object() {
                return error(-32602, "invalid params: \"arguments\" must be an object");
            }
            match call_tool_state(name, &args, reg, operate) {
                Ok(v) => response(result_text(&v)),
                Err(e) => response(result_error(&e)),
            }
        }
        // Client lifecycle notifications: acknowledged, never answered.
        m if m.starts_with("notifications/") => None,
        _ => {
            if is_request {
                error(-32601, &format!("method not found: {method}"))
            } else {
                None
            }
        }
    }
}

/// Serve MCP over stdio until EOF with the legacy+modern protocol and no
/// Skills. See [`serve_with`].
pub fn serve(targets: TargetRegistry) -> Result<(), SinterError> {
    serve_with(modern::ServerState {
        targets,
        skills: None,
        operate: None,
        allowed_tools: None,
    })
}

/// JSON-RPC 2.0 "Invalid Request" (-32600) for a message that is not a
/// request or notification object: not an object, or without a string
/// `method`. Same answer on both protocol eras. `Some(None)`: malformed but
/// carries no `id` (nothing to answer); `None`: well-formed.
fn malformed(msg: &Value) -> Option<Option<Value>> {
    let obj = match msg.as_object() {
        Some(o) => o,
        None => {
            return Some(Some(json!({
                "jsonrpc": "2.0", "id": Value::Null,
                "error": { "code": -32600, "message": "invalid request" }
            })))
        }
    };
    if obj.get("method").is_some_and(Value::is_string) {
        return None;
    }
    let id = obj.get("id")?;
    let id = if id.is_string() || id.is_number() {
        id.clone()
    } else {
        Value::Null
    };
    Some(Some(json!({
        "jsonrpc": "2.0", "id": id,
        "error": { "code": -32600, "message": "invalid request: method must be a string" }
    })))
}

/// Process one decoded message (or batch) and return the frames to write:
/// notifications emitted by the request first, then its response.
pub fn process_frame(msg: Value, state: &modern::ServerState) -> Vec<Value> {
    let mut frames = Vec::new();
    if !msg.is_array() {
        if let Some(reply) = malformed(&msg) {
            frames.extend(reply);
            return frames;
        }
    }
    match msg {
        // MCP 2025-03-26: receivers MUST accept JSON-RPC batches (legacy
        // only; a modern request inside a batch is refused).
        Value::Array(items) => {
            if items.is_empty() {
                frames.push(json!({
                    "jsonrpc": "2.0", "id": Value::Null,
                    "error": { "code": -32600, "message": "invalid request: empty batch" }
                }));
            } else {
                let mut responses = Vec::new();
                for item in &items {
                    if let Some(reply) = malformed(item) {
                        responses.extend(reply);
                    } else if modern::is_modern(item) {
                        if let Some(r) = modern::batch_refusal(item) {
                            responses.push(r);
                        }
                    } else if let Some(r) = handle_with(
                        item,
                        &state.targets,
                        state.operate.as_ref(),
                        state.allowed_tools.as_ref(),
                    ) {
                        responses.push(r);
                    }
                }
                if !responses.is_empty() {
                    frames.push(Value::Array(responses));
                }
            }
        }
        msg if modern::is_modern(&msg) => {
            let mut emitted = Vec::new();
            let reply = modern::handle(&msg, state, &mut |n| emitted.push(n));
            frames.extend(emitted);
            frames.extend(reply);
        }
        msg => frames.extend(handle_with(
            &msg,
            &state.targets,
            state.operate.as_ref(),
            state.allowed_tools.as_ref(),
        )),
    }
    frames
}

/// Serve MCP over stdio until EOF. Protocol frames only on stdout.
/// `state.targets` is the immutable named-target registry loaded at startup
/// (empty when `--targets-file` was not given — host tools then fail
/// closed as unknown target); `state.skills` is `Some` when the Skills
/// extension is enabled.
/// Upper bound on one JSON-RPC message (one stdio line). Larger lines are
/// discarded up to their newline and answered with -32600; memory use stays
/// bounded whatever the client sends.
pub const MAX_MESSAGE_BYTES: usize = 8 * 1024 * 1024;

/// One line read with [`read_bounded_line`].
#[derive(Debug, PartialEq, Eq)]
pub enum BoundedLine {
    Line(String),
    TooLarge,
    /// Not UTF-8: treated like the previous `lines()` error (stop serving).
    NotUtf8,
}

/// Read one `\n`-terminated line of at most `cap` bytes; `None` at EOF.
pub fn read_bounded_line<R: BufRead>(
    r: &mut R,
    cap: usize,
) -> std::io::Result<Option<BoundedLine>> {
    let mut buf = Vec::new();
    let mut too_large = false;
    let mut saw_any = false;
    loop {
        let chunk = r.fill_buf()?;
        if chunk.is_empty() {
            if !saw_any {
                return Ok(None);
            }
            break;
        }
        saw_any = true;
        let (take, done) = match chunk.iter().position(|b| *b == b'\n') {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        if !too_large {
            if buf.len() + take > cap.saturating_add(1) {
                too_large = true;
                buf.clear();
            } else {
                buf.extend_from_slice(&chunk[..take]);
            }
        }
        r.consume(take);
        if done {
            break;
        }
    }
    if too_large {
        return Ok(Some(BoundedLine::TooLarge));
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }
    Ok(Some(match String::from_utf8(buf) {
        Ok(s) => BoundedLine::Line(s),
        Err(_) => BoundedLine::NotUtf8,
    }))
}

pub fn serve_with(state: modern::ServerState) -> Result<(), SinterError> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut input = stdin.lock();
    loop {
        let line = match read_bounded_line(&mut input, MAX_MESSAGE_BYTES) {
            Ok(None) => break,
            Ok(Some(BoundedLine::Line(l))) => l,
            Ok(Some(BoundedLine::TooLarge)) => {
                let s = serde_json::to_string(&json!({
                    "jsonrpc": "2.0", "id": Value::Null,
                    "error": { "code": -32600, "message": "invalid request: message too large" }
                }))
                .map_err(|e| SinterError::unknown(format!("json encode: {e}")))?;
                writeln!(out, "{s}").map_err(|e| SinterError::unknown(format!("stdout: {e}")))?;
                out.flush()
                    .map_err(|e| SinterError::unknown(format!("stdout: {e}")))?;
                continue;
            }
            Ok(Some(BoundedLine::NotUtf8)) => {
                eprintln!("sinter-mcp: stdin error: stream did not contain valid UTF-8");
                break;
            }
            Err(e) => {
                eprintln!("sinter-mcp: stdin error: {e}");
                break;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let frames = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => process_frame(msg, &state),
            Err(_) => vec![json!({
                "jsonrpc": "2.0", "id": Value::Null,
                "error": { "code": -32700, "message": "parse error" }
            })],
        };
        for r in frames {
            let s = serde_json::to_string(&r)
                .map_err(|e| SinterError::unknown(format!("json encode: {e}")))?;
            writeln!(out, "{s}").map_err(|e| SinterError::unknown(format!("stdout: {e}")))?;
            out.flush()
                .map_err(|e| SinterError::unknown(format!("stdout: {e}")))?;
        }
    }
    Ok(())
}

#[path = "mcp_modern.rs"]
pub mod modern;

#[cfg(test)]
#[path = "mcp_boundary_tests.rs"]
mod boundary_tests;

#[cfg(test)]
#[path = "mcp_modern_tests.rs"]
mod modern_tests;

#[cfg(test)]
mod tests {
    use super::*;

    const MINI: &str = "version: 1\nresources:\n  - id: a\n    type: file\n    with:\n      path: /etc/a\n      content: x\n";

    #[cfg(unix)]
    #[test]
    fn stage_permissions_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let (stage, path) = stage_manifest(MINI).unwrap();
        let dm = std::fs::metadata(&stage.canonical)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let fm = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dm, 0o700, "stage dir mode {dm:o}");
        assert_eq!(fm, 0o600, "manifest mode {fm:o}");
    }

    #[test]
    fn stage_names_are_unique_and_unpredictable() {
        let (a, _) = stage_manifest(MINI).unwrap();
        let (b, _) = stage_manifest(MINI).unwrap();
        assert_ne!(a.canonical, b.canonical);
    }

    #[test]
    fn staged_manifest_refuses_existing_entry() {
        // Simulate the pre-staging attack: the recipe path already exists —
        // here as a symlink pointing at a victim file. create_new must fail
        // rather than follow it.
        let (stage, path) = {
            let (s, _) = stage_manifest(MINI).unwrap();
            let p = s.canonical.join("recipe.yaml");
            std::fs::remove_file(&p).unwrap();
            (s, p)
        };
        let victim = stage.canonical.join("victim");
        std::fs::write(&victim, "do not touch").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&victim, &path).unwrap();
        #[cfg(not(unix))]
        std::fs::write(&path, "planted").unwrap();
        assert!(stage.write_manifest("version: 1\n").is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "do not touch");
    }

    #[test]
    fn stage_removed_on_drop() {
        let dir = {
            let (stage, _) = stage_manifest(MINI).unwrap();
            stage.canonical.clone()
        };
        assert!(!dir.exists(), "stage dir must be removed on drop");
    }

    /// Z-2: a `when` with deeply nested `!` or parentheses, sent by an AI
    /// client in a manifest of up to 4 MiB, is a deterministic invalid-manifest
    /// diagnostic of the read-only validate tool, not a stack overflow. Runs
    /// on a small stack so unbounded recursion would abort the test.
    #[test]
    fn deep_when_in_a_manifest_is_a_diagnostic_not_a_crash() {
        let cases = [
            "!".repeat(33) + "true",
            "!".repeat(1_000_000) + "true",
            format!("{}true{}", "(".repeat(33), ")".repeat(33)),
            format!("{}true{}", "(".repeat(1_000_000), ")".repeat(1_000_000)),
        ];
        for when in cases {
            let manifest = format!("{MINI}    when: \"{when}\"\n");
            assert!(manifest.len() <= MAX_MANIFEST_BYTES);
            let out = std::thread::Builder::new()
                .stack_size(512 * 1024)
                .spawn(move || tool_validate_manifest(&json!({ "manifest": manifest })))
                .unwrap()
                .join()
                .expect("validate must not overflow the stack")
                .expect("an invalid when is a diagnostic, not a tool error");
            assert_eq!(out["valid"], json!(false), "{out}");
            let text = out.to_string();
            assert!(
                text.contains("expression_too_deep") || text.contains("expression_too_long"),
                "{text}"
            );
        }
        // Depth 32 is still a valid manifest.
        let ok = format!("{MINI}    when: \"{}true\"\n", "!".repeat(32));
        let out = tool_validate_manifest(&json!({ "manifest": ok })).unwrap();
        assert_eq!(out["valid"], json!(true), "{out}");
    }

    /// M-1: a list variable of `n` strings, as YAML.
    fn list_var(name: &str, n: usize) -> String {
        let items: Vec<String> = (0..n).map(|i| format!("v{i}")).collect();
        format!("  {name}:\n    value: [{}]\n", items.join(", "))
    }

    #[test]
    fn many_expressions_over_a_large_value_exhaust_the_load_budget() {
        // Each `"zz" in vars.big` scans 9,000 elements: within one
        // expression's step limit, but 1,000 of them pass the total budget of
        // one load. Before M-1 this manifest was valid.
        let mut m = format!("version: 1\nvars:\n{}resources:\n", list_var("big", 9_000));
        for i in 0..1_000 {
            m.push_str(&format!(
                "  - id: r{i}\n    type: file\n    with:\n      path: \"/x/{{{{ \\\"zz\\\" in vars.big }}}}/r{i}\"\n      content: x\n"
            ));
        }
        assert!(m.len() <= MAX_MANIFEST_BYTES);
        let out = tool_validate_manifest(&json!({ "manifest": m })).unwrap();
        assert_eq!(out["valid"], json!(false), "{out}");
        let text = out.to_string();
        assert!(text.contains("evaluation_limit"), "{text}");
        assert!(text.contains("total evaluation work"), "{text}");
    }

    /// v1.20.0: a value refused before anything is contacted is named by
    /// resource and field in every tool's answer, never shown.
    #[test]
    fn a_refused_static_value_is_never_in_an_answer() {
        const CANARY: &str = "MCP-SV-CANARY-NOT-REAL";
        for (resource, why) in [
            (
                "sensitive: true\n    with: { name: a, state: \"{{ item.s }}\" }",
                "details redacted",
            ),
            (
                "with: { name: a, state: \"{{ item.s }}\" }",
                "service state must resolve",
            ),
            (
                "with: { name: a, state: \"{{ vars.s }}\" }",
                "details redacted",
            ),
        ] {
            let m = format!("version: 1\nvars:\n  s: {{ value: {CANARY}, sensitive: true }}\nresources:\n  - id: r\n    type: service\n    loop: [{{ s: {CANARY} }}]\n    {resource}\n");
            let args = json!({ "manifest": m, "target": "rocky9" });
            let out = tool_validate_manifest(&args).unwrap();
            assert_eq!(out["valid"], json!(false), "{out}");
            let text = out.to_string();
            assert!(text.contains("r[0]") && text.contains(why), "{text}");
            assert!(!text.contains(CANARY), "{text}");
            for e in [
                tool_inspect_manifest(&args).unwrap_err(),
                tool_plan(&args).unwrap_err(),
            ] {
                let text = format!("{e:?}");
                assert!(text.contains(why) && !text.contains(CANARY), "{text}");
            }
        }
    }

    /// v1.20.0 (I-02, I-04): the load warnings are in the validate answer,
    /// only when there are any; `valid` and the counts do not change.
    #[test]
    fn validate_reports_the_load_warnings() {
        let plain = format!("{MINI}\n");
        let out = tool_validate_manifest(&json!({ "manifest": plain })).unwrap();
        assert_eq!(out["valid"], json!(true), "{out}");
        assert!(
            out.get("warnings").is_none() && out.get("warnings_omitted").is_none(),
            "{out}"
        );

        let mut m = String::from("version: 1\nresources:\n  - { id: e, type: package, loop: [], with: { name: a, state: present } }\n");
        for i in 0..52 {
            m.push_str(&format!("  - {{ id: p{i}, type: package, depends_on: [e], with: {{ name: a, state: present }} }}\n"));
        }
        let out = tool_validate_manifest(&json!({ "manifest": m })).unwrap();
        assert_eq!(
            (&out["valid"], &out["resources"]),
            (&json!(true), &json!(52)),
            "{out}"
        );
        assert_eq!(out["warnings"].as_array().unwrap().len(), 50);
        assert_eq!(out["warnings_omitted"], json!(2));
        assert!(
            out["warnings"][0]
                .as_str()
                .unwrap()
                .contains("names the loop e, which has no items"),
            "{out}"
        );
    }

    /// A correct recipe that needs more evaluation than the static checks
    /// may spend, but less than a load may, stays valid and says so. Its
    /// `when` is evaluated by the checks and by no load before v1.20.0.
    #[test]
    fn a_large_recipe_stays_valid_and_names_what_was_not_checked() {
        let mut m = format!(
            "version: 1\nvars:\n  s: {{ value: CANARY-NOT-REAL, sensitive: true }}\n{}resources:\n",
            list_var("big", 9_000)
        );
        for i in 0..1_200 {
            m.push_str(&format!(
                "  - id: r{i}\n    type: service\n    when: \"!(\\\"zz\\\" in vars.big)\"\n    with: {{ name: \"a{i}\", state: \"{{{{ vars.s }}}}\" }}\n"
            ));
        }
        let only_good = m.replace("{{ vars.s }}", "running");
        let out = tool_validate_manifest(&json!({ "manifest": only_good })).unwrap();
        assert_eq!(
            (&out["valid"], &out["resources"]),
            (&json!(true), &json!(1_200)),
            "{out}"
        );
        let w = out["warnings"].as_array().unwrap();
        assert_eq!(w.len(), 1, "{out}");
        let w = w[0].as_str().unwrap();
        assert!(
            w.starts_with("static_checks_deferred: ") && !w.contains("zz"),
            "{w}"
        );
        // What was checked and is wrong is refused, with the same note and no value.
        let out = tool_validate_manifest(&json!({ "manifest": m }))
            .unwrap()
            .to_string();
        assert!(
            out.contains("\"valid\":false") && out.contains("static_checks_deferred"),
            "{out}"
        );
        assert!(!out.contains("CANARY"), "{out}");
    }

    #[test]
    fn many_references_to_a_large_value_stay_cheap_in_validate() {
        // The audit's shape, scaled: 2,000 `length(vars.big)` over a list of
        // 200,000 elements. A reference no longer copies the value, so this
        // is valid and well inside the budget (copying would need 4e8 units).
        let items = vec!["0"; 200_000].join(",");
        let mut m = format!("version: 1\nvars:\n  big:\n    value: [{items}]\nresources:\n");
        let ten = "{{length(vars.big)}}".repeat(10);
        for i in 0..200 {
            m.push_str(&format!(
                "  - id: r{i}\n    type: file\n    with:\n      path: \"/x/{ten}/r{i}\"\n      content: x\n"
            ));
        }
        assert!(m.len() <= MAX_MANIFEST_BYTES);
        let out = tool_validate_manifest(&json!({ "manifest": m })).unwrap();
        assert_eq!(out["valid"], json!(true), "{out}");
    }

    #[test]
    fn many_when_expressions_over_a_large_value_exhaust_the_plan_budget() {
        // The same through `when` in sinter_plan: the load is cheap (a when
        // is parsed, not evaluated, at load); the plan run's budget stops it.
        let mut m = format!("version: 1\nvars:\n{}resources:\n", list_var("big", 9_000));
        for i in 0..1_000 {
            m.push_str(&format!(
                "  - id: r{i}\n    type: file\n    when: \"\\\"zz\\\" in vars.big\"\n    with:\n      path: /x/r{i}\n      content: x\n"
            ));
        }
        let r = tool_plan(&json!({ "manifest": m, "target": "rocky9" }));
        let e = r.expect_err("the plan run must stop at the total budget");
        assert_eq!(e.category, "plan_error", "{e:?}");
        assert!(
            e.message
                .contains("when evaluation error: evaluation_limit:")
                && e.message.contains("total evaluation work"),
            "{e:?}"
        );
    }

    /// v1.18.0 W1: the read-only MCP plan records each evaluated `when`
    /// (`condition`), reads resource results like the CLI plan, and records
    /// a run-time `when` error per resource (OD-W2) instead of failing.
    #[test]
    fn the_mcp_plan_records_conditions_and_resource_results() {
        let m = "version: 1\nvars:\n  l:\n    value: [1]\nresources:\n  - id: a\n    type: package\n    with: { name: pa, state: present }\n  - id: b\n    type: package\n    depends_on: [a]\n    when: resources.a.changed\n    with: { name: pb, state: present }\n  - id: c\n    type: package\n    when: vars.l[3] == 1\n    with: { name: pc, state: present }\n";
        let out = tool_plan(&json!({ "manifest": m, "target": "rocky9" })).unwrap();
        let res = out["resources"].as_array().unwrap();
        let by = |id: &str| res.iter().find(|r| r["id"] == id).unwrap().clone();
        assert!(by("a").get("condition").is_none(), "{out}");
        assert_eq!(by("b")["condition"]["result"], json!("true"), "{out}");
        assert_eq!(
            by("b")["condition"]["inputs"],
            json!(["resources.a.changed"]),
            "{out}"
        );
        assert_eq!(by("c")["condition"]["result"], json!("error"), "{out}");
        assert_eq!(out["status"], json!("plan_error"), "{out}");
    }

    #[test]
    fn many_when_references_to_a_large_value_stay_cheap_in_plan() {
        let items = vec!["0"; 200_000].join(",");
        let mut m = format!("version: 1\nvars:\n  big:\n    value: [{items}]\nresources:\n");
        for i in 0..300 {
            m.push_str(&format!(
                "  - id: r{i}\n    type: package\n    when: \"length(vars.big) > 0 && length(vars.big) < 300000\"\n    with:\n      name: p{i}\n      state: present\n"
            ));
        }
        let out = tool_plan(&json!({ "manifest": m, "target": "rocky9" })).unwrap();
        assert_eq!(
            out["status"],
            json!("success"),
            "{}",
            out.to_string().chars().take(2000).collect::<String>()
        );
    }

    /// RECHECK R-1: `vars.big in vars.e` with `e: []`.
    fn empty_list_manifest(n: usize, when: bool) -> String {
        let items = vec!["0"; 200_000].join(",");
        let mut m = format!(
            "version: 1\nvars:\n  big:\n    value: [{items}]\n  e:\n    value: []\nresources:\n"
        );
        for i in 0..n {
            if when {
                m.push_str(&format!(
                    "  - id: r{i}\n    type: package\n    when: \"vars.big in vars.e\"\n    with:\n      name: p{i}\n      state: present\n"
                ));
            } else {
                m.push_str(&format!(
                    "  - id: r{i}\n    type: file\n    with:\n      path: \"/x/{{{{vars.big in vars.e}}}}/r{i}\"\n      content: x\n"
                ));
            }
        }
        m
    }

    #[test]
    fn a_large_needle_against_an_empty_list_exhausts_the_load_budget() {
        // Each evaluation measures a 200,000-element left side: 200 of them
        // pass the total budget of one load. On 7b29a06 this was valid.
        let out = tool_validate_manifest(&json!({ "manifest": empty_list_manifest(200, false) }))
            .unwrap();
        assert_eq!(out["valid"], json!(false), "{out}");
        let text = out.to_string();
        assert!(
            text.contains("evaluation_limit") && text.contains("total evaluation work"),
            "{text}"
        );
    }

    #[test]
    fn a_large_needle_against_an_empty_list_exhausts_the_plan_budget() {
        let e =
            tool_plan(&json!({ "manifest": empty_list_manifest(200, true), "target": "rocky9" }))
                .expect_err("the plan run must stop at the total budget");
        assert_eq!(e.category, "plan_error", "{e:?}");
        assert!(
            e.message
                .contains("when evaluation error: evaluation_limit:")
                && e.message.contains("total evaluation work"),
            "{e:?}"
        );
    }

    #[test]
    fn a_large_with_looped_over_many_items_is_refused_in_validate() {
        // RECHECK R-3: 1 MB of content looped over 400 items would copy
        // 400 MB; the load refuses it before copying.
        let content = "x".repeat(1_000_000);
        let items: Vec<String> = (0..400).map(|i| format!("i{i}")).collect();
        let m = format!(
            "version: 1\nresources:\n  - id: f\n    type: file\n    loop: [{}]\n    with:\n      path: \"/x/{{{{ item }}}}\"\n      content: {content}\n",
            items.join(", ")
        );
        assert!(m.len() <= MAX_MANIFEST_BYTES);
        let out = tool_validate_manifest(&json!({ "manifest": m })).unwrap();
        assert_eq!(
            out["valid"],
            json!(false),
            "{}",
            out.to_string().chars().take(300).collect::<String>()
        );
        assert!(
            out.to_string().contains("loop_expansion_limit"),
            "{}",
            out.to_string().chars().take(300).collect::<String>()
        );
    }

    #[test]
    fn concurrent_staging_does_not_collide() {
        let mut handles = Vec::new();
        for _ in 0..8 {
            handles.push(std::thread::spawn(|| {
                let (stage, path) = stage_manifest(MINI).unwrap();
                assert!(path.exists());
                stage.canonical.clone()
            }));
        }
        let dirs: Vec<PathBuf> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let mut uniq = dirs.clone();
        uniq.sort();
        uniq.dedup();
        assert_eq!(dirs.len(), uniq.len(), "stage dirs must be unique");
    }

    #[test]
    fn redaction_covers_whole_stage_dir() {
        let (stage, _path) = stage_manifest(MINI).unwrap();
        let dir = stage.canonical.display().to_string();
        let err = |m: &str| staged_error(SinterError::schema(m), &stage.canonical).message;
        // Manifest entry itself keeps the logical name.
        assert_eq!(err(&format!("{dir}/recipe.yaml: bad")), "recipe: bad");
        // Other staged-relative paths become recipe:/<rel>.
        assert_eq!(
            err(&format!("{dir}/missing.tpl: not found")),
            "recipe:/missing.tpl: not found"
        );
        assert_eq!(
            err(&format!("{dir}/sub/dir/x.yaml: missing")),
            "recipe:/sub/dir/x.yaml: missing"
        );
        // Unrelated paths are untouched.
        let untouched = "/home/user/elsewhere: nope";
        assert_eq!(err(untouched), untouched);
        // Bare dir also collapses.
        assert!(!err(&format!("inside {dir} boom")).contains(&dir));
    }

    // -----------------------------------------------------------------------
    // C2 R1: F-01 source rejection, F-02 content redaction, F-03 overlap-safe
    // profile redaction
    // -----------------------------------------------------------------------

    fn sentinel_profile() -> TargetProfile {
        TargetProfile {
            spec: crate::engine::SshSpec {
                host: "LEAK".to_string(),
                port: 22,
                user: "LEAK-admin".to_string(),
                known_hosts: PathBuf::from("/tmp/secret"),
                identity_files: vec![PathBuf::from("/tmp/secret/key")],
                ..Default::default()
            },
            sudo: false,
            probe_paths: Vec::new(),
        }
    }

    /// Structural-policy unit tests: build a `Document` with the same
    /// production parser the loader uses, then run the host authority check.
    fn host_doc(manifest: &str) -> Document {
        let root = crate::yaml::parse_yaml(manifest).unwrap();
        document_from_value_test(root)
    }

    fn document_from_value_test(root: crate::value::Value) -> Document {
        crate::document::document_from_value(root, Path::new("recipe.yaml"), "recipe")
            .expect("test manifest must parse")
    }

    #[test]
    fn r2_source_rejected_in_every_key_spelling() {
        // The policy sees parsed structure, so all YAML spellings of the
        // `source` key are equivalent.
        for spelling in [
            "source: /x",           // plain
            "\"source\": /x",       // double-quoted
            "'source': /x",         // single-quoted
            "? source\n      : /x", // explicit key
            "!!str source: /x",     // tagged key
        ] {
            let m = format!(
                "version: 1\nresources:\n  - id: f\n    type: file\n    with:\n      path: /t\n      {spelling}\n"
            );
            assert!(
                check_mcp_manifest_authority(&host_doc(&m)).is_err(),
                "source spelling not rejected: {spelling:?}"
            );
        }
        // Flow mappings.
        for with in ["{ source: /x }", "{ \"source\": /x }", "{ 'source': /x }"] {
            let m =
                format!("version: 1\nresources:\n  - id: f\n    type: file\n    with: {with}\n");
            assert!(
                check_mcp_manifest_authority(&host_doc(&m)).is_err(),
                "flow source not rejected: {with:?}"
            );
        }
        // File and template resources alike.
        for ty in ["file", "template"] {
            let m = format!(
                "version: 1\nresources:\n  - id: f\n    type: {ty}\n    with:\n      path: /t\n      source: /x\n"
            );
            assert!(check_mcp_manifest_authority(&host_doc(&m)).is_err(), "{ty}");
        }
    }

    /// v1.18.0 T1: a `syntax: 2` template still needs `source:`, which MCP
    /// refuses; the control syntax opens no new way in (design §14.8).
    #[test]
    fn t1_syntax_2_template_is_refused_like_any_template() {
        let m = "version: 1\nresources:\n  - id: f\n    type: template\n    with:\n      path: /t\n      source: /x\n      syntax: 2\n";
        let e = check_mcp_manifest_authority(&host_doc(m)).unwrap_err();
        assert!(e.message.contains("source:"), "{}", e.message);
    }

    /// v1.25.0: a caller must not choose which server a host contacts.
    #[test]
    fn a_download_is_refused() {
        let sha = "ab".repeat(32);
        for with in [
            format!("{{ path: /t, url: 'https://dl.example.com/x', sha256: '{sha}' }}"),
            "{ path: /t, 'url': 'https://dl.example.com/x' }".to_string(),
            format!("{{ path: /t, content: x, sha256: '{sha}' }}"),
        ] {
            let m =
                format!("version: 1\nresources:\n  - id: f\n    type: file\n    with: {with}\n");
            let e = check_mcp_manifest_authority(&host_doc(&m)).unwrap_err();
            assert!(e.message.contains("url:"), "{}", e.message);
        }
        let m = format!("version: 1\nresources:\n  - id: d\n    type: directory\n    with: {{ path: /opt/a, archive: /a.tar, sha256: '{sha}' }}\n");
        let e = check_mcp_manifest_authority(&host_doc(&m)).unwrap_err();
        assert!(e.message.contains("archive:"), "{}", e.message);
    }

    #[test]
    fn r2_include_rejected_in_all_forms() {
        for inc in [
            "include:\n  - /abs/x.yaml\n",
            "include:\n  - ../rel/x.yaml\n",
            "include:\n  - child.yaml\n",
            "include: [/abs/x.yaml]\n",
            "include:\n  - \"quoted.yaml\"\n",
            "include:\n  - a.yaml\n  - b.yaml\n",
        ] {
            let m = format!("version: 1\n{inc}");
            assert!(
                check_mcp_manifest_authority(&host_doc(&m)).is_err(),
                "include form not rejected: {inc:?}"
            );
        }
    }

    #[test]
    fn r2_source_include_words_in_scalars_not_rejected() {
        // The words may appear as data without granting authority.
        for content in [
            "content: \"source: /tmp/x\"",
            "content: \"include: child.yaml\"",
            "content: |\n        source: /tmp/x\n        include: child.yaml",
            "content: \"# source: /tmp/x\"",
        ] {
            let m = format!(
                "version: 1\n# source: /tmp/x\n# include: child.yaml\nresources:\n  - id: f\n    type: file\n    with:\n      path: /t\n      {content}\n"
            );
            assert!(
                check_mcp_manifest_authority(&host_doc(&m)).is_ok(),
                "false positive on scalar content: {content:?}"
            );
        }
        // A resource literally named `source` or using `include` as data.
        let m = "version: 1\nresources:\n  - id: source\n    type: command\n    with:\n      program: /bin/echo\n      args: [\"include:\", \"source:\"]\n";
        assert!(check_mcp_manifest_authority(&host_doc(m)).is_ok());
    }

    #[test]
    fn n3_short_profile_values_redact_at_boundaries() {
        let mut p = sentinel_profile();
        p.spec.user = "u".to_string();
        p.spec.host = "h1".to_string();
        p.spec.known_hosts = PathBuf::from("/k");
        p.spec.identity_files.clear();
        let (stage, _path) = stage_manifest(MINI).unwrap();
        let err = host_error(
            SinterError::connect("connection refused for u@h1: auth failed for user u"),
            &stage.canonical,
            &p,
        );
        // Standalone occurrences masked; ordinary words intact.
        assert_eq!(
            err.message,
            "connection refused for [target]@[target]: auth failed for user [target]"
        );
    }

    #[test]
    fn f02_host_plan_redacts_text_diffs() {
        use crate::engine::{AggregateStatus, RunReport};
        use crate::result::{
            Change, Diff, DiffBody, Disposition, Execution, ResourceResult, Verification,
        };
        let mk = |id: &str, ty: &str, sensitive: bool| ResourceResult {
            id: id.to_string(),
            type_: ty.to_string(),
            origin: "recipe".to_string(),
            execution: Execution::Succeeded,
            change: Change::Changed,
            verification: Verification::NotPerformed,
            disposition: Disposition::Normal,
            reason: None,
            unknown: false,
            sensitive,
            diff: Some(Diff {
                body: DiffBody::Text {
                    removed: vec!["TARGET_SECRET_F02_6B4E".to_string()],
                    added: vec!["DESIRED_SECRET_F02_AA39".to_string()],
                },
            }),
            notes: vec![],
            warnings: Vec::new(),
            handler_notifications: vec![],
            membership_removals: Vec::new(),
            loop_index: None,
        };
        let report = RunReport {
            host_lock: None,
            install_options: Default::default(),
            package_effects: Default::default(),
            install_weak_deps_cli: None,
            conditions: Default::default(),
            applied_digests: None,
            binding_kind: None,
            resources: vec![
                mk("plain-file", "file", false),
                mk("tpl", "template", false),
                mk("sens", "file", true),
            ],
            handlers_run: vec![],
            handlers_pending: vec![],
            handlers_owed: None,
            facts: crate::facts::Facts {
                hostname: "h".to_string(),
                os_name: "ubuntu".to_string(),
                os_family: "debian".to_string(),
                os_version: "24.04".to_string(),
                arch: "x86_64".to_string(),
                os_id: "ubuntu".to_string(),
                records: Default::default(),
                stale: Default::default(),
                unlisted: Default::default(),
                probes: Default::default(),
            },
            fact_snapshot: crate::facts::Facts::empty_for_tests().snapshot(),
            approval_snapshot: None,
            resource_inputs: Default::default(),
            status: AggregateStatus::Success,
            commands: vec![],
            backup: None,
            manager_reloads: vec![],
            fake_fs: None,
            fake_pg: None,
            plan_carry: None,
            allowances: Vec::new(),
            allowance_notes: Vec::new(),
            target_notices: Vec::new(),
        };
        // Host boundary: no content, whatever the caller's sensitive flags.
        let host = serde_json::to_string(&plan_report_json(&report, true)).unwrap();
        assert!(!host.contains("TARGET_SECRET_F02_6B4E"), "{host}");
        assert!(!host.contains("DESIRED_SECRET_F02_AA39"), "{host}");
        let v = plan_report_json(&report, true);
        for r in v["resources"].as_array().unwrap() {
            assert_eq!(r["diff"]["kind"], "redacted");
            // Non-content plan information survives.
            assert!(r["id"].is_string() && r["change"].is_string());
        }
        // The offline supplied-facts tool is unchanged.
        let offline = serde_json::to_string(&plan_report_json(&report, false)).unwrap();
        assert!(offline.contains("TARGET_SECRET_F02_6B4E"));
    }

    #[test]
    fn plan_report_carries_manager_reloads_and_redacts_sensitive_reasons() {
        use crate::engine::{AggregateStatus, RunReport};
        use crate::manager::{ManagerReloadPhase, ManagerReloadResult, ManagerReloadTrigger};
        use crate::result::{Change, Execution, Verification};
        let mk = |sensitive: bool, reason: &str| ManagerReloadResult {
            phase: ManagerReloadPhase::Planned,
            trigger: ManagerReloadTrigger::PendingInput,
            causes: vec!["unit".to_string()],
            consumer: None,
            execution: Execution::NotRun,
            change: Change::None,
            verification: Verification::NotPerformed,
            reason: Some(reason.to_string()),
            unknown: true,
            sensitive,
        };
        let report = RunReport {
            host_lock: None,
            install_options: Default::default(),
            package_effects: Default::default(),
            install_weak_deps_cli: None,
            conditions: Default::default(),
            applied_digests: None,
            binding_kind: None,
            resources: vec![],
            handlers_run: vec![],
            handlers_pending: vec![],
            handlers_owed: None,
            facts: crate::facts::Facts {
                hostname: "h".to_string(),
                os_name: "ubuntu".to_string(),
                os_family: "debian".to_string(),
                os_version: "24.04".to_string(),
                arch: "x86_64".to_string(),
                os_id: "ubuntu".to_string(),
                records: Default::default(),
                stale: Default::default(),
                unlisted: Default::default(),
                probes: Default::default(),
            },
            fact_snapshot: crate::facts::Facts::empty_for_tests().snapshot(),
            approval_snapshot: None,
            resource_inputs: Default::default(),
            status: AggregateStatus::Success,
            commands: vec![],
            backup: None,
            manager_reloads: vec![
                mk(false, "plain reason"),
                mk(true, "MGR_SECRET_REASON_5521"),
            ],
            fake_fs: None,
            fake_pg: None,
            plan_carry: None,
            allowances: Vec::new(),
            allowance_notes: Vec::new(),
            target_notices: Vec::new(),
        };
        let v = plan_report_json(&report, true);
        let m = v["manager_reloads"].as_array().unwrap();
        assert_eq!(m.len(), 2);
        assert_eq!(m[0]["phase"], "planned");
        assert_eq!(m[0]["reason"], "plain reason");
        assert_eq!(m[1]["reason"], "<redacted>");
        assert!(!v.to_string().contains("MGR_SECRET_REASON_5521"));
    }

    #[test]
    fn f03_overlapping_profile_values_fully_redacted() {
        let p = sentinel_profile();
        let (stage, _path) = stage_manifest(MINI).unwrap();
        let err = host_error(
            SinterError::connect(
                "auth failed for LEAK-admin@LEAK using /tmp/secret/key (/tmp/secret)",
            ),
            &stage.canonical,
            &p,
        );
        // Complete configured values must not survive, even overlapping.
        assert!(!err.message.contains("LEAK-admin"), "{}", err.message);
        assert!(!err.message.contains("/tmp/secret/key"), "{}", err.message);
        assert!(!err.message.contains("LEAK"), "{}", err.message);
        assert!(!err.message.contains("/tmp/secret"), "{}", err.message);
        assert!(err.message.contains("[target]"), "{}", err.message);
        // Meaning is preserved: still a readable failure line.
        assert!(err.message.contains("auth failed"), "{}", err.message);
    }

    #[test]
    fn f03_empty_profile_values_are_safe() {
        let mut p = sentinel_profile();
        p.spec.identity_files.clear();
        let (stage, _path) = stage_manifest(MINI).unwrap();
        let err = host_error(SinterError::connect("plain failure"), &stage.canonical, &p);
        assert_eq!(err.message, "plain failure");
    }

    /// v1.18.0 P1 (plugin-platform §6.1.1, C-3): the MCP boundary refuses a
    /// loaded model whose resources carry a plugin origin record or a plugin
    /// type, also when `plugins` is absent from the model (defence in depth:
    /// MCP's loader cannot expand plugins, so this models a future path).
    #[test]
    fn p1_mcp_refuses_expanded_resources_on_the_loaded_model() {
        let (stage, path) = stage_manifest(
            "version: 1\nresources:\n  - id: p\n    type: package\n    with: { name: nginx, state: present }\n",
        )
        .unwrap();
        let mut model = load_model(&path).unwrap();
        assert!(check_mcp_model_authority(&model).is_ok());
        model.resources[0].plugin_origin = Some(crate::plugin::expand::PluginOrigin {
            plugin_resource_id: "web".into(),
            plugin_id: "demo".into(),
            plugin_version: "0.1.0".into(),
            plugin_sha256: "0".repeat(64),
            plugin_type: "demo.server".into(),
            os_refs: Vec::new(),
        });
        assert!(model.plugins.is_none());
        let e = check_mcp_model_authority(&model).unwrap_err();
        assert_eq!(e.category, "invalid_manifest");
        assert!(
            e.message.starts_with(
                "p: expanded from Resource Plugin resource web (demo@0.1.0, type demo.server)"
            ),
            "{}",
            e.message
        );
        model.resources[0].plugin_origin = None;
        model.resources[0].type_ = "demo.server".into();
        let e = check_mcp_model_authority(&model).unwrap_err();
        assert!(
            e.message
                .contains("Resource Plugin type demo.server is not available over MCP"),
            "{}",
            e.message
        );
        drop(stage);
    }

    /// The MCP tools refuse a manifest that names the origin key (the
    /// document parser refuses it, for every type) and one with plugins.
    #[test]
    fn p1_mcp_tools_refuse_origin_keys_and_plugins() {
        for manifest in [
            "version: 1\nresources:\n  - id: p\n    type: package\n    with: { name: nginx, plugin_origin: { plugin_id: demo } }\n",
            "version: 1\nresources:\n  - id: p\n    type: package\n    plugin_origin: web\n    with: { name: nginx }\n",
        ] {
            let v = tool_validate_manifest(&json!({ "manifest": manifest })).unwrap();
            assert_eq!(v["valid"], json!(false), "{}", manifest);
            assert!(v.to_string().contains("plugin_origin is set by Sinter"), "{}", v);
            assert!(tool_inspect_manifest(&json!({ "manifest": manifest })).is_err());
        }
        let e = tool_inspect_manifest(&json!({
            "manifest": "version: 1\nplugins:\n  - { id: demo, version: 0.1.0 }\nresources: []\n"
        }))
        .unwrap_err();
        assert!(
            e.message.contains("may not use \"plugins:\""),
            "{}",
            e.message
        );
    }
}
