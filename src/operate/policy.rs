//! `policy.toml`, `executor.toml` and the operate policy (ADR 0005 §5, §10
//! M-4, §11 H-1, M-2, M-4, M-7, M-8, L-3).
//!
//! The policy is applied by `sinter mcp --profile operate` when a request is
//! made, by the approver CLI before anything is shown as signable, and by the
//! runner again at claim; its SHA-256 is in the approval digest and any
//! difference at claim refuses the run (L-3). Allow-lists default to empty
//! (deny). Always refused through the tunnel in v1.17.0: `command`
//! resources and handlers, `include`, `source`, secret references, every
//! sensitive resource, `postgresql_role`, every Resource Plugin type and
//! `plugin` handlers, connection-risk resources (DESIGN §43 class above N,
//! and `nm_connection`), the built-in types MCP does not offer, resources
//! whose plan is unknown. Since v1.18.0 also every resource that declares
//! `validate` (P0, finding F-1: its program runs on the target, so it is
//! command-equivalent; DESIGN §24.4) and every resource whose frozen `env`
//! is not empty (P0-R1, audit A-1: free environment variables reach a
//! program run with the write identity, such as the package manager; the
//! recipe-wide `env:` is merged into it), both ADR 0003 §5.3.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use super::err;
use crate::error::Result;
use crate::model::{FrozenResource, Model};
use crate::value::Value;

/// Upper bound of any expiry (24 hours).
pub const MAX_EXPIRY_MINUTES: u64 = 24 * 60;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub operate: Operate,
    #[serde(default)]
    pub approval: Approval,
    #[serde(default)]
    pub targets: BTreeMap<String, TargetPolicy>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Operate {
    /// Default off (ADR 0005 §4.1).
    #[serde(default)]
    pub enabled: bool,
    pub runner_user: String,
    pub mcp_user: String,
    pub approver_user: String,
    #[serde(default = "default_runview")]
    pub runview_group: String,
    /// The tunnel profile this store belongs to (ADR 0007): `sinter serve
    /// --name <profile>` starts the operate tools only when this equals its
    /// name, and a store that names a profile is never served by an unnamed
    /// tunnel. Bound into every approval through the policy digest. Absent:
    /// the single store of ADR 0005.
    #[serde(default)]
    pub profile: Option<String>,
    /// Administrator-published recipe roots (absolute; root-owned).
    #[serde(default)]
    pub recipe_roots: Vec<String>,
    /// v1.17.0: must stay false (only published recipes can be requested).
    #[serde(default)]
    pub allow_inline_proposals: bool,
    #[serde(default = "default_expiry")]
    pub default_expiry_minutes: u64,
    #[serde(default = "default_max_expiry")]
    pub max_expiry_minutes: u64,
    #[serde(default = "default_high_expiry")]
    pub high_risk_max_expiry_minutes: u64,
    #[serde(default = "default_quota")]
    pub request_quota_per_target: usize,
    #[serde(default = "default_rate")]
    pub request_rate_per_hour: usize,
    #[serde(default = "default_hosts")]
    pub max_hosts: usize,
}

fn default_runview() -> String {
    "sinter-runview".into()
}
fn default_expiry() -> u64 {
    30
}
fn default_max_expiry() -> u64 {
    60
}
fn default_high_expiry() -> u64 {
    10
}
fn default_quota() -> usize {
    20
}
fn default_rate() -> usize {
    60
}
fn default_hosts() -> usize {
    10
}

/// The `approval-policy` part (§4.2, §11 H-2).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    /// Classes whose approvals need an `sk-*` key: `["all"]` (default) or
    /// `["high"]` or `[]`. Anything short of `"all"` needs
    /// `accept_non_sk_keys = true` (explicit Owner opt-in: any process of the
    /// approver account can then approve).
    #[serde(default = "default_require_sk")]
    pub require_sk: Vec<String>,
    /// Classes whose `sk-*` signatures must carry the user-verified flag.
    #[serde(default = "default_require_uv")]
    pub require_verify_required: Vec<String>,
    #[serde(default)]
    pub accept_non_sk_keys: bool,
}

fn default_require_sk() -> Vec<String> {
    vec!["all".into()]
}
fn default_require_uv() -> Vec<String> {
    vec!["high".into()]
}

impl Default for Approval {
    fn default() -> Self {
        Approval {
            require_sk: default_require_sk(),
            require_verify_required: default_require_uv(),
            accept_non_sk_keys: false,
        }
    }
}

/// Per-target policy.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct TargetPolicy {
    /// The remote account of the read profile (`sinter-mcp`'s targets file).
    pub read_ssh_user: String,
    /// The remote account of the executor (`executor.toml`); must differ.
    pub write_ssh_user: String,
    /// Owner opt-in: a read profile with sudo; voids the W2 separation claim
    /// for this target (§11 H-1).
    #[serde(default)]
    pub accept_read_root: bool,
    #[serde(default)]
    pub resource_types: Vec<String>,
    /// Path globs (`*` within a component, `**` across components).
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub packages: Vec<String>,
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default = "default_max_resources")]
    pub max_resources: usize,
    /// Principals of `allowed_signers` that may approve for this target.
    #[serde(default)]
    pub principals: Vec<String>,
    #[serde(default)]
    pub two_person: bool,
}

fn default_max_resources() -> usize {
    50
}

/// A loaded policy and the SHA-256 of its bytes.
#[derive(Debug, Clone)]
pub struct Loaded {
    pub policy: Policy,
    pub digest: String,
}

fn valid_class_list(v: &[String], what: &str) -> Result<()> {
    for c in v {
        if c != "all" && c != "high" {
            return Err(err(format!(
                "policy: {} lists {:?} (allowed: all, high)",
                what, c
            )));
        }
    }
    Ok(())
}

impl Policy {
    pub fn parse(bytes: &[u8]) -> Result<Loaded> {
        let text = std::str::from_utf8(bytes).map_err(|_| err("policy.toml is not UTF-8"))?;
        let policy: Policy =
            toml::from_str(text).map_err(|e| err(format!("policy.toml: {}", e.message())))?;
        let o = &policy.operate;
        if o.allow_inline_proposals {
            return Err(err(
                "policy: allow_inline_proposals is not available in v1.17.0 (only published recipes)",
            ));
        }
        if let Some(p) = &o.profile {
            if !crate::serve_profiles::name_is_wellformed(p) {
                return Err(err(
                    "policy: [operate] profile must match ^[a-z][a-z0-9-]{0,31}$",
                ));
            }
        }
        for r in &o.recipe_roots {
            if !r.starts_with('/') || r.contains("/../") || r.ends_with("/..") {
                return Err(err(format!("policy: recipe root {:?} must be absolute", r)));
            }
        }
        if o.max_expiry_minutes == 0
            || o.max_expiry_minutes > MAX_EXPIRY_MINUTES
            || o.high_risk_max_expiry_minutes == 0
            || o.high_risk_max_expiry_minutes > o.max_expiry_minutes
            || o.default_expiry_minutes == 0
            || o.default_expiry_minutes > o.max_expiry_minutes
        {
            return Err(err(
                "policy: expiries must satisfy 0 < high_risk_max <= max <= 1440 and 0 < default <= max",
            ));
        }
        if o.max_hosts == 0 || o.request_quota_per_target == 0 || o.request_rate_per_hour == 0 {
            return Err(err("policy: max_hosts, quota and rate must be positive"));
        }
        let a = &policy.approval;
        valid_class_list(&a.require_sk, "require_sk")?;
        valid_class_list(&a.require_verify_required, "require_verify_required")?;
        if !a.require_sk.iter().any(|c| c == "all") && !a.accept_non_sk_keys {
            return Err(err(
                "policy: require_sk without \"all\" accepts non-sk approver keys; that needs the explicit Owner opt-in accept_non_sk_keys = true",
            ));
        }
        for (name, t) in &policy.targets {
            if !crate::targets::TargetRegistry::name_is_wellformed(name) {
                return Err(err(format!("policy: invalid target name {:?}", name)));
            }
            if t.read_ssh_user.is_empty() || t.write_ssh_user.is_empty() {
                return Err(err(format!(
                    "policy: target {}: read_ssh_user and write_ssh_user are required",
                    name
                )));
            }
            if t.read_ssh_user == t.write_ssh_user {
                return Err(err(format!(
                    "policy: target {}: the read and write remote accounts must differ (ADR 0005 §11 H-1)",
                    name
                )));
            }
            for p in &t.principals {
                if !principal_ok(p) {
                    return Err(err(format!(
                        "policy: target {}: invalid principal {:?}",
                        name, p
                    )));
                }
            }
            for g in &t.paths {
                if !g.starts_with('/') || g.split('/').any(|c| c == "..") {
                    return Err(err(format!(
                        "policy: target {}: path glob {:?} must be absolute",
                        name, g
                    )));
                }
            }
        }
        Ok(Loaded {
            policy,
            digest: super::sha256_hex(bytes),
        })
    }

    pub fn target(&self, name: &str) -> Result<&TargetPolicy> {
        self.targets
            .get(name)
            .ok_or_else(|| err(format!("target {} is not in the operate policy", name)))
    }

    pub fn names(&self) -> super::accounts::Names {
        super::accounts::Names {
            runner: self.operate.runner_user.clone(),
            mcp: self.operate.mcp_user.clone(),
            approver: self.operate.approver_user.clone(),
            runview: self.operate.runview_group.clone(),
        }
    }

    /// Whether approvals of `class` need an `sk-*` key.
    pub fn needs_sk(&self, high: bool) -> bool {
        self.approval
            .require_sk
            .iter()
            .any(|c| c == "all" || (c == "high" && high))
    }

    /// Whether approvals of `class` need the user-verified flag.
    pub fn needs_uv(&self, high: bool) -> bool {
        self.approval
            .require_verify_required
            .iter()
            .any(|c| c == "all" || (c == "high" && high))
    }

    /// Maximum validity (seconds) of an approval.
    pub fn max_expiry_secs(&self, high: bool) -> u64 {
        if high {
            self.operate.high_risk_max_expiry_minutes * 60
        } else {
            self.operate.max_expiry_minutes * 60
        }
    }
}

/// A principal of `allowed_signers` (L-4: no leading `-`).
pub fn principal_ok(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 64
        && !p.starts_with('-')
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
}

// ---------------------------------------------------------------------------
// executor.toml (write targets and the executor manifest, §10 M-2)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Executor {
    /// Random runner instance id (§11 L-1), 32 hex.
    pub runner_id: String,
    /// The write private key (runner only, 0600).
    pub write_key: String,
    /// SHA-256 (hex) of the write key's public blob.
    pub write_key_sha256: String,
    /// The known_hosts file the runner verifies against.
    pub known_hosts: String,
    /// The cross-store host lock directory (ADR 0007 D5); default
    /// `/var/lib/sinter-apply-hostlocks`. Every runner that can reach the
    /// same hosts must use the same directory.
    #[serde(default)]
    pub host_lock_dir: Option<String>,
    pub targets: BTreeMap<String, ExecTarget>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecTarget {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub ssh_user: String,
    #[serde(default)]
    pub sudo: bool,
    /// SHA-256 (hex) of the pinned host key blob.
    pub host_key_sha256: String,
}

fn default_port() -> u16 {
    22
}

impl Executor {
    pub fn parse(bytes: &[u8]) -> Result<Executor> {
        let text = std::str::from_utf8(bytes).map_err(|_| err("executor.toml is not UTF-8"))?;
        let e: Executor =
            toml::from_str(text).map_err(|e| err(format!("executor.toml: {}", e.message())))?;
        if !super::is_hex(&e.runner_id, 32) {
            return Err(err(
                "executor.toml: runner_id must be 32 lowercase hex digits",
            ));
        }
        if !super::is_hex(&e.write_key_sha256, 64) {
            return Err(err(
                "executor.toml: write_key_sha256 must be 64 lowercase hex digits",
            ));
        }
        if let Some(d) = &e.host_lock_dir {
            if !d.starts_with('/') || d.split('/').any(|c| c == "..") {
                return Err(err("executor.toml: host_lock_dir must be absolute"));
            }
        }
        if !e.write_key.starts_with('/') || !e.known_hosts.starts_with('/') {
            return Err(err(
                "executor.toml: write_key and known_hosts must be absolute",
            ));
        }
        for (n, t) in &e.targets {
            if !crate::targets::TargetRegistry::name_is_wellformed(n) {
                return Err(err(format!("executor.toml: invalid target name {:?}", n)));
            }
            if t.host.trim().is_empty() || t.ssh_user.trim().is_empty() {
                return Err(err(format!(
                    "executor.toml: target {}: host and ssh_user are required",
                    n
                )));
            }
            if !super::is_hex(&t.host_key_sha256, 64) {
                return Err(err(format!(
                    "executor.toml: target {}: host_key_sha256 must be 64 lowercase hex digits",
                    n
                )));
            }
        }
        Ok(e)
    }

    pub fn target(&self, name: &str) -> Result<&ExecTarget> {
        self.targets
            .get(name)
            .ok_or_else(|| err(format!("target {} is not in executor.toml", name)))
    }

    /// The host lock directory (ADR 0007 D5).
    pub fn host_lock_dir(&self) -> std::path::PathBuf {
        std::path::PathBuf::from(
            self.host_lock_dir
                .as_deref()
                .unwrap_or(super::hostlock::DEFAULT_HOST_LOCK_DIR),
        )
    }

    /// §11 H-1, runner and approver side: the executor's remote account is the
    /// policy's write account and differs from the read account.
    pub fn check_against(&self, policy: &Policy) -> Result<()> {
        for (n, t) in &self.targets {
            let Some(p) = policy.targets.get(n) else {
                continue;
            };
            if t.ssh_user != p.write_ssh_user {
                return Err(err(format!(
                    "target {}: executor.toml ssh_user differs from the policy's write_ssh_user",
                    n
                )));
            }
            if t.ssh_user == p.read_ssh_user {
                return Err(err(format!(
                    "target {}: the executor's remote account equals the read account (ADR 0005 §11 H-1)",
                    n
                )));
            }
        }
        Ok(())
    }
}

/// §11 H-1, MCP side: every read profile of an operate target has sudo off
/// (unless `accept_read_root`) and the policy's read account, which differs
/// from the write account.
pub fn check_read_profiles(reg: &crate::targets::TargetRegistry, policy: &Policy) -> Result<()> {
    for (name, t) in &policy.targets {
        let Some(p) = reg.get(name) else {
            continue;
        };
        if p.sudo && !t.accept_read_root {
            return Err(err(format!(
                "target {}: the read profile has sudo = true; with --profile operate every read profile must have sudo = false (ADR 0005 §11 H-1)",
                name
            )));
        }
        if p.spec.user != t.read_ssh_user {
            return Err(err(format!(
                "target {}: the read profile's user is not the policy's read_ssh_user",
                name
            )));
        }
        if p.spec.user == t.write_ssh_user {
            return Err(err(format!(
                "target {}: the read profile uses the write account (ADR 0005 §11 H-1)",
                name
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Classes and refusals
// ---------------------------------------------------------------------------

/// Types refused through the tunnel whatever the allow-list says.
const ALWAYS_REFUSED: &[(&str, &str)] = &[
    ("command", "command resources are never run through the tunnel (ADR 0003 §5.3)"),
    ("postgresql_role", "postgresql_role is refused through the tunnel (ADR 0003 §5.3)"),
    (
        "nm_connection",
        "connection-risk resources are refused through the tunnel in v1.17.0; apply them on the terminal",
    ),
];

/// Built-in types the operate policy knows; anything else (a Resource Plugin
/// type) is refused (§11 M-8).
const BUILTIN: &[&str] = &[
    "file",
    "directory",
    "link",
    "template",
    "command",
    "package",
    "service",
    "systemd_timer",
    "file_merge",
    "nm_connection",
    "dnf_repository",
    "dnf_module",
    "crypto_policy",
    "sysctl",
    "hostname",
    "timezone",
    "locale",
    "kernel_module",
    "tuned",
    "group",
    "user",
    "postgresql_role",
];

/// The `with` key of a `file`/`template` pre-publication check (DESIGN
/// §24.4). Its program and arguments are free, so it is command-equivalent
/// and refused through the tunnel (finding F-1). The test is on the key's
/// presence in the declaration, whatever its value (also `null`, also built
/// from variables), before and independent of any evaluation. A future
/// fixed, Core-defined validator form is a separate Owner decision; it is not
/// accepted here.
pub const VALIDATE_KEY: &str = "validate";

/// The refusal of a resource that declares [`VALIDATE_KEY`].
pub const VALIDATE_REFUSAL: &str = "validate runs a program on the target and is refused through the tunnel like a command resource (ADR 0003 §5.3)";

/// Whether a resource declares a pre-publication `validate` program.
pub fn declares_validate(r: &FrozenResource) -> bool {
    r.with.contains_key(VALIDATE_KEY)
}

/// The `with` key of the environment of a program Sinter runs for a
/// resource (`package`, `dnf_module`, `command`; the recipe-wide `env:` is
/// merged into it when the model is loaded). Its names are free apart from a
/// few reserved ones and it is set after `sudo` (`env -i … K=V program`), so
/// it reaches a program run as root: `LD_PRELOAD`, `PYTHONPATH`,
/// `APT_CONFIG` and the like make it command-equivalent (audit A-1). A name
/// deny-list would miss names, so any non-empty value is refused through the
/// tunnel; an empty map or `null` adds nothing and is accepted.
pub const ENV_KEY: &str = "env";

/// The refusal of a resource whose frozen [`ENV_KEY`] is not empty.
pub const ENV_REFUSAL: &str = "env sets environment variables of a program run with the write identity on the target (for example the package manager) and is refused through the tunnel like a command resource (ADR 0003 §5.3)";

/// Whether a resource passes environment variables to a program (its own
/// `env` or the recipe-wide `env:` merged into it). Anything but absent,
/// `null` or an empty map counts (fail closed on an unexpected shape).
pub fn declares_env(r: &FrozenResource) -> bool {
    match r.with.get(ENV_KEY) {
        None | Some(Value::Null) => false,
        Some(Value::Map(m)) => !m.is_empty(),
        Some(_) => true,
    }
}

/// Types in the high-risk class (§4.2, §11 M-7).
const HIGH_TYPES: &[&str] = &[
    "user",
    "group",
    "sysctl",
    "link",
    "dnf_repository",
    "dnf_module",
    "systemd_timer",
    "kernel_module",
    "crypto_policy",
];

/// Paths refused always (ADR 0003 §5.3), also as `link` targets (§11 M-7).
fn path_denied(p: &str) -> bool {
    p.starts_with("/etc/sudoers")
        || glob_match("/etc/ssh/**", p)
        || p == "/etc/ssh"
        || p.contains("/.ssh/")
        || p.ends_with("/.ssh")
        || matches!(
            p,
            "/etc/passwd" | "/etc/shadow" | "/etc/group" | "/etc/gshadow"
        )
}

/// Paths that make a resource high-risk (§11 M-7: units, cron, profile,
/// loader configuration, local executables, sysctl, modprobe, PAM, repos).
const HIGH_PATHS: &[&str] = &[
    "/etc/systemd/**",
    "/usr/lib/systemd/**",
    "/lib/systemd/**",
    "/etc/cron*",
    "/etc/cron*/**",
    "/var/spool/cron/**",
    "/etc/profile",
    "/etc/profile.d/**",
    "/etc/ld.so*",
    "/etc/ld.so.conf.d/**",
    "/usr/local/bin/**",
    "/usr/local/sbin/**",
    "/etc/sysctl*",
    "/etc/sysctl.d/**",
    "/etc/modprobe.d/**",
    "/etc/pam.d/**",
    "/etc/security/**",
    "/etc/yum.repos.d/**",
    "/etc/apt/**",
    "/etc/environment",
];

/// `*` matches within one path component, `**` any number of components.
pub fn glob_match(glob: &str, path: &str) -> bool {
    fn go(g: &[u8], p: &[u8]) -> bool {
        if g.is_empty() {
            return p.is_empty();
        }
        if g.starts_with(b"**") {
            let rest = &g[2..];
            let rest = rest.strip_prefix(b"/").unwrap_or(rest);
            if go(rest, p) {
                return true;
            }
            for i in 0..p.len() {
                if p[i] == b'/' && go(rest, &p[i + 1..]) {
                    return true;
                }
                if go(&g[2..], &p[i + 1..]) && rest.is_empty() {
                    return true;
                }
            }
            return rest.is_empty();
        }
        if g[0] == b'*' {
            let mut i = 0;
            loop {
                if go(&g[1..], &p[i..]) {
                    return true;
                }
                if i >= p.len() || p[i] == b'/' {
                    return false;
                }
                i += 1;
            }
        }
        !p.is_empty() && g[0] == p[0] && go(&g[1..], &p[1..])
    }
    go(glob.as_bytes(), path.as_bytes())
}

fn path_ok(p: &str) -> bool {
    p.starts_with('/')
        && !p.contains("//")
        && !p.split('/').any(|c| c == ".." || c == ".")
        && !p.bytes().any(|b| b.is_ascii_control())
}

fn str_field<'a>(r: &'a FrozenResource, k: &str) -> Option<&'a str> {
    r.with.get(k).and_then(Value::as_str)
}

/// The operate class of a resource: `"high"` or `"low"` (§4.2, §11 M-7),
/// from its type and declared fields only (the approver recomputes it).
pub fn class_of(r: &FrozenResource) -> &'static str {
    if HIGH_TYPES.contains(&r.type_.as_str()) {
        return "high";
    }
    // F-1 and A-1, defence in depth: refused by `refusals`; should that
    // ever be relaxed, the high-risk signature rules still apply.
    if declares_validate(r) || declares_env(r) {
        return "high";
    }
    if str_field(r, "state") == Some("absent") {
        return "high";
    }
    for k in ["path", "target"] {
        if let Some(p) = str_field(r, k) {
            if HIGH_PATHS.iter().any(|g| glob_match(g, p)) {
                return "high";
            }
        }
    }
    "low"
}

/// Every reason the model may not be requested through the tunnel for
/// `target` (empty: allowed). Static: runs before any contact.
pub fn refusals(model: &Model, target: &str, tp: &TargetPolicy) -> Vec<String> {
    let mut out = Vec::new();
    if model.plugins.is_some() {
        out.push(
            "Resource Plugins are refused through the tunnel in v1.17.0 (ADR 0005 §11 M-8)".into(),
        );
    }
    if model.resources.len() > tp.max_resources {
        out.push(format!(
            "the recipe has {} resources; the policy allows at most {} for target {}",
            model.resources.len(),
            tp.max_resources,
            target
        ));
    }
    for h in &model.handlers {
        if h.command.is_some() || h.plugin_op.is_some() {
            out.push(format!(
                "handler {}: command and plugin handlers are refused through the tunnel",
                h.id
            ));
        }
        if h.sensitive {
            out.push(format!(
                "handler {}: sensitive handlers are refused through the tunnel",
                h.id
            ));
        }
    }
    let allowed: BTreeSet<&str> = tp.resource_types.iter().map(String::as_str).collect();
    for r in &model.resources {
        let id = &r.id;
        // F-1: first and independent of every other check, so the reason is
        // reported for any type that carries the key (only `file` and
        // `template` accept it).
        if declares_validate(r) {
            out.push(format!("{}: {}", id, VALIDATE_REFUSAL));
        }
        // A-1 (P0-R1): likewise first and independent.
        if declares_env(r) {
            out.push(format!("{}: {}", id, ENV_REFUSAL));
        }
        if let Some((_, why)) = ALWAYS_REFUSED.iter().find(|(t, _)| *t == r.type_) {
            out.push(format!("{}: {}", id, why));
            continue;
        }
        if !BUILTIN.contains(&r.type_.as_str()) {
            out.push(format!(
                "{}: Resource Plugin type {} is refused through the tunnel in v1.17.0 (ADR 0005 §11 M-8)",
                id, r.type_
            ));
            continue;
        }
        if r.sensitive || r.derived_sensitive || r.secret.is_some() {
            out.push(format!(
                "{}: sensitive resources and secret references are refused through the tunnel (ADR 0005 §11 M-2)",
                id
            ));
            continue;
        }
        if r.controller_source.is_some() || r.with.contains_key("source") {
            out.push(format!("{}: source: is refused through the tunnel", id));
            continue;
        }
        if !allowed.contains(r.type_.as_str()) {
            out.push(format!(
                "{}: type {} is not in the allow-list of target {}",
                id, r.type_, target
            ));
            continue;
        }
        match crate::risk::classify(None, r) {
            crate::risk::Classification::NotRisk => {}
            _ => {
                out.push(format!(
                    "{}: connection-risk resources (DESIGN §43) are refused through the tunnel in v1.17.0",
                    id
                ));
                continue;
            }
        }
        for k in ["path", "target"] {
            if k == "target" && r.type_ != "link" {
                continue;
            }
            match r.with.get(k) {
                None => {}
                Some(Value::Str(p)) => {
                    if !path_ok(p) {
                        out.push(format!("{}: {} is not a plain absolute path", id, k));
                    } else if path_denied(p) {
                        out.push(format!(
                            "{}: {} is in the always-refused path list (ADR 0003 §5.3)",
                            id, k
                        ));
                    } else if k == "path" && !tp.paths.iter().any(|g| glob_match(g, p)) {
                        out.push(format!(
                            "{}: path is not in the allow-list of target {}",
                            id, target
                        ));
                    } else if k == "target" && !tp.paths.iter().any(|g| glob_match(g, p)) {
                        out.push(format!(
                            "{}: link target is not in the allow-list of target {}",
                            id, target
                        ));
                    }
                }
                Some(_) => out.push(format!("{}: {} must be a literal path", id, k)),
            }
        }
        if r.type_ == "package" {
            match r.package_name.as_deref().or_else(|| str_field(r, "name")) {
                Some(n) if tp.packages.iter().any(|a| a == n) => {}
                _ => out.push(format!(
                    "{}: package is not in the allow-list of target {}",
                    id, target
                )),
            }
        }
        if r.type_ == "service" {
            match r.service_name.as_deref().or_else(|| str_field(r, "name")) {
                Some(n) if tp.services.iter().any(|a| a == n) => {}
                _ => out.push(format!(
                    "{}: service is not in the allow-list of target {}",
                    id, target
                )),
            }
        }
    }
    out
}

/// Refusals of a read-only plan (§11 M-4): an unknown or failed plan of a
/// resource cannot be approved through the tunnel.
pub fn plan_refusals(report: &crate::engine::RunReport) -> Vec<String> {
    let mut out = Vec::new();
    if report.status != crate::engine::AggregateStatus::Success {
        out.push("the read-only plan did not succeed".to_string());
    }
    for r in &report.resources {
        if r.unknown {
            out.push(format!(
                "{}: its plan is unknown; unknown or deferred plans are refused through the tunnel (ADR 0005 §11 M-4)",
                r.id
            ));
        }
        if r.sensitive {
            out.push(format!(
                "{}: sensitive resources are refused through the tunnel",
                r.id
            ));
        }
        if r.is_failure() || r.is_indeterminate() {
            out.push(format!("{}: its plan failed", r.id));
        }
    }
    out
}

#[cfg(test)]
mod glob_tests {
    use super::glob_match;

    #[test]
    fn globs() {
        assert!(glob_match("/etc/app/**", "/etc/app/a.conf"));
        assert!(glob_match("/etc/app/**", "/etc/app/x/y.conf"));
        assert!(!glob_match("/etc/app/**", "/etc/apps/a"));
        assert!(glob_match("/etc/app/*.conf", "/etc/app/a.conf"));
        assert!(!glob_match("/etc/app/*.conf", "/etc/app/x/a.conf"));
        assert!(glob_match("/etc/cron*", "/etc/crontab"));
        assert!(glob_match("/etc/cron*/**", "/etc/cron.d/x"));
        assert!(!glob_match("/srv/**", "/etc/passwd"));
        assert!(glob_match("/etc/ssh/**", "/etc/ssh/sshd_config"));
    }
}
