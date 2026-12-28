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
//! whose plan is unknown. Since v1.17.1 also every resource that declares
//! `validate` (P0, finding F-1: its program runs on the target, so it is
//! command-equivalent; DESIGN §24.6) and every resource whose frozen `env`
//! is not empty (P0-R1, audit A-1: free environment variables reach a
//! program run with the write identity, such as the package manager; the
//! recipe-wide `env:` is merged into it), both ADR 0003 §5.3. Since
//! v1.17.1 (P0-R2, re-check S-1, S-3, S-4) also a setuid or setgid `mode`
//! of a `file`, `template` or `directory`, a `user` in a root-equivalent
//! group or with a shell outside a fixed list, a `user`/`group` named
//! `root`, and a `sysctl` of a fixed list of keys that run programs as root
//! or weaken kernel protections. Every value these rules read must be a
//! literal (fail closed). Since P0-R3 (re-check S-5) `dnf_repository` is
//! refused as a type (its URLs and key are free). Since v1.18.0 P1 also
//! every resource that carries a plugin origin record, whatever its
//! built-in type (a resource expanded from a format-2 plugin resource;
//! plugin-platform §6.1.1, audit condition C-3), and `class_of` makes it
//! `high`: the decision does not depend on `model.plugins` being present.
//!
//! Since v1.17.1 (independent audit H-1) every path rule (the allow-list,
//! the always-refused paths and the high-risk class) reads the value that
//! is applied, not the declared text: the `path` of a `file`, `directory`,
//! `link` or `template` is the frozen path ([`FrozenResource::path`],
//! variables applied when the recipe is loaded; it is what the engine
//! writes), and the approver is shown it next to the declared text
//! (`resolved` in the change record, [`super::plan::desired`]). A field
//! with no frozen value must be a literal: a `link` `target`, a `user`
//! `home` (audit L-5; it is now under the path rules too) and every
//! `state`. A value that is not available, or that still contains an
//! interpolation, is refused (fail closed).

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
    /// v1.18.0 V1: the stem of the environment file every environment builds
    /// on (`environment-<stem>.yaml|yml|toml` in a recipe root), like a
    /// project file's `environments.common`. Absent: none.
    #[serde(default)]
    pub environment_common: Option<String>,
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
    /// v1.18.0 V1 (DESIGN §43.4): the only environment a request for this
    /// target may name; its file `environment-<name>.yaml|yml|toml` in a
    /// recipe root. A target with an environment takes only requests for it,
    /// and a target without one takes no request that names an environment.
    #[serde(default)]
    pub environment: Option<String>,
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
        if let Some(c) = &o.environment_common {
            if !crate::project::valid_environment_name(c) {
                return Err(err(
                    "policy: [operate] environment_common must be 1 to 64 characters of A-Z a-z 0-9 _ - starting with a letter or digit",
                ));
            }
        }
        for (name, t) in &policy.targets {
            if !crate::targets::TargetRegistry::name_is_wellformed(name) {
                return Err(err(format!("policy: invalid target name {:?}", name)));
            }
            if let Some(e) = &t.environment {
                if !crate::project::valid_environment_name(e) {
                    return Err(err(format!(
                        "policy: target {}: environment must be 1 to 64 characters of A-Z a-z 0-9 _ - starting with a letter or digit",
                        name
                    )));
                }
                if o.environment_common.as_deref() == Some(e.as_str()) {
                    return Err(err(format!(
                        "policy: target {}: environment {} is [operate] environment_common, the base of every environment",
                        name, e
                    )));
                }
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
pub use crate::sshsig::principal_ok;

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
            // V117-L13: the same rule as an inventory address. A host the
            // runner could never connect to (`user@host`, whitespace, a
            // leading `-`) is refused here, not kept as one more spelling
            // of a pin that only fails at connection time.
            if let Err(e) = crate::sshconfig::validate_host_arg(&t.host) {
                return Err(err(format!("executor.toml: target {}: {}", n, e.message)));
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
    // P0-R3 (re-check S-5): baseurl, mirrorlist, metalink and gpgkey are
    // free, so a repository and key of the recipe's choice can replace an
    // allowed package, whose scriptlets run as root. A per-target
    // allow-list of repository URLs is future work (ADR 0005 §11).
    (
        "dnf_repository",
        "dnf_repository is refused through the tunnel: its repository URLs and signing key are free, so packages from another source could run scripts as root (apply it on the terminal)",
    ),
    // v1.19.0 batch 1: a new type is not offered through the approval path
    // before its own tunnel review (Owner decision pending).
    (
        "ini_file",
        "ini_file is refused through the tunnel in v1.19.0: it edits keys of any INI-style file and has not been reviewed for the approval path (apply it on the terminal)",
    ),
    // v1.22.0: a new type is not offered through the approval path before
    // its own tunnel review; an SELinux boolean can weaken confinement.
    (
        "selinux_boolean",
        "selinux_boolean is refused through the tunnel in v1.22.0: a boolean can weaken SELinux confinement and the type has not been reviewed for the approval path (apply it on the terminal)",
    ),
    // v1.25.0: as `selinux_boolean`.
    (
        "selinux_fcontext",
        "selinux_fcontext is refused through the tunnel: a file context rule can open files to a confined service, and the type has not been reviewed for the approval path (apply it on the terminal)",
    ),
    (
        "selinux_port",
        "selinux_port is refused through the tunnel: a port rule can open a port to a confined service, and the type has not been reviewed for the approval path (apply it on the terminal)",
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
    "ini_file",
    "nm_connection",
    "dnf_repository",
    "dnf_module",
    "crypto_policy",
    "sysctl",
    "hostname",
    "timezone",
    "selinux_boolean",
    "selinux_fcontext",
    "selinux_port",
    "locale",
    "kernel_module",
    "tuned",
    "group",
    "user",
    "postgresql_role",
];

/// The `with` key of a `file`/`template`/`file_merge` pre-publication check (DESIGN
/// §24.6). Its program and arguments are free, so it is command-equivalent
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
    // Register §59.2 / v1.21.0 N-2: a `command` runs any program. It is
    // refused through the tunnel first (`ALWAYS_REFUSED`); its class is
    // high so that a later relaxation of that refusal cannot make it low.
    "command",
    "user",
    "group",
    "sysctl",
    "link",
    "dnf_repository",
    "dnf_module",
    "systemd_timer",
    "kernel_module",
    "crypto_policy",
    // v1.22.0: refused first (`ALWAYS_REFUSED`); high so that a later
    // relaxation of that refusal cannot make it low.
    "selinux_boolean",
    "selinux_fcontext",
    "selinux_port",
];

/// Paths refused always (ADR 0003 §5.3), also as `link` targets (§11 M-7).
pub(crate) fn path_denied(p: &str) -> bool {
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
    // P0-R2 (re-check S-2): configuration that root runs or loads.
    "/etc/logrotate.conf",
    "/etc/logrotate.d/**",
    "/etc/tmpfiles.d/**",
    "/usr/lib/tmpfiles.d/**",
    "/etc/udev/**",
    "/usr/lib/udev/**",
    "/lib/udev/**",
    "/etc/polkit-1/**",
    "/usr/share/polkit-1/**",
    "/etc/NetworkManager/dispatcher.d/**",
    "/etc/modules-load.d/**",
    "/usr/lib/modules-load.d/**",
    "/etc/modules",
    "/etc/rc.local",
    "/etc/rc.d/**",
    "/etc/init.d/**",
    "/etc/update-motd.d/**",
    "/etc/bashrc",
    "/etc/bash.bashrc",
    "/etc/zshrc",
    "/etc/zsh/**",
    "/etc/csh.cshrc",
    "/etc/csh.login",
    "/etc/sudo.conf",
    "/etc/sudo_logsrvd.conf",
    "/etc/xdg/autostart/**",
    "/etc/dracut.conf",
    "/etc/dracut.conf.d/**",
    "/etc/default/grub",
    "/etc/default/grub.d/**",
    "/etc/grub.d/**",
    "/boot/**",
    "/etc/fstab",
    "/etc/crypttab",
    "/etc/nsswitch.conf",
    "/etc/sysconfig/**",
    "/etc/default/**",
    "/etc/audit/**",
    "/etc/selinux/**",
    "/etc/sssd/**",
    "/etc/krb5.conf",
    "/etc/krb5.conf.d/**",
    "/etc/login.defs",
    "/etc/shells",
    "/etc/hosts.allow",
    "/etc/hosts.deny",
    "/etc/dnf/**",
    "/etc/yum.conf",
    "/etc/rpm/**",
    "/etc/containers/**",
    "/etc/docker/**",
    "/usr/bin/**",
    "/usr/sbin/**",
    "/bin/**",
    "/sbin/**",
    "/usr/lib64/**",
    "/lib64/**",
    "/usr/libexec/**",
    // root's home (`/root` and everything below it) is high too, but it is
    // not listed here: see [`ROOT_HOME`] (release check B-9).
    // P0-R3 (re-check-2 S-2): further configuration that root runs, loads
    // or trusts.
    "/etc/anacrontab",
    "/etc/incron.d/**",
    "/etc/at.allow",
    "/etc/at.deny",
    "/var/spool/at/**",
    "/etc/rsyslog.conf",
    "/etc/rsyslog.d/**",
    "/etc/syslog-ng/**",
    "/etc/dbus-1/**",
    "/usr/share/dbus-1/**",
    "/etc/xinetd.conf",
    "/etc/xinetd.d/**",
    "/etc/inetd.conf",
    "/etc/kernel/**",
    "/etc/initramfs-tools/**",
    "/etc/depmod.d/**",
    "/usr/lib/modprobe.d/**",
    "/usr/lib/sysctl.d/**",
    "/etc/acpi/**",
    "/etc/network/**",
    "/etc/NetworkManager/**",
    "/usr/lib/NetworkManager/**",
    "/etc/dhcp/**",
    "/etc/dhclient*",
    "/etc/ppp/**",
    "/etc/openvpn/**",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/exports",
    "/etc/exports.d/**",
    "/etc/firewalld/**",
    "/etc/nftables*",
    "/etc/iptables/**",
    "/etc/apparmor.d/**",
    "/etc/snmp/**",
    "/etc/yum/**",
    "/etc/pki/**",
    "/usr/share/pki/**",
    "/etc/ssl/**",
    "/etc/ca-certificates*",
    "/usr/local/share/ca-certificates/**",
    "/usr/local/lib/**",
    "/usr/local/lib64/**",
    "/usr/local/libexec/**",
    // v1.22.0 (safe-system-config-edit §2, GS-53): the system crypto policy,
    // tuning profiles that root applies, further repository and package
    // database trees, and the kernel's pseudo filesystems. (`/etc/rpm` and
    // `/etc/pki/rpm-gpg` were already covered by `/etc/rpm/**` and
    // `/etc/pki/**`.)
    "/etc/crypto-policies/**",
    "/etc/tuned/**",
    "/etc/distro.repos.d/**",
    "/var/lib/rpm/**",
    "/var/lib/dpkg/**",
    "/proc/**",
    "/sys/**",
];

// root's home directory, a high-risk tree: `/root` itself and every path
// below it are high ([`is_high_path`], [`under_root_home`]), as a
// `"/root/**"` entry of [`HIGH_PATHS`] made them before. Explicit prefix logic,
// not a glob literal: see [`crate::paths::ROOT_HOME`] (release check B-9).
pub(crate) use crate::paths::ROOT_HOME;

/// Whether `p` is [`ROOT_HOME`] or a path below it (`/root`, `/root/`,
/// `/root/.bashrc`; not `/rootX`).
fn under_root_home(p: &str) -> bool {
    p.strip_prefix(ROOT_HOME)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Whether the allow-list glob `g` covers root's home: the directory itself
/// or a path below it.
fn glob_covers_root_home(g: &str) -> bool {
    let mut below = String::from(ROOT_HOME);
    below.push('/');
    below.push('x');
    glob_match(g, ROOT_HOME) || glob_match(g, &below)
}

/// Re-check S-2: the warnings of a target's path allow-list. A glob that
/// covers a high-risk path (sampled from [`HIGH_PATHS`] and the always
/// refused paths) or that is very broad (at most one fixed component, such
/// as `/etc/**` or `/**`) gives the programs that read those paths as root
/// to whoever publishes recipes; the policy stays valid (the existing
/// format is not changed), and the warning is printed by the runner at
/// start and shown by the approver CLI before signing.
pub fn path_warnings(target: &str, tp: &TargetPolicy) -> Vec<String> {
    let mut out = Vec::new();
    for g in &tp.paths {
        let fixed = g.split(['*', '?', '[']).next().unwrap_or("");
        let depth = fixed.split('/').filter(|c| !c.is_empty()).count();
        let wild = g.contains('*');
        if wild && depth <= 1 {
            out.push(format!(
                "target {}: path glob {} is very broad: it allows writing files that programs running as root read or execute; list the directories the recipes need instead",
                target, g
            ));
            continue;
        }
        // A `/x/**` entry is sampled below its root and, since
        // V118-L3-HIGHPATH-ROOT, at its root too (`class_of` makes the root
        // itself high), so an allow-list naming the root warns as well.
        let mut covered: Vec<String> = HIGH_PATHS
            .iter()
            .copied()
            .filter(|h| {
                glob_match(g, &h.replace("**", "x").replace('*', "x"))
                    || h.strip_suffix("/**")
                        .is_some_and(|root| glob_match(g, &root.replace('*', "x")))
            })
            .map(String::from)
            .collect();
        // root's home ([`ROOT_HOME`], B-9): named like a tree entry.
        if glob_covers_root_home(g) {
            let mut tree = String::from(ROOT_HOME);
            tree.push_str("/**");
            covered.push(tree);
        }
        if !covered.is_empty() {
            out.push(format!(
                "target {}: path glob {} covers high-risk paths ({}): changes there are classed high, but the allow-list lets published recipes write them",
                target,
                g,
                covered.join(", ")
            ));
        }
    }
    out
}

/// Re-check S-1: setuid and setgid bits.
const SETID_BITS: u32 = 0o6000;

/// The refusal of a setuid/setgid `mode`.
pub const SETID_REFUSAL: &str = "a setuid or setgid mode (04000/02000) is refused through the tunnel: it can give local accounts the owner's privileges (apply it on the terminal)";

/// The literal `mode` of a `file`, `template` or `directory`: `Ok(None)`
/// when absent or `null`, `Err(())` when it is not a literal four-digit
/// octal string (fail closed).
fn literal_mode(r: &FrozenResource) -> std::result::Result<Option<u32>, ()> {
    match r.with.get("mode") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Str(m)) if !crate::expressions::has_interpolation(m) => {
            crate::paths::parse_mode(m).map(Some).map_err(|_| ())
        }
        Some(_) => Err(()),
    }
}

fn mode_types(r: &FrozenResource) -> bool {
    matches!(r.type_.as_str(), "file" | "template" | "directory")
}

/// Re-check S-3: groups whose members are root or close to it (sudo,
/// polkit admin, container and VM daemons, raw disks, shadow and logs) on
/// the Red Hat and Debian families. Refused through the tunnel as a
/// `user`'s `group` or `groups`. Distribution-specific names of both
/// families are listed together (a name absent on a host is harmless to
/// refuse).
pub const PRIVILEGED_GROUPS: &[&str] = &[
    // root and sudo / polkit administrators (Red Hat: wheel; Debian:
    // sudo, formerly admin)
    "root",
    "wheel",
    "sudo",
    "admin",
    // daemons whose socket gives root (containers, VMs)
    "docker",
    "lxd",
    "incus",
    "incus-admin",
    "libvirt",
    "libvirtd",
    "kvm",
    // raw devices, secrets and logs
    "disk",
    "shadow",
    "adm",
    "systemd-journal",
    "tty",
    "input",
    "kmem",
    "video",
    // Debian: writes /usr/local (searched before /usr in root's PATH)
    "staff",
    "sys",
];

/// Re-check S-3: login shells a `user` may get through the tunnel (the
/// usual contents of `/etc/shells` on the supported families, plus the
/// no-login programs).
pub const ALLOWED_SHELLS: &[&str] = &[
    "/bin/sh",
    "/usr/bin/sh",
    "/bin/bash",
    "/usr/bin/bash",
    "/bin/dash",
    "/usr/bin/dash",
    "/bin/zsh",
    "/usr/bin/zsh",
    "/bin/ksh",
    "/usr/bin/ksh",
    "/bin/tcsh",
    "/usr/bin/tcsh",
    "/bin/csh",
    "/usr/bin/csh",
    "/usr/bin/fish",
    "/sbin/nologin",
    "/usr/sbin/nologin",
    "/bin/false",
    "/usr/bin/false",
];

/// Re-check S-4: kernel parameters that make the kernel run a program as
/// root (`core_pattern` with `|`, `modprobe`, `hotplug`, `poweroff_cmd`,
/// usermode helpers) or that weaken protections local accounts rely on.
pub const REFUSED_SYSCTLS: &[&str] = &[
    "kernel.core_pattern",
    "kernel.core_pipe_limit",
    "kernel.modprobe",
    "kernel.hotplug",
    "kernel.poweroff_cmd",
    "kernel.modules_disabled",
    "kernel.kexec_load_disabled",
    "kernel.unprivileged_bpf_disabled",
    "kernel.unprivileged_userns_clone",
    "kernel.unprivileged_userns_apparmor_policy",
    "kernel.apparmor_restrict_unprivileged_userns",
    "kernel.apparmor_restrict_unprivileged_unconfined",
    "kernel.kptr_restrict",
    "kernel.dmesg_restrict",
    "kernel.perf_event_paranoid",
    "kernel.yama.ptrace_scope",
    "kernel.randomize_va_space",
    "kernel.sysrq",
    "kernel.io_uring_disabled",
    "kernel.panic_on_oops",
    "fs.suid_dumpable",
    "fs.protected_symlinks",
    "fs.protected_hardlinks",
    "fs.protected_fifos",
    "fs.protected_regular",
    "vm.mmap_min_addr",
    "user.max_user_namespaces",
    "dev.tty.ldisc_autoload",
    "dev.tty.legacy_tiocsti",
    "vm.unprivileged_userfaultfd",
    "net.core.bpf_jit_enable",
    "net.core.bpf_jit_harden",
    "net.core.bpf_jit_kallsyms",
];

/// Prefixes of refused kernel parameters (every key below them).
const REFUSED_SYSCTL_PREFIXES: &[&str] = &[
    "kernel.usermodehelper.",
    "kernel.keys.",
    // P0-R3: `register` adds an interpreter the kernel runs for any match.
    "fs.binfmt_misc.",
];

/// Whether a dotted kernel parameter name is refused through the tunnel.
pub fn sysctl_refused(name: &str) -> bool {
    let n = crate::sysctl::dotted_key(name).to_ascii_lowercase();
    // v1.22.0: a `/` inside a segment (GS-38) names another parameter, but
    // the tunnel fails closed: the name is also judged with every `/` read
    // as a `.`.
    let flat = n.replace('/', ".");
    [n.as_str(), flat.as_str()].iter().any(|n| {
        REFUSED_SYSCTLS.contains(n) || REFUSED_SYSCTL_PREFIXES.iter().any(|p| n.starts_with(p))
    })
}

/// A literal string field, or `Err(())` when present as anything else
/// (an interpolation included: fail closed).
fn literal_str<'a>(r: &'a FrozenResource, k: &str) -> std::result::Result<Option<&'a str>, ()> {
    match r.with.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Str(s)) if !crate::expressions::has_interpolation(s) => Ok(Some(s)),
        Some(_) => Err(()),
    }
}

/// H-1: the `path` a resource is applied to, as the path rules must read
/// it. `Ok(None)`: the resource declares no `path`. Otherwise the frozen
/// path ([`FrozenResource::path`]: the declared text with the variables
/// applied when the recipe is loaded, the value the engine writes); a
/// declared literal must equal it. `Err(())` (fail closed) when the
/// declared value is not a string (also `null`), when no frozen path
/// exists, when the frozen path still contains an interpolation, or when a
/// literal and the frozen path differ.
pub(crate) fn applied_path(r: &FrozenResource) -> std::result::Result<Option<&str>, ()> {
    let declared = match r.with.get("path") {
        None => return Ok(None),
        Some(Value::Str(s)) => s.as_str(),
        Some(_) => return Err(()),
    };
    let frozen = match r.path.as_deref() {
        Some(p) if !crate::expressions::has_interpolation(p) => p,
        _ => return Err(()),
    };
    if !crate::expressions::has_interpolation(declared) && declared != frozen {
        return Err(());
    }
    Ok(Some(frozen))
}

/// H-1: a path-like field that has no frozen value (a `link` `target`, a
/// `user` `home`): `Ok(None)` when absent (or `null` where `null_ok`), the
/// literal otherwise, `Err(())` for anything else, an interpolation
/// included (fail closed: its value is only known when the engine runs).
fn literal_path_field<'a>(
    r: &'a FrozenResource,
    k: &str,
    null_ok: bool,
) -> std::result::Result<Option<&'a str>, ()> {
    match r.with.get(k) {
        None => Ok(None),
        Some(Value::Null) if null_ok => Ok(None),
        Some(Value::Str(s)) if !crate::expressions::has_interpolation(s) => Ok(Some(s)),
        Some(_) => Err(()),
    }
}

/// The refusals of the value rules of P0-R2 (S-1, S-3, S-4) for one
/// resource.
fn value_refusals(r: &FrozenResource) -> Vec<String> {
    let id = &r.id;
    let mut out = Vec::new();
    // v1.22.0 (DESIGN §1.5, §1.6): an administrator allowance is given only
    // on the terminal; a tunnel request that carries `accept_risk` is
    // refused by key (the runner never passes `--accept-risk` either).
    if !r.accept_risk.is_empty() {
        out.push(format!(
            "{}: accept_risk is not accepted through the tunnel (an administrator allowance is \
             given only with sinter plan / sinter apply on the terminal)",
            id
        ));
    }
    // H-1: `state: absent` makes a change high (`class_of`) and an
    // interpolated state is only evaluated by the engine, so the value the
    // class is computed from must be the value applied: a literal.
    if literal_str(r, "state").is_err() {
        out.push(format!(
            "{}: state must be a literal through the tunnel",
            id
        ));
    }
    if mode_types(r) {
        match literal_mode(r) {
            Ok(Some(m)) if m & SETID_BITS != 0 => out.push(format!("{}: {}", id, SETID_REFUSAL)),
            Ok(_) => {}
            Err(()) => out.push(format!(
                "{}: mode must be a literal four-digit octal string through the tunnel",
                id
            )),
        }
    }
    // v1.18.0 MIG-E4 (design §11.3): `on_conflict` only removes behaviour
    // (`refuse` fails a resource before any change), but it is classified
    // explicitly rather than passing as an unknown key: only the literal
    // `replace` or `refuse` is accepted through the tunnel.
    if r.with.contains_key(crate::model::ON_CONFLICT_KEY) {
        match literal_str(r, crate::model::ON_CONFLICT_KEY) {
            Ok(Some("replace")) | Ok(Some("refuse")) => {}
            _ => out.push(format!(
                "{}: on_conflict must be the literal replace or refuse through the tunnel",
                id
            )),
        }
    }
    // v1.18.0 MIG-E3/E4: the restore-only fields of a migration restore
    // recipe (password lock and aging of a `user`, the source host binding
    // of a restored host identity `file`) are never accepted through the
    // tunnel, independent of the secret-reference refusal below. v1.22.0
    // P2A-04: the lock and aging are also accepted without `password_hash`
    // on the terminal; through the tunnel they stay refused either way.
    for k in ["password_locked", "password_aging"] {
        if r.with.contains_key(k) {
            out.push(format!(
                "{}: {} (the password lock and aging of a user, with or without password_hash) is refused through the tunnel (apply it on the terminal)",
                id, k
            ));
        }
    }
    if r.type_ == "file" && crate::fetch::declares(&r.with) {
        out.push(format!(
            "{}: url is refused through the tunnel: a caller could choose which server the host contacts (apply it on the terminal)",
            id
        ));
    }
    if r.type_ == "directory" && crate::unpack::declares(&r.with) {
        out.push(format!(
            "{}: archive is refused through the tunnel (apply it on the terminal)",
            id
        ));
    }
    if r.with.contains_key("source_host") {
        out.push(format!(
            "{}: source_host belongs to a migration restore and is refused through the tunnel (apply it on the terminal)",
            id
        ));
    }
    if r.type_ == "user" || r.type_ == "group" {
        match literal_str(r, "name") {
            Ok(Some("root")) => out.push(format!(
                "{}: the root account and group are refused through the tunnel",
                id
            )),
            Ok(_) => {}
            Err(()) => out.push(format!("{}: name must be a literal through the tunnel", id)),
        }
    }
    if r.type_ == "user" {
        // v1.19.0 C (OD-5): removing supplementary memberships is a terminal
        // operation only; any `groups_absent` is refused through the tunnel.
        if r.with.contains_key("expires") {
            out.push(format!(
                "{}: expires (the expiry of an account) is refused through the tunnel (apply it on \
                 the terminal)",
                id
            ));
        }
        if r.with.contains_key("groups_absent") {
            out.push(format!(
                "{}: groups_absent (removing supplementary group membership) is refused through \
                 the tunnel (apply it on the terminal)",
                id
            ));
        }
        let mut groups: Vec<std::result::Result<&str, ()>> = Vec::new();
        match literal_str(r, "group") {
            Ok(Some(g)) => groups.push(Ok(g)),
            Ok(None) => {}
            Err(()) => groups.push(Err(())),
        }
        match r.with.get("groups") {
            None | Some(Value::Null) => {}
            Some(Value::List(items)) => {
                for it in items {
                    groups.push(match it {
                        Value::Str(s) if !crate::expressions::has_interpolation(s) => Ok(s),
                        _ => Err(()),
                    });
                }
            }
            Some(_) => groups.push(Err(())),
        }
        for g in groups {
            match g {
                Ok(g) if PRIVILEGED_GROUPS.contains(&g) => out.push(format!(
                    "{}: membership of the privileged group {} is refused through the tunnel (root or root-equivalent access)",
                    id, g
                )),
                Ok(_) => {}
                Err(()) => out.push(format!(
                    "{}: group and groups must be literal names through the tunnel",
                    id
                )),
            }
        }
        match literal_str(r, "shell") {
            Ok(None) => {}
            Ok(Some(sh)) if ALLOWED_SHELLS.contains(&sh) => {}
            Ok(Some(sh)) => out.push(format!(
                "{}: login shell {} is not in the shells allowed through the tunnel ({})",
                id,
                sh,
                ALLOWED_SHELLS.join(", ")
            )),
            Err(()) => out.push(format!(
                "{}: shell must be a literal through the tunnel",
                id
            )),
        }
    }
    if r.type_ == "sysctl" {
        match literal_str(r, "name") {
            Ok(Some(n)) if sysctl_refused(n) => out.push(format!(
                "{}: kernel parameter {} is refused through the tunnel: it makes the kernel run programs as root or weakens a protection local accounts rely on",
                id, n
            )),
            Ok(Some(_)) => {}
            Ok(None) | Err(()) => out.push(format!(
                "{}: the kernel parameter name must be a literal through the tunnel",
                id
            )),
        }
    }
    out
}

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
/// from its type, its declared fields and its applied (frozen) path only
/// (the approver recomputes it).
pub fn class_of(r: &FrozenResource) -> &'static str {
    if HIGH_TYPES.contains(&r.type_.as_str()) {
        return "high";
    }
    // v1.22.0 P2A-05: masking a unit keeps it from starting at all (also as
    // a dependency, also at boot) and unmasking lets it start again: at
    // least as sensitive as stopping it. High whatever the value; the unit
    // is still held to the `services` allow-list like any `service`.
    if r.type_ == "service" && r.with.contains_key("masked") {
        return "high";
    }
    // C-3 (v1.18.0 P1): a resource expanded from a plugin is high, whatever
    // its built-in type; refused by `refusals` as well.
    if r.plugin_origin.is_some() {
        return "high";
    }
    // F-1 and A-1, defence in depth: refused by `refusals`; should that
    // ever be relaxed, the high-risk signature rules still apply.
    if declares_validate(r) || declares_env(r) {
        return "high";
    }
    // P0-R2 (S-1): a mode others can write (o+w), or any mode that is not
    // a literal, is high; a setuid/setgid mode is refused and high.
    if mode_types(r) {
        match literal_mode(r) {
            Ok(Some(m)) if m & (0o002 | SETID_BITS) != 0 => return "high",
            Ok(_) => {}
            Err(()) => return "high",
        }
    }
    // H-1: a state that is not a literal is refused and high.
    match literal_str(r, "state") {
        Ok(Some("absent")) | Err(()) => return "high",
        Ok(_) => {}
    }
    // H-1: the applied (frozen) path decides; the declared text is still
    // checked too, so no change is classed lower than before. A path or
    // target that is not available as a value is refused and high.
    for k in ["path", "target"] {
        if let Some(p) = str_field(r, k) {
            if is_high_path(p) {
                return "high";
            }
        }
    }
    match applied_path(r) {
        Ok(Some(p)) if is_high_path(p) => return "high",
        Ok(_) => {}
        Err(()) => return "high",
    }
    if r.type_ == "link" && literal_path_field(r, "target", false).is_err() {
        return "high";
    }
    "low"
}

/// Whether `p` is a high-risk path: matched by an entry of [`HIGH_PATHS`],
/// or the root of a `/x/**` entry itself (V118-L3-HIGHPATH-ROOT). `/x/**`
/// matches only below `/x`, but a `directory` or `file` whose path is `/x`
/// can change its owner, group or mode, and whoever owns `/x` can replace
/// the configuration that root loads below it. Strictly more conservative
/// than the glob alone: nothing that was high becomes low. A sibling with
/// the same prefix (`/xy`) is not a root and stays as it was.
fn is_high_path(p: &str) -> bool {
    under_root_home(p)
        || HIGH_PATHS.iter().any(|g| {
            glob_match(g, p)
                || g.strip_suffix("/**")
                    .is_some_and(|root| glob_match(root, p))
        })
}

/// Every reason the model may not be requested through the tunnel for
/// `target` (empty: allowed). Static: runs before any contact.
pub fn refusals(model: &Model, target: &str, tp: &TargetPolicy) -> Vec<String> {
    let mut out = Vec::new();
    // Design §11.7 (F1 + F4): the facts an approval path does not accept
    // yet, and volatile facts in bound values. The request tool, the
    // approver and the runner all come here.
    out.extend(crate::facts::approval_path_refusals(
        model,
        crate::facts::ApprovalPath::Tunnel,
    ));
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
        // HANDLER-UNIT-ALLOW (V1171-L3, register §47): a `service` handler
        // restarts or reloads its unit with the write account, so its unit
        // is held to the same `services` allow-list as a `service` resource
        // (exact match). Every declared handler is checked, notified or not.
        if h.kind == crate::ir::HandlerKind::Service && !tp.services.contains(&h.service) {
            out.push(format!(
                "handler {}: service {} is not in the allow-list of target {}",
                h.id, h.service, target
            ));
        }
    }
    let allowed: BTreeSet<&str> = tp.resource_types.iter().map(String::as_str).collect();
    for r in &model.resources {
        let id = &r.id;
        // C-3 (v1.18.0 P1): an origin record refuses the resource, first and
        // independent of every other check and of `model.plugins` (a path
        // that drops `plugins` from a model still cannot pass it).
        if let Some(o) = &r.plugin_origin {
            out.push(o.refusal(id));
        }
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
        // P0-R2 (S-1, S-3, S-4): value rules, likewise independent.
        out.extend(value_refusals(r));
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
                "{}: sensitive resources and secret references are refused through the tunnel (ADR 0005 §11 M-2) (caused by: {})",
                id,
                sensitive_causes(model, r).join(", ")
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
        // H-1: every path rule reads the value that is applied: the frozen
        // `path`, a literal `target` of a `link`, a literal `home` of a
        // `user` (audit L-5: also under the path rules).
        for k in ["path", "target", "home"] {
            let v = match k {
                "path" => applied_path(r),
                "target" if r.type_ == "link" => literal_path_field(r, k, false),
                "home" if r.type_ == "user" => literal_path_field(r, k, true),
                _ => continue,
            };
            match v {
                Ok(None) => {}
                Ok(Some(p)) => {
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
                    } else if k == "home" && !tp.paths.iter().any(|g| glob_match(g, p)) {
                        out.push(format!(
                            "{}: home is not in the allow-list of target {}",
                            id, target
                        ));
                    }
                }
                Err(()) if k == "path" => out.push(format!(
                    "{}: path must be a literal path or resolve to one when the recipe and variables are loaded",
                    id
                )),
                Err(()) => out.push(format!(
                    "{}: {} must be a literal path through the tunnel (its value is only known when the engine runs)",
                    id, k
                )),
            }
        }
        if r.type_ == "package" {
            // The frozen name (variables applied) is the one installed.
            match r
                .package_name
                .as_deref()
                .or_else(|| literal_str(r, "name").ok().flatten())
            {
                Some(n) if tp.packages.iter().any(|a| a == n) => {}
                _ => out.push(format!(
                    "{}: package is not in the allow-list of target {}",
                    id, target
                )),
            }
        }
        if r.type_ == "service" {
            match r
                .service_name
                .as_deref()
                .or_else(|| literal_str(r, "name").ok().flatten())
            {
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

/// At most this many attribute paths are named in one refusal; the rest are counted.
const MAX_CAUSES: usize = 20;

/// v1.21.1 R1: why a resource counts as sensitive, as attribute paths only
/// (`content`, `env.DB_PASSWORD`, `items[2].value`): never a value, a secret
/// reference or a variable name. Names written by the user are shown through
/// [`crate::diff::sanitize_line`]. The judgement itself is unchanged (the
/// resource is refused whatever this finds); when no single attribute can be
/// named, the reason is still given in general terms.
pub(crate) fn sensitive_causes(model: &Model, r: &FrozenResource) -> Vec<String> {
    let names: BTreeSet<String> = model
        .vars
        .values()
        .filter(|v| v.sensitive)
        .map(|v| v.name.clone())
        .collect();
    let mut secret_paths = Vec::new();
    let mut var_paths = Vec::new();
    for (k, v) in &r.with {
        cause_paths(
            v,
            &attr_seg(k, true),
            &names,
            &mut secret_paths,
            &mut var_paths,
        );
    }
    if r.secret.is_some() && !secret_paths.iter().any(|p| p == "content") {
        secret_paths.insert(0, "content".to_string());
    }
    let mut out = Vec::new();
    if r.sensitive {
        out.push("sensitive: true is declared".to_string());
    }
    for p in &secret_paths {
        out.push(format!("{p} is a secret reference"));
    }
    for p in &var_paths {
        out.push(format!("{p} reads a sensitive variable"));
    }
    if let Some(w) = &r.when {
        if crate::model::value_may_be_sensitive(&Value::Str(w.clone()), &names) {
            out.push("when reads a sensitive variable".to_string());
        }
    }
    if out.is_empty() {
        // derived_sensitive from a place this walk does not name (a template body)
        out.push(if r.controller_source.is_some() {
            "the template body (source) reads a sensitive variable".to_string()
        } else {
            "a value of this resource is derived from a sensitive variable".to_string()
        });
    }
    if out.len() > MAX_CAUSES {
        let more = out.len() - MAX_CAUSES;
        out.truncate(MAX_CAUSES);
        out.push(format!("and {more} more"));
    }
    out
}

/// One path segment: a plain key as is, any other key quoted and sanitized.
fn attr_seg(k: &str, first: bool) -> String {
    let plain = !k.is_empty()
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    match (plain, first) {
        (true, true) => k.to_string(),
        (true, false) => format!(".{k}"),
        (false, _) => format!("[{:?}]", crate::diff::sanitize_line(k)),
    }
}

fn cause_paths(
    v: &Value,
    path: &str,
    names: &BTreeSet<String>,
    secret: &mut Vec<String>,
    var: &mut Vec<String>,
) {
    match v {
        Value::Map(m) if m.len() == 1 && matches!(m.get("secret"), Some(Value::Str(_))) => {
            secret.push(path.to_string())
        }
        Value::Map(m) => {
            for (k, x) in m {
                cause_paths(
                    x,
                    &format!("{path}{}", attr_seg(k, false)),
                    names,
                    secret,
                    var,
                );
            }
        }
        Value::List(items) => {
            for (i, x) in items.iter().enumerate() {
                cause_paths(x, &format!("{path}[{i}]"), names, secret, var);
            }
        }
        Value::Str(_) if crate::model::value_references_sensitive_var(v, names) => {
            var.push(path.to_string());
        }
        _ => {}
    }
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
    /// v1.21.1 R1: a key written by the user is shown escaped, never raw.
    #[test]
    fn r1_attribute_segments_are_escaped() {
        assert_eq!(super::attr_seg("content", true), "content");
        assert_eq!(super::attr_seg("DB_PASSWORD", false), ".DB_PASSWORD");
        let s = super::attr_seg("A\u{1b}[2JB", false);
        assert!(!s.contains('\u{1b}'), "{s:?}");
        assert!(s.starts_with("[\"") && s.contains("x1b"), "{s}");
        let s = super::attr_seg("a.b c", true);
        assert!(s.starts_with('['), "{s}");
    }

    use super::glob_match;

    #[test]
    fn s2_broad_and_high_path_globs_warn() {
        use super::{path_warnings, TargetPolicy};
        let tp = |paths: &[&str]| -> TargetPolicy {
            let t = format!(
                "read_ssh_user = \"r\"\nwrite_ssh_user = \"w\"\npaths = [{}]\n",
                paths
                    .iter()
                    .map(|p| format!("\"{}\"", p))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            toml::from_str(&t).unwrap()
        };
        let w = path_warnings("web01", &tp(&["/etc/**", "/**"]));
        assert_eq!(w.len(), 2, "{:?}", w);
        assert!(w.iter().all(|x| x.contains("very broad")), "{:?}", w);
        let w = path_warnings("web01", &tp(&["/etc/logrotate.d/*"]));
        assert!(w[0].contains("/etc/logrotate.d/**"), "{:?}", w);
        assert!(
            path_warnings("web01", &tp(&["/etc/app/**", "/etc/nginx/conf.d/*.conf"])).is_empty()
        );
    }

    #[test]
    fn s2_new_high_paths_are_high() {
        for p in [
            "/etc/logrotate.d/app",
            "/etc/tmpfiles.d/x.conf",
            "/etc/udev/rules.d/99-x.rules",
            "/etc/polkit-1/rules.d/x.rules",
            "/etc/NetworkManager/dispatcher.d/x",
            "/etc/modules-load.d/x.conf",
            "/etc/rc.local",
            "/etc/init.d/x",
            "/etc/update-motd.d/99-x",
            "/etc/bashrc",
            "/etc/bash.bashrc",
            "/etc/sudo.conf",
            "/etc/xdg/autostart/x.desktop",
            // P0-R3
            "/etc/anacrontab",
            "/etc/rsyslog.conf",
            "/etc/rsyslog.d/x.conf",
            "/etc/dbus-1/system.d/x.conf",
            "/usr/share/dbus-1/system-services/x.service",
            "/etc/xinetd.d/x",
            "/etc/kernel/postinst.d/x",
            "/etc/acpi/events/x",
            "/etc/network/if-up.d/x",
            "/etc/network/interfaces",
            "/etc/dhcp/dhclient-exit-hooks.d/x",
            "/etc/pki/ca-trust/source/anchors/x.pem",
            "/etc/ssl/certs/x.pem",
            "/usr/local/lib/x.so",
            "/usr/local/share/ca-certificates/x.crt",
            "/etc/resolv.conf",
            "/etc/hosts",
        ] {
            assert!(super::HIGH_PATHS.iter().any(|g| glob_match(g, p)), "{}", p);
        }
    }

    /// v1.22.0 (GS-53): the added classes are high, their roots included.
    #[test]
    fn gs53_paths_are_high() {
        use super::is_high_path;
        for p in [
            "/etc/crypto-policies",
            "/etc/crypto-policies/config",
            "/etc/crypto-policies/policies/modules/X.pmod",
            "/etc/tuned/active_profile",
            "/etc/tuned/x/tuned.conf",
            "/etc/distro.repos.d/x.repo",
            "/etc/rpm/macros.x",
            "/etc/rpm",
            "/etc/pki/rpm-gpg/RPM-GPG-KEY-x",
            "/var/lib/rpm",
            "/var/lib/rpm/rpmdb.sqlite",
            "/var/lib/dpkg/status",
            "/proc/sys/kernel/x",
            "/sys/kernel/x",
            "/proc",
            "/sys",
        ] {
            assert!(is_high_path(p), "{p}");
        }
        for p in [
            "/etc/tunedx",
            "/var/lib/rpmx",
            "/procx",
            "/sysx",
            "/var/lib/app",
        ] {
            assert!(!is_high_path(p), "{p}");
        }
    }

    #[test]
    fn s4_sysctl_names() {
        use super::sysctl_refused;
        assert!(sysctl_refused("kernel.core_pattern"));
        assert!(sysctl_refused("kernel/core_pattern"));
        assert!(sysctl_refused("kernel.usermodehelper.inheritable"));
        assert!(sysctl_refused("fs.binfmt_misc.register"));
        assert!(sysctl_refused("fs.binfmt_misc.status"));
        assert!(sysctl_refused("vm.unprivileged_userfaultfd"));
        assert!(super::PRIVILEGED_GROUPS.contains(&"kmem"));
        assert!(super::PRIVILEGED_GROUPS.contains(&"video"));
        assert!(!sysctl_refused("vm.swappiness"));
        assert!(!sysctl_refused("kernel.core_patterns"));
        // v1.22.0 (GS-38): a `/` inside a segment is judged as a `.` too.
        assert!(sysctl_refused("fs.binfmt_misc/register"));
        assert!(sysctl_refused("kernel.usermodehelper/bset"));
        assert!(!sysctl_refused("net.ipv4.conf.eth0/100.rp_filter"));
    }

    /// V118-L3-HIGHPATH-ROOT: the root of every `/x/**` entry is high
    /// (with and without a trailing slash), a same-prefix sibling of a
    /// literal root is not made high by it, and every path the glob alone
    /// made high is still high (strictly more conservative).
    #[test]
    fn highpath_root_of_every_tree_entry_is_high() {
        use super::{is_high_path, HIGH_PATHS};
        let mut roots = 0;
        for g in HIGH_PATHS {
            let Some(lit) = g.strip_suffix("/**") else {
                continue;
            };
            let root = lit.replace('*', "x");
            roots += 1;
            assert!(is_high_path(&root), "{}", root);
            assert!(is_high_path(&format!("{}/", root)), "{}/", root);
            assert!(is_high_path(&format!("{}/a/b", root)), "{}/a/b", root);
            // Before the fix, the glob alone matched below a literal root
            // only (the gap this rule closes).
            if !lit.contains('*') {
                assert!(!glob_match(g, &root), "{}", g);
            }
        }
        assert!(roots > 50, "{}", roots);
        for g in HIGH_PATHS {
            let sample = g.replace("**", "x").replace('*', "x");
            assert!(glob_match(g, &sample) && is_high_path(&sample), "{}", g);
        }
        for p in [
            "/etc/systemdX",
            "/etc/systemd-x",
            "/rootX",
            "/etc/pam.dX",
            "/usr/local/binX",
            "/etc/yum.repos.dX",
            "/etc",
            "/usr",
            "/usr/local",
            "/srv/root",
            "/etc/app",
        ] {
            assert!(!is_high_path(p), "{}", p);
        }
    }

    /// path_warnings is consistent with the root rule: an allow-list naming
    /// the root warns; a sibling or an ordinary path does not.
    #[test]
    fn highpath_root_allow_list_warns() {
        use super::{path_warnings, TargetPolicy};
        let tp = |p: &str| -> TargetPolicy {
            toml::from_str(&format!(
                "read_ssh_user = \"r\"\nwrite_ssh_user = \"w\"\npaths = [\"{}\"]\n",
                p
            ))
            .unwrap()
        };
        for p in [
            "/etc/systemd",
            "/root",
            "/etc/pam.d",
            "/usr/local/bin",
            "/etc/yum.repos.d",
        ] {
            let w = path_warnings("web01", &tp(p));
            assert_eq!(w.len(), 1, "{}: {:?}", p, w);
            assert!(w[0].contains(&format!("{}/**", p)), "{:?}", w);
        }
        for p in ["/etc/systemdX", "/rootX", "/etc/app", "/etc/app/**"] {
            assert!(path_warnings("web01", &tp(p)).is_empty(), "{}", p);
        }
    }

    /// B-9: root's home is one named constant with prefix logic, not a
    /// `/root/` literal; the classification is the same as the former
    /// `"/root/**"` entry plus its root (HIGHPATH-ROOT).
    #[test]
    fn b9_root_home_is_a_tree_root_without_a_root_slash_literal() {
        use super::{is_high_path, path_warnings, TargetPolicy, HIGH_PATHS, ROOT_HOME};
        assert_eq!(ROOT_HOME.len(), 5);
        assert!(!ROOT_HOME.ends_with('/'));
        for g in HIGH_PATHS {
            assert!(!g.contains("/root/"), "{}", g);
            assert!(!g.starts_with(ROOT_HOME), "{}", g);
        }
        for p in [
            "/root",
            "/root/",
            "/root/.bashrc",
            "/root/x/y",
            "/root/.ssh/x",
        ] {
            assert!(is_high_path(p), "{}", p);
        }
        for p in [
            "/rootX",
            "/rooty/z",
            "/root2",
            "/srv/root",
            "/srv/root/x",
            "/roo",
            "/",
        ] {
            assert!(!is_high_path(p), "{}", p);
        }
        let tp = |p: &str| -> TargetPolicy {
            toml::from_str(&format!(
                "read_ssh_user = \"r\"\nwrite_ssh_user = \"w\"\npaths = [\"{}\"]\n",
                p
            ))
            .unwrap()
        };
        // Identical to the former list with a `"/root/**"` entry: the same
        // warnings and the same covered entries (order aside) for every glob.
        let old_covered = |g: &str| -> Vec<String> {
            let mut list: Vec<String> = HIGH_PATHS.iter().map(|h| h.to_string()).collect();
            list.push(format!("{}/**", ROOT_HOME));
            let mut c: Vec<String> = list
                .into_iter()
                .filter(|h| {
                    super::glob_match(g, &h.replace("**", "x").replace('*', "x"))
                        || h.strip_suffix("/**")
                            .is_some_and(|root| super::glob_match(g, &root.replace('*', "x")))
                })
                .collect();
            c.sort();
            c
        };
        for g in [
            "/root/**",
            "/root",
            "/root/*",
            "/root/.config/**",
            "/**",
            "/r*/**",
            "/*",
            "/rootX/**",
            "/srv/root/**",
            "/etc/app/**",
            "/etc/systemd/**",
        ] {
            let w = path_warnings("web01", &tp(g));
            let fixed = g.split(['*', '?', '[']).next().unwrap_or("");
            let depth = fixed.split('/').filter(|c| !c.is_empty()).count();
            let old = old_covered(g);
            if g.contains('*') && depth <= 1 {
                assert!(
                    w.len() == 1 && w[0].contains("very broad"),
                    "{}: {:?}",
                    g,
                    w
                );
            } else if old.is_empty() {
                assert!(w.is_empty(), "{}: {:?}", g, w);
            } else {
                assert_eq!(w.len(), 1, "{}: {:?}", g, w);
                let inner = w[0].split_once("paths (").unwrap().1;
                let inner = inner.split_once("):").unwrap().0;
                let mut new: Vec<String> = inner.split(", ").map(String::from).collect();
                new.sort();
                assert_eq!(new, old, "{}", g);
            }
        }
        let w = path_warnings("web01", &tp(ROOT_HOME));
        assert!(w[0].contains(&format!("{}/**", ROOT_HOME)), "{:?}", w);
    }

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
