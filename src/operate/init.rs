//! `sinter runner init`: the accounts, the store layout (ADR 0005 §11 C-6)
//! and the systemd unit (§11 L-9).
//!
//! Without `--apply` it prints every step (argv lists, files and their
//! owner and mode) and changes nothing. With `--apply`, as root on Linux, it
//! runs the steps in order with fixed argv (no shell) and stops at the first
//! failure. It never overwrites an existing file; `policy.toml`,
//! `executor.toml` and `allowed_signers` start as commented templates with
//! operate disabled, and the Owner fills them in. Creating accounts is an
//! administrator action on the controller; run it in a test VM first.

use std::path::{Path, PathBuf};

use super::err;
use crate::error::Result;

/// One step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Run a program with fixed arguments.
    Run(Vec<String>),
    /// Create a directory (owner, group, mode) if missing.
    Dir {
        path: String,
        owner: String,
        group: String,
        mode: u32,
    },
    /// Create a file (owner, group, mode) if missing.
    File {
        path: String,
        owner: String,
        group: String,
        mode: u32,
        content: String,
    },
}

/// Names used by init.
#[derive(Debug, Clone)]
pub struct InitNames {
    pub runner: String,
    pub mcp: String,
    pub approver: String,
    pub runview: String,
    pub store: String,
    pub sinter: String,
    /// `--profile <name>` (ADR 0007): the store of one tunnel profile,
    /// `/var/lib/sinter-apply-<name>`, run by the template unit
    /// `sinter-runner@<name>.service` with its own write key.
    pub profile: Option<String>,
}

/// The store of a tunnel profile (ADR 0007 D4).
pub fn profile_store(profile: &str) -> String {
    format!("{}-{}", super::DEFAULT_STORE, profile)
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

/// The systemd unit of the runner (§11 L-9).
pub fn unit(n: &InitNames) -> String {
    format!(
        "# Sinter runner: executes approved tunnel applies (ADR 0005).\n\
[Unit]\n\
Description=Sinter runner (approved tunnel applies)\n\
After=network-online.target\n\
Wants=network-online.target\n\
StartLimitIntervalSec=300\n\
StartLimitBurst=3\n\
\n\
[Service]\n\
Type=simple\n\
User={runner}\n\
Group={runner}\n\
ExecStart={sinter} runner --store {store}\n\
Restart=on-failure\n\
RestartSec=10\n\
KillMode=control-group\n\
NoNewPrivileges=yes\n\
ProtectSystem=strict\n\
ReadWritePaths={store} {hostlocks}\n\
ProtectHome=yes\n\
PrivateTmp=yes\n\
PrivateDevices=yes\n\
UMask=0077\n\
ProtectKernelTunables=yes\n\
ProtectKernelModules=yes\n\
ProtectKernelLogs=yes\n\
ProtectControlGroups=yes\n\
ProtectClock=yes\n\
ProtectHostname=yes\n\
RestrictSUIDSGID=yes\n\
RestrictRealtime=yes\n\
RestrictNamespaces=yes\n\
LockPersonality=yes\n\
MemoryDenyWriteExecute=yes\n\
CapabilityBoundingSet=\n\
AmbientCapabilities=\n\
SystemCallArchitectures=native\n\
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n",
        runner = n.runner,
        sinter = n.sinter,
        store = n.store,
        hostlocks = super::hostlock::DEFAULT_HOST_LOCK_DIR
    )
}

/// The runner template unit of tunnel profiles (ADR 0007 D9): the shipped
/// `contrib/systemd/sinter-runner@.service` with the sinter path and the
/// runner account filled in (the same hardening as [`unit`]).
pub fn template_unit(n: &InitNames) -> String {
    include_str!("../../contrib/systemd/sinter-runner@.service")
        .replace("<SINTER_BIN>", &n.sinter)
        .replace("User=sinter-runner\n", &format!("User={}\n", n.runner))
        .replace("Group=sinter-runner\n", &format!("Group={}\n", n.runner))
}

/// Templates (operate disabled until the Owner enables it).
pub fn policy_template(n: &InitNames) -> String {
    format!(
        "# Sinter operate policy (ADR 0005 §5). Owned by root, mode 0644.\n\
# Allow-lists default to empty (deny). Every change needs a signed approval.\n\
[operate]\n\
enabled = false\n\
runner_user = \"{}\"\n\
mcp_user = \"{}\"\n\
approver_user = \"{}\"\n\
runview_group = \"{}\"\n\
{profile}recipe_roots = [\"/etc/sinter/recipes\"]\n\
\n\
[approval]\n\
# Default: FIDO2 (sk-*) approver keys for every class, PIN for high-risk.\n\
require_sk = [\"all\"]\n\
require_verify_required = [\"high\"]\n\
\n\
# [targets.web01]\n\
# read_ssh_user = \"sinter-ro\"\n\
# write_ssh_user = \"sinter-w\"\n\
# resource_types = [\"file\", \"directory\", \"package\", \"service\"]\n\
# paths = [\"/etc/myapp/**\"]\n\
# packages = []\n\
# services = []\n\
# principals = [\"owner\"]\n",
        n.runner,
        n.mcp,
        n.approver,
        n.runview,
        profile = n
            .profile
            .as_ref()
            .map(|p| format!(
                "# The tunnel profile this store belongs to (ADR 0007).\nprofile = \"{}\"\n",
                p
            ))
            .unwrap_or_default()
    )
}

pub fn executor_template(runner_id: &str, runner_home: &str) -> String {
    executor_template_with(runner_id, runner_home, &write_key_path(runner_home, None))
}

/// The write key of a store: `<home>/.ssh/id_ed25519`, or for a tunnel
/// profile `<home>/.ssh/id_ed25519-<profile>` (one write key per store).
pub fn write_key_path(runner_home: &str, profile: Option<&str>) -> String {
    match profile {
        Some(p) => format!("{}/.ssh/id_ed25519-{}", runner_home, p),
        None => format!("{}/.ssh/id_ed25519", runner_home),
    }
}

/// [`executor_template`] with an explicit write key path.
pub fn executor_template_with(runner_id: &str, runner_home: &str, write_key: &str) -> String {
    format!(
        "# Sinter executor manifest and write targets (ADR 0005 §10 M-2).\n\
# Owned by root, group sinter-runner, mode 0640.\n\
runner_id = \"{}\"\n\
write_key = \"{}\"\n\
# SHA-256 (hex) of the write key's public blob: printed by `sinter runner init`.\n\
write_key_sha256 = \"{}\"\n\
known_hosts = \"{}/.ssh/known_hosts\"\n\
# Cross-store host lock (ADR 0007); every runner reaching the same hosts\n\
# must use the same directory (default shown).\n\
# host_lock_dir = \"{}\"\n\
\n\
[targets]\n\
# [targets.web01]\n\
# host = \"web01.example.com\"\n\
# port = 22\n\
# ssh_user = \"sinter-w\"\n\
# sudo = true\n\
# host_key_sha256 = \"<64 hex>\"\n",
        runner_id,
        write_key,
        "0".repeat(64),
        runner_home,
        super::hostlock::DEFAULT_HOST_LOCK_DIR
    )
}

/// Every step, in order.
pub fn steps(n: &InitNames, runner_id: &str) -> Vec<Step> {
    let home = format!("/var/lib/{}", n.runner);
    let store = n.store.clone();
    let st = |p: &str| format!("{}/{}", store, p);
    let key = write_key_path(&home, n.profile.as_deref());
    let (unit_path, unit_text) = match &n.profile {
        Some(_) => (
            "/etc/systemd/system/sinter-runner@.service".to_string(),
            template_unit(n),
        ),
        None => (
            "/etc/systemd/system/sinter-runner.service".to_string(),
            unit(n),
        ),
    };
    vec![
        Step::Run(s(&["/usr/sbin/groupadd", "--system", &n.runview])),
        Step::Run(s(&["/usr/sbin/useradd", "--system", "--user-group", "--home-dir", &home, "--create-home", "--shell", "/usr/sbin/nologin", "--groups", &n.runview, &n.runner])),
        // An existing runner account (another profile's store) joins this
        // store's run-view group too.
        Step::Run(s(&["/usr/sbin/usermod", "--append", "--groups", &n.runview, &n.runner])),
        Step::Run(s(&["/usr/sbin/useradd", "--system", "--user-group", "--home-dir", &format!("/var/lib/{}", n.mcp), "--create-home", "--shell", "/usr/sbin/nologin", "--groups", &n.runview, &n.mcp])),
        // An existing MCP account (a tunnel profile's service user) joins
        // this store's run-view group too.
        Step::Run(s(&["/usr/sbin/usermod", "--append", "--groups", &n.runview, &n.mcp])),
        Step::Run(s(&["/usr/sbin/usermod", "--append", "--groups", &format!("{},{}", n.runview, n.runner), &n.approver])),
        Step::Run(s(&["/usr/bin/chmod", "0700", &home, &format!("/var/lib/{}", n.mcp)])),
        Step::Dir { path: format!("{}/.ssh", home), owner: n.runner.clone(), group: n.runner.clone(), mode: 0o700 },
        Step::Run(s(&["/usr/sbin/runuser", "-u", &n.runner, "--", "/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "sinter-runner-write", "-f", &key])),
        Step::Dir { path: super::hostlock::DEFAULT_HOST_LOCK_DIR.into(), owner: n.runner.clone(), group: n.runner.clone(), mode: 0o700 },
        Step::Dir { path: store.clone(), owner: "root".into(), group: "root".into(), mode: 0o755 },
        Step::File { path: st("policy.toml"), owner: "root".into(), group: "root".into(), mode: 0o644, content: policy_template(n) },
        Step::File { path: st("allowed_signers"), owner: "root".into(), group: "root".into(), mode: 0o644, content: "# principal namespaces=\"sinter-approval@1,sinter-cancel@1\" sk-ssh-ed25519@openssh.com AAAA...\n".into() },
        Step::File { path: st("executor.toml"), owner: "root".into(), group: n.runner.clone(), mode: 0o640, content: executor_template_with(runner_id, &home, &key) },
        Step::Dir { path: st("requests"), owner: n.mcp.clone(), group: n.approver.clone(), mode: 0o750 },
        Step::Dir { path: st("approvals"), owner: n.approver.clone(), group: n.runner.clone(), mode: 0o750 },
        Step::Dir { path: st("used"), owner: n.runner.clone(), group: n.runner.clone(), mode: 0o700 },
        Step::Dir { path: st("runs"), owner: n.runner.clone(), group: n.runview.clone(), mode: 0o750 },
        Step::Dir { path: st("ledger"), owner: n.runner.clone(), group: n.runview.clone(), mode: 0o750 },
        Step::File { path: unit_path, owner: "root".into(), group: "root".into(), mode: 0o644, content: unit_text },
        Step::Run(s(&["/usr/bin/systemctl", "daemon-reload"])),
    ]
}

/// Print the steps.
pub fn describe(steps: &[Step]) -> String {
    let mut out = String::new();
    for (i, st) in steps.iter().enumerate() {
        match st {
            Step::Run(a) => out.push_str(&format!("{:2}. run: {}\n", i + 1, a.join(" "))),
            Step::Dir {
                path,
                owner,
                group,
                mode,
            } => out.push_str(&format!(
                "{:2}. directory {} {}:{} {:04o}\n",
                i + 1,
                path,
                owner,
                group,
                mode
            )),
            Step::File {
                path,
                owner,
                group,
                mode,
                ..
            } => out.push_str(&format!(
                "{:2}. file {} {}:{} {:04o} (template, never overwritten)\n",
                i + 1,
                path,
                owner,
                group,
                mode
            )),
        }
    }
    out
}

fn chown_by_name(path: &str, owner: &str, group: &str) -> Result<()> {
    let st = std::process::Command::new("/usr/bin/chown")
        .env_clear()
        .arg("--no-dereference")
        .arg(format!("{}:{}", owner, group))
        .arg(path)
        .status()
        .map_err(|e| err(format!("chown: {}", e)))?;
    if !st.success() {
        return Err(err(format!("chown {}:{} {} failed", owner, group, path)));
    }
    Ok(())
}

/// Run the steps (root, Linux). Existing accounts, directories and files
/// are kept (a directory's owner and mode are set again).
pub fn apply(steps: &[Step]) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    if !cfg!(target_os = "linux") || super::euid() != 0 {
        return Err(err("sinter runner init --apply runs as root on Linux only"));
    }
    for st in steps {
        match st {
            Step::Run(a) => {
                let out = std::process::Command::new(&a[0])
                    .env_clear()
                    .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                    .args(&a[1..])
                    .output()
                    .map_err(|e| err(format!("{}: {}", a[0], e)))?;
                // groupadd/useradd exit 9 when the account exists: kept.
                let exists = out.status.code() == Some(9)
                    && (a[0].ends_with("useradd") || a[0].ends_with("groupadd"));
                let keygen_exists = a.iter().any(|x| x.ends_with("ssh-keygen"))
                    && Path::new(a.last().unwrap()).exists();
                if !out.status.success() && !exists && !keygen_exists {
                    return Err(err(format!("step failed: {}", a.join(" "))));
                }
            }
            Step::Dir {
                path,
                owner,
                group,
                mode,
            } => {
                let p = PathBuf::from(path);
                match std::fs::symlink_metadata(&p) {
                    Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
                        return Err(err(format!("{} exists and is not a directory", path)))
                    }
                    Ok(_) => {}
                    Err(_) => std::fs::DirBuilder::new()
                        .mode(0o700)
                        .create(&p)
                        .map_err(|e| err(format!("{}: {}", path, e)))?,
                }
                chown_by_name(path, owner, group)?;
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(*mode))
                    .map_err(|e| err(format!("{}: {}", path, e)))?;
            }
            Step::File {
                path,
                owner,
                group,
                mode,
                content,
            } => {
                if std::fs::symlink_metadata(path).is_ok() {
                    continue;
                }
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(path)
                    .map_err(|e| err(format!("{}: {}", path, e)))?;
                std::io::Write::write_all(&mut f, content.as_bytes())
                    .and_then(|_| f.sync_all())
                    .map_err(|e| err(format!("{}: {}", path, e)))?;
                chown_by_name(path, owner, group)?;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(*mode))
                    .map_err(|e| err(format!("{}: {}", path, e)))?;
            }
        }
    }
    Ok(())
}

/// Informational probes recorded at init (§11 H-1, §10 M-3): the OpenSSH
/// version, and the write key's fingerprint for `executor.toml`.
pub fn report(n: &InitNames) -> String {
    let mut out = String::new();
    match super::sshsig::openssh_version() {
        Ok((a, b)) => out.push_str(&format!(
            "OpenSSH {}.{} ({})\n",
            a,
            b,
            if (a, b) >= super::sshsig::MIN_OPENSSH {
                "meets the minimum 8.2"
            } else {
                "TOO OLD: the runner will refuse to start"
            }
        )),
        Err(e) => out.push_str(&format!("OpenSSH version: {}\n", e.message)),
    }
    let key = write_key_path(&format!("/var/lib/{}", n.runner), n.profile.as_deref());
    match super::sshsig::public_blob_of(Path::new(super::SSH_KEYGEN), Path::new(&key)) {
        Ok(b) => out.push_str(&format!(
            "write_key_sha256 = \"{}\"\n",
            super::sshsig::fingerprint(&b)
        )),
        Err(_) => out.push_str("write key: not readable here (run as root after --apply)\n"),
    }
    out.push_str(
        "Next: fill in policy.toml, executor.toml (host_key_sha256 per target) and allowed_signers; \
give the read key `restrict` in authorized_keys and check that `sudo -n true` fails for the read account; \
then set [operate] enabled = true and start the runner (sinter-runner.service, or sinter-runner@<profile>.service for a tunnel profile store).\n",
    );
    out
}
