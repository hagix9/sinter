//! Named tunnel profiles (ADR 0007): `sinter serve --name <profile>` and
//! `sinter serve list|check|start|stop|status`.
//!
//! A profile is one `serve` configuration file, `/etc/sinter/tunnels/<name>.toml`
//! (or `<dir>/<name>.toml` with `--profiles-dir`), with the format of the
//! legacy `serve.toml` plus optional keys (`[profile]`, `[mcp] tools`,
//! `[mcp] skills_namespaces`). One profile is one tunnel, one OS account
//! (`[profile] service_user`), one runtime key, one targets file and at most
//! one operate store. The trust anchor is the root-owned profile file and the
//! OS account the tunnel runs as; the profile name comes from the command
//! line (systemd's `%i`), never from MCP input.
//!
//! Sinter supervises nothing: `start`/`stop` ask systemd
//! (`sinter-tunnel@<name>.service`) with `/usr/bin/systemctl` and the
//! authority is systemd's and polkit's; `status` reports the process state
//! systemd knows and never claims a connection (tunnel-client gives Sinter
//! no trusted connection state). No output carries a key or a key path's
//! content.

use crate::error::SinterError;
use crate::serve::ServeConfig;
use std::path::{Path, PathBuf};

/// Where named profiles live unless `--profiles-dir` says otherwise.
pub const DEFAULT_PROFILES_DIR: &str = "/etc/sinter/tunnels";
/// The systemd template unit of named profiles.
pub const UNIT_TEMPLATE: &str = "sinter-tunnel@.service";
/// The only `systemctl` Sinter runs (absolute path, cleared environment).
pub const SYSTEMCTL: &str = "/usr/bin/systemctl";

fn invalid(msg: impl Into<String>) -> SinterError {
    SinterError::schema(format!("serve: {}", msg.into()))
}

/// A profile name: `^[a-z][a-z0-9-]{0,31}$`.
pub fn name_is_wellformed(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 32
        && n.as_bytes()[0].is_ascii_lowercase()
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The systemd unit of a profile.
pub fn unit_name(name: &str) -> String {
    format!("sinter-tunnel@{name}.service")
}

/// The tunnel ID shortened for listings: an identifier, not a secret, but a
/// listing needs only enough of it to tell tunnels apart.
pub fn short_tunnel_id(id: &str) -> String {
    let rest = id.strip_prefix("tunnel_").unwrap_or(id);
    if rest.len() <= 8 {
        return id.to_string();
    }
    format!("tunnel_{}…{}", &rest[..4], &rest[rest.len() - 4..])
}

/// One loaded profile.
#[derive(Debug, Clone)]
pub struct Profile {
    pub name: String,
    pub path: PathBuf,
    pub cfg: ServeConfig,
}

/// The profiles directory.
#[derive(Debug, Clone)]
pub struct ProfilesDir {
    pub path: PathBuf,
    /// Given with `--profiles-dir`: then the directory and its files may
    /// also be owned by the user running Sinter (tests, a personal setup);
    /// the default directory and its files must be owned by root.
    pub explicit: bool,
}

#[cfg(unix)]
fn euid() -> u32 {
    unsafe { libc::geteuid() }
}

#[cfg(unix)]
impl ProfilesDir {
    pub fn new(path: Option<PathBuf>) -> ProfilesDir {
        match path {
            Some(p) => ProfilesDir {
                path: p,
                explicit: true,
            },
            None => ProfilesDir {
                path: PathBuf::from(DEFAULT_PROFILES_DIR),
                explicit: false,
            },
        }
    }

    fn owner_ok(&self, uid: u32) -> bool {
        uid == 0 || (self.explicit && uid == euid())
    }

    fn owner_rule(&self) -> &'static str {
        if self.explicit {
            "owned by root or by you"
        } else {
            "owned by root"
        }
    }

    /// The directory: absolute, a real directory (not a symbolic link),
    /// owned by root (or by this user with `--profiles-dir`), not writable
    /// by group or others.
    pub fn check(&self) -> Result<(), SinterError> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if !self.path.is_absolute() {
            return Err(invalid("the profiles directory must be an absolute path"));
        }
        let m = std::fs::symlink_metadata(&self.path).map_err(|e| {
            invalid(format!(
                "cannot use the profiles directory {}: {e}",
                self.path.display()
            ))
        })?;
        if m.file_type().is_symlink() {
            return Err(invalid(format!(
                "the profiles directory {} is a symbolic link; name the real directory",
                self.path.display()
            )));
        }
        if !m.is_dir() {
            return Err(invalid(format!(
                "{} is not a directory",
                self.path.display()
            )));
        }
        if !self.owner_ok(m.uid()) {
            return Err(invalid(format!(
                "the profiles directory {} must be {}",
                self.path.display(),
                self.owner_rule()
            )));
        }
        if m.permissions().mode() & 0o022 != 0 {
            return Err(invalid(format!(
                "the profiles directory {} is writable by group or others",
                self.path.display()
            )));
        }
        Ok(())
    }

    pub fn profile_path(&self, name: &str) -> PathBuf {
        self.path.join(format!("{name}.toml"))
    }

    /// Load and validate one profile. The file is opened without following
    /// a symbolic link and checked on the open descriptor (regular file, one
    /// link, owner, not group/other writable, at most 64 KiB); its content
    /// is read from that descriptor.
    pub fn load(&self, name: &str) -> Result<Profile, SinterError> {
        use std::io::Read;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        if !name_is_wellformed(name) {
            return Err(invalid(
                "a profile name must match ^[a-z][a-z0-9-]{0,31}$ (lowercase letters, digits and -, starting with a letter)",
            ));
        }
        self.check()?;
        let path = self.profile_path(name);
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .map_err(|e| {
                if e.raw_os_error() == Some(libc::ELOOP) {
                    invalid(format!(
                        "profile {} is a symbolic link; refused",
                        path.display()
                    ))
                } else if e.kind() == std::io::ErrorKind::NotFound {
                    invalid(format!(
                        "no profile named {name} ({} is missing)",
                        path.display()
                    ))
                } else {
                    invalid(format!("cannot open profile {}: {e}", path.display()))
                }
            })?;
        let m = f
            .metadata()
            .map_err(|e| invalid(format!("cannot inspect profile {}: {e}", path.display())))?;
        if !m.is_file() {
            return Err(invalid(format!(
                "profile {} is not a regular file",
                path.display()
            )));
        }
        if m.nlink() != 1 {
            return Err(invalid(format!(
                "profile {} has more than one hard link",
                path.display()
            )));
        }
        if !self.owner_ok(m.uid()) {
            return Err(invalid(format!(
                "profile {} must be {}",
                path.display(),
                self.owner_rule()
            )));
        }
        if m.permissions().mode() & 0o022 != 0 {
            return Err(invalid(format!(
                "profile {} is writable by group or others",
                path.display()
            )));
        }
        if m.len() > 64 * 1024 {
            return Err(invalid(format!(
                "profile {} is larger than 65536 bytes",
                path.display()
            )));
        }
        let mut text = String::new();
        f.take(64 * 1024 + 1)
            .read_to_string(&mut text)
            .map_err(|e| invalid(format!("cannot read profile {}: {e}", path.display())))?;
        let cfg = crate::serve::parse_config(&text)
            .map_err(|m| invalid(format!("profile {}: {m}", path.display())))?;
        Ok(Profile {
            name: name.to_string(),
            path,
            cfg,
        })
    }

    /// The profile names in the directory (sorted), and the entries that
    /// were ignored (not `<valid name>.toml`).
    pub fn names(&self) -> Result<(Vec<String>, Vec<String>), SinterError> {
        self.check()?;
        let mut names = Vec::new();
        let mut ignored = Vec::new();
        let rd = std::fs::read_dir(&self.path).map_err(|e| {
            invalid(format!(
                "cannot list the profiles directory {}: {e}",
                self.path.display()
            ))
        })?;
        for e in rd {
            let e = e.map_err(|e| invalid(format!("cannot list profiles: {e}")))?;
            let file = e.file_name();
            let Some(file) = file.to_str() else {
                ignored.push("(a name that is not UTF-8)".to_string());
                continue;
            };
            match file.strip_suffix(".toml") {
                Some(n) if name_is_wellformed(n) => names.push(n.to_string()),
                Some(_) => ignored.push(file.to_string()),
                // Directories such as keys/ and other files are not profiles.
                None => {}
            }
        }
        names.sort();
        ignored.sort();
        Ok((names, ignored))
    }
}

/// The uid of an OS account (`None` when it does not exist).
#[cfg(unix)]
pub fn uid_of(user: &str) -> Option<u32> {
    let c = std::ffi::CString::new(user).ok()?;
    let mut buf = vec![0 as libc::c_char; 16384];
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    let rc =
        unsafe { libc::getpwnam_r(c.as_ptr(), &mut pw, buf.as_mut_ptr(), buf.len(), &mut out) };
    if rc != 0 || out.is_null() {
        return None;
    }
    Some(pw.pw_uid)
}

/// `[profile] service_user` against the user running this process (ADR 0007
/// D2): refused unless they are the same account. A named profile never runs
/// as root.
#[cfg(unix)]
pub fn check_service_user(p: &Profile) -> Result<(), SinterError> {
    let me = euid();
    if me == 0 {
        return Err(invalid(format!(
            "profile {} must not run as root; run it as its service user (systemd: sinter-tunnel@{}.service with User=)",
            p.name, p.name
        )));
    }
    if let Some(u) = &p.cfg.profile.service_user {
        match uid_of(u) {
            Some(uid) if uid == me => {}
            Some(_) => {
                return Err(invalid(format!(
                    "profile {} runs as service_user {u}, not as the user running this command",
                    p.name
                )))
            }
            None => {
                return Err(invalid(format!(
                    "profile {}: service_user {u} does not exist",
                    p.name
                )))
            }
        }
    }
    Ok(())
}

/// How an administrator's check expects the key file to be owned: by the
/// profile's service user (when this process is root or another user), else
/// by this user.
#[cfg(unix)]
pub fn key_owner_for(p: &Profile) -> Result<crate::serve::KeyOwner, SinterError> {
    use crate::serve::KeyOwner;
    match &p.cfg.profile.service_user {
        Some(u) => match uid_of(u) {
            Some(uid) => Ok(KeyOwner::Uid(uid)),
            None => Err(invalid(format!(
                "profile {}: service_user {u} does not exist",
                p.name
            ))),
        },
        None if euid() == 0 => Ok(KeyOwner::Unchecked),
        None => Ok(KeyOwner::Euid),
    }
}

/// One problem found by [`cross_check`]: the profile it belongs to and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossProblem {
    pub profile: String,
    pub message: String,
}

#[cfg(unix)]
fn file_id(p: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(p)
        .ok()
        .map(|m| (m.dev(), m.ino()))
}

/// What one operate store says about its identity, for [`cross_check`].
#[derive(Debug, Clone, Default)]
pub struct StoreFacts {
    pub runner_id: Option<String>,
    pub mcp_user: Option<String>,
    pub runview_group: Option<String>,
    /// executor.toml `host_lock_dir` (default applied).
    pub host_lock_dir: Option<PathBuf>,
    /// The pinned executor targets (host, port, host key).
    #[cfg(unix)]
    pub pins: Vec<crate::operate::hostlock::Pin>,
    pub problems: Vec<String>,
}

/// Read the identity facts of an operate store (policy.toml is world
/// readable; executor.toml needs root or the runner group).
#[cfg(unix)]
pub fn store_facts(store: &Path) -> StoreFacts {
    let mut f = StoreFacts::default();
    match crate::operate::approve::bootstrap_policy(store) {
        Ok(p) => {
            f.mcp_user = Some(p.operate.mcp_user.clone());
            f.runview_group = Some(p.operate.runview_group.clone());
        }
        Err(e) => f.problems.push(format!("policy.toml: {}", e.message)),
    }
    let ex = store.join(crate::operate::layout::EXECUTOR);
    match std::fs::symlink_metadata(&ex) {
        Ok(m) if m.is_file() && m.len() <= 1024 * 1024 => match std::fs::read(&ex) {
            Ok(b) => match crate::operate::policy::Executor::parse(&b) {
                Ok(e) => {
                    f.host_lock_dir = Some(e.host_lock_dir());
                    f.pins = crate::operate::hostlock::pins_of(&store.display().to_string(), &e);
                    // The runner will refuse a target whose known_hosts does
                    // not hold exactly the pinned key (audit M-2).
                    for name in e.targets.keys() {
                        if let Err(x) = crate::operate::hostlock::check_known_hosts_pin(&e, name) {
                            f.problems
                                .push(x.message.trim_start_matches("operate: ").to_string());
                        }
                    }
                    f.runner_id = Some(e.runner_id)
                }
                Err(e) => f.problems.push(format!("executor.toml: {}", e.message)),
            },
            Err(e) => f.problems.push(format!(
                "cannot read executor.toml to compare runner_id ({e}); run the check as root"
            )),
        },
        Ok(_) => f
            .problems
            .push("executor.toml is not a regular file of at most 1 MiB".into()),
        Err(e) => f.problems.push(format!("executor.toml: {e}")),
    }
    f
}

/// The cross-profile refusals of `check --all` and `start --all` (ADR 0007
/// D7): no two profiles share a tunnel ID, a key file, a service user, an
/// operate store, a runner id, an MCP account or a run-view group. Every
/// profile involved gets its own problem line. `facts` gives the store facts
/// for each profile with an operate store (same order as `profiles`).
pub fn cross_check(profiles: &[Profile], facts: &[Option<StoreFacts>]) -> Vec<CrossProblem> {
    cross_check_with(profiles, facts, false)
}

/// [`cross_check`]; with `strict_accounts` (the root-owned default profiles
/// directory) two profiles whose key files belong to the same account are
/// refused too, whether or not they set `service_user` (audit L-1).
pub fn cross_check_with(
    profiles: &[Profile],
    facts: &[Option<StoreFacts>],
    strict_accounts: bool,
) -> Vec<CrossProblem> {
    let mut out = Vec::new();
    #[cfg(unix)]
    {
        // Audit M-2: every operate store must use one host lock directory,
        // and one host name and port must carry one pinned key everywhere.
        let mut dirs: Vec<(&str, &PathBuf)> = Vec::new();
        let mut pins = Vec::new();
        let mut owner_of_pin: Vec<&str> = Vec::new();
        for (p, f) in profiles.iter().zip(facts) {
            if let Some(f) = f {
                if let Some(d) = &f.host_lock_dir {
                    dirs.push((&p.name, d));
                }
                for x in &f.pins {
                    let mut x = x.clone();
                    x.store = format!("profile {}", p.name);
                    pins.push(x);
                    owner_of_pin.push(&p.name);
                }
            }
        }
        for (i, (na, da)) in dirs.iter().enumerate() {
            for (nb, db) in &dirs[i + 1..] {
                if da != db {
                    for (who, other) in [(na, nb), (nb, na)] {
                        out.push(CrossProblem {
                            profile: who.to_string(),
                            message: format!(
                                "its store uses another host_lock_dir than profile {other}; every runner must share one host lock directory"
                            ),
                        });
                    }
                }
            }
        }
        for (i, j) in crate::operate::hostlock::pin_conflict_pairs(&pins) {
            let m = crate::operate::hostlock::pin_conflict_message(&pins[i], &pins[j]);
            let mut who = vec![owner_of_pin[i]];
            if owner_of_pin[j] != owner_of_pin[i] {
                who.push(owner_of_pin[j]);
            }
            for w in who {
                out.push(CrossProblem {
                    profile: w.to_string(),
                    message: m.clone(),
                });
            }
        }
        if strict_accounts {
            use std::os::unix::fs::MetadataExt;
            let owners: Vec<Option<u32>> = profiles
                .iter()
                .map(|p| {
                    std::fs::symlink_metadata(&p.cfg.api_key_file)
                        .ok()
                        .map(|m| m.uid())
                })
                .collect();
            for (i, a) in profiles.iter().enumerate() {
                for (j, b) in profiles.iter().enumerate() {
                    if i != j && owners[i].is_some() && owners[i] == owners[j] {
                        out.push(CrossProblem {
                            profile: a.name.clone(),
                            message: format!(
                                "its key file belongs to the same account as profile {}'s; each profile runs as its own account",
                                b.name
                            ),
                        });
                    }
                }
            }
        }
    }
    let mut add = |p: &str, m: String| {
        out.push(CrossProblem {
            profile: p.to_string(),
            message: m,
        })
    };
    for (i, a) in profiles.iter().enumerate() {
        for (j, b) in profiles.iter().enumerate() {
            if i == j {
                continue;
            }
            if a.cfg.tunnel_id == b.cfg.tunnel_id {
                add(
                    &a.name,
                    format!("uses the same tunnel ID as profile {}", b.name),
                );
            }
            #[cfg(unix)]
            let same_key = a.cfg.api_key_file == b.cfg.api_key_file
                || file_id(&a.cfg.api_key_file)
                    .is_some_and(|x| Some(x) == file_id(&b.cfg.api_key_file));
            #[cfg(not(unix))]
            let same_key = a.cfg.api_key_file == b.cfg.api_key_file;
            if same_key {
                add(
                    &a.name,
                    format!("uses the same api_key_file as profile {}", b.name),
                );
            }
            if let (Some(ua), Some(ub)) = (&a.cfg.profile.service_user, &b.cfg.profile.service_user)
            {
                if ua == ub {
                    add(
                        &a.name,
                        format!("uses the same service_user as profile {}", b.name),
                    );
                }
            }
            if let (Some(sa), Some(sb)) = (&a.cfg.operate_store, &b.cfg.operate_store) {
                #[cfg(unix)]
                let same = sa == sb || file_id(sa).is_some_and(|x| Some(x) == file_id(sb));
                #[cfg(not(unix))]
                let same = sa == sb;
                if same {
                    add(
                        &a.name,
                        format!("uses the same operate store as profile {}", b.name),
                    );
                }
                if let (Some(Some(fa)), Some(Some(fb))) = (facts.get(i), facts.get(j)) {
                    if fa.runner_id.is_some() && fa.runner_id == fb.runner_id {
                        add(
                            &a.name,
                            format!("its store has the same runner_id as profile {}", b.name),
                        );
                    }
                    if fa.mcp_user.is_some() && fa.mcp_user == fb.mcp_user {
                        add(
                            &a.name,
                            format!(
                                "its store has the same MCP account (mcp_user) as profile {}",
                                b.name
                            ),
                        );
                    }
                    if fa.runview_group.is_some() && fa.runview_group == fb.runview_group {
                        add(
                            &a.name,
                            format!("its store has the same runview_group as profile {}", b.name),
                        );
                    }
                }
            }
        }
        if let Some(Some(f)) = facts.get(i) {
            for m in &f.problems {
                add(&a.name, format!("operate store: {m}"));
            }
        }
    }
    out
}

/// How Sinter asks systemd. Production: [`RealSystemctl`]; tests substitute
/// a recorder.
pub trait Systemctl {
    /// Run `systemctl <args>`; returns (exit status, stdout).
    fn run(&self, args: &[&str]) -> Result<(i32, String), SinterError>;
}

/// `/usr/bin/systemctl` with a cleared environment (no PATH search).
pub struct RealSystemctl;

impl Systemctl for RealSystemctl {
    fn run(&self, args: &[&str]) -> Result<(i32, String), SinterError> {
        if !Path::new(SYSTEMCTL).is_file() {
            return Err(invalid(format!(
                "{SYSTEMCTL} was not found: start, stop and status need systemd (Linux)"
            )));
        }
        let out = std::process::Command::new(SYSTEMCTL)
            .env_clear()
            .env("LANG", "C")
            .args(args)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit())
            .output()
            .map_err(|e| invalid(format!("cannot run {SYSTEMCTL}: {e}")))?;
        Ok((
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        ))
    }
}

/// The systemd process state of a profile's unit (`systemctl show`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnitState {
    pub load: String,
    pub active: String,
    pub sub: String,
    pub result: String,
    pub restarts: String,
    pub started: String,
    pub enabled: String,
}

pub const SHOW_PROPERTIES: &str =
    "LoadState,ActiveState,SubState,Result,NRestarts,ExecMainStartTimestamp,UnitFileState";

/// Parse `systemctl show --property=...` output (`Key=Value` lines).
pub fn parse_show(text: &str) -> UnitState {
    let mut u = UnitState::default();
    for l in text.lines() {
        let Some((k, v)) = l.split_once('=') else {
            continue;
        };
        // Values are systemd's own words and timestamps; anything else is
        // replaced so that no unexpected text is echoed.
        let v: String = v.chars().filter(|c| !c.is_control()).take(64).collect();
        match k {
            "LoadState" => u.load = v,
            "ActiveState" => u.active = v,
            "SubState" => u.sub = v,
            "Result" => u.result = v,
            "NRestarts" => u.restarts = v,
            "ExecMainStartTimestamp" => u.started = v,
            "UnitFileState" => u.enabled = v,
            _ => {}
        }
    }
    u
}

/// The status lines of one profile. Never says "connected": the process
/// state is systemd's; the tunnel's connection state is not reported.
pub fn render_status(name: &str, enabled: Option<bool>, u: &UnitState) -> String {
    let mut s = format!(
        "profile {name}: {} (unit {})\n",
        match enabled {
            Some(true) => "enabled",
            Some(false) => "disabled",
            None => "configuration invalid",
        },
        unit_name(name)
    );
    if u.load == "not-found" || u.load.is_empty() {
        s.push_str("  process: no unit loaded (install the sinter-tunnel@.service template)\n");
    } else {
        s.push_str(&format!(
            "  process: {} ({}){}; restarts {}; last result {}; autostart (systemctl enable) {}\n",
            if u.active.is_empty() {
                "unknown"
            } else {
                &u.active
            },
            if u.sub.is_empty() { "unknown" } else { &u.sub },
            if u.started.is_empty() || u.started == "n/a" {
                String::new()
            } else {
                format!(" since {}", u.started)
            },
            if u.restarts.is_empty() {
                "?"
            } else {
                &u.restarts
            },
            if u.result.is_empty() { "?" } else { &u.result },
            if u.enabled.is_empty() {
                "unknown"
            } else {
                &u.enabled
            },
        ));
    }
    s.push_str("  connection: not reported (tunnel-client gives Sinter no trusted connection state; a running process does not mean ChatGPT is connected)\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_names() {
        for ok in ["a", "prod", "staging-2", "a0", &"a".repeat(32)] {
            assert!(name_is_wellformed(ok), "{ok}");
        }
        for bad in [
            "",
            "Prod",
            "0prod",
            "-prod",
            "prod_1",
            "prod.x",
            "prod/x",
            "../x",
            "pröd",
            "prod ",
            &"a".repeat(33),
        ] {
            assert!(!name_is_wellformed(bad), "{bad:?}");
        }
        assert_eq!(unit_name("prod"), "sinter-tunnel@prod.service");
    }

    #[test]
    fn short_ids() {
        assert_eq!(
            short_tunnel_id("tunnel_0123456789abcdef0123456789abcdef"),
            "tunnel_0123…cdef"
        );
        assert_eq!(short_tunnel_id("tunnel_x"), "tunnel_x");
    }

    #[test]
    fn status_never_claims_a_connection() {
        let u = parse_show("LoadState=loaded\nActiveState=active\nSubState=running\nResult=success\nNRestarts=2\nExecMainStartTimestamp=Tue 2026-12-01 10:00:00 UTC\nUnitFileState=disabled\nGarbage\n");
        assert_eq!(u.active, "active");
        assert_eq!(u.restarts, "2");
        let s = render_status("prod", Some(true), &u);
        assert!(
            s.contains("process: active (running) since Tue 2026-12-01"),
            "{s}"
        );
        assert!(s.contains("connection: not reported"), "{s}");
        assert!(
            !s.contains("connected\n") && !s.contains(": connected"),
            "{s}"
        );
        let none = render_status("x", None, &parse_show("LoadState=not-found\n"));
        assert!(none.contains("no unit loaded") && none.contains("configuration invalid"));
    }
}
