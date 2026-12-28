//! Scripted systemd manager and filesystem for [`FakeTarget`].
//!
//! Test infrastructure only (the CLI never constructs it). It lets a test
//! drive the production file/template/link/service/handler/audit code through
//! the real observation and mutation contracts while the *target* behaves like
//! a small, honest model of the three independent facts that matter for
//! `daemon-reload`:
//!
//! * the **disk** state of a unit (a revision per unit, bumped whenever the
//!   scripted filesystem changes a recognized unit file or drop-in);
//! * the **loaded** manager state (what the manager last read, changed only by
//!   `daemon-reload`, a native implicit reload, or a first lazy load);
//! * `NeedDaemonReload`, derived from the two (and blindable per unit to model
//!   the same/backward-mtime false negative).
//!
//! Nothing here fabricates state: an unmodeled command fails honestly.

use crate::executor::{Completion, Output};
use crate::manager::{path_shape, resolve_input};
use std::collections::{BTreeMap, BTreeSet};

/// What `systemctl show --property=UnitPath` returns by default.
pub const FAKE_UNIT_PATH_OUTPUT: &str = "UnitPath=/etc/systemd/system.control /run/systemd/system.control /run/systemd/transient /run/systemd/generator.early /etc/systemd/system /etc/systemd/system.attached /run/systemd/system /run/systemd/system.attached /run/systemd/generator /usr/local/lib/systemd/system /usr/lib/systemd/system /run/systemd/generator.late\n";

/// How a scripted `NeedDaemonReload` answer is damaged for adversarial tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NeedOverride {
    /// Omit the `NeedDaemonReload` record entirely.
    Missing,
    /// Emit the record twice.
    Duplicate,
    /// Emit this literal value (for example `maybe`).
    Value(String),
}

#[derive(Debug, Clone)]
pub struct FakeManager {
    /// Vendor preset per unit for `list-unit-files` (`disabled` when absent).
    pub presets: BTreeMap<String, String>,
    /// v1.22.0 P2A-05: the UnitFileState a unit had before `systemctl mask`,
    /// restored by `unmask` (`disabled` when unknown).
    pub masked_from: BTreeMap<String, String>,
    /// Complete answer to the UnitPath query; `None` serves the default.
    pub unit_path_output: Option<Output>,
    /// Disk revision per unit (absent = no unit file on disk).
    pub disk: BTreeMap<String, u64>,
    /// Loaded revision per unit (what the manager last read).
    pub loaded: BTreeMap<String, u64>,
    /// Units whose staleness `NeedDaemonReload` cannot see.
    pub need_blind: BTreeSet<String>,
    /// Units the manager holds a cached not-found stub for: a unit file that
    /// appears on disk stays invisible until a reload.
    pub cached_not_found: BTreeSet<String>,
    /// Forced completion of `daemon-reload`; `None` is a successful reload.
    pub reload_completion: Option<Completion>,
    /// stderr served with a forced non-zero reload.
    pub reload_stderr: String,
    /// Damaged `NeedDaemonReload` answers per unit.
    pub need_override: BTreeMap<String, NeedOverride>,
    /// After a successful reload, this many `show` calls fail (a lost answer).
    pub show_fail_after_reload: usize,
    /// stderr served by those failing `show` calls (a fixed default when
    /// `None`); lets a test plant a unique canary in target diagnostics.
    pub show_fail_stderr: Option<String>,
    /// Completion of those failing `show` calls (exit 1 when `None`).
    pub show_fail_completion: Option<Completion>,
    /// Units that report `NeedDaemonReload=yes` again once a reload has run
    /// (the unit changed again, or the reload did not capture it).
    pub stale_after_reload: BTreeSet<String>,
    /// State a unit takes once the manager has reloaded (a reload can change
    /// what an observation reports, for example a new `[Install]` section).
    pub after_reload: BTreeMap<String, (String, String, String)>,
    /// Units that `enable` also activates (socket/target style behavior).
    pub enable_starts: BTreeSet<String>,
    /// `enable`/`disable` natively reload the manager (as real systemd does).
    pub implicit_reload_on_enable: bool,
    /// Units the manager unloads right after a successful `stop` (real systemd
    /// garbage-collects an inactive unit nothing references): the unit leaves
    /// the loaded table, so a following `reset-failed` finds it not loaded. A
    /// later `show` loads it again from disk, as the real one does.
    pub unload_on_stop: BTreeSet<String>,
    /// Forced answer per mutating verb (`stop`, `reset-failed`, ...), served
    /// instead of the verb's normal effect.
    pub verb_override: BTreeMap<String, Output>,
    /// v1.18.0 P4-R1 (AUDIT-P4R1 M-1): the `systemctl show-environment`
    /// answer, in order (the last one stays). Empty: an empty manager
    /// environment (exit 0, no output).
    pub manager_env: std::collections::VecDeque<Output>,
    /// After a successful `stop`, this many `show` calls fail.
    pub show_fail_after_stop: usize,
    /// Explicit `daemon-reload` invocations served.
    pub reload_count: usize,
    /// Native implicit reloads performed by enable/disable.
    pub implicit_reload_count: usize,
    pub(crate) show_failures_left: usize,
    pub(crate) forced_stale: BTreeSet<String>,
    pub(crate) rev: u64,
    /// `FragmentPath` answered per unit (`systemd_timer`); without an entry
    /// a unit with a file on disk answers `/etc/systemd/system/<unit>`, a
    /// loaded unit without one `/usr/lib/systemd/system/<unit>`, and any
    /// other unit an empty value.
    pub fragment_paths: BTreeMap<String, String>,
    /// `DropInPaths` answered per unit (empty without an entry).
    pub dropin_paths: BTreeMap<String, String>,
    /// Calendar expressions `systemd-analyze calendar` rejects.
    pub invalid_calendars: BTreeSet<String>,
    /// `systemd-analyze calendar` invocations served.
    pub calendar_checks: usize,
    /// Units the manager loads again after every reload whatever the disk
    /// copy in `/etc` says (another fragment of the same name, for example
    /// under `/run/systemd/system`, takes over once the first is removed).
    pub present_after_reload: BTreeMap<String, (String, String, String)>,
    /// The scripted network view of the connection (DESIGN §43.3).
    pub net: FakeNet,
}

/// What the management-path observations of the scripted target answer.
/// Every field `None` answers like a missing tool (exit 127).
#[derive(Debug, Clone, Default)]
pub struct FakeNet {
    pub ssh_connection: Option<String>,
    pub host_key_sha256: Option<String>,
    pub ssh_user: Option<String>,
    pub ss: Option<String>,
    pub ip_addr: Option<String>,
    /// `ip -o route get <client> from <server>`, by client address; the
    /// `default_route` answer for any other client.
    pub routes: BTreeMap<String, String>,
    pub default_route: Option<String>,
    /// Invocations served, in order.
    pub received: Vec<Vec<String>>,
    /// Whether a new connection succeeds (runtime-first probe); `None` is
    /// unmodeled and fails.
    pub reconnect: Option<bool>,
    /// Probes served.
    pub probes: usize,
    /// Whether the original connection still answers after a change
    /// (NetworkManager checkpoint); `None` answers.
    pub original_alive: Option<bool>,
    /// Whether a new connection after the rollback wait succeeds; `None`
    /// is unmodeled and fails.
    pub reconnect_after_wait: Option<bool>,
    /// Seconds waited (recorded, never slept).
    pub waited: u64,
    /// Reconnects attempted (NetworkManager checkpoint recovery).
    pub reconnects: usize,
    /// (probes, reconnects) also counted here, readable after a run (the
    /// target itself moves into the engine).
    pub shared_counts: Option<std::sync::Arc<std::sync::Mutex<(usize, usize)>>>,
    /// `stat -c` answers for the `ss` candidates (R-4), by path: the record
    /// line, or `None` for an absent file. Unset: `/usr/bin/ss` is a regular
    /// root file 0755 and `/usr/sbin/ss` is absent (Ubuntu, measured).
    pub ss_stat: Option<BTreeMap<String, Option<String>>>,
    /// v1.23.0: scripted answers of audit checks, by `program arg arg ...`:
    /// (exit code, stdout, stderr). Served before anything else.
    pub answers: BTreeMap<String, (i32, String, String)>,
}

impl FakeNet {
    fn out(code: i32, stdout: &str) -> crate::executor::Output {
        crate::executor::Output {
            completion: crate::executor::Completion::Exited(code),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }
    /// The `stat` record of an `ss` candidate, `None` when absent (R-4).
    pub fn ss_stat_line(&self, path: &str) -> Option<String> {
        match &self.ss_stat {
            Some(m) => m.get(path).cloned().flatten(),
            None => (path == "/usr/bin/ss")
                .then(|| "regular file|755|0|0|133000|2049|1|2026-11-20 00:00:00.000000000 +0000|2026-11-20 00:00:00.000000000 +0000".to_string()),
        }
    }

    /// The candidate a well-formed observation would choose (the fake runs
    /// `ss` only at that path, so a wrong path is noticed).
    pub fn ss_program(&self) -> Option<&'static str> {
        ["/usr/bin/ss", "/usr/sbin/ss"]
            .into_iter()
            .find(|p| self.ss_stat_line(p).is_some())
    }

    pub fn ss(&mut self, args: &[String]) -> crate::executor::Output {
        self.received.push(args.to_vec());
        match (&self.ss, args) {
            (Some(o), [a, b, c]) if a == "-Htn" && b == "state" && c == "established" => {
                Self::out(0, o)
            }
            (None, _) => Self::out(127, ""),
            _ => Self::out(1, ""),
        }
    }
    pub fn ip(&mut self, args: &[String]) -> crate::executor::Output {
        self.received.push(args.to_vec());
        let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        match a.as_slice() {
            ["-o", "addr", "show"] => match &self.ip_addr {
                Some(o) => Self::out(0, o),
                None => Self::out(127, ""),
            },
            ["-o", "route", "get", client, "from", _] => {
                match self.routes.get(*client).or(self.default_route.as_ref()) {
                    Some(o) => Self::out(0, o),
                    None => Self::out(2, ""),
                }
            }
            _ => Self::out(1, ""),
        }
    }
}

impl Default for FakeManager {
    fn default() -> Self {
        FakeManager {
            unit_path_output: None,
            disk: BTreeMap::new(),
            loaded: BTreeMap::new(),
            need_blind: BTreeSet::new(),
            cached_not_found: BTreeSet::new(),
            reload_completion: None,
            reload_stderr: String::new(),
            need_override: BTreeMap::new(),
            show_fail_after_reload: 0,
            show_fail_stderr: None,
            show_fail_completion: None,
            stale_after_reload: BTreeSet::new(),
            after_reload: BTreeMap::new(),
            enable_starts: BTreeSet::new(),
            implicit_reload_on_enable: true,
            unload_on_stop: BTreeSet::new(),
            verb_override: BTreeMap::new(),
            manager_env: Default::default(),
            show_fail_after_stop: 0,
            reload_count: 0,
            implicit_reload_count: 0,
            show_failures_left: 0,
            forced_stale: BTreeSet::new(),
            rev: 0,
            fragment_paths: BTreeMap::new(),
            dropin_paths: BTreeMap::new(),
            invalid_calendars: BTreeSet::new(),
            calendar_checks: 0,
            present_after_reload: BTreeMap::new(),
            net: FakeNet::default(),
            presets: BTreeMap::new(),
            masked_from: BTreeMap::new(),
        }
    }
}

impl FakeManager {
    /// Does the manager's cached view of `unit` differ from the disk in a way
    /// `NeedDaemonReload` reports?
    pub fn need_daemon_reload(&self, unit: &str) -> bool {
        if self.need_blind.contains(unit) {
            return false;
        }
        self.loaded.get(unit) != self.disk.get(unit)
    }

    /// Synchronize the loaded view with the disk. `services` is the loaded
    /// unit table: (LoadState, ActiveState, UnitFileState).
    pub(crate) fn sync(&mut self, services: &mut BTreeMap<String, (String, String, String)>) {
        let on_disk: Vec<(String, u64)> = self.disk.iter().map(|(k, v)| (k.clone(), *v)).collect();
        for (unit, rev) in on_disk {
            self.loaded.insert(unit.clone(), rev);
            match services.get_mut(&unit) {
                Some(entry) => {
                    if entry.0 == "not-found" {
                        entry.0 = "loaded".to_string();
                        if entry.2.is_empty() {
                            entry.2 = "disabled".to_string();
                        }
                    }
                }
                None => {
                    services.insert(
                        unit,
                        (
                            "loaded".to_string(),
                            "inactive".to_string(),
                            "disabled".to_string(),
                        ),
                    );
                }
            }
        }
        let gone: Vec<String> = self
            .loaded
            .keys()
            .filter(|u| !self.disk.contains_key(*u))
            .cloned()
            .collect();
        for unit in gone {
            self.loaded.remove(&unit);
            let running = services
                .get(&unit)
                .map(|e| e.1 == "active")
                .unwrap_or(false);
            if running {
                // A running unit whose fragment was removed stays running but
                // is no longer loadable from disk.
                if let Some(e) = services.get_mut(&unit) {
                    e.0 = "not-found".to_string();
                }
            } else {
                services.remove(&unit);
            }
        }
        self.cached_not_found.clear();
        for (unit, state) in &self.after_reload {
            if services.contains_key(unit) {
                services.insert(unit.clone(), state.clone());
            }
        }
        for (unit, state) in &self.present_after_reload {
            services.insert(unit.clone(), state.clone());
        }
    }

    /// A first `show`/`enable` of a never-loaded unit that exists on disk
    /// loads it from disk (a cached not-found stub blocks this).
    pub(crate) fn lazy_load(
        &mut self,
        unit: &str,
        services: &mut BTreeMap<String, (String, String, String)>,
        honor_cache: bool,
    ) {
        if services.contains_key(unit) {
            return;
        }
        if honor_cache && self.cached_not_found.contains(unit) {
            return;
        }
        if let Some(rev) = self.disk.get(unit).copied() {
            self.loaded.insert(unit.to_string(), rev);
            services.insert(
                unit.to_string(),
                (
                    "loaded".to_string(),
                    "inactive".to_string(),
                    "disabled".to_string(),
                ),
            );
        }
    }

    /// The disk copy of a recognized unit file/drop-in changed. Revisions
    /// are monotonic, so a recreated unit never aliases an older loaded one.
    pub fn disk_changed(&mut self, unit: &str, present: bool) {
        self.rev += 1;
        if present {
            self.disk.insert(unit.to_string(), self.rev);
        } else {
            self.disk.remove(unit);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FakeKind {
    Dir,
    File(Vec<u8>),
    Symlink(String),
}

#[derive(Debug, Clone)]
pub struct FakeNode {
    pub kind: FakeKind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub ino: u64,
    pub mtime: u64,
    pub ctime: u64,
}

/// A path whose recognizable manager input changed:
/// `(path, is_link, present_after)`.
pub(crate) type TouchedPath = (String, bool, bool);

/// A minimal in-memory filesystem answering exactly the commands the file,
/// template and link resources issue.
#[derive(Debug, Clone)]
pub struct FakeFs {
    pub nodes: BTreeMap<String, FakeNode>,
    next_ino: u64,
    clock: u64,
    /// Keep reporting the original mtime after a content change (the
    /// same/backward-mtime case `NeedDaemonReload` cannot detect).
    pub freeze_mtime: bool,
    staging_counter: u64,
    /// What a download of each URL gives: content, or the script's `FETCH:`
    /// words for a failure. Any other URL has no server (test knob).
    pub downloads: BTreeMap<String, Result<Vec<u8>, String>>,
    /// Archives that can be unpacked, or the word the script refuses one with.
    pub archives: BTreeMap<String, Result<(), String>>,
    /// The records of unpacked directories: archive digest and settings. A
    /// test replaces one with `changed`.
    pub unpacked: BTreeMap<String, String>,
    /// Who owns those records (the account the script ran as).
    pub unpacked_by: BTreeMap<String, u32>,
    /// Inodes whose names cannot be removed (an immutable file): the staging
    /// script then reports `link-remains` (test knob).
    pub undeletable: BTreeSet<u64>,
    /// The staging script cannot tell whether the staging directory is gone
    /// (test knob).
    pub cleanup_unknown: bool,
    /// Another account renames the staging directory to
    /// `<dir>/.renamed-by-another-account` between the publication and the
    /// cleanup (possible in a directory it can write to): nothing matches the
    /// name, so the script leaves it and reports where it is (test knob).
    pub staging_renamed: bool,
    /// No payload name can be removed (an immutable file, a read-only mount):
    /// the staging script then reports `link-remains` (test knob).
    pub payload_undeletable: bool,
    /// The file system refuses hard links: `publish new` fails with the
    /// diagnostic of `ln` and the staging is cleaned up (test knob).
    pub no_hard_links: bool,
    /// `setpriv` (util-linux) is not installed: staging as root is refused
    /// (test knob).
    pub setpriv_missing: bool,
    /// What the staging script answers about the SELinux label (test knob;
    /// `None`: a host without labels).
    pub label_answer: Option<String>,
    /// `mkdir -Z` makes the directory but cannot give it the type of the
    /// policy: a warning and exit 0, as coreutils does.
    pub mkdir_label_warns: bool,
    /// Mounts with one label for all files (`findmnt` shows no `seclabel`).
    pub one_label_mounts: Vec<String>,
    /// v1.18.0 P4-R1: every file the tree script put (relative path and
    /// bytes, in order), so a test can read the staged validation tree
    /// after it was discarded.
    pub vtree_puts: Vec<(String, Vec<u8>)>,
    /// v1.18.0 F3: the text `head -c N -- /proc/self/mountinfo` reads
    /// (`None`: the file is missing).
    pub mountinfo: Option<String>,
    /// v1.18.0 F3: the `stat -f -c %a|%S|%b|%T -- <path>` answer per path (a
    /// path that exists but is not listed answers `1000|4096|2000|xfs`).
    pub statfs: BTreeMap<String, String>,
    /// v1.18.0 MIG-E2: special files (path → `find %y` letter: `p` FIFO,
    /// `s` socket, `c` character device, `b` block device). They are not
    /// nodes; the walk and `stat` report them.
    pub specials: BTreeMap<String, char>,
    /// v1.18.0 MIG-E2: mount points (path → device number of the file
    /// system mounted there; everything below has that device).
    pub devices: BTreeMap<String, u64>,
    /// v1.18.0 MIG-E2: extended attributes per path (name → `0s<base64>`),
    /// printed by `getfattr -d -e base64`.
    pub xattrs: BTreeMap<String, BTreeMap<String, String>>,
    /// Owner #72: the `getenforce` output for the SELinux label audit
    /// comparison; `None` makes the modeled `getenforce` fail.
    pub selinux_mode: Option<String>,
    /// Owner #72: policy default contexts per path, answered by the modeled
    /// `matchpathcon -n -- <path>`; an unlisted path fails.
    pub policy_labels: BTreeMap<String, String>,
    /// Owner #73: scripted `restorecon` exit code (default 0).
    pub restorecon_exit: i32,
    /// Owner #73: when true the modeled `restorecon` exits with
    /// `restorecon_exit` but relabels nothing (rc 0 without reaching the
    /// policy default - the case the apply confirmation must catch).
    pub restorecon_noop: bool,
}

impl Default for FakeFs {
    fn default() -> Self {
        let mut fs = FakeFs {
            nodes: BTreeMap::new(),
            next_ino: 100,
            clock: 1,
            freeze_mtime: false,
            staging_counter: 0,
            downloads: BTreeMap::new(),
            archives: BTreeMap::new(),
            unpacked: BTreeMap::new(),
            unpacked_by: BTreeMap::new(),
            undeletable: BTreeSet::new(),
            cleanup_unknown: false,
            staging_renamed: false,
            payload_undeletable: false,
            no_hard_links: false,
            setpriv_missing: false,
            label_answer: None,
            mkdir_label_warns: false,
            one_label_mounts: Vec::new(),
            vtree_puts: Vec::new(),
            mountinfo: None,
            statfs: BTreeMap::new(),
            specials: BTreeMap::new(),
            devices: BTreeMap::new(),
            xattrs: BTreeMap::new(),
            selinux_mode: None,
            policy_labels: BTreeMap::new(),
            restorecon_exit: 0,
            restorecon_noop: false,
        };
        for d in [
            "/",
            "/etc",
            "/etc/systemd",
            "/etc/systemd/system",
            "/etc/systemd/system/multi-user.target.wants",
            "/etc/systemd/system.conf.d",
            "/etc/systemd/user",
            "/etc/systemd/network",
            "/usr",
            "/usr/lib",
            "/usr/lib/systemd",
            "/usr/lib/systemd/system",
            "/usr/lib/systemd/user",
            "/etc/app",
            "/opt",
            "/opt/units",
            "/opt/units/system",
        ] {
            fs.mkdir_node(d, 0o755, 0, 0);
        }
        fs
    }
}

fn exited(code: i32, stdout: String, stderr: String) -> Output {
    Output {
        completion: Completion::Exited(code),
        stdout: stdout.into_bytes(),
        stderr: stderr.into_bytes(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

fn ok() -> Output {
    exited(0, String::new(), String::new())
}

fn parent_of(path: &str) -> String {
    match path.rfind('/') {
        Some(0) => "/".to_string(),
        Some(i) => path[..i].to_string(),
        None => "/".to_string(),
    }
}

/// The device number the model reports (see `stat_record`).
const FAKE_DEV: u64 = 2049;

impl FakeFs {
    fn reject(msg: &str) -> Output {
        exited(3, String::new(), format!("REJECT: {}\n", msg))
    }

    /// The script's `trusted_dir`: nobody but root and the invoking account can
    /// rename or unlink entries in `dir`.
    fn trusted_node(&self, dir: &str, me: u32) -> bool {
        let Some(n) = self.nodes.get(dir) else {
            return false;
        };
        if n.uid != 0 && n.uid != me {
            return false;
        }
        let m = n.mode & 0o7777;
        m & 0o1000 != 0 || m & 0o022 == 0
    }

    fn has_children(&self, dir: &str) -> bool {
        let prefix = format!("{}/", dir);
        self.nodes.keys().any(|k| k.starts_with(&prefix))
    }

    /// A model of the fixed backup script (`crate::fsbackup`): its type, owner,
    /// link, set-id and size checks and its answers, on what the scripted
    /// filesystem holds. Group and ACL handling are the script's own, tested in
    /// `tests/backup_tree_script.rs`.
    fn fsbackup(
        &mut self,
        me: u32,
        tree_uid: &str,
        _tree_gid: &str,
        src: &str,
        dst: &str,
        max: &str,
    ) -> Output {
        if me != 0 {
            return Self::reject("not running as root");
        }
        if self.setpriv_missing {
            return exited(127, String::new(), "setpriv: not found\n".to_string());
        }
        let Ok(owner) = tree_uid.parse::<u32>() else {
            return Self::reject("bad arguments");
        };
        let Some(n) = self.nodes.get(src).cloned() else {
            return Self::reject("cannot observe the file as its account");
        };
        let FakeKind::File(content) = &n.kind else {
            return Self::reject("not a regular file");
        };
        if n.uid != owner {
            return Self::reject("the file is not owned by the account of its directory tree");
        }
        if self.nlink(src) != Some(1) {
            return Self::reject("the file has more than one hard link");
        }
        if n.mode & 0o6000 != 0 {
            return Self::reject("the file is setuid or setgid");
        }
        if content.len() as u64 > max.parse::<u64>().unwrap_or(0) {
            return Self::reject("the file is larger than the limit");
        }
        if self.nodes.contains_key(dst) || !self.nodes.contains_key(&parent_of(dst)) {
            return Self::reject("the destination exists or cannot be created");
        }
        let mut copy = n.clone();
        copy.ino = self.ino();
        self.nodes.insert(dst.to_string(), copy);
        exited(0, format!("OK {}\n", content.len()), String::new())
    }

    /// A model of the per-host backup script (`crate::fsdedup`): the marker,
    /// the records, the comparison and the renames, on what the scripted
    /// filesystem holds. The real script is tested in `tests/backup_dedup.rs`
    /// on Linux.
    fn fsdedup(
        &mut self,
        op: &str,
        dir: &str,
        rest: &[&str],
        stdin: Option<&[u8]>,
        uid: u32,
        gid: u32,
    ) -> Output {
        let name = |rel: &str| format!("{dir}/{rel}");
        let rec = |rel: &str| format!("{dir}/.sinter-paths/{}", rel.replace('/', "%"));
        let text = |fs: &Self, p: &str| match fs.nodes.get(p).map(|n| &n.kind) {
            Some(FakeKind::File(b)) => String::from_utf8_lossy(b).to_string(),
            _ => String::new(),
        };
        let layout = |fs: &Self, rel: &str, sealed: bool| -> Option<Output> {
            for (i, _) in rel.match_indices('/') {
                let at = &rel[..i];
                if let Some(n) = fs.nodes.get(&name(at)) {
                    if !matches!(n.kind, FakeKind::Dir) || fs.nodes.contains_key(&rec(at)) {
                        return Some(Self::reject(&format!("{rel} lies below {at}")));
                    }
                }
            }
            let record = text(fs, &rec(rel));
            if !fs.nodes.contains_key(&name(rel)) {
                return None;
            }
            if !record.starts_with("current") {
                return Some(Self::reject(&format!(
                    "{rel} already exists here and is not the last backup"
                )));
            }
            (record.starts_with("current encrypted") != sealed)
                .then(|| Self::reject(&format!("{rel} is of the other kind here")))
        };
        // The state of a source file; the scripted clock is always late enough
        // for it to stand for the content.
        let identity = |fs: &Self, p: &str| -> Option<String> {
            match fs.nodes.get(p) {
                Some(n) => match &n.kind {
                    FakeKind::File(b) => Some(format!(
                        "1:{}:{}.0:{}:{}.0:{:o}.{}.{}",
                        n.ino,
                        n.ctime,
                        b.len(),
                        n.mtime,
                        n.mode,
                        n.uid,
                        n.gid
                    )),
                    _ => None,
                },
                None => None,
            }
        };
        let mark = name(".sinter-host");
        match (op, rest) {
            ("check" | "open", [host, rels @ ..]) => {
                if self.nodes.contains_key(&mark) {
                    if text(self, &mark) != *host {
                        return Self::reject("backups of another machine of this name");
                    }
                } else if self.has_children(dir) {
                    return Self::reject("content that is not from Sinter's per-host backups");
                } else if op == "open" {
                    self.file_node(&mark, host.as_bytes(), 0o600, uid, gid);
                    self.mkdir_node(&name(".sinter-paths"), 0o700, uid, gid);
                }
                let mut sealed = false;
                for r in rels {
                    if *r == "//" {
                        sealed = true;
                    } else if let Some(out) = layout(self, r, sealed) {
                        return out;
                    }
                }
                exited(0, "OK 1000000\n".into(), String::new())
            }
            ("seen", [rel, src, to, _clock]) => {
                let Some(id) = identity(self, src) else {
                    return Self::reject("the source is not a regular file");
                };
                if *rel != "-" {
                    if let Some(out) = layout(self, rel, true) {
                        return out;
                    }
                    if text(self, &rec(rel)) == format!("current encrypted {id} {to}")
                        && self.nodes.contains_key(&name(rel))
                    {
                        return exited(0, "OK UNCHANGED -\n".into(), String::new());
                    }
                }
                exited(0, format!("OK READ {id}\n"), String::new())
            }
            ("put", [run, rel, src, id, bytes]) => {
                let data = stdin.unwrap_or_default().to_vec();
                if !self.nodes.contains_key(&name(run)) || data.len().to_string() != *bytes {
                    return Self::reject("the copy was not written in full");
                }
                if identity(self, src).as_deref() != Some(id) {
                    return Self::reject("the file changed while it was being read");
                }
                let mut copy = self.nodes[*src].clone();
                copy.kind = FakeKind::File(data);
                copy.ino = self.ino();
                for (i, _) in rel.match_indices('/') {
                    let at = format!("{dir}/{run}/{}", &rel[..i]);
                    if !self.nodes.contains_key(&at) {
                        self.mkdir_node(&at, 0o700, uid, gid);
                    }
                }
                self.nodes.insert(format!("{dir}/{run}/{rel}"), copy);
                exited(0, "OK\n".into(), String::new())
            }
            // As the scripted `cp -a`: a directory without its files.
            ("bare", [run, rel, src]) => {
                let Some(mut copy) = self.nodes.get(*src).cloned() else {
                    return Self::reject("copy failed");
                };
                if let FakeKind::File(b) = &copy.kind {
                    if !b.is_empty() {
                        return Self::reject("it holds old password hashes now");
                    }
                }
                copy.ino = self.ino();
                self.nodes.insert(format!("{dir}/{run}/{rel}"), copy);
                exited(0, "OK\n".into(), String::new())
            }
            ("plain", [rel]) => {
                let found: Vec<&String> = self
                    .nodes
                    .iter()
                    .filter(|(k, n)| {
                        matches!(n.kind, FakeKind::File(_))
                            && !k.contains("/.sinter-paths/")
                            && k.starts_with(&parent_of(dir))
                            && k.ends_with(&format!("/{rel}"))
                    })
                    .map(|(k, _)| k)
                    .collect();
                let first = found.first().map_or("", |f| f.as_str());
                exited(0, format!("OK {} {first}\n", found.len()), String::new())
            }
            ("drop", [stage]) => {
                let s = name(stage);
                let below = format!("{s}/");
                self.nodes.retain(|k, _| *k != s && !k.starts_with(&below));
                exited(0, "OK\n".into(), String::new())
            }
            ("settle", [stage, rel, source @ ..]) => {
                let current = match source {
                    [src, _, to] => match identity(self, src) {
                        Some(id) => format!("current encrypted {id} {to}"),
                        None => return Self::reject("the source is not a regular file"),
                    },
                    _ => "current".to_string(),
                };
                if let Some(out) = layout(self, rel, source.len() == 3) {
                    return out;
                }
                let (new, cur) = (format!("{dir}/{stage}/{rel}"), name(rel));
                let tree = |fs: &Self, top: &str| -> Vec<(String, FakeNode)> {
                    let below = format!("{top}/");
                    fs.nodes
                        .iter()
                        .filter(|(k, _)| *k == top || k.starts_with(&below))
                        .map(|(k, n)| (k[top.len()..].to_string(), n.clone()))
                        .collect()
                };
                let state = |t: &[(String, FakeNode)]| -> String {
                    t.iter()
                        .map(|(k, n)| {
                            let time = match n.kind {
                                FakeKind::Dir => 0,
                                _ => n.mtime,
                            };
                            format!("{k} {:?} {:o} {} {} {time}\n", n.kind, n.mode, n.uid, n.gid)
                        })
                        .collect()
                };
                let staged = tree(self, &new);
                if staged.is_empty() {
                    return Self::reject("the new copy is missing");
                }
                let last = tree(self, &cur);
                let mut answer = "OK NEW -\n".to_string();
                if !last.is_empty() {
                    if state(&last) == state(&staged) {
                        return exited(0, "OK UNCHANGED -\n".into(), String::new());
                    }
                    let mut suffix = "20260101-000000Z".to_string();
                    let mut n = 0;
                    while self.nodes.contains_key(&format!("{cur}.{suffix}")) {
                        n += 1;
                        suffix = format!("20260101-000000Z-{n}");
                    }
                    for (k, node) in last {
                        self.nodes.remove(&format!("{cur}{k}"));
                        self.nodes.insert(format!("{cur}.{suffix}{k}"), node);
                    }
                    self.file_node(&rec(&format!("{rel}.{suffix}")), b"old", 0o600, uid, gid);
                    answer = format!("OK UPDATED {suffix}\n");
                }
                for (i, _) in rel.match_indices('/') {
                    if !self.nodes.contains_key(&name(&rel[..i])) {
                        self.mkdir_node(&name(&rel[..i]), 0o700, uid, gid);
                    }
                }
                for (k, node) in staged {
                    self.nodes.remove(&format!("{new}{k}"));
                    self.nodes.insert(format!("{cur}{k}"), node);
                }
                self.file_node(&rec(rel), current.as_bytes(), 0o600, uid, gid);
                exited(0, answer, String::new())
            }
            _ => Self::reject("bad arguments"),
        }
    }

    /// The model of the fixed tree script (`crate::fsvtree`, v1.18.0 P3):
    /// `make` creates a private tree directly in the root, `put` writes one
    /// file in it (creating its directories), `discard` removes it. Answers
    /// and exit codes as the script's.
    fn fsvtree(&mut self, op: &str, a: &[&str], stdin: Option<&[u8]>, me: u32) -> Output {
        match (op, a) {
            ("make", [root, _root_id]) => {
                if !matches!(
                    self.nodes.get(*root),
                    Some(FakeNode {
                        kind: FakeKind::Dir,
                        ..
                    })
                ) {
                    return Self::reject("cannot enter the configuration root");
                }
                self.staging_counter += 1;
                let name = format!(".sinter-vtree.fk{:06}", self.staging_counter);
                let path = format!("{}/{}", root, name);
                let group = if me == 0 {
                    3_100_000_000u32 + self.staging_counter as u32
                } else {
                    0
                };
                self.mkdir_node(&path, 0o700, me, group);
                let ino = self.nodes[&path].ino;
                let g = if me == 0 {
                    group.to_string()
                } else {
                    "-".to_string()
                };
                exited(0, format!("{} {} 2049:{}\n", name, g, ino), String::new())
            }
            ("put", [root, _rid, name, _g, _tid, rel, mode]) => {
                let tree = format!("{}/{}", root, name);
                if !self.nodes.contains_key(&tree) {
                    return Self::reject("the tree is not the one made");
                }
                let full = format!("{}/{}", tree, rel);
                if self.nodes.contains_key(&full) {
                    return Self::reject("the entry exists");
                }
                let mut dir = tree.clone();
                let comps: Vec<&str> = rel.split('/').collect();
                for c in &comps[..comps.len() - 1] {
                    dir = format!("{}/{}", dir, c);
                    if !self.nodes.contains_key(&dir) {
                        self.mkdir_node(&dir, 0o700, me, 0);
                    }
                }
                let m = u32::from_str_radix(mode, 8).unwrap_or(0o600);
                self.put_file(&full, stdin.unwrap_or(&[]), m, me, 0);
                self.vtree_puts
                    .push((rel.to_string(), stdin.unwrap_or(&[]).to_vec()));
                exited(0, String::new(), String::new())
            }
            ("discard", [root, _rid, name, _g, _tid]) => {
                let tree = format!("{}/{}", root, name);
                let prefix = format!("{}/", tree);
                self.nodes
                    .retain(|k, _| k != &tree && !k.starts_with(&prefix));
                exited(0, "CLEANUP:clean\n".to_string(), String::new())
            }
            _ => exited(2, String::new(), "usage\n".to_string()),
        }
    }

    /// The model of the fixed staging script (`crate::fsstage`): the same
    /// steps, the same answers, the same exit codes.
    fn fsstage(
        &mut self,
        op: &str,
        a: &[&str],
        stdin: Option<&[u8]>,
        me: u32,
        mygid: u32,
        touched: &mut Vec<TouchedPath>,
    ) -> Output {
        match (op, a) {
            ("stage", [dir, _did, mode, uid, gid, _label, _xattrs @ ..]) => {
                self.fs_stage(dir, Some((mode, uid, gid)), "", stdin, me, mygid)
            }
            ("fetch", [dir, _did, mode, uid, gid, _label, url, sha, max, _secs, _xattrs @ ..]) => {
                let out = self.fs_stage(dir, Some((mode, uid, gid)), "", None, me, mygid);
                if out.completion != Completion::Exited(0) {
                    return out;
                }
                let why = match self.downloads.get(*url) {
                    None => "curl:7:0".to_string(),
                    Some(Err(why)) => why.clone(),
                    Some(Ok(b)) if b.len() as u64 > max.parse().unwrap_or(0) => "size".to_string(),
                    Some(Ok(b)) if crate::resources::sha256_hex(b) != *sha => {
                        format!("digest:{}:{}", crate::resources::sha256_hex(b), b.len())
                    }
                    Some(Ok(b)) => {
                        let content = b.clone();
                        let answer = String::from_utf8_lossy(&out.stdout).into_owned();
                        let s = answer.split(' ').next().unwrap_or_default();
                        let payload = format!("{dir}/{s}/payload");
                        if let Some(n) = self.nodes.get_mut(&payload) {
                            n.kind = FakeKind::File(content);
                        }
                        return out;
                    }
                };
                let answer = String::from_utf8_lossy(&out.stdout).into_owned();
                let f: Vec<&str> = answer.split_whitespace().collect();
                let cleanup = self.fs_discard(dir, f[0], f[1], f[2], me);
                let cleanup = String::from_utf8_lossy(&cleanup.stdout).into_owned();
                exited(6, format!("FETCH:{why}\n{cleanup}"), String::new())
            }
            ("stagelink", [dir, _did, target, _label]) => {
                self.fs_stage(dir, None, target, None, me, mygid)
            }
            ("publish", [kind, what, dir, _did, s, g, sid, pid, base]) => {
                self.fs_publish(kind, what, dir, s, g, sid, pid, base, me, touched)
            }
            ("settle", [dir, _did, s, g, sid, _pid, _label]) => {
                match self.fs_enter(dir, s, g, sid, me) {
                    Ok(_) => exited(0, format!("LABEL:{}\n", self.label_word()), String::new()),
                    Err(o) => o,
                }
            }
            ("discard", [dir, _did, s, g, sid]) => self.fs_discard(dir, s, g, sid, me),
            _ => Self::reject("unknown operation"),
        }
    }

    /// What the scripts say about the label: nothing to do, unless a test
    /// set another word.
    fn label_word(&self) -> &str {
        self.label_answer.as_deref().unwrap_or("-")
    }

    fn fs_stage(
        &mut self,
        dir: &str,
        file: Option<(&str, &str, &str)>,
        link_target: &str,
        stdin: Option<&[u8]>,
        me: u32,
        mygid: u32,
    ) -> Output {
        let Some(FakeNode {
            kind: FakeKind::Dir,
            mode: dir_mode,
            ..
        }) = self.nodes.get(dir).cloned()
        else {
            return Self::reject("cannot enter the directory");
        };
        if dir_mode & 0o2000 != 0 {
            return Self::reject(
                "the directory has the setgid bit: a directory made in it inherits its group, so \
                 Sinter cannot prove the staging directory is its own",
            );
        }
        if me == 0 && self.setpriv_missing {
            return Self::reject("setpriv (util-linux) is required to stage as root");
        }
        if me != 0 && !self.trusted_node(dir, me) {
            return Self::reject(
                "the parent directory could be changed by others: the staging directory cannot \
                 be proven to be Sinter's own",
            );
        }
        let owner = match file {
            Some((_, uid, gid)) => match (uid.parse::<u32>(), gid.parse::<u32>()) {
                (Ok(u), Ok(g)) => Some((u, g)),
                _ => return Self::reject("bad owner"),
            },
            None => None,
        };
        self.staging_counter += 1;
        let group = if me == 0 {
            3_000_000_000u32 + self.staging_counter as u32
        } else {
            mygid
        };
        let name = format!(".sinter-stage.fk{}", self.staging_counter);
        let s_path = format!("{}/{}", dir, name);
        self.mkdir_node(&s_path, 0o700, me, group);
        let s_ino = self.nodes[&s_path].ino;
        let payload = format!("{}/payload", s_path);
        match (file, owner) {
            (Some((mode, _, _)), Some((u, g))) => {
                let m = u32::from_str_radix(mode, 8).unwrap_or(0o600);
                self.put_file(&payload, stdin.unwrap_or(&[]), m, u, g);
            }
            _ => self.put_symlink(&payload, link_target, me, mygid),
        }
        let p_ino = self.nodes[&payload].ino;
        exited(
            0,
            format!(
                "{} {} {}:{} {}:{} {}\n",
                name,
                if me == 0 {
                    group.to_string()
                } else {
                    "-".to_string()
                },
                FAKE_DEV,
                s_ino,
                FAKE_DEV,
                p_ino,
                self.label_word()
            ),
            String::new(),
        )
    }

    /// Model of the unpacking script: what it answers, not how it judges an
    /// archive (`tests/unpack_script_real.rs` runs the script itself).
    fn fsunpack(&mut self, op: &str, rest: &[&str], me: u32) -> Output {
        let say = |code, word: &str| exited(code, format!("UNPACK:{word}\n"), String::new());
        match (op, rest) {
            ("check", [path, sha, settings @ ..]) => {
                let want = format!("{sha} {}", settings.join(" "));
                say(
                    0,
                    match self.unpacked.get(*path) {
                        None => "no-record",
                        Some(_) if self.unpacked_by.get(*path) != Some(&me) => "no-record",
                        Some(r) if r == "changed" => "changed",
                        Some(r) if *r == want => "same",
                        Some(r) if r.starts_with(*sha) => "settings",
                        Some(_) => "other-archive",
                    },
                )
            }
            (
                "unpack",
                [dir, _did, base, archive, sha, _kind, top, _max, _most, _secs, mode, uid, gid],
            ) => {
                let path = format!("{}/{base}", dir.trim_end_matches('/'));
                if !matches!(self.nodes.get(*dir), Some(d) if d.uid == 0 || d.uid == me) {
                    return Self::reject("the parent directory belongs to another account");
                }
                match self.archives.get(*archive) {
                    None => return say(6, "no-archive"),
                    Some(Err(why)) => return say(6, why),
                    Some(Ok(())) if self.nodes.contains_key(&path) => return say(6, "exists"),
                    Some(Ok(())) => {}
                }
                let number = |s: &str| s.parse().unwrap_or(0);
                let bits = u32::from_str_radix(mode, 8).unwrap_or(0);
                self.mkdir_node(&path, bits, number(uid), number(gid));
                self.unpacked_by.insert(path.clone(), me);
                self.unpacked
                    .insert(path, format!("{sha} {top} {mode} {uid} {gid}"));
                say(0, "done")
            }
            _ => exited(3, String::new(), "REJECT: bad arguments\n".to_string()),
        }
    }

    /// The script's `enter_s`: the staging directory must still be the one the
    /// earlier step made (owner, creation-time group, device:inode).
    fn fs_enter(
        &self,
        dir: &str,
        s: &str,
        g: &str,
        sid: &str,
        me: u32,
    ) -> Result<(String, u64), Output> {
        if !matches!(
            self.nodes.get(dir),
            Some(FakeNode {
                kind: FakeKind::Dir,
                ..
            })
        ) {
            return Err(Self::reject("cannot enter the directory"));
        }
        let s_path = format!("{}/{}", dir, s);
        let n =
            match self.nodes.get(&s_path) {
                Some(n) if matches!(n.kind, FakeKind::Dir) => n,
                _ => return Err(Self::reject(
                    "the staging directory is gone or was replaced; a stray .sinter-stage.* may \
                     remain",
                )),
            };
        let group_ok = g == "-" || g.parse::<u32>().ok() == Some(n.gid);
        if n.uid != me || !group_ok || sid != format!("{}:{}", FAKE_DEV, n.ino) {
            return Err(Self::reject(
                "the staging directory is not the one made by stage",
            ));
        }
        Ok((s_path, n.ino))
    }

    /// The script's `discard_here`: remove the payload name, remove the staging
    /// directory by name in a directory nobody else can change, or, in any
    /// other directory, only as root and only when the entry there has the
    /// staging directory's owner, group G and inode; read the result from the
    /// directory itself (its inode), not from a name. Returns the cleanup line
    /// and whether it needs attention (exit code 5).
    fn fs_cleanup(
        &mut self,
        dir: &str,
        s_path: &str,
        s_ino: u64,
        g: &str,
        me: u32,
    ) -> (String, bool) {
        let payload = format!("{}/payload", s_path);
        if let Some(n) = self.nodes.get(&payload) {
            if self.payload_undeletable || self.undeletable.contains(&n.ino) {
                return (format!("CLEANUP:link-remains:{}\n", s_path), true);
            }
            self.nodes.remove(&payload);
        }
        if self.cleanup_unknown {
            return ("CLEANUP:unknown\n".to_string(), true);
        }
        if self.staging_renamed {
            if let Some(n) = self.nodes.remove(s_path) {
                self.nodes
                    .insert(format!("{}/.renamed-by-another-account", dir), n);
            }
        }
        let ours = if self.trusted_node(dir, me) {
            matches!(
                self.nodes.get(s_path),
                Some(n) if n.ino == s_ino && matches!(n.kind, FakeKind::Dir) && n.uid == me
            )
        } else if me == 0 && g != "-" {
            matches!(
                self.nodes.get(s_path),
                Some(n) if n.ino == s_ino
                    && matches!(n.kind, FakeKind::Dir)
                    && n.uid == me
                    && g.parse::<u32>().ok() == Some(n.gid)
            )
        } else {
            false
        };
        if ours && !self.has_children(s_path) {
            self.nodes.remove(s_path);
        }
        // Where is our directory now?
        let at = self
            .nodes
            .iter()
            .find(|(_, n)| n.ino == s_ino && matches!(n.kind, FakeKind::Dir))
            .map(|(k, _)| k.clone());
        match at {
            None => ("CLEANUP:clean\n".to_string(), false),
            Some(p) => (format!("CLEANUP:left:{}\n", p), false),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn fs_publish(
        &mut self,
        kind: &str,
        what: &str,
        dir: &str,
        s: &str,
        g: &str,
        sid: &str,
        pid: &str,
        base: &str,
        me: u32,
        touched: &mut Vec<TouchedPath>,
    ) -> Output {
        let (s_path, s_ino) = match self.fs_enter(dir, s, g, sid, me) {
            Ok(v) => v,
            Err(o) => return o,
        };
        let payload = format!("{}/payload", s_path);
        let Some(p) = self.nodes.get(&payload).cloned() else {
            return Self::reject("the staged object is not the one made by stage");
        };
        if pid != format!("{}:{}", FAKE_DEV, p.ino) {
            return Self::reject("the staged object is not the one made by stage");
        }
        let is_link = matches!(p.kind, FakeKind::Symlink(_));
        if (what == "link") != is_link {
            return Self::reject("the staged object changed kind");
        }
        let dst = format!("{}/{}", dir, base);
        let failure = match kind {
            "new" => {
                if self.no_hard_links {
                    Some("ln: failed to create hard link: Operation not permitted")
                } else if self.nodes.contains_key(&dst) {
                    Some("ln: failed to create hard link: File exists")
                } else {
                    None
                }
            }
            _ => {
                if self.sticky_denies(me, &dst) {
                    Some("mv: cannot move: Operation not permitted")
                } else if matches!(
                    self.nodes.get(&dst),
                    Some(FakeNode {
                        kind: FakeKind::Dir,
                        ..
                    })
                ) {
                    Some("mv: cannot overwrite directory with non-directory")
                } else {
                    None
                }
            }
        };
        if let Some(why) = failure {
            let (line, _) = self.fs_cleanup(dir, &s_path, s_ino, g, me);
            return exited(4, line, format!("{}\n", why));
        }
        if kind == "new" {
            self.nodes.insert(dst.clone(), p);
        } else {
            let mut n = self.nodes.remove(&payload).expect("checked above");
            // A rename changes the ctime only.
            self.clock += 1;
            n.ctime = self.clock;
            self.nodes.insert(dst.clone(), n);
        }
        touched.push((dst, is_link, true));
        let (line, attention) = self.fs_cleanup(dir, &s_path, s_ino, g, me);
        exited(if attention { 5 } else { 0 }, line, String::new())
    }

    fn fs_discard(&mut self, dir: &str, s: &str, g: &str, sid: &str, me: u32) -> Output {
        let (s_path, s_ino) = match self.fs_enter(dir, s, g, sid, me) {
            Ok(v) => v,
            Err(o) => return o,
        };
        let (line, attention) = self.fs_cleanup(dir, &s_path, s_ino, g, me);
        exited(if attention { 5 } else { 0 }, line, String::new())
    }
}

impl FakeFs {
    fn tick(&mut self) -> u64 {
        self.clock += 1;
        self.clock
    }

    fn ino(&mut self) -> u64 {
        self.next_ino += 1;
        self.next_ino
    }

    fn file_node(&mut self, path: &str, content: &[u8], mode: u32, uid: u32, gid: u32) {
        let (t, i) = (self.tick(), self.ino());
        self.nodes.insert(
            path.to_string(),
            FakeNode {
                kind: FakeKind::File(content.to_vec()),
                mode,
                uid,
                gid,
                ino: i,
                mtime: t,
                ctime: t,
            },
        );
    }

    pub fn mkdir_node(&mut self, path: &str, mode: u32, uid: u32, gid: u32) {
        let (t, i) = (self.tick(), self.ino());
        self.nodes.insert(
            path.to_string(),
            FakeNode {
                kind: FakeKind::Dir,
                mode,
                uid,
                gid,
                ino: i,
                mtime: t,
                ctime: t,
            },
        );
    }

    pub fn put_file(&mut self, path: &str, data: &[u8], mode: u32, uid: u32, gid: u32) {
        let (t, i) = (self.tick(), self.ino());
        self.nodes.insert(
            path.to_string(),
            FakeNode {
                kind: FakeKind::File(data.to_vec()),
                mode,
                uid,
                gid,
                ino: i,
                mtime: t,
                ctime: t,
            },
        );
    }

    pub fn put_symlink(&mut self, path: &str, target: &str, uid: u32, gid: u32) {
        let (t, i) = (self.tick(), self.ino());
        self.nodes.insert(
            path.to_string(),
            FakeNode {
                kind: FakeKind::Symlink(target.to_string()),
                mode: 0o777,
                uid,
                gid,
                ino: i,
                mtime: t,
                ctime: t,
            },
        );
    }

    /// Hard-link `src` as `dst` (same inode), as `ln src dst` by root would.
    pub fn put_hardlink(&mut self, src: &str, dst: &str) {
        let n = self.nodes.get(src).cloned().expect("hard link source");
        self.nodes.insert(dst.to_string(), n);
    }

    /// Rewrite the regular file at `path` in place: every name of its inode
    /// gets the content, the inode number stays, the timestamps advance.
    pub fn write_in_place(&mut self, path: &str, data: &[u8]) {
        let ino = self.nodes.get(path).expect("file to rewrite").ino;
        let t = self.tick();
        for n in self.nodes.values_mut().filter(|n| n.ino == ino) {
            assert!(matches!(n.kind, FakeKind::File(_)), "not a regular file");
            n.kind = FakeKind::File(data.to_vec());
            n.mtime = t;
            n.ctime = t;
        }
    }

    /// The modification tick of a node (its `stat_time` argument).
    pub fn mtime_tick(&self, path: &str) -> Option<u64> {
        self.nodes.get(path).map(|n| n.mtime)
    }

    pub fn file_bytes(&self, path: &str) -> Option<Vec<u8>> {
        match self.nodes.get(path) {
            Some(FakeNode {
                kind: FakeKind::File(b),
                ..
            }) => Some(b.clone()),
            _ => None,
        }
    }

    fn stat_time(t: u64) -> String {
        format!(
            "2026-10-02 {:02}:{:02}:{:02}.000000000 +0000",
            (t / 3600) % 24,
            (t / 60) % 60,
            t % 60
        )
    }

    /// The nine `%F|%a|%u|%g|%s|%d|%i|%y|%z` fields of one object (no
    /// terminator), or `None` when it does not exist.
    fn stat_record(&self, path: &str) -> Option<String> {
        if let Some(c) = self.specials.get(path) {
            return Some(format!(
                "{}|644|0|0|0|{}|{}|{}|{}",
                Self::special_name(*c),
                self.dev_of(path),
                900_000 + path.len(),
                Self::stat_time(1),
                Self::stat_time(1)
            ));
        }
        let n = self.nodes.get(path)?;
        let (kind, size) = match &n.kind {
            FakeKind::Dir => ("directory", 4096),
            FakeKind::File(b) if b.is_empty() => ("regular empty file", 0),
            FakeKind::File(b) => ("regular file", b.len()),
            FakeKind::Symlink(t) => ("symbolic link", t.len()),
        };
        // `freeze_mtime` reports a constant timestamp for regular files.
        let (mtime, ctime) = if self.freeze_mtime && matches!(n.kind, FakeKind::File(_)) {
            (Self::stat_time(1), Self::stat_time(1))
        } else {
            (Self::stat_time(n.mtime), Self::stat_time(n.ctime))
        };
        Some(format!(
            "{}|{:o}|{}|{}|{}|{}|{}|{}|{}",
            kind,
            n.mode & 0o7777,
            n.uid,
            n.gid,
            size,
            self.dev_of(path),
            n.ino,
            mtime,
            ctime
        ))
    }

    fn special_name(c: char) -> &'static str {
        match c {
            'p' => "fifo",
            's' => "socket",
            'c' => "character special file",
            _ => "block special file",
        }
    }

    /// The device of `path`: the innermost mount point at or above it.
    fn dev_of(&self, path: &str) -> u64 {
        self.devices
            .iter()
            .filter(|(m, _)| path == m.as_str() || path.starts_with(&format!("{}/", m)))
            .max_by_key(|(m, _)| m.len())
            .map(|(_, d)| *d)
            .unwrap_or(FAKE_DEV)
    }

    /// Whether `uid` may list and enter the directory `n` (owner or other
    /// bits; root always).
    fn may_walk(uid: u32, n: &FakeNode) -> bool {
        uid == 0
            || if n.uid == uid {
                n.mode & 0o500 == 0o500
            } else {
                n.mode & 0o005 == 0o005
            }
    }

    /// v1.18.0 MIG-E2: the walk of encrypted collection,
    /// `find -P <root> -xdev -maxdepth 17 -printf <12 NUL-terminated fields>`.
    /// Pre-order, parent before children; a mount point is listed but not
    /// entered; a directory `uid` may not enter gives GNU's diagnostic and
    /// exit 1 (the rest is still listed).
    fn collect_walk(&self, root: &str, uid: u32) -> Output {
        let root_dev = self.dev_of(root);
        if !self.nodes.contains_key(root) && !self.specials.contains_key(root) {
            return exited(
                1,
                String::new(),
                format!("find: '{}': No such file or directory\n", root),
            );
        }
        let mut paths: Vec<&String> = self
            .nodes
            .keys()
            .chain(self.specials.keys())
            .filter(|k| k.as_str() == root || k.starts_with(&format!("{}/", root)))
            .collect();
        // Pre-order by components (a parent sorts before its children).
        paths.sort_by(|a, b| {
            let ca: Vec<&str> = a.split('/').collect();
            let cb: Vec<&str> = b.split('/').collect();
            ca.cmp(&cb)
        });
        let mut stdout = Vec::new();
        let mut stderr = String::new();
        let mut blocked: Vec<String> = Vec::new();
        for p in paths {
            let depth = if p == root {
                0
            } else {
                p[root.len()..].matches('/').count()
            };
            if depth > 17 {
                continue;
            }
            if blocked.iter().any(|b| p.starts_with(&format!("{}/", b))) {
                continue;
            }
            // Not entered: below another file system (-xdev).
            let parent = parent_of(p);
            if p != root && self.dev_of(&parent) != root_dev {
                continue;
            }
            let (y, mode, puid, pgid, size, ino, mtime, ctime, nlink) =
                if let Some(c) = self.specials.get(p.as_str()) {
                    (*c, 0o644, 0, 0, 0usize, 900_000 + p.len() as u64, 1, 1, 1)
                } else {
                    let n = &self.nodes[p.as_str()];
                    let (y, size) = match &n.kind {
                        FakeKind::Dir => ('d', 4096),
                        FakeKind::File(b) => ('f', b.len()),
                        FakeKind::Symlink(t) => ('l', t.len()),
                    };
                    let (mt, ct) = if self.freeze_mtime && y == 'f' {
                        (1, 1)
                    } else {
                        (n.mtime, n.ctime)
                    };
                    (
                        y,
                        n.mode,
                        n.uid,
                        n.gid,
                        size,
                        n.ino,
                        mt,
                        ct,
                        self.nlink(p).unwrap_or(1),
                    )
                };
            let fields = [
                y.to_string(),
                format!("{:o}", mode & 0o7777),
                puid.to_string(),
                pgid.to_string(),
                size.to_string(),
                self.dev_of(p).to_string(),
                ino.to_string(),
                nlink.to_string(),
                format!("{}.0000000000", mtime),
                format!("{}.0000000000", ctime),
                depth.to_string(),
                p.clone(),
            ];
            for f in fields {
                stdout.extend_from_slice(f.as_bytes());
                stdout.push(0);
            }
            if y == 'd' && depth < 17 {
                let n = &self.nodes[p.as_str()];
                if !Self::may_walk(uid, n) {
                    stderr.push_str(&format!("find: '{}': Permission denied\n", p));
                    blocked.push(p.clone());
                }
            }
        }
        Output {
            completion: Completion::Exited(if stderr.is_empty() { 0 } else { 1 }),
            stdout,
            stderr: stderr.into_bytes(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    /// `stat --printf=<nine fields>|%h|%n\0 -- <operands...>` (collection).
    fn collect_stat(&self, paths: &[&str]) -> Output {
        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr = String::new();
        let mut code = 0;
        for p in paths {
            match self.stat_record(p) {
                Some(rec) => {
                    let n = if self.specials.contains_key(*p) {
                        1
                    } else {
                        self.nlink(p).unwrap_or(1)
                    };
                    stdout.extend_from_slice(format!("{}|{}|{}", rec, n, p).as_bytes());
                    stdout.push(0);
                }
                None => {
                    code = 1;
                    stderr.push_str(&Self::stat_missing(p));
                }
            }
        }
        Output {
            completion: Completion::Exited(code),
            stdout,
            stderr: stderr.into_bytes(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    /// `find -P <dir> -maxdepth 1 -name <pattern> -printf '%p\0'`.
    fn collect_list(&self, dir: &str, pattern: &str) -> Output {
        if !matches!(
            self.nodes.get(dir),
            Some(FakeNode {
                kind: FakeKind::Dir,
                ..
            })
        ) {
            return exited(
                1,
                String::new(),
                format!("find: '{}': No such file or directory\n", dir),
            );
        }
        let Ok(g) = crate::collect_class::Glob::parse(pattern) else {
            return exited(1, String::new(), "find: bad pattern\n".into());
        };
        let prefix = format!("{}/", dir);
        let mut stdout = Vec::new();
        for k in self.nodes.keys() {
            if let Some(rest) = k.strip_prefix(&prefix) {
                if !rest.contains('/') && g.matches(rest) {
                    stdout.extend_from_slice(k.as_bytes());
                    stdout.push(0);
                }
            }
        }
        Output {
            completion: Completion::Exited(0),
            stdout,
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    /// `grep -r -l -s -E '^[[:space:]]*\[session_recording\]' /etc/sssd`.
    fn collect_sssd_grep(&self) -> Output {
        if !self.nodes.contains_key("/etc/sssd") {
            return exited(2, String::new(), String::new());
        }
        let mut names = String::new();
        for (k, n) in &self.nodes {
            if let (true, FakeKind::File(b)) = (k.starts_with("/etc/sssd/"), &n.kind) {
                let hit = String::from_utf8_lossy(b)
                    .lines()
                    .any(|l| l.trim_start().starts_with("[session_recording]"));
                if hit {
                    names.push_str(k);
                    names.push('\n');
                }
            }
        }
        exited(if names.is_empty() { 1 } else { 0 }, names, String::new())
    }

    fn stat_missing(path: &str) -> String {
        format!(
            "stat: cannot statx {}: No such file or directory\n",
            crate::targetfs::q(path)
        )
    }

    fn stat(&self, path: &str) -> Output {
        match self.stat_record(path) {
            None => exited(1, String::new(), Self::stat_missing(path)),
            Some(rec) => exited(0, format!("{}\n", rec), String::new()),
        }
    }

    /// `stat --printf='<nine fields>|%n\0' -- <operands...>`: one NUL-terminated
    /// record per existing operand, in operand order; a missing operand gets a
    /// diagnostic and a non-zero exit but the remaining operands are still
    /// answered (GNU behaviour).
    fn stat_batch(&self, paths: &[&str]) -> Output {
        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr = String::new();
        let mut code = 0;
        for p in paths {
            match self.stat_record(p) {
                Some(rec) => {
                    stdout.extend_from_slice(rec.as_bytes());
                    stdout.push(b'|');
                    stdout.extend_from_slice(p.as_bytes());
                    stdout.push(0);
                }
                None => {
                    code = 1;
                    stderr.push_str(&Self::stat_missing(p));
                }
            }
        }
        Output {
            completion: Completion::Exited(code),
            stdout,
            stderr: stderr.into_bytes(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    fn fail(msg: &str) -> Output {
        exited(1, String::new(), format!("{}\n", msg))
    }

    /// Hard link count (`%h`): the names a regular file has in the model (the
    /// nodes sharing its inode); a directory has two.
    fn nlink(&self, path: &str) -> Option<usize> {
        let n = self.nodes.get(path)?;
        Some(match n.kind {
            FakeKind::File(_) => self
                .nodes
                .values()
                .filter(|m| m.ino == n.ino && matches!(m.kind, FakeKind::File(_)))
                .count(),
            _ => 2,
        })
    }

    /// The sticky-directory rule (Linux `may_delete`): in a directory with the
    /// sticky bit, an account that is neither root nor the owner of the
    /// directory nor the owner of the entry cannot remove or rename the entry.
    fn sticky_denies(&self, uid: u32, path: &str) -> bool {
        let (Some(n), Some(d)) = (self.nodes.get(path), self.nodes.get(&parent_of(path))) else {
            return false;
        };
        d.mode & 0o1000 != 0 && uid != 0 && uid != d.uid && uid != n.uid
    }

    /// The path with every symlink among its *parents* (not the last
    /// component) replaced by its absolute target, as the kernel resolves the
    /// directory part of an operand. Relative targets are left alone.
    fn through_symlinked_parents(&self, path: &str) -> String {
        let mut resolved = String::new();
        let comps: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
        for (i, c) in comps.iter().enumerate() {
            resolved.push('/');
            resolved.push_str(c);
            if i + 1 == comps.len() {
                break;
            }
            if let Some(FakeNode {
                kind: FakeKind::Symlink(t),
                ..
            }) = self.nodes.get(&resolved)
            {
                if t.starts_with('/') {
                    resolved = t.trim_end_matches('/').to_string();
                }
            }
        }
        if resolved.is_empty() {
            "/".to_string()
        } else {
            resolved
        }
    }

    /// Serve one filesystem command, mutating the model. Returns the output
    /// and the paths whose *recognizable manager input* changed
    /// (`(path, is_link, present_after)`).
    pub fn run(
        &mut self,
        prog: &str,
        args: &[String],
        stdin: Option<&[u8]>,
        uid: u32,
        gid: u32,
    ) -> Option<(Output, Vec<TouchedPath>)> {
        let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let mut touched: Vec<TouchedPath> = Vec::new();
        let out = match (prog, a.as_slice()) {
            ("stat", ["-c", "%F|%a|%u|%g|%s|%d|%i|%y|%z", "--", p]) => self.stat(p),
            ("stat", ["--printf=%F|%a|%u|%g|%s|%d|%i|%y|%z|%n\\0", "--", paths @ ..])
                if !paths.is_empty() =>
            {
                self.stat_batch(paths)
            }
            ("stat", [fmt, "--", paths @ ..])
                if *fmt == crate::targetfs::COLLECT_STAT_FORMAT && !paths.is_empty() =>
            {
                self.collect_stat(paths)
            }
            ("find", ["-P", root, "-xdev", "-maxdepth", "17", "-printf", fmt])
                if *fmt == crate::targetfs::COLLECT_WALK_FORMAT =>
            {
                self.collect_walk(root, uid)
            }
            ("find", ["-P", dir, "-maxdepth", "1", "-name", pat, "-printf", "%p\\0"]) => {
                self.collect_list(dir, pat)
            }
            ("grep", ["-r", "-l", "-s", "-E", _, "/etc/sssd"]) => self.collect_sssd_grep(),
            ("grep", ["-h", "-F", "-e", what, "--", files @ ..]) => {
                let (mut out, mut err) = (String::new(), String::new());
                for f in files {
                    match self.file_bytes(f) {
                        Some(b) => String::from_utf8_lossy(&b)
                            .lines()
                            .filter(|l| l.contains(what))
                            .for_each(|l| out.push_str(&format!("{l}\n"))),
                        None => err = format!("grep: {f}: No such file or directory\n"),
                    }
                }
                let code = if !err.is_empty() { 2 } else { i32::from(out.is_empty()) };
                exited(code, out, err)
            }
            ("getfacl", ["-p", "-c", "-d", "--", p]) => {
                if self.nodes.contains_key(*p) {
                    exited(0, String::new(), String::new())
                } else {
                    Self::fail(&format!("getfacl: {}: No such file or directory", p))
                }
            }
            ("stat", ["-c", "%F|%a|%u|%g|%s|%d|%i|%y|%z|%h", "--", p]) => {
                match (self.stat_record(p), self.nlink(p)) {
                    (Some(rec), Some(n)) => exited(0, format!("{}|{}\n", rec, n), String::new()),
                    _ => exited(1, String::new(), Self::stat_missing(p)),
                }
            }
            ("stat", ["-c", "%h", "--", p]) => match self.nlink(p) {
                Some(n) => exited(0, format!("{}\n", n), String::new()),
                None => exited(1, String::new(), Self::stat_missing(p)),
            },
            ("sha256sum", ["--", p]) => match self.nodes.get(*p) {
                Some(FakeNode {
                    kind: FakeKind::File(b),
                    ..
                }) => exited(
                    0,
                    format!("{}  {}\n", crate::resources::sha256_hex(b), p),
                    String::new(),
                ),
                _ => Self::fail(&format!("sha256sum: {}: No such file or directory", p)),
            },
            // `sinter discover` reads a regular file without following a
            // symbolic link: `dd if=<p> iflag=nofollow,nonblock bs=<n> count=1 status=none`.
            ("dd", [ifp, "iflag=nofollow,nonblock", bs, "count=1", "status=none"])
                if ifp.starts_with("if=") && bs.starts_with("bs=") =>
            {
                let p = &ifp[3..];
                let n: usize = bs[3..].parse().unwrap_or(0);
                match self.nodes.get(p) {
                    Some(FakeNode {
                        kind: FakeKind::File(b),
                        ..
                    }) => Output {
                        completion: Completion::Exited(0),
                        stdout: b[..b.len().min(n)].to_vec(),
                        stderr: Vec::new(),
                        stdout_truncated: false,
                        stderr_truncated: false,
                    },
                    Some(FakeNode {
                        kind: FakeKind::Symlink(_),
                        ..
                    }) => Self::fail(&format!(
                        "dd: failed to open '{}': Too many levels of symbolic links",
                        p
                    )),
                    _ => Self::fail(&format!(
                        "dd: failed to open '{}': No such file or directory",
                        p
                    )),
                }
            }
            ("cat", ["--", p]) => match self.nodes.get(*p) {
                Some(FakeNode {
                    kind: FakeKind::File(b),
                    ..
                }) => Output {
                    completion: Completion::Exited(0),
                    stdout: b.clone(),
                    stderr: Vec::new(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                },
                _ => Self::fail(&format!("cat: {}: No such file or directory", p)),
            },
            ("readlink", ["-n", "--", p]) => match self.nodes.get(*p) {
                Some(FakeNode {
                    kind: FakeKind::Symlink(t),
                    ..
                }) => Output {
                    completion: Completion::Exited(0),
                    stdout: t.clone().into_bytes(),
                    stderr: Vec::new(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                },
                _ => exited(1, String::new(), String::new()),
            },
            (
                "getfattr",
                ["-d", "-m", "-", "-e", "base64", "--absolute-names", "--", paths @ ..]
                | ["-h", "-d", "-m", "-", "-e", "base64", "--absolute-names", "--", paths @ ..],
            ) if !paths.is_empty() => {
                // The modeled filesystem carries no extended attributes, so an
                // existing operand prints nothing (as real getfattr does for an
                // object without attributes); a missing one is a diagnostic and
                // a non-zero exit, with the other operands still answered.
                let mut stderr = String::new();
                let mut stdout = String::new();
                for p in paths {
                    if !self.nodes.contains_key(*p) {
                        stderr.push_str(&format!("getfattr: {}: No such file or directory\n", p));
                    } else if let Some(attrs) = self.xattrs.get(*p) {
                        stdout.push_str(&format!("# file: {}\n", p));
                        for (k, v) in attrs {
                            stdout.push_str(&format!("{}={}\n", k, v));
                        }
                        stdout.push('\n');
                    }
                }
                if stderr.is_empty() {
                    exited(0, stdout, String::new())
                } else {
                    exited(1, stdout, stderr)
                }
            }
            // Owner #72: SELinux observation probes for the label audit
            // comparison (`getenforce`, `matchpathcon -n -- <path>`).
            ("getenforce", []) => match &self.selinux_mode {
                Some(mode) => exited(0, format!("{mode}\n"), String::new()),
                None => exited(1, String::new(), "getenforce: modeling unavailable\n".to_string()),
            },
            ("matchpathcon", ["-n", "--", paths @ ..]) => {
                let (mut out, mut err) = (String::new(), String::new());
                for path in paths {
                    match self.policy_labels.get(*path) {
                        Some(ctx) => out.push_str(&format!("{ctx}\n")),
                        None => err.push_str(&format!(
                            "matchpathcon: {path}: No such file or directory\n"
                        )),
                    }
                }
                exited(i32::from(!err.is_empty()), out, err)
            }
            ("stat", ["-c", "%C", "--", paths @ ..]) => {
                let mut out = String::new();
                for p in paths {
                    let label = self
                        .xattrs
                        .get(*p)
                        .and_then(|m| m.get("security.selinux"))
                        .and_then(|v| crate::targetfs::selinux_label_of(v));
                    match label {
                        Some(l) => out.push_str(&format!("{l}\n")),
                        None => out.push_str("?\n"),
                    }
                }
                exited(0, out, String::new())
            }
            ("findmnt", ["-n", "-o", "OPTIONS", "-T", p]) => {
                let own = !self.one_label_mounts.iter().any(|m| crate::collect_format::is_at_or_below(p, m));
                exited(0, format!("rw,relatime{}\n", if own { ",seclabel" } else { "" }), String::new())
            }
            // Owner #73: modeled restorecon for the post-state confirmation
            // tests. Sets each operand's (or, with -R, each node at/below
            // the operand's) security.selinux xattr to its scripted policy
            // label and prints the `-v` lines for changes. A scripted
            // non-zero exit or noop mode relabels nothing.
            ("restorecon", args) => {
                let code = self.restorecon_exit;
                // `-n` says what would be relabelled and changes nothing.
                let dry = args.contains(&"-n");
                if code != 0 || (self.restorecon_noop && !dry) {
                    exited(code, String::new(), String::new())
                } else {
                    let recursive = args.contains(&"-R");
                    let operands: Vec<&str> = match args.iter().position(|a| *a == "--") {
                        Some(i) => args[i + 1..].to_vec(),
                        None => Vec::new(),
                    };
                    let mut targets: Vec<String> = Vec::new();
                    for op in &operands {
                        if recursive {
                            for p in self.nodes.keys() {
                                if crate::collect_format::is_at_or_below(p, op) {
                                    targets.push(p.clone());
                                }
                            }
                        } else if self.nodes.contains_key(*op) {
                            targets.push((*op).to_string());
                        }
                    }
                    targets.sort();
                    targets.dedup();
                    let mut out = String::new();
                    for p in targets {
                        let Some(policy) = self.policy_labels.get(&p).cloned() else {
                            continue;
                        };
                        let old = self
                            .xattrs
                            .get(&p)
                            .and_then(|m| m.get("security.selinux"))
                            .and_then(|v| crate::targetfs::selinux_label_of(v))
                            .unwrap_or_default();
                        // Real restorecon sets the policy type and keeps the
                        // current user/role/range (measured #71/#72).
                        let policy_type = policy.split(':').nth(2).unwrap_or("");
                        let newctx = {
                            let parts: Vec<&str> = old.split(':').collect();
                            if parts.len() >= 3 && !policy_type.is_empty() {
                                let mut v: Vec<String> =
                                    parts.iter().map(|s| s.to_string()).collect();
                                v[2] = policy_type.to_string();
                                if v.len() < 4 {
                                    v.push(
                                        policy
                                            .split(':')
                                            .nth(3)
                                            .unwrap_or("s0")
                                            .to_string(),
                                    );
                                }
                                v.join(":")
                            } else {
                                policy.clone()
                            }
                        };
                        if old != newctx && dry {
                            out.push_str(&format!("Would relabel {p} from {old} to {newctx}\n"));
                        } else if old != newctx {
                            let mut bytes = newctx.as_bytes().to_vec();
                            bytes.push(0);
                            let value = format!("0s{}", crate::targetfs::b64_encode(&bytes));
                            self.xattrs
                                .entry(p.clone())
                                .or_default()
                                .insert("security.selinux".to_string(), value);
                            out.push_str(&format!(
                                "Relabeled {p} from {old} to {newctx}\n"
                            ));
                        }
                    }
                    exited(0, out, String::new())
                }
            }
            // v1.18.0 F3 probes: mountinfo and the file system of a path.
            ("head", ["-c", n, "--", "/proc/self/mountinfo"]) => match &self.mountinfo {
                Some(t) => {
                    let n: usize = n.parse().unwrap_or(0);
                    let b = t.as_bytes();
                    Output {
                        completion: Completion::Exited(0),
                        stdout: b[..b.len().min(n)].to_vec(),
                        stderr: Vec::new(),
                        stdout_truncated: false,
                        stderr_truncated: false,
                    }
                }
                None => Self::fail("head: cannot open '/proc/self/mountinfo' for reading: No such file or directory"),
            },
            ("stat", ["-f", "-c", fmt, "--", p]) if *fmt == crate::probes::STATFS_FORMAT => {
                if self.nodes.contains_key(*p) {
                    let line = self
                        .statfs
                        .get(*p)
                        .cloned()
                        .unwrap_or_else(|| "1000|4096|2000|xfs".to_string());
                    exited(0, format!("{}\n", line), String::new())
                } else {
                    exited(
                        1,
                        String::new(),
                        format!("stat: cannot read file system information for '{}': No such file or directory\n", p),
                    )
                }
            }
            ("find", [p, "-mindepth", "1", "-maxdepth", "1", "-print", "-quit"]) => {
                match self.nodes.get(*p) {
                    Some(FakeNode {
                        kind: FakeKind::Dir,
                        ..
                    }) => {
                        let prefix = if *p == "/" {
                            "/".to_string()
                        } else {
                            format!("{}/", p)
                        };
                        let first = self
                            .nodes
                            .keys()
                            .find(|k| k.starts_with(&prefix) && k.as_str() != *p);
                        exited(
                            0,
                            first.map(|k| format!("{}\n", k)).unwrap_or_default(),
                            String::new(),
                        )
                    }
                    _ => Self::fail(&format!("find: '{}': No such file or directory", p)),
                }
            }
            ("getfacl", ["-p", "-c", "--", p]) => {
                if self.nodes.contains_key(*p) {
                    exited(
                        0,
                        "user::rwx\ngroup::r-x\nother::r-x\n\n".to_string(),
                        String::new(),
                    )
                } else {
                    Self::fail(&format!("getfacl: {}: No such file or directory", p))
                }
            }
            // v1.18.0 P3: the directory listing of `TargetFs::dir_entries`.
            ("find", ["-P", p, "-mindepth", "1", "-maxdepth", "1", "-printf", "%f\\0"]) => {
                match self.nodes.get(*p) {
                    Some(FakeNode {
                        kind: FakeKind::Dir,
                        ..
                    }) => {
                        let prefix = format!("{}/", p.trim_end_matches('/'));
                        let mut out = Vec::new();
                        for k in self.nodes.keys() {
                            if let Some(rest) = k.strip_prefix(&prefix) {
                                if !rest.is_empty() && !rest.contains('/') {
                                    out.extend_from_slice(rest.as_bytes());
                                    out.push(0);
                                }
                            }
                        }
                        Output {
                            completion: Completion::Exited(0),
                            stdout: out,
                            stderr: Vec::new(),
                            stdout_truncated: false,
                            stderr_truncated: false,
                        }
                    }
                    _ => Self::fail(&format!("find: '{}': No such file or directory", p)),
                }
            }
            ("sh", ["-c", script, "sh", op, rest @ ..]) if *script == crate::fsvtree::SCRIPT => {
                let out = self.fsvtree(op, rest, stdin, uid);
                return Some((out, touched));
            }
            ("sh", ["-c", script, "sh", op, rest @ ..]) if *script == crate::unpack::SCRIPT => {
                self.fsunpack(op, rest, uid)
            }
            ("sh", ["-c", script, "sh", op, rest @ ..]) if *script == crate::fsstage::SCRIPT => {
                let out = self.fsstage(op, rest, stdin, uid, gid, &mut touched);
                return Some((out, touched));
            }
            ("sh", ["-c", script, "sh", op, dir, rest @ ..])
                if *script == crate::fsdedup::SCRIPT =>
            {
                let out = self.fsdedup(op, dir, rest, stdin, uid, gid);
                return Some((out, touched));
            }
            ("sh", ["-c", script, "sh", tree_uid, tree_gid, src, dst, max, _acl])
                if *script == crate::fsbackup::SCRIPT =>
            {
                let out = self.fsbackup(uid, tree_uid, tree_gid, src, dst, max);
                return Some((out, touched));
            }
            ("chmod", [mode, "--", p]) => match self.nodes.get_mut(*p) {
                Some(n) => {
                    n.mode = u32::from_str_radix(mode, 8).unwrap_or(n.mode);
                    self.clock += 1;
                    n.ctime = self.clock;
                    ok()
                }
                None => Self::fail("chmod: no such file"),
            },
            ("chown", [owner, "--", p]) => match self.nodes.get_mut(*p) {
                Some(n) => {
                    if let Some((u, g)) = owner.split_once(':') {
                        n.uid = u.parse().unwrap_or(n.uid);
                        n.gid = g.parse().unwrap_or(n.gid);
                    }
                    self.clock += 1;
                    n.ctime = self.clock;
                    ok()
                }
                None => Self::fail("chown: no such file"),
            },
            // `mkdir -p -- path`: every missing component, root-owned 0755 for
            // the invoking account.
            ("mkdir", ["-p", "--", p]) => {
                let mut cur = String::new();
                for part in p.split('/').filter(|x| !x.is_empty()) {
                    cur.push('/');
                    cur.push_str(part);
                    if !self.nodes.contains_key(&cur) {
                        self.mkdir_node(&cur, 0o755, uid, gid);
                    }
                }
                ok()
            }
            ("mkdir", ["--", p]) => {
                if self.nodes.contains_key(*p) || !self.nodes.contains_key(&parent_of(p)) {
                    Self::fail("mkdir: cannot create directory")
                } else {
                    self.mkdir_node(p, 0o755, uid, gid);
                    ok()
                }
            }
            // `mkdir -Z`: the directory has the type of the policy.
            ("mkdir", ["-Z", opts @ .., "--", p]) => {
                let mode = match opts {
                    ["-m", m] => u32::from_str_radix(m, 8).unwrap_or(0o755),
                    _ => 0o755,
                };
                if self.nodes.contains_key(*p) || !self.nodes.contains_key(&parent_of(p)) {
                    Self::fail("mkdir: cannot create directory")
                } else {
                    self.mkdir_node(p, mode, uid, gid);
                    let warning = format!(
                        "mkdir: failed to set default creation context for '{p}': Permission denied\n"
                    );
                    let said = self.mkdir_label_warns.then_some(warning);
                    exited(0, String::new(), said.unwrap_or_default())
                }
            }
            // `mkdir -m MODE -- path`: like the plain form, but the mode is
            // applied by the creating call itself.
            ("mkdir", ["-m", mode, "--", p]) => match u32::from_str_radix(mode, 8) {
                Ok(m) if m <= 0o7777 => {
                    if self.nodes.contains_key(*p) || !self.nodes.contains_key(&parent_of(p)) {
                        Self::fail("mkdir: cannot create directory")
                    } else {
                        self.mkdir_node(p, m, uid, gid);
                        ok()
                    }
                }
                _ => Self::fail("mkdir: invalid mode"),
            },
            ("rmdir", [p]) | ("rmdir", ["--", p]) => match self.nodes.get(*p) {
                Some(_) if self.sticky_denies(uid, p) => {
                    Self::fail("rmdir: Operation not permitted")
                }
                Some(FakeNode {
                    kind: FakeKind::Dir,
                    ..
                }) => {
                    let prefix = format!("{}/", p);
                    if self.nodes.keys().any(|k| k.starts_with(&prefix)) {
                        Self::fail("rmdir: directory not empty")
                    } else {
                        self.nodes.remove(*p);
                        ok()
                    }
                }
                _ => Self::fail("rmdir: failed"),
            },
            ("rm", ["-f", "--", p]) => {
                // Like the real `rm`, the directory part of the operand is
                // resolved: a symlink among the parents leads elsewhere.
                let q = self.through_symlinked_parents(p);
                let p = q.as_str();
                if self.sticky_denies(uid, p) {
                    Self::fail("rm: cannot remove: Operation not permitted")
                } else {
                    if let Some(n) = self.nodes.get(p) {
                        let link = matches!(n.kind, FakeKind::Symlink(_));
                        if !matches!(n.kind, FakeKind::Dir) {
                            self.nodes.remove(p);
                            touched.push((p.to_string(), link, false));
                        }
                    }
                    ok()
                }
            }
            // `ln -sT -- target link`: `link` is a name, never a directory to
            // create the link in. An existing `link` (of any kind) fails.
            ("ln", ["-sT", "--", target, link]) => {
                if self.nodes.contains_key(*link) || !self.nodes.contains_key(&parent_of(link)) {
                    Self::fail("ln: failed to create symbolic link: File exists")
                } else {
                    self.put_symlink(link, target, uid, gid);
                    touched.push((link.to_string(), true, true));
                    ok()
                }
            }
            // `ln -s -- target link` WITHOUT `-T`, modeled as the real tool
            // behaves: when `link` is a directory, or a symlink to one, the
            // link is created *inside* it, named after the target. Sinter no
            // longer issues this form; the model stays so that a regression to
            // it is visible as a link in the wrong directory.
            ("ln", ["-s", "--", target, link]) => {
                let dest = match self.nodes.get(*link) {
                    Some(FakeNode {
                        kind: FakeKind::Dir,
                        ..
                    }) => Some(link.to_string()),
                    Some(FakeNode {
                        kind: FakeKind::Symlink(t),
                        ..
                    }) if matches!(
                        self.nodes.get(t.as_str()),
                        Some(FakeNode {
                            kind: FakeKind::Dir,
                            ..
                        })
                    ) =>
                    {
                        Some(t.clone())
                    }
                    _ => None,
                };
                let name = match &dest {
                    Some(d) => format!(
                        "{}/{}",
                        d.trim_end_matches('/'),
                        target.rsplit('/').next().unwrap_or(target)
                    ),
                    None => link.to_string(),
                };
                if self.nodes.contains_key(&name) || !self.nodes.contains_key(&parent_of(&name)) {
                    Self::fail("ln: failed to create symbolic link")
                } else {
                    self.put_symlink(&name, target, uid, gid);
                    touched.push((name, true, true));
                    ok()
                }
            }
            // `cp -a --preserve=… --no-target-directory -- src dest` (the
            // backup copy, or a restore onto its staged file): the same content
            // and metadata, a file that is there already is written in place.
            (
                "cp",
                ["-a", "--preserve=mode,ownership,timestamps", "--no-target-directory", "--", src, dst],
            ) => match self.nodes.get(*src).cloned() {
                None => Self::fail("cp: cannot stat: No such file or directory"),
                Some(mut n) => {
                    if !self.nodes.contains_key(&parent_of(dst)) {
                        Self::fail("cp: cannot create: No such file or directory")
                    } else {
                        n.ino = match self.nodes.get(*dst) {
                            Some(d) if matches!(d.kind, FakeKind::File(_)) => d.ino,
                            _ => self.ino(),
                        };
                        self.nodes.insert(dst.to_string(), n);
                        ok()
                    }
                }
            },
            _ => return None,
        };
        Some((out, touched))
    }

    /// Unit (if any) whose disk copy a touched path changes, given the
    /// default UnitPath roots.
    pub(crate) fn unit_of_touched(path: &str, link: bool) -> Option<String> {
        let roots: Vec<String> = FAKE_UNIT_PATH_OUTPUT
            .trim_end()
            .trim_start_matches("UnitPath=")
            .split(' ')
            .map(|s| s.to_string())
            .collect();
        let shape = path_shape(path, link)?;
        resolve_input(&shape, &roots)?.unit
    }
}

// ---------------------------------------------------------------------------
// scripted local account database
// ---------------------------------------------------------------------------

/// One passwd record of the scripted target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeUser {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
}

/// One group record of the scripted target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeGroup {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

/// A small, honest model of the local account databases and of the shadow-utils
/// commands Sinter's `user`/`group` resources issue. `root` always exists;
/// `useradd`, `usermod`, `userdel`, `groupadd` and `groupdel` obey the real
/// tools' documented refusals (existing name, used id, missing group, a user's
/// primary group, a user with running processes). Everything else is a test
/// knob. It cannot prove real shadow-utils behavior: that stays real-OS
/// acceptance.
#[derive(Debug, Clone)]
pub struct FakeAccounts {
    /// Accounts in the local files database (besides `root`).
    pub users: Vec<FakeUser>,
    pub groups: Vec<FakeGroup>,
    /// Accounts only another identity source (NSS: LDAP/SSSD) provides: found
    /// by an ordinary lookup, absent from `getent -s files`.
    pub nss_users: Vec<FakeUser>,
    pub nss_groups: Vec<FakeGroup>,
    /// Users with running processes: `userdel` and `usermod -d` fail.
    pub running_users: BTreeSet<String>,
    /// `USERGROUPS_ENAB yes`: `useradd` without `-g` creates a same-name
    /// group, and `userdel` removes that group when nothing else uses it.
    pub usergroups_enab: bool,
    /// Forced answer per command basename (`useradd`, ...), served instead of
    /// the command's effect.
    pub forced: BTreeMap<String, Output>,
    /// Commands that apply their effect and then exit non-zero.
    pub fail_after_effect: BTreeSet<String>,
    /// The `-s files` lookup itself fails with this completion (a getent that
    /// does not support the option).
    pub files_lookup_fails: Option<Completion>,
    /// v1.19.0 C (M-03): once a command with this basename has reached the
    /// target (see `calls`), every account lookup fails (`getent` exit 1),
    /// so a re-observation after that command cannot succeed.
    pub lookups_fail_after: Option<String>,
    /// v1.19.0 C (M-03 R3): when a command with this basename (first) has
    /// reached the target, the local group named second is gone (removed by
    /// someone else), whatever the command itself returns.
    pub group_vanishes_after: Option<(String, String)>,
    /// v1.19.0 R6 (GA-M01): the local groups named here are gone (removed
    /// by someone else) right after a `gpasswd -d` for that group returned
    /// success, so the run's own command succeeded but the group does not
    /// exist when the run re-observes it.
    pub groups_vanish_after_removal: BTreeSet<String>,
    /// Stored shadow password fields by user name (what `getent -s files
    /// shadow` shows after the name). A local user without an entry has
    /// `initial_shadow`.
    pub shadows: BTreeMap<String, String>,
    /// The field a fresh or unlisted local account has (`!` on Ubuntu and
    /// RHEL 10, `!!` on RHEL 9).
    pub initial_shadow: String,
    /// Local users whose shadow record does not exist (`getent` exit 2).
    pub no_shadow_users: BTreeSet<String>,
    /// v1.22.0 P2A-04: the GECOS field (`comment`) by user name; empty
    /// when absent. Set by `useradd -c` / `usermod -c`.
    pub gecos: BTreeMap<String, String>,
    /// Forced answer to the shadow lookup (an unreadable database, ...).
    pub forced_shadow: Option<Output>,
    /// Shadow fields 3–9 by user name, joined by `:` (v1.18.0 MIG-E3). A
    /// user without an entry has `19000:0:99999:7:::`. `chpasswd` sets field
    /// 3 to [`FAKE_TODAY`]; `chage` edits fields 3–8.
    pub shadow_tail: BTreeMap<String, String>,
    /// Fail the n-th call (1-based) of a program (basename) without its
    /// effect, e.g. the second `chage` of an expiry fence.
    pub fail_nth: BTreeMap<String, usize>,
    /// The run connects over SSH as this account, instead of being a local
    /// run of the target's own `uid`.
    pub ssh_login: Option<String>,
    /// `SUDO_UID` as `sudo` sets it for a local run.
    pub sudo_uid: Option<String>,
    /// Every modeled account command that reached the target, in order:
    /// program basename, argv and standard input. Clones of the target share
    /// it, so a test can read it after the run.
    pub calls: CallLog,
}

/// One modeled account command: program basename, argv, standard input.
pub type FakeCall = (String, Vec<String>, Option<Vec<u8>>);

/// The shared log of [`FakeCall`]s.
pub type CallLog = std::sync::Arc<std::sync::Mutex<Vec<FakeCall>>>;

impl Default for FakeAccounts {
    fn default() -> Self {
        FakeAccounts {
            users: Vec::new(),
            groups: Vec::new(),
            gecos: BTreeMap::new(),
            nss_users: Vec::new(),
            nss_groups: Vec::new(),
            running_users: BTreeSet::new(),
            usergroups_enab: true,
            forced: BTreeMap::new(),
            fail_after_effect: BTreeSet::new(),
            files_lookup_fails: None,
            lookups_fail_after: None,
            group_vanishes_after: None,
            groups_vanish_after_removal: BTreeSet::new(),
            shadows: BTreeMap::new(),
            initial_shadow: "!".to_string(),
            no_shadow_users: BTreeSet::new(),
            forced_shadow: None,
            shadow_tail: BTreeMap::new(),
            fail_nth: BTreeMap::new(),
            ssh_login: None,
            sudo_uid: None,
            calls: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }
}

/// Shadow fields 3–9 of a modeled account without its own entry.
pub const DEFAULT_SHADOW_TAIL: &str = "19000:0:99999:7:::";
/// The day `chpasswd` writes into field 3 of the model.
pub const FAKE_TODAY: &str = "20430";
/// The clock of the scripted target: noon of [`FAKE_TODAY`], UTC.
pub const FAKE_TODAY_SECS: u64 = 20_430 * 86_400 + 43_200;

fn out(code: i32, stdout: String, stderr: String) -> Output {
    Output {
        completion: Completion::Exited(code),
        stdout: stdout.into_bytes(),
        stderr: stderr.into_bytes(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

fn user_line(u: &FakeUser, gecos: &str) -> String {
    format!(
        "{}:x:{}:{}:{}:{}:{}\n",
        u.name, u.uid, u.gid, gecos, u.home, u.shell
    )
}

fn group_line(g: &FakeGroup) -> String {
    format!("{}:x:{}:{}\n", g.name, g.gid, g.members.join(","))
}

impl FakeAccounts {
    fn root_user() -> FakeUser {
        FakeUser {
            name: "root".into(),
            uid: 0,
            gid: 0,
            home: crate::paths::ROOT_HOME.into(),
            shell: "/bin/bash".into(),
        }
    }

    fn root_group() -> FakeGroup {
        FakeGroup {
            name: "root".into(),
            gid: 0,
            members: vec![],
        }
    }

    /// The identity the fake target logs in as (the executor's `fakeuser`).
    fn login(target_uid: u32, target_gid: u32, home: &str) -> (FakeUser, FakeGroup) {
        (
            FakeUser {
                name: "fakeuser".into(),
                uid: target_uid,
                gid: target_gid,
                home: home.to_string(),
                shell: "/bin/sh".into(),
            },
            FakeGroup {
                name: "fakegroup".into(),
                gid: target_gid,
                members: vec![],
            },
        )
    }

    fn files_users(&self, login: &FakeUser) -> Vec<FakeUser> {
        let mut v = vec![Self::root_user(), login.clone()];
        v.extend(self.users.iter().cloned());
        v
    }

    fn files_groups(&self, login: &FakeGroup) -> Vec<FakeGroup> {
        let mut v = vec![Self::root_group(), login.clone()];
        v.extend(self.groups.iter().cloned());
        v
    }

    /// The GECOS field of a local user (v1.22.0 P2A-04; empty by default).
    fn gecos_of(&self, u: &FakeUser) -> &str {
        self.gecos.get(&u.name).map(String::as_str).unwrap_or("")
    }

    /// `getent [-s files] passwd|group [key]`.
    pub(crate) fn getent(
        &self,
        local_only: bool,
        db: &str,
        key: Option<&str>,
        target: (u32, u32, &str),
    ) -> Output {
        if let Some(prog) = &self.lookups_fail_after {
            let ran = self
                .calls
                .lock()
                .map(|log| log.iter().any(|(p, _, _)| p == prog))
                .unwrap_or(true);
            if ran {
                return out(1, String::new(), "getent: injected failure".into());
            }
        }
        if local_only {
            if let Some(c) = &self.files_lookup_fails {
                return Output {
                    completion: c.clone(),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                };
            }
        }
        let (lu, lg) = Self::login(target.0, target.1, target.2);
        match db {
            "passwd" => {
                let mut all = self.files_users(&lu);
                if !local_only {
                    all.extend(self.nss_users.iter().cloned());
                }
                match key {
                    None => out(
                        0,
                        all.iter().map(|u| user_line(u, self.gecos_of(u))).collect(),
                        String::new(),
                    ),
                    Some(k) => {
                        let hit = match k.parse::<u32>() {
                            Ok(id) => all.iter().find(|u| u.uid == id),
                            Err(_) => all.iter().find(|u| u.name == k),
                        };
                        match hit {
                            Some(u) => out(0, user_line(u, self.gecos_of(u)), String::new()),
                            None => out(2, String::new(), String::new()),
                        }
                    }
                }
            }
            "group" => {
                let mut all = self.files_groups(&lg);
                if !local_only {
                    all.extend(self.nss_groups.iter().cloned());
                }
                match key {
                    None => out(0, all.iter().map(group_line).collect(), String::new()),
                    Some(k) => {
                        let hit = match k.parse::<u32>() {
                            Ok(id) => all.iter().find(|g| g.gid == id),
                            Err(_) => all.iter().find(|g| g.name == k),
                        };
                        match hit {
                            Some(g) => out(0, group_line(g), String::new()),
                            None => out(2, String::new(), String::new()),
                        }
                    }
                }
            }
            _ => out(2, String::new(), String::new()),
        }
    }

    fn next_free(&self, from: u32, step: i64, login: (u32, u32)) -> u32 {
        let mut n = from as i64;
        loop {
            let id = n as u32;
            let used = id == login.0
                || id == login.1
                || id == 0
                || self.users.iter().any(|u| u.uid == id)
                || self.groups.iter().any(|g| g.gid == id);
            if !used {
                return id;
            }
            n += step;
        }
    }

    /// `getent -s files shadow <name>`. Only root can read it; anyone else
    /// gets glibc's silent "not found".
    pub(crate) fn shadow_getent(
        &self,
        name: Option<&str>,
        root: bool,
        target: (u32, u32, &str),
    ) -> Output {
        if let Some(o) = &self.forced_shadow {
            return o.clone();
        }
        let Some(name) = name else {
            return out(2, String::new(), String::new());
        };
        let (lu, _) = Self::login(target.0, target.1, target.2);
        if !root
            || self.no_shadow_users.contains(name)
            || !self.files_users(&lu).iter().any(|u| u.name == name)
        {
            return out(2, String::new(), String::new());
        }
        let field = self
            .shadows
            .get(name)
            .map(String::as_str)
            .unwrap_or(&self.initial_shadow);
        let tail = self
            .shadow_tail
            .get(name)
            .map(String::as_str)
            .unwrap_or(DEFAULT_SHADOW_TAIL);
        out(0, format!("{}:{}:{}\n", name, field, tail), String::new())
    }

    /// `chage [-E|-d|-m|-M|-W|-I VALUE]... -- NAME` (v1.18.0 MIG-E3): only
    /// root; every value an integer >= -1 (`-1` empties the field); edits
    /// fields 3–8 of the modeled shadow record.
    fn chage(&mut self, args: &[String], root: bool, lu: &FakeUser) -> Output {
        if !root {
            return out(1, String::new(), "chage: Permission denied.".into());
        }
        let mut edits: Vec<(usize, String)> = Vec::new();
        let mut i = 0;
        let mut name = None;
        while i < args.len() {
            let a = args[i].as_str();
            let idx = match a {
                "-d" => Some(0),
                "-m" => Some(1),
                "-M" => Some(2),
                "-W" => Some(3),
                "-I" => Some(4),
                "-E" => Some(5),
                "--" => {
                    name = args.get(i + 1).cloned();
                    if args.len() != i + 2 {
                        return out(2, String::new(), "chage: bad arguments".into());
                    }
                    break;
                }
                _ => return out(2, String::new(), format!("chage: invalid option {}", a)),
            };
            let Some(v) = args.get(i + 1) else {
                return out(2, String::new(), "chage: missing value".into());
            };
            let Ok(n) = v.parse::<i64>() else {
                return out(2, String::new(), "chage: invalid value".into());
            };
            if n < -1 {
                return out(2, String::new(), "chage: invalid value".into());
            }
            edits.push((
                idx.unwrap(),
                if n == -1 {
                    String::new()
                } else {
                    n.to_string()
                },
            ));
            i += 2;
        }
        let Some(name) = name else {
            return out(2, String::new(), "chage: missing user name".into());
        };
        if !self.all_users(lu).iter().any(|u| u.name == name) {
            return out(
                1,
                String::new(),
                format!("chage: user '{}' does not exist", name),
            );
        }
        let mut f: Vec<String> = self
            .shadow_tail
            .get(&name)
            .map(String::as_str)
            .unwrap_or(DEFAULT_SHADOW_TAIL)
            .split(':')
            .map(String::from)
            .collect();
        f.resize(7, String::new());
        for (idx, v) in edits {
            f[idx] = v;
        }
        self.shadow_tail.insert(name, f.join(":"));
        out(0, String::new(), String::new())
    }

    /// `chpasswd -e` reading `name:hash` lines on standard input: no PAM, no
    /// hash validation (shadow before 4.19), only root, and every line must
    /// name an existing local user. All lines are applied or none.
    fn chpasswd(
        &mut self,
        args: &[String],
        stdin: Option<&[u8]>,
        root: bool,
        lu: &FakeUser,
    ) -> Output {
        if !root {
            return out(1, String::new(), "chpasswd: Permission denied.".into());
        }
        if args != ["-e"] {
            return out(
                1,
                String::new(),
                "chpasswd: this fake models only chpasswd -e".into(),
            );
        }
        let Some(text) = stdin.and_then(|b| std::str::from_utf8(b).ok()) else {
            return out(1, String::new(), "chpasswd: no input".into());
        };
        let mut updates = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let Some((name, hash)) = line.split_once(':') else {
                return out(
                    1,
                    String::new(),
                    format!("chpasswd: line {}: missing new password", n + 1),
                );
            };
            if !self.all_users(lu).iter().any(|u| u.name == name) {
                return out(
                    1,
                    String::new(),
                    format!(
                        "chpasswd: (line {}, user {}) password not changed",
                        n + 1,
                        name
                    ),
                );
            }
            updates.push((name.to_string(), hash.to_string()));
        }
        for (name, hash) in updates {
            // chpasswd updates the last password change (field 3).
            let mut f: Vec<String> = self
                .shadow_tail
                .get(&name)
                .map(String::as_str)
                .unwrap_or(DEFAULT_SHADOW_TAIL)
                .split(':')
                .map(String::from)
                .collect();
            f.resize(7, String::new());
            f[0] = FAKE_TODAY.to_string();
            self.shadow_tail.insert(name.clone(), f.join(":"));
            self.shadows.insert(name, hash);
        }
        out(0, String::new(), String::new())
    }

    /// Run one of the modeled shadow-utils commands. `None` = not modeled.
    pub(crate) fn command(
        &mut self,
        prog: &str,
        args: &[String],
        stdin: Option<&[u8]>,
        root: bool,
        target: (u32, u32, &str),
    ) -> Option<Output> {
        if !matches!(
            prog,
            "useradd"
                | "usermod"
                | "userdel"
                | "groupadd"
                | "groupdel"
                | "chpasswd"
                | "chage"
                | "gpasswd"
        ) {
            return None;
        }
        let nth = if let Ok(mut log) = self.calls.lock() {
            log.push((prog.to_string(), args.to_vec(), stdin.map(|b| b.to_vec())));
            log.iter().filter(|(p, _, _)| p == prog).count()
        } else {
            0
        };
        if let Some((p, g)) = self.group_vanishes_after.clone() {
            if p == prog {
                self.groups.retain(|x| x.name != g);
            }
        }
        if let Some(o) = self.forced.get(prog) {
            return Some(o.clone());
        }
        if self.fail_nth.get(prog) == Some(&nth) {
            return Some(out(1, String::new(), format!("{}: injected failure", prog)));
        }
        let (lu, lg) = Self::login(target.0, target.1, target.2);
        let result = match prog {
            "groupadd" => self.groupadd(args, &lu, &lg),
            "groupdel" => self.groupdel(args),
            "useradd" => self.useradd(args, &lu, &lg),
            "usermod" => self.usermod(args),
            "chpasswd" => self.chpasswd(args, stdin, root, &lu),
            "chage" => self.chage(args, root, &lu),
            "gpasswd" => self.gpasswd(args),
            _ => self.userdel(args),
        };
        if prog == "gpasswd" && result.is_success() {
            if let Some(g) = args.last() {
                if self.groups_vanish_after_removal.contains(g) {
                    self.groups.retain(|x| &x.name != g);
                }
            }
        }
        if self.fail_after_effect.contains(prog) && result.is_success() {
            return Some(out(
                1,
                String::new(),
                format!("{}: injected failure after effect", prog),
            ));
        }
        Some(result)
    }

    fn all_groups(&self, lg: &FakeGroup) -> Vec<FakeGroup> {
        self.files_groups(lg)
    }

    fn all_users(&self, lu: &FakeUser) -> Vec<FakeUser> {
        self.files_users(lu)
    }

    fn groupadd(&mut self, args: &[String], lu: &FakeUser, lg: &FakeGroup) -> Output {
        let mut gid: Option<u32> = None;
        let mut system = false;
        let mut name: Option<&str> = None;
        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--system" => system = true,
                "-g" => {
                    i += 1;
                    gid = args.get(i).and_then(|v| v.parse().ok());
                    if gid.is_none() {
                        return out(3, String::new(), "groupadd: invalid group ID".into());
                    }
                }
                other if other.starts_with('-') => {
                    return out(
                        2,
                        String::new(),
                        format!("groupadd: invalid option {}", other),
                    )
                }
                other => name = Some(other),
            }
            i += 1;
        }
        let Some(name) = name else {
            return out(2, String::new(), "groupadd: missing group name".into());
        };
        if self.all_groups(lg).iter().any(|g| g.name == name) {
            return out(
                9,
                String::new(),
                format!("groupadd: group '{}' already exists", name),
            );
        }
        let gid = match gid {
            Some(g) => {
                if self.all_groups(lg).iter().any(|x| x.gid == g) {
                    return out(
                        4,
                        String::new(),
                        format!("groupadd: GID '{}' already exists", g),
                    );
                }
                g
            }
            None if system => self.next_free(998, -1, (lu.uid, lg.gid)),
            None => self.next_free(1001, 1, (lu.uid, lg.gid)),
        };
        self.groups.push(FakeGroup {
            name: name.to_string(),
            gid,
            members: vec![],
        });
        out(0, String::new(), String::new())
    }

    fn groupdel(&mut self, args: &[String]) -> Output {
        let [name] = args else {
            return out(2, String::new(), "groupdel: expected one group name".into());
        };
        let Some(pos) = self.groups.iter().position(|g| &g.name == name) else {
            return out(
                6,
                String::new(),
                format!("groupdel: group '{}' does not exist", name),
            );
        };
        let gid = self.groups[pos].gid;
        if self.users.iter().any(|u| u.gid == gid) {
            return out(
                8,
                String::new(),
                "groupdel: cannot remove the primary group of user".to_string(),
            );
        }
        self.groups.remove(pos);
        out(0, String::new(), String::new())
    }

    fn useradd(&mut self, args: &[String], lu: &FakeUser, lg: &FakeGroup) -> Output {
        let (mut uid, mut group, mut groups, mut shell, mut home) = (
            None::<u32>,
            None::<String>,
            None::<String>,
            None::<String>,
            None::<String>,
        );
        let (mut system, mut name) = (false, None::<String>);
        let mut comment = None::<String>;
        let mut i = 0;
        while i < args.len() {
            let a = args[i].as_str();
            let val = |i: &mut usize| -> Option<String> {
                *i += 1;
                args.get(*i).cloned()
            };
            match a {
                "--system" => system = true,
                "-m" | "-M" => {}
                "-u" => uid = val(&mut i).and_then(|v| v.parse().ok()),
                "-g" => group = val(&mut i),
                "-G" => groups = val(&mut i),
                "-s" => shell = val(&mut i),
                "-d" => home = val(&mut i),
                "-c" => comment = val(&mut i),
                o if o.starts_with('-') => {
                    return out(2, String::new(), format!("useradd: invalid option {}", o))
                }
                o => name = Some(o.to_string()),
            }
            i += 1;
        }
        let Some(name) = name else {
            return out(2, String::new(), "useradd: missing user name".into());
        };
        if self.all_users(lu).iter().any(|u| u.name == name) {
            return out(
                9,
                String::new(),
                format!("useradd: user '{}' already exists", name),
            );
        }
        let uid = match uid {
            Some(u) => {
                if self.all_users(lu).iter().any(|x| x.uid == u) {
                    return out(
                        4,
                        String::new(),
                        format!("useradd: UID {} is not unique", u),
                    );
                }
                u
            }
            None if system => self.next_free(998, -1, (lu.uid, lg.gid)),
            None => self.next_free(1001, 1, (lu.uid, lg.gid)),
        };
        let supp: Vec<String> = groups
            .map(|g| g.split(',').map(String::from).collect())
            .unwrap_or_default();
        for g in &supp {
            if !self.all_groups(lg).iter().any(|x| &x.name == g) {
                return out(
                    6,
                    String::new(),
                    format!("useradd: group '{}' does not exist", g),
                );
            }
        }
        let gid = match group {
            Some(g) => match self.all_groups(lg).iter().find(|x| x.name == g) {
                Some(x) => x.gid,
                None => {
                    return out(
                        6,
                        String::new(),
                        format!("useradd: group '{}' does not exist", g),
                    )
                }
            },
            None if self.usergroups_enab => {
                if self.all_groups(lg).iter().any(|x| x.name == name) {
                    return out(
                        9,
                        String::new(),
                        format!(
                            "useradd: group {} exists - if you want to add this user to that group, use -g.",
                            name
                        ),
                    );
                }
                let gid = if self.all_groups(lg).iter().any(|x| x.gid == uid) {
                    self.next_free(1001, 1, (lu.uid, lg.gid))
                } else {
                    uid
                };
                self.groups.push(FakeGroup {
                    name: name.clone(),
                    gid,
                    members: vec![],
                });
                gid
            }
            None => 100,
        };
        for g in &supp {
            if let Some(x) = self.groups.iter_mut().find(|x| &x.name == g) {
                x.members.push(name.clone());
            }
        }
        if let Some(c) = comment {
            self.gecos.insert(name.clone(), c);
        }
        self.users.push(FakeUser {
            home: home.unwrap_or_else(|| format!("/home/{}", name)),
            shell: shell.unwrap_or_else(|| "/bin/sh".into()),
            name,
            uid,
            gid,
        });
        out(0, String::new(), String::new())
    }

    fn usermod(&mut self, args: &[String]) -> Output {
        let (mut group, mut shell, mut home, mut groups) = (
            None::<String>,
            None::<String>,
            None::<String>,
            None::<String>,
        );
        let (mut append, mut name) = (false, None::<String>);
        let mut lock = false;
        let mut comment = None::<String>;
        let mut i = 0;
        while i < args.len() {
            let a = args[i].as_str();
            let val = |i: &mut usize| -> Option<String> {
                *i += 1;
                args.get(*i).cloned()
            };
            match a {
                "-L" => lock = true,
                "--" => {
                    name = args.get(i + 1).cloned();
                    break;
                }
                "-a" => append = true,
                "-g" => group = val(&mut i),
                "-s" => shell = val(&mut i),
                "-d" => home = val(&mut i),
                "-G" => groups = val(&mut i),
                "-c" => comment = val(&mut i),
                o if o.starts_with('-') => {
                    return out(2, String::new(), format!("usermod: invalid option {}", o))
                }
                o => name = Some(o.to_string()),
            }
            i += 1;
        }
        let Some(name) = name else {
            return out(2, String::new(), "usermod: missing user name".into());
        };
        let Some(pos) = self.users.iter().position(|u| u.name == name) else {
            return out(
                6,
                String::new(),
                format!("usermod: user '{}' does not exist", name),
            );
        };
        if lock {
            // usermod -L puts `!` in front of the password field unless it is
            // there already (shadow-utils).
            if group.is_some()
                || shell.is_some()
                || home.is_some()
                || groups.is_some()
                || comment.is_some()
            {
                return out(
                    2,
                    String::new(),
                    "usermod: this fake models -L alone".into(),
                );
            }
            let field = self
                .shadows
                .get(&name)
                .cloned()
                .unwrap_or_else(|| self.initial_shadow.clone());
            if !field.starts_with('!') {
                self.shadows.insert(name, format!("!{}", field));
            }
            return out(0, String::new(), String::new());
        }
        if groups.is_some() && !append {
            return out(
                2,
                String::new(),
                "usermod: this fake only models -a -G".into(),
            );
        }
        if home.is_some() && self.running_users.contains(&name) {
            return out(
                8,
                String::new(),
                format!("usermod: user {} is currently used by process 4242", name),
            );
        }
        let new_gid = match &group {
            Some(g) => match self.groups.iter().find(|x| &x.name == g) {
                Some(x) => Some(x.gid),
                None if g == "root" => Some(0),
                None if g == "fakegroup" => None,
                None => {
                    return out(
                        6,
                        String::new(),
                        format!("usermod: group '{}' does not exist", g),
                    )
                }
            },
            None => None,
        };
        let supp: Vec<String> = groups
            .map(|g| g.split(',').map(String::from).collect())
            .unwrap_or_default();
        for g in &supp {
            if !self.groups.iter().any(|x| &x.name == g) && g != "root" && g != "fakegroup" {
                return out(
                    6,
                    String::new(),
                    format!("usermod: group '{}' does not exist", g),
                );
            }
        }
        if let Some(g) = new_gid {
            self.users[pos].gid = g;
        }
        if let Some(s) = shell {
            self.users[pos].shell = s;
        }
        if let Some(h) = home {
            self.users[pos].home = h;
        }
        if let Some(c) = comment {
            self.gecos.insert(name.clone(), c);
        }
        for g in &supp {
            if let Some(x) = self.groups.iter_mut().find(|x| &x.name == g) {
                if !x.members.contains(&name) {
                    x.members.push(name.clone());
                }
            }
        }
        out(0, String::new(), String::new())
    }

    /// `gpasswd -d USER GROUP` (v1.19.0 C): removes the member entry of a
    /// local group. Only `-d` is modeled. The exit statuses follow the
    /// documented shadow-utils behaviour (3 for a missing group or a user that
    /// is not a member) and are NOT VERIFIED against a real host.
    fn gpasswd(&mut self, args: &[String]) -> Output {
        let [flag, user, group] = args else {
            return out(
                2,
                String::new(),
                "gpasswd: this fake models -d USER GROUP".into(),
            );
        };
        if flag != "-d" || user.starts_with('-') || group.starts_with('-') {
            return out(
                2,
                String::new(),
                "gpasswd: this fake models -d USER GROUP".into(),
            );
        }
        let Some(g) = self.groups.iter_mut().find(|g| &g.name == group) else {
            return out(
                3,
                String::new(),
                format!("gpasswd: group '{}' does not exist in /etc/group", group),
            );
        };
        let Some(pos) = g.members.iter().position(|m| m == user) else {
            return out(
                3,
                String::new(),
                format!("gpasswd: user '{}' is not a member of '{}'", user, group),
            );
        };
        g.members.remove(pos);
        out(
            0,
            format!("Removing user {} from group {}\n", user, group),
            String::new(),
        )
    }

    fn userdel(&mut self, args: &[String]) -> Output {
        if args.iter().any(|a| a.starts_with('-')) {
            return out(
                2,
                String::new(),
                "userdel: this fake models only plain userdel".into(),
            );
        }
        let [name] = args else {
            return out(2, String::new(), "userdel: expected one user name".into());
        };
        let Some(pos) = self.users.iter().position(|u| &u.name == name) else {
            return out(
                6,
                String::new(),
                format!("userdel: user '{}' does not exist", name),
            );
        };
        if self.running_users.contains(name) {
            return out(
                8,
                String::new(),
                format!("userdel: user {} is currently used by process 4242", name),
            );
        }
        let gone = self.users.remove(pos);
        self.gecos.remove(&gone.name);
        self.shadows.remove(name);
        for g in &mut self.groups {
            g.members.retain(|m| m != name);
        }
        if self.usergroups_enab && !self.users.iter().any(|u| u.gid == gone.gid) {
            self.groups
                .retain(|g| !(g.gid == gone.gid && g.name == gone.name));
        }
        out(0, String::new(), String::new())
    }
}

// ---------------------------------------------------------------------------
// Scripted PostgreSQL server (`postgresql_role`)
// ---------------------------------------------------------------------------

/// Every psql invocation the scripted server saw: argv and standard input.
pub type PsqlLog = std::sync::Arc<std::sync::Mutex<Vec<(Vec<String>, Option<String>)>>>;

/// One role of the scripted server: attributes in the observation column
/// order (login, superuser, createdb, createrole, inherit, replication,
/// bypassrls), connection limit and stored password field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakePgRole {
    pub attrs: [bool; 7],
    pub conn_limit: i64,
    pub password: Option<String>,
}

impl Default for FakePgRole {
    /// PostgreSQL's `CREATE ROLE` defaults: NOLOGIN, NOSUPERUSER, ...,
    /// INHERIT, no limit, no password.
    fn default() -> Self {
        FakePgRole {
            attrs: [false, false, false, false, true, false, false],
            conn_limit: -1,
            password: None,
        }
    }
}

/// A local PostgreSQL server as `psql` sees it. It understands only the
/// observation query and the statements `postgresql_role` generates; any
/// other input is an error, so a test notices when Sinter sends something
/// else. Clones share `scripts`, so a test can read what reached psql.
#[derive(Debug, Clone)]
pub struct FakePostgres {
    pub running: bool,
    pub server_version: u32,
    /// The uid psql must run as (the cluster owner, peer authentication).
    pub owner_uid: u32,
    pub roles: BTreeMap<String, FakePgRole>,
    /// The session's `current_setting` check answers false (log suppression
    /// does not take effect): psql takes the `\else` branch.
    pub quiet_fails: bool,
    /// The change statement fails (the transaction rolls back).
    pub fail_change: bool,
    /// Every psql invocation: argv and standard input (as text).
    pub scripts: PsqlLog,
}

impl Default for FakePostgres {
    fn default() -> Self {
        FakePostgres {
            running: false,
            server_version: 170_000,
            owner_uid: 26,
            roles: BTreeMap::new(),
            quiet_fails: false,
            fail_change: false,
            scripts: Default::default(),
        }
    }
}

const PG_ATTR_KEYWORDS: [(&str, &str); 7] = [
    ("LOGIN", "NOLOGIN"),
    ("SUPERUSER", "NOSUPERUSER"),
    ("CREATEDB", "NOCREATEDB"),
    ("CREATEROLE", "NOCREATEROLE"),
    ("INHERIT", "NOINHERIT"),
    ("REPLICATION", "NOREPLICATION"),
    ("BYPASSRLS", "NOBYPASSRLS"),
];

impl FakePostgres {
    /// A running server whose bootstrap superuser `postgres` exists.
    pub fn running(server_version: u32) -> Self {
        let mut pg = FakePostgres {
            running: true,
            server_version,
            ..Default::default()
        };
        pg.roles.insert(
            "postgres".to_string(),
            FakePgRole {
                attrs: [true, true, true, true, true, true, true],
                ..Default::default()
            },
        );
        pg
    }

    fn quoted_name(s: &str) -> Option<(&str, &str)> {
        let rest = s.strip_prefix('"')?;
        let (name, tail) = rest.split_once('"')?;
        Some((name, tail))
    }

    fn apply_options(role: &mut FakePgRole, opts: &str) -> Result<(), String> {
        let mut toks = opts.split_whitespace().peekable();
        while let Some(t) = toks.next() {
            if t == "CONNECTION" {
                if toks.next() != Some("LIMIT") {
                    return Err("syntax error at CONNECTION".into());
                }
                let n = toks.next().ok_or("missing limit")?;
                role.conn_limit = n.parse().map_err(|_| "bad limit".to_string())?;
                continue;
            }
            match PG_ATTR_KEYWORDS
                .iter()
                .enumerate()
                .find(|(_, (on, off))| t == *on || t == *off)
            {
                Some((i, (on, _))) => role.attrs[i] = t == *on,
                None => return Err(format!("syntax error at or near \"{}\"", t)),
            }
        }
        Ok(())
    }

    /// Apply one generated statement to `roles`.
    fn statement(roles: &mut BTreeMap<String, FakePgRole>, stmt: &str) -> Result<(), String> {
        let stmt = stmt.strip_suffix(';').ok_or("statement without ;")?;
        let (body, password) = match stmt.find(" PASSWORD '") {
            Some(i) => {
                let pw = stmt[i + 11..]
                    .strip_suffix('\'')
                    .ok_or("unterminated password")?;
                if pw.contains('\'') {
                    return Err("quote inside password literal".into());
                }
                (&stmt[..i], Some(pw.to_string()))
            }
            None => (stmt, None),
        };
        if let Some(rest) = body.strip_prefix("CREATE ROLE ") {
            let (name, tail) = Self::quoted_name(rest).ok_or("bad role name")?;
            if roles.contains_key(name) {
                return Err(format!("role \"{}\" already exists", name));
            }
            let mut role = FakePgRole::default();
            let tail = tail.trim_start();
            let opts = if tail.is_empty() {
                ""
            } else {
                tail.strip_prefix("WITH").ok_or("expected WITH")?
            };
            Self::apply_options(&mut role, opts)?;
            role.password = password;
            roles.insert(name.to_string(), role);
            return Ok(());
        }
        if let Some(rest) = body.strip_prefix("ALTER ROLE ") {
            let (name, tail) = Self::quoted_name(rest).ok_or("bad role name")?;
            let role = roles
                .get_mut(name)
                .ok_or(format!("role \"{}\" does not exist", name))?;
            let tail = tail.trim_start();
            if let Some(opts) = tail.strip_prefix("WITH") {
                Self::apply_options(role, opts)?;
            } else if !tail.is_empty() {
                return Err("expected WITH".into());
            }
            if password.is_some() {
                role.password = password;
            }
            return Ok(());
        }
        if let Some(rest) = body.strip_prefix("DROP ROLE ") {
            let (name, tail) = Self::quoted_name(rest).ok_or("bad role name")?;
            if !tail.is_empty() || password.is_some() {
                return Err("unexpected DROP ROLE syntax".into());
            }
            roles
                .remove(name)
                .ok_or(format!("role \"{}\" does not exist", name))?;
            return Ok(());
        }
        Err(format!("unexpected statement: {}", body))
    }

    /// Serve one psql invocation run as `uid`.
    pub fn psql(&mut self, args: &[String], stdin: Option<&[u8]>, uid: u32) -> Output {
        let text_in = stdin.map(|b| String::from_utf8_lossy(b).into_owned());
        if let Ok(mut log) = self.scripts.lock() {
            log.push((args.to_vec(), text_in.clone()));
        }
        let out = |code: i32, o: &str, e: &str| Output {
            completion: Completion::Exited(code),
            stdout: o.as_bytes().to_vec(),
            stderr: e.as_bytes().to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
        };
        if !self.running {
            return out(
                2,
                "",
                "psql: error: connection to server on socket \"/run/postgresql/.s.PGSQL.5432\" failed: No such file or directory\n",
            );
        }
        if uid != self.owner_uid {
            return out(2, "", "psql: error: FATAL:  Peer authentication failed\n");
        }
        if let Some(q) = args.windows(2).find(|w| w[0] == "-c").map(|w| w[1].clone()) {
            let Some(name) = q
                .split_once("r.rolname = '")
                .and_then(|(_, r)| r.split_once('\''))
                .map(|(n, _)| n.to_string())
            else {
                return out(1, "", "ERROR:  unexpected query\n");
            };
            let with_pw = q.contains("coalesce(r.rolpassword, '')");
            let line = match self.roles.get(&name) {
                // As PostgreSQL prints it: the outer join's NULL row makes
                // every column empty except `rolpassword IS NOT NULL` (false).
                None => format!(
                    "sinter-pgrole-1|{}|f|||||||||f{}\n",
                    self.server_version,
                    if with_pw { "|" } else { "" }
                ),
                Some(r) => {
                    let b = |v: bool| if v { "t" } else { "f" };
                    let attrs: Vec<&str> = r.attrs.iter().map(|a| b(*a)).collect();
                    let mut l = format!(
                        "sinter-pgrole-1|{}|t|{}|{}|{}",
                        self.server_version,
                        attrs.join("|"),
                        r.conn_limit,
                        b(r.password.is_some())
                    );
                    if with_pw {
                        l.push('|');
                        l.push_str(r.password.as_deref().unwrap_or(""));
                    }
                    l.push('\n');
                    l
                }
            };
            return out(0, &line, "");
        }
        let Some(script) = text_in else {
            return out(1, "", "psql: no input\n");
        };
        if self.quiet_fails {
            return out(0, "sinter-pgrole-unquiet\n", "");
        }
        let (Some(b), Some(c)) = (script.find("BEGIN;\n"), script.find("COMMIT;\n")) else {
            return out(3, "", "psql:<stdin>: ERROR:  unexpected script\n");
        };
        if !script[..b].contains("AS sinter_quiet \\gset\n\\if :sinter_quiet\n") {
            return out(
                3,
                "",
                "psql:<stdin>: ERROR:  change outside the quiet gate\n",
            );
        }
        if self.fail_change {
            return out(3, "", "psql:<stdin>:40: ERROR:  role change failed\n");
        }
        let mut roles = self.roles.clone();
        for stmt in script[b + 7..c].lines().filter(|l| !l.trim().is_empty()) {
            if let Err(e) = Self::statement(&mut roles, stmt) {
                return out(3, "", &format!("psql:<stdin>:40: ERROR:  {}\n", e));
            }
        }
        self.roles = roles;
        out(0, "sinter-pgrole-applied\n", "")
    }
}

// ---------------------------------------------------------------------------
// Scripted firewalld (Resource Plugin tests, DESIGN §38)
// ---------------------------------------------------------------------------

/// A scripted firewalld answering `firewall-cmd` argv the way the draft
/// first-party catalog expects (SINTER_PLUGIN_FIREWALLD_DESIGN §4.5). The
/// exit codes are the documented ones and are NOT confirmed on real hosts.
/// Anything it does not model is exit 2, so a test notices an unexpected
/// command. `forced` answers (argv substring, output) win once, in order.
#[derive(Debug, Clone, Default)]
pub struct FakeFirewalld {
    pub running: bool,
    pub zones: BTreeSet<String>,
    pub services: BTreeSet<String>,
    pub runtime: BTreeSet<(String, String)>,
    pub permanent: BTreeSet<(String, String)>,
    /// (zone, `PORT[-PORT]/PROTO`) entries, stored exactly as added (no
    /// range merging).
    pub ports_runtime: BTreeSet<(String, String)>,
    pub ports_permanent: BTreeSet<(String, String)>,
    /// (zone, protocol) entries.
    pub protocols_runtime: BTreeSet<(String, String)>,
    pub protocols_permanent: BTreeSet<(String, String)>,
    /// Every argv that changed state, in order.
    pub mutations: Vec<Vec<String>>,
    /// Every argv received, in order.
    pub received: Vec<Vec<String>>,
    pub forced: Vec<(String, Output)>,
    /// When set, a successful `--add-service` reports success without
    /// changing anything (a tool that lies), for post-condition tests.
    pub add_is_noop: bool,
    /// Connection-risk observations (DESIGN §43.3).
    pub version: Option<String>,
    pub default_zone: Option<String>,
    /// zone -> sources.
    pub sources: BTreeMap<String, Vec<String>>,
    /// interface -> zone.
    pub interfaces: BTreeMap<String, String>,
    /// Zones with forward ports.
    pub forward_ports: BTreeSet<String>,
    /// zone -> priority; `None` answers `--get-priority` as an unknown option.
    /// `--list-all` shows `ingress-priority` (this value) and
    /// `egress-priority: 0` on a 2.x version when set, and no priority line
    /// on 1.x (measured, R-5).
    pub priorities: Option<BTreeMap<String, i64>>,
    /// zone -> the exact `--list-all` answer (overrides the generated one);
    /// `perm_list_all` for `--permanent --list-all`, falling back to it.
    pub list_all: BTreeMap<String, String>,
    pub perm_list_all: BTreeMap<String, String>,
    pub active_policies: Vec<String>,
    pub direct_rules: Vec<String>,
    /// `--direct --get-all-passthroughs` lines.
    pub direct_passthroughs: Vec<String>,
    /// policy -> exact `--permanent --info-policy=` answer. Unset for
    /// `allow-host-ipv6`: the measured answer of `version` (P7-R3); unset for
    /// another policy: an error.
    pub policy_info: BTreeMap<String, String>,
    /// service -> ports of its definition (`22/tcp`).
    pub service_ports: BTreeMap<String, Vec<String>>,
    /// service -> full `--info-service` answer (overrides `service_ports`).
    pub service_info: BTreeMap<String, String>,
    /// Permanent sources and interface bindings; `None` = same as runtime
    /// until a permanent change copies them.
    pub perm_sources: Option<BTreeMap<String, Vec<String>>>,
    pub perm_interfaces: Option<BTreeMap<String, String>>,
    /// Zones created permanently, present at runtime only after a reload.
    pub perm_only_zones: BTreeSet<String>,
    /// zone -> target (`default` when absent).
    pub targets: BTreeMap<String, String>,
    /// Zones with rich rules.
    pub rich_rules: BTreeSet<String>,
    /// Reloads served.
    pub reloads: usize,
    /// Permanent policies besides `allow-host-ipv6`.
    pub perm_policies: Vec<String>,
}

impl FakeFirewalld {
    /// A running firewalld with zone `public`, services `http`, `https`,
    /// `ssh`, and `ssh` allowed in `public` (runtime and permanent).
    pub fn typical() -> Self {
        let mut f = FakeFirewalld {
            running: true,
            ..Default::default()
        };
        f.zones.insert("public".into());
        for s in ["http", "https", "ssh"] {
            f.services.insert(s.into());
        }
        f.runtime.insert(("public".into(), "ssh".into()));
        f.permanent.insert(("public".into(), "ssh".into()));
        f
    }

    pub fn run(&mut self, args: &[String]) -> Output {
        self.received.push(args.to_vec());
        let joined = args.join(" ");
        if let Some(i) = self
            .forced
            .iter()
            .position(|(k, _)| joined.contains(k.as_str()))
        {
            return self.forced.remove(i).1;
        }
        if args == ["--state"] {
            return if self.running {
                fw_out(0, "running\n", "")
            } else {
                fw_out(252, "", "not running\n")
            };
        }
        if !self.running {
            return fw_out(252, "", "FirewallD is not running\n");
        }
        let perm = args.iter().any(|a| a == "--permanent");
        let val = |p: &str| {
            args.iter()
                .find_map(|a| a.strip_prefix(p).map(str::to_string))
        };
        if let Some(z) = val("--info-zone=") {
            return if self.zones.contains(&z) || (perm && self.perm_only_zones.contains(&z)) {
                fw_out(0, "public (active)\n  interfaces: eth0\n", "")
            } else {
                fw_out(112, "", "Error: INVALID_ZONE\n")
            };
        }
        if let Some(sv) = val("--info-service=") {
            if let Some(info) = self.service_info.get(&sv) {
                return fw_out(0, info, "");
            }
            return if self.services.contains(&sv) {
                match self.service_ports.get(&sv) {
                    Some(p) => fw_out(0, &format!("{}\n  ports: {}\n", sv, p.join(" ")), ""),
                    None => fw_out(0, "http\n  ports: 80/tcp\n", ""),
                }
            } else {
                fw_out(101, "", "Error: INVALID_SERVICE\n")
            };
        }
        if args == ["--version"] {
            return match &self.version {
                Some(v) => fw_out(0, &format!("{}\n", v), ""),
                None => fw_out(0, "1.3.4\n", ""),
            };
        }
        if args == ["--get-default-zone"] {
            return fw_out(
                0,
                &format!(
                    "{}\n",
                    self.default_zone.clone().unwrap_or_else(|| "public".into())
                ),
                "",
            );
        }
        // Read-only list queries and zone-level changes, runtime or
        // permanent (`--permanent` first).
        let a: Vec<&str> = args
            .iter()
            .map(|s| s.as_str())
            .filter(|x| *x != "--permanent")
            .collect();
        match a.as_slice() {
            ["--get-zones"] => {
                let mut z: Vec<String> = self.zones.iter().cloned().collect();
                if perm {
                    z.extend(self.perm_only_zones.iter().cloned());
                }
                return fw_out(0, &format!("{}\n", z.join(" ")), "");
            }
            [a] if perm && a.starts_with("--info-policy=") => {
                let name = &a["--info-policy=".len()..];
                if let Some(s) = self.policy_info.get(name) {
                    return fw_out(0, s, "");
                }
                if name == "allow-host-ipv6" {
                    let v = self.version.clone().unwrap_or_else(|| "1.3.4".into());
                    let s = match v.as_str() {
                        "2.1.1" => {
                            include_str!("risk/fixtures/firewalld-2.1.1-policy-allow-host-ipv6.txt")
                        }
                        "2.3.1" => {
                            include_str!("risk/fixtures/firewalld-2.3.1-policy-allow-host-ipv6.txt")
                        }
                        "2.4.3" => {
                            include_str!("risk/fixtures/firewalld-2.4.3-policy-allow-host-ipv6.txt")
                        }
                        _ => {
                            include_str!("risk/fixtures/firewalld-1.3.4-policy-allow-host-ipv6.txt")
                        }
                    };
                    return fw_out(0, s, "");
                }
                return fw_out(2, "", "Error: INVALID_POLICY\n");
            }
            ["--get-policies"] if perm => {
                let mut v = vec!["allow-host-ipv6".to_string()];
                v.extend(self.perm_policies.iter().cloned());
                return fw_out(0, &format!("{}\n", v.join(" ")), "");
            }
            ["--direct", "--get-all-passthroughs"] => {
                return fw_out(
                    0,
                    &self
                        .direct_passthroughs
                        .iter()
                        .map(|r| format!("{}\n", r))
                        .collect::<String>(),
                    "",
                )
            }
            ["--direct", "--get-all-rules"] => {
                return fw_out(
                    0,
                    &self
                        .direct_rules
                        .iter()
                        .map(|r| format!("{}\n", r))
                        .collect::<String>(),
                    "",
                )
            }
            ["--reload"] if !perm => {
                self.mutations.push(args.to_vec());
                self.reloads += 1;
                self.runtime = self.permanent.clone();
                self.ports_runtime = self.ports_permanent.clone();
                self.protocols_runtime = self.protocols_permanent.clone();
                if let Some(ps) = &self.perm_sources {
                    self.sources = ps.clone();
                }
                if let Some(pi) = &self.perm_interfaces {
                    self.interfaces = pi.clone();
                }
                let created: Vec<String> = self.perm_only_zones.iter().cloned().collect();
                self.zones.extend(created);
                self.perm_only_zones.clear();
                return fw_out(0, "success\n", "");
            }
            [x] if perm && x.starts_with("--new-zone=") => {
                let z = x.trim_start_matches("--new-zone=").to_string();
                if self.zones.contains(&z) || self.perm_only_zones.contains(&z) {
                    return fw_out(26, "", "Error: NAME_CONFLICT\n");
                }
                self.mutations.push(args.to_vec());
                self.perm_only_zones.insert(z);
                return fw_out(0, "success\n", "");
            }
            [x] if perm && x.starts_with("--delete-zone=") => {
                let z = x.trim_start_matches("--delete-zone=").to_string();
                if !self.zones.contains(&z) && !self.perm_only_zones.contains(&z) {
                    return fw_out(112, "", "Error: INVALID_ZONE\n");
                }
                self.mutations.push(args.to_vec());
                self.perm_only_zones.remove(&z);
                self.zones.remove(&z);
                return fw_out(0, "success\n", "");
            }
            _ => {}
        }
        if let Some(z) = val("--info-zone=") {
            let exists = self.zones.contains(&z) || (perm && self.perm_only_zones.contains(&z));
            return if exists {
                fw_out(0, &format!("{}\n", z), "")
            } else {
                fw_out(112, "", "Error: INVALID_ZONE\n")
            };
        }
        if args == ["--get-active-policies"] {
            return fw_out(0, &format!("{}\n", self.active_policies.join(" ")), "");
        }
        if args == ["--direct", "--get-all-rules"] {
            return fw_out(
                0,
                &self
                    .direct_rules
                    .iter()
                    .map(|r| format!("{}\n", r))
                    .collect::<String>(),
                "",
            );
        }
        if let Some(i) = val("--get-zone-of-interface=") {
            let map = if perm {
                self.perm_interfaces
                    .clone()
                    .unwrap_or_else(|| self.interfaces.clone())
            } else {
                self.interfaces.clone()
            };
            return match map.get(&i) {
                Some(z) => fw_out(0, &format!("{}\n", z), ""),
                // measured (P7-R2): exit 2, stdout empty, `no zone` on stderr
                None => fw_out(2, "", "no zone\n"),
            };
        }
        let Some(zone) = val("--zone=") else {
            return fw_out(2, "", "usage\n");
        };
        if !(self.zones.contains(&zone) || (perm && self.perm_only_zones.contains(&zone))) {
            return fw_out(112, "", "Error: INVALID_ZONE\n");
        }
        let a: Vec<&str> = args
            .iter()
            .map(|s| s.as_str())
            .filter(|x| *x != "--permanent")
            .collect();
        let tail = if a.len() == 2 { a[1] } else { "" };
        if tail == "--list-all" {
            if let Some(s) = perm.then(|| self.perm_list_all.get(&zone)).flatten() {
                return fw_out(0, s, "");
            }
            if let Some(s) = self.list_all.get(&zone) {
                return fw_out(0, s, "");
            }
            let v = self.version.clone().unwrap_or_else(|| "1.3.4".into());
            let mut s = format!(
                "{}\n  target: {}\n",
                zone,
                self.targets
                    .get(&zone)
                    .map(String::as_str)
                    .unwrap_or("default")
            );
            if !v.starts_with("1.") {
                if let Some(p) = &self.priorities {
                    s += &format!(
                        "  ingress-priority: {}\n  egress-priority: 0\n",
                        p.get(&zone).copied().unwrap_or(0)
                    );
                }
            }
            s += "  interfaces: \n  sources: \n";
            return fw_out(0, &s, "");
        }
        if tail == "--list-sources" {
            let map = if perm {
                self.perm_sources
                    .clone()
                    .unwrap_or_else(|| self.sources.clone())
            } else {
                self.sources.clone()
            };
            let s = map.get(&zone).cloned().unwrap_or_default();
            return fw_out(0, &format!("{}\n", s.join(" ")), "");
        }
        if tail == "--get-target" {
            return fw_out(
                0,
                &format!(
                    "{}\n",
                    self.targets
                        .get(&zone)
                        .cloned()
                        .unwrap_or_else(|| "default".into())
                ),
                "",
            );
        }
        if tail == "--list-rich-rules" {
            return fw_out(
                0,
                if self.rich_rules.contains(&zone) {
                    "rule family=\"ipv4\" drop\n"
                } else {
                    "\n"
                },
                "",
            );
        }
        if tail == "--list-ports" {
            let set = if perm {
                &self.ports_permanent
            } else {
                &self.ports_runtime
            };
            let v: Vec<String> = set
                .iter()
                .filter(|(z, _)| *z == zone)
                .map(|(_, p)| p.clone())
                .collect();
            return fw_out(0, &format!("{}\n", v.join(" ")), "");
        }
        if tail == "--list-protocols" {
            let set = if perm {
                &self.protocols_permanent
            } else {
                &self.protocols_runtime
            };
            let v: Vec<String> = set
                .iter()
                .filter(|(z, _)| *z == zone)
                .map(|(_, p)| p.clone())
                .collect();
            return fw_out(0, &format!("{}\n", v.join(" ")), "");
        }
        if tail == "--list-services" {
            let set = if perm { &self.permanent } else { &self.runtime };
            let v: Vec<String> = set
                .iter()
                .filter(|(z, _)| *z == zone)
                .map(|(_, p)| p.clone())
                .collect();
            return fw_out(0, &format!("{}\n", v.join(" ")), "");
        }
        // Interfaces and sources (firewalld 0.3.0).
        if let Some(i) = val("--query-interface=") {
            let map = if perm {
                self.perm_interfaces
                    .clone()
                    .unwrap_or_else(|| self.interfaces.clone())
            } else {
                self.interfaces.clone()
            };
            return if map.get(&i) == Some(&zone) {
                fw_out(0, "yes\n", "")
            } else {
                fw_out(1, "no\n", "")
            };
        }
        if let Some(i) = val("--change-interface=") {
            self.mutations.push(args.to_vec());
            if perm {
                let mut m = self
                    .perm_interfaces
                    .clone()
                    .unwrap_or_else(|| self.interfaces.clone());
                m.insert(i, zone);
                self.perm_interfaces = Some(m);
            } else {
                self.interfaces.insert(i, zone);
            }
            return fw_out(0, "success\n", "");
        }
        if let Some(i) = val("--remove-interface=") {
            let mut m = if perm {
                self.perm_interfaces
                    .clone()
                    .unwrap_or_else(|| self.interfaces.clone())
            } else {
                self.interfaces.clone()
            };
            if m.get(&i) != Some(&zone) {
                return fw_out(0, "Warning: UNKNOWN_INTERFACE\n", "");
            }
            self.mutations.push(args.to_vec());
            m.remove(&i);
            if perm {
                self.perm_interfaces = Some(m)
            } else {
                self.interfaces = m
            }
            return fw_out(0, "success\n", "");
        }
        if let Some(src) = val("--query-source=") {
            let map = if perm {
                self.perm_sources
                    .clone()
                    .unwrap_or_else(|| self.sources.clone())
            } else {
                self.sources.clone()
            };
            return if map.get(&zone).is_some_and(|v| v.contains(&src)) {
                fw_out(0, "yes\n", "")
            } else {
                fw_out(1, "no\n", "")
            };
        }
        for (opt, add) in [("--add-source=", true), ("--remove-source=", false)] {
            if let Some(src) = val(opt) {
                let mut m = if perm {
                    self.perm_sources
                        .clone()
                        .unwrap_or_else(|| self.sources.clone())
                } else {
                    self.sources.clone()
                };
                if add && m.iter().any(|(z, v)| *z != zone && v.contains(&src)) {
                    return fw_out(102, "", "Error: ZONE_CONFLICT\n");
                }
                self.mutations.push(args.to_vec());
                let e = m.entry(zone.clone()).or_default();
                if add {
                    if !e.contains(&src) {
                        e.push(src);
                    }
                } else {
                    e.retain(|x| *x != src);
                }
                if perm {
                    self.perm_sources = Some(m)
                } else {
                    self.sources = m
                }
                return fw_out(0, "success\n", "");
            }
        }
        if tail == "--list-forward-ports" {
            return fw_out(
                0,
                if self.forward_ports.contains(&zone) {
                    "port=2222:proto=tcp:toport=22:toaddr=\n"
                } else {
                    "\n"
                },
                "",
            );
        }
        if tail == "--get-priority" {
            return match &self.priorities {
                Some(p) => fw_out(0, &format!("{}\n", p.get(&zone).copied().unwrap_or(0)), ""),
                None => fw_out(2, "", "usage: unrecognized arguments: --get-priority\n"),
            };
        }
        if let Some(sv) = val("--query-service=") {
            let set = if perm { &self.permanent } else { &self.runtime };
            return if set.contains(&(zone, sv)) {
                fw_out(0, "yes\n", "")
            } else {
                fw_out(1, "no\n", "")
            };
        }
        if let Some(sv) = val("--add-service=") {
            if !self.services.contains(&sv) {
                return fw_out(101, "", "Error: INVALID_SERVICE\n");
            }
            if !self.add_is_noop {
                self.mutations.push(args.to_vec());
                let set = if perm {
                    &mut self.permanent
                } else {
                    &mut self.runtime
                };
                set.insert((zone, sv));
            }
            return fw_out(0, "success\n", "");
        }
        if let Some(sv) = val("--remove-service=") {
            if !self.services.contains(&sv) {
                return fw_out(101, "", "Error: INVALID_SERVICE\n");
            }
            let current = self.set_of(Kind::Service, perm).clone();
            return self.remove_entry(args, perm, (zone, sv), Kind::Service, current);
        }
        // Ports: `--query-port=`, `--add-port=`, `--remove-port=`.
        for (opt, kind) in [("port", Kind::Port), ("protocol", Kind::Protocol)] {
            let check = |v: &str| match kind {
                Kind::Port => fake_port_ok(v),
                _ => FAKE_PROTOCOLS.contains(&v),
            };
            let invalid = match kind {
                Kind::Port => fw_out(102, "", "Error: INVALID_PORT\n"),
                _ => fw_out(103, "", "Error: INVALID_PROTOCOL\n"),
            };
            if let Some(v) = val(&format!("--query-{}=", opt)) {
                if !check(&v) {
                    return invalid;
                }
                return if self.set_of(kind, perm).contains(&(zone, v)) {
                    fw_out(0, "yes\n", "")
                } else {
                    fw_out(1, "no\n", "")
                };
            }
            if let Some(v) = val(&format!("--add-{}=", opt)) {
                if !check(&v) {
                    return invalid;
                }
                if !self.add_is_noop {
                    self.mutations.push(args.to_vec());
                    self.set_of_mut(kind, perm).insert((zone, v));
                }
                return fw_out(0, "success\n", "");
            }
            if let Some(v) = val(&format!("--remove-{}=", opt)) {
                if !check(&v) {
                    return invalid;
                }
                let set = self.set_of(kind, perm).clone();
                return self.remove_entry(args, perm, (zone, v), kind, set);
            }
        }
        fw_out(2, "", "usage\n")
    }

    fn set_of(&self, kind: Kind, perm: bool) -> &BTreeSet<(String, String)> {
        match (kind, perm) {
            (Kind::Service, false) => &self.runtime,
            (Kind::Service, true) => &self.permanent,
            (Kind::Port, false) => &self.ports_runtime,
            (Kind::Port, true) => &self.ports_permanent,
            (Kind::Protocol, false) => &self.protocols_runtime,
            (Kind::Protocol, true) => &self.protocols_permanent,
        }
    }

    fn set_of_mut(&mut self, kind: Kind, perm: bool) -> &mut BTreeSet<(String, String)> {
        match (kind, perm) {
            (Kind::Service, false) => &mut self.runtime,
            (Kind::Service, true) => &mut self.permanent,
            (Kind::Port, false) => &mut self.ports_runtime,
            (Kind::Port, true) => &mut self.ports_permanent,
            (Kind::Protocol, false) => &mut self.protocols_runtime,
            (Kind::Protocol, true) => &mut self.protocols_permanent,
        }
    }

    /// `--remove-…`: removes exactly the entry named; removing one that is
    /// not enabled is a warning with exit 0, as firewall-cmd does.
    fn remove_entry(
        &mut self,
        args: &[String],
        perm: bool,
        entry: (String, String),
        kind: Kind,
        current: BTreeSet<(String, String)>,
    ) -> Output {
        if !current.contains(&entry) {
            return fw_out(0, "", "Warning: NOT_ENABLED\n");
        }
        if !self.add_is_noop {
            self.mutations.push(args.to_vec());
            self.set_of_mut(kind, perm).remove(&entry);
        }
        fw_out(0, "success\n", "")
    }
}

#[derive(Debug, Clone, Copy)]
enum Kind {
    Service,
    Port,
    Protocol,
}

/// Protocol names the scripted firewalld knows (a subset of /etc/protocols).
const FAKE_PROTOCOLS: &[&str] = &["icmp", "ipv6-icmp", "gre", "esp", "ah", "igmp", "vrrp"];

/// `PORT[-PORT]/PROTO` as firewalld accepts it.
fn fake_port_ok(v: &str) -> bool {
    let Some((ports, proto)) = v.split_once('/') else {
        return false;
    };
    let num = |s: &str| s.parse::<u32>().is_ok_and(|n| (1..=65535).contains(&n));
    ["tcp", "udp", "sctp", "dccp"].contains(&proto)
        && match ports.split_once('-') {
            None => num(ports),
            Some((a, b)) => num(a) && num(b),
        }
}

fn fw_out(code: i32, stdout: &str, stderr: &str) -> Output {
    out(code, stdout.to_string(), stderr.to_string())
}

// ---------------------------------------------------------------------------
// NetworkManager (`nm_connection`, DESIGN §45)
// ---------------------------------------------------------------------------

/// How a scripted checkpoint rollback behaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeRollback {
    /// Restores the snapshot and reports result 0 for every device.
    Works,
    /// Fails (non-zero exit) and restores nothing.
    Fails,
    /// Reports success but restores nothing.
    Noop,
}

/// A scripted NetworkManager reached through `/usr/bin/nmcli` and
/// `/usr/bin/busctl`. Profiles are setting maps keyed by the names Sinter
/// reads (`crate::nm::PROFILE_FIELDS`); lists are stored as NetworkManager
/// prints them (comma-separated). Every command it does not model fails
/// (exit 2): nothing succeeds implicitly.
#[derive(Debug, Clone)]
pub struct FakeNm {
    pub profiles: Vec<BTreeMap<String, String>>,
    /// (uuid, device, state) of active profiles.
    pub active: Vec<(String, String, String)>,
    /// Devices NetworkManager knows (index + 1 is the D-Bus object number).
    pub devices: Vec<String>,
    /// Device types reported by `-f DEVICE,TYPE device` (default: `lo` is
    /// loopback, every other device ethernet).
    pub device_types: BTreeMap<String, String>,
    pub checkpoint_api: bool,
    /// Answer for `org.freedesktop.NetworkManager.checkpoint-rollback`.
    pub permission: String,
    /// Forced failure of `CheckpointCreate` (exit, stderr).
    pub create_fails: Option<(i32, String)>,
    pub destroy_fails: bool,
    pub rollback: FakeRollback,
    /// Forced failure of one nmcli verb (`add`, `modify`, `up`, `down`,
    /// `delete`): (exit, stderr).
    pub fail_verb: BTreeMap<String, (i32, String)>,
    /// Raw stdout served instead of the modeled answer, by query
    /// (`list`, `active`, `profile`, `devices`).
    pub raw: BTreeMap<String, String>,
    /// Open checkpoint: (path, devices, snapshot of profiles and active).
    #[allow(clippy::type_complexity)]
    pub checkpoint: Option<(
        String,
        Vec<String>,
        Vec<BTreeMap<String, String>>,
        Vec<(String, String, String)>,
    )>,
    /// Flags of the open checkpoint (`CheckpointCreate`'s last argument).
    pub checkpoint_flags: u32,
    next_uuid: u32,
    next_checkpoint: u32,
    /// Profile-changing nmcli invocations served, in order.
    pub mutations: Vec<Vec<String>>,
    /// Checkpoint calls served: `create`, `destroy`, `rollback`, `expired`.
    pub checkpoint_calls: Vec<String>,
    /// Every invocation served (program, argv).
    pub received: Vec<(String, Vec<String>)>,
}

impl Default for FakeNm {
    fn default() -> Self {
        FakeNm {
            profiles: Vec::new(),
            active: Vec::new(),
            devices: vec!["eth0".into(), "eth1".into(), "lo".into()],
            device_types: BTreeMap::new(),
            checkpoint_api: true,
            permission: "yes".into(),
            create_fails: None,
            destroy_fails: false,
            rollback: FakeRollback::Works,
            fail_verb: BTreeMap::new(),
            raw: BTreeMap::new(),
            checkpoint: None,
            checkpoint_flags: 0,
            next_uuid: 1,
            next_checkpoint: 1,
            mutations: Vec::new(),
            checkpoint_calls: Vec::new(),
            received: Vec::new(),
        }
    }
}

const NM_SETTABLE: &[&str] = &[
    "connection.interface-name",
    "connection.autoconnect",
    "ipv4.method",
    "ipv4.addresses",
    "ipv4.gateway",
    "ipv4.dns",
    "ipv4.dns-search",
    "ipv6.method",
    "ipv6.addresses",
    "ipv6.gateway",
    "ipv6.dns",
    crate::nm::MTU_SETTING,
    crate::nm::ZONE_SETTING,
];

impl FakeNm {
    fn out(code: i32, stdout: String, stderr: &str) -> crate::executor::Output {
        crate::executor::Output {
            completion: crate::executor::Completion::Exited(code),
            stdout: stdout.into_bytes(),
            stderr: stderr.as_bytes().to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    fn uuid(n: u32) -> String {
        format!("00000000-0000-4000-8000-{:012x}", n)
    }

    /// A profile as `connection add` would create it (NetworkManager's
    /// defaults: autoconnect on, automatic addressing).
    pub fn profile(name: &str, ifname: &str) -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        m.insert("connection.id".into(), name.into());
        m.insert("connection.uuid".into(), String::new());
        m.insert("connection.type".into(), crate::nm::ETHERNET_SETTING.into());
        m.insert("connection.interface-name".into(), ifname.into());
        m.insert("connection.autoconnect".into(), "yes".into());
        m.insert("connection.master".into(), String::new());
        for f in [
            "ipv4.addresses",
            "ipv4.gateway",
            "ipv4.dns",
            "ipv4.dns-search",
            "ipv6.addresses",
            "ipv6.gateway",
            "ipv6.dns",
        ] {
            m.insert(f.into(), String::new());
        }
        m.insert("ipv4.method".into(), "auto".into());
        m.insert("ipv6.method".into(), "auto".into());
        // v1.22.0 settings, printed only when asked for (NOT VERIFIED form:
        // `auto` for the automatic MTU, empty for no zone).
        m.insert(crate::nm::MTU_SETTING.into(), "auto".into());
        m.insert(crate::nm::ZONE_SETTING.into(), String::new());
        m
    }

    /// Add a profile; returns its UUID.
    pub fn add(&mut self, mut p: BTreeMap<String, String>) -> String {
        let u = Self::uuid(self.next_uuid);
        self.next_uuid += 1;
        p.insert("connection.uuid".into(), u.clone());
        self.profiles.push(p);
        u
    }

    pub fn activate(&mut self, uuid: &str, device: &str) {
        self.active.retain(|(u, d, _)| u != uuid && d != device);
        self.active
            .push((uuid.into(), device.into(), "activated".into()));
    }

    pub fn find(&self, name: &str) -> Option<&BTreeMap<String, String>> {
        self.profiles.iter().find(|p| p["connection.id"] == name)
    }

    /// The scripted rollback timeout passed: an open checkpoint is rolled
    /// back (NetworkManager's own behaviour).
    pub fn expire(&mut self) {
        if let Some((_, _, profiles, active)) = self.checkpoint.take() {
            self.restore(profiles, active);
            self.checkpoint_calls.push("expired".into());
        }
    }

    /// Roll back to a checkpoint's snapshot. A profile added after the
    /// checkpoint is removed only with DELETE_NEW_CONNECTIONS (0x2);
    /// without it NetworkManager keeps it.
    fn restore(
        &mut self,
        profiles: Vec<BTreeMap<String, String>>,
        active: Vec<(String, String, String)>,
    ) {
        let kept: Vec<BTreeMap<String, String>> = if self.checkpoint_flags & 0x2 == 0 {
            self.profiles
                .iter()
                .filter(|p| {
                    !profiles
                        .iter()
                        .any(|q| q["connection.uuid"] == p["connection.uuid"])
                })
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        self.profiles = profiles;
        self.profiles.extend(kept);
        self.active = active;
    }

    fn by_uuid(&mut self, u: &str) -> Option<usize> {
        self.profiles.iter().position(|p| p["connection.uuid"] == u)
    }

    pub fn run(&mut self, program: &str, args: &[String]) -> crate::executor::Output {
        self.received.push((program.to_string(), args.to_vec()));
        if program == crate::nm::BUSCTL {
            return self.busctl(args);
        }
        let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        match a.as_slice() {
            ["-t", "-f", "DEVICE,STATE", "device"] => {
                let body: String = self
                    .devices
                    .iter()
                    .map(|d| format!("{}:connected\n", d))
                    .collect();
                Self::out(0, body, "")
            }
            ["-t", "-e", "yes", "-f", "DEVICE,TYPE", "device"] => {
                if let Some(r) = self.raw.get("devices") {
                    return Self::out(0, r.clone(), "");
                }
                let body: String = self
                    .devices
                    .iter()
                    .map(|d| {
                        let t = self.device_types.get(d).cloned().unwrap_or_else(|| {
                            if d == "lo" { "loopback" } else { "ethernet" }.to_string()
                        });
                        format!("{}:{}\n", crate::nm::escape_terse(d), t)
                    })
                    .collect();
                Self::out(0, body, "")
            }
            ["-t", "-e", "yes", "-f", "NAME,UUID,TYPE", "connection", "show"] => {
                if let Some(r) = self.raw.get("list") {
                    return Self::out(0, r.clone(), "");
                }
                let body: String = self
                    .profiles
                    .iter()
                    .map(|p| {
                        format!(
                            "{}:{}:{}\n",
                            crate::nm::escape_terse(&p["connection.id"]),
                            p["connection.uuid"],
                            p["connection.type"]
                        )
                    })
                    .collect();
                Self::out(0, body, "")
            }
            ["-t", "-e", "yes", "-f", "NAME,UUID,DEVICE,STATE", "connection", "show", "--active"] =>
            {
                if let Some(r) = self.raw.get("active") {
                    return Self::out(0, r.clone(), "");
                }
                let mut body = String::new();
                for (u, d, st) in &self.active {
                    let name = self
                        .profiles
                        .iter()
                        .find(|p| &p["connection.uuid"] == u)
                        .map(|p| p["connection.id"].clone())
                        .unwrap_or_default();
                    body.push_str(&format!(
                        "{}:{}:{}:{}\n",
                        crate::nm::escape_terse(&name),
                        u,
                        d,
                        st
                    ));
                }
                Self::out(0, body, "")
            }
            ["-t", "-e", "yes", "-f", fields, "connection", "show", "uuid", u] => {
                // The measured list, optionally followed by the v1.22.0
                // settings in the order Sinter asks for them.
                let base = crate::nm::PROFILE_FIELDS.join(",");
                let Some(rest) = fields.strip_prefix(base.as_str()) else {
                    return Self::out(2, String::new(), "Error: unmodeled field list");
                };
                let extra: Vec<&str> = rest.split(',').filter(|s| !s.is_empty()).collect();
                let allowed = [crate::nm::MTU_SETTING, crate::nm::ZONE_SETTING];
                if !(rest.is_empty() || rest.starts_with(','))
                    || extra.iter().any(|f| !allowed.contains(f))
                    || (extra.len() == 2 && extra[0] != allowed[0])
                {
                    return Self::out(2, String::new(), "Error: unmodeled field list");
                }
                if let Some(r) = self.raw.get("profile") {
                    return Self::out(0, r.clone(), "");
                }
                let Some(i) = self.by_uuid(u) else {
                    return Self::out(10, String::new(), "Error: no such connection profile.");
                };
                // The measured form (P8-R2, NetworkManager 1.54.3 and
                // 1.56.0): one `field:value` line per setting, the colons of
                // a value NOT escaped (`ipv6.addresses:2001:db8::30/64`).
                let p = &self.profiles[i];
                let body: String = crate::nm::PROFILE_FIELDS
                    .iter()
                    .chain(extra.iter())
                    .map(|f| format!("{}:{}\n", f, p.get(*f).cloned().unwrap_or_default()))
                    .collect();
                Self::out(0, body, "")
            }
            ["connection", verb, rest @ ..] => self.change(verb, rest, args),
            _ => Self::out(2, String::new(), "Error: unmodeled nmcli invocation"),
        }
    }

    fn change(&mut self, verb: &str, rest: &[&str], args: &[String]) -> crate::executor::Output {
        if let Some((code, err)) = self.fail_verb.get(verb).cloned() {
            self.mutations.push(args.to_vec());
            return Self::out(code, String::new(), &err);
        }
        let set = |p: &mut BTreeMap<String, String>, kv: &[&str]| -> Result<(), String> {
            if !kv.len().is_multiple_of(2) {
                return Err("Error: value missing".into());
            }
            for c in kv.chunks(2) {
                if !NM_SETTABLE.contains(&c[0]) {
                    return Err(format!("Error: invalid property '{}'", c[0]));
                }
                p.insert(c[0].to_string(), c[1].to_string());
            }
            Ok(())
        };
        match (verb, rest) {
            ("add", ["type", "ethernet", "con-name", name, tail @ ..]) => {
                self.mutations.push(args.to_vec());
                let (ifname, kv) = match tail {
                    ["ifname", i, kv @ ..] => (*i, kv),
                    kv => ("", kv),
                };
                let mut p = Self::profile(name, ifname);
                if let Err(e) = set(&mut p, kv) {
                    return Self::out(2, String::new(), &e);
                }
                let u = self.add(p);
                Self::out(
                    0,
                    format!("Connection '{}' ({}) successfully added.\n", name, u),
                    "",
                )
            }
            ("modify", ["uuid", u, kv @ ..]) => {
                self.mutations.push(args.to_vec());
                let Some(i) = self.by_uuid(u) else {
                    return Self::out(10, String::new(), "Error: no such connection profile.");
                };
                let mut p = self.profiles[i].clone();
                if let Err(e) = set(&mut p, kv) {
                    return Self::out(2, String::new(), &e);
                }
                self.profiles[i] = p;
                Self::out(0, String::new(), "")
            }
            ("up", ["uuid", u]) => {
                self.mutations.push(args.to_vec());
                let Some(i) = self.by_uuid(u) else {
                    return Self::out(10, String::new(), "Error: no such connection profile.");
                };
                let mut ifname = self.profiles[i]["connection.interface-name"].clone();
                if ifname.is_empty() {
                    // Without an interface NetworkManager picks a device
                    // itself: the first Ethernet device (the management NIC
                    // of a one-NIC host, as the audit's scenario).
                    ifname = self
                        .devices
                        .iter()
                        .find(|d| {
                            self.device_types
                                .get(*d)
                                .map(|s| s.as_str())
                                .unwrap_or(if *d == "lo" { "loopback" } else { "ethernet" })
                                == "ethernet"
                        })
                        .cloned()
                        .unwrap_or_default();
                }
                if ifname.is_empty() || !self.devices.contains(&ifname) {
                    return Self::out(4, String::new(), "Error: no suitable device found.");
                }
                let u = u.to_string();
                self.activate(&u, &ifname);
                Self::out(0, "Connection successfully activated.\n".into(), "")
            }
            ("down", ["uuid", u]) => {
                self.mutations.push(args.to_vec());
                let before = self.active.len();
                self.active.retain(|(x, _, _)| x != u);
                if self.active.len() == before {
                    return Self::out(10, String::new(), "Error: not an active connection.");
                }
                Self::out(0, String::new(), "")
            }
            ("delete", ["uuid", u]) => {
                self.mutations.push(args.to_vec());
                let Some(i) = self.by_uuid(u) else {
                    return Self::out(10, String::new(), "Error: no such connection profile.");
                };
                self.profiles.remove(i);
                self.active.retain(|(x, _, _)| x != u);
                Self::out(0, String::new(), "")
            }
            _ => Self::out(2, String::new(), "Error: unmodeled nmcli invocation"),
        }
    }

    fn busctl(&mut self, args: &[String]) -> crate::executor::Output {
        let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let base = ["--system"];
        let nm = crate::nm::NM_BUS;
        let path = crate::nm::NM_PATH;
        if a.len() < 5 || a[0] != base[0] || a[2] != nm || a[3] != path || a[4] != nm {
            return Self::out(2, String::new(), "unmodeled busctl invocation");
        }
        match (a[1], &a[5..]) {
            ("introspect", []) => {
                let mut t = String::from("NAME TYPE SIGNATURE RESULT/VALUE FLAGS\n");
                t.push_str(".GetDeviceByIpIface method s o -\n");
                t.push_str(".GetPermissions method - a{ss} -\n");
                if self.checkpoint_api {
                    t.push_str(".CheckpointCreate method aouu o -\n");
                    t.push_str(".CheckpointDestroy method o - -\n");
                    t.push_str(".CheckpointRollback method o a{su} -\n");
                }
                Self::out(0, t, "")
            }
            ("call", ["GetPermissions"]) => Self::out(
                0,
                format!(
                    "a{{ss}} 2 \"org.freedesktop.NetworkManager.network-control\" \"yes\" \"org.freedesktop.NetworkManager.checkpoint-rollback\" \"{}\"\n",
                    self.permission
                ),
                "",
            ),
            ("call", ["GetDeviceByIpIface", "s", dev]) => {
                match self.devices.iter().position(|d| d == dev) {
                    Some(i) => Self::out(
                        0,
                        format!("o \"/org/freedesktop/NetworkManager/Devices/{}\"\n", i + 1),
                        "",
                    ),
                    None => Self::out(
                        1,
                        String::new(),
                        "Call failed: No device found for the requested iface.",
                    ),
                }
            }
            ("call", ["CheckpointCreate", "aouu", n, rest @ ..]) => {
                if !self.checkpoint_api {
                    return Self::out(1, String::new(), "Call failed: Unknown method");
                }
                self.checkpoint_calls.push("create".into());
                if let Some((c, e)) = self.create_fails.clone() {
                    return Self::out(c, String::new(), &e);
                }
                let n: usize = n.parse().unwrap_or(usize::MAX);
                if rest.len() != n.saturating_add(2) || self.checkpoint.is_some() {
                    return Self::out(1, String::new(), "Call failed: checkpoint conflict");
                }
                let (Ok(_timeout), Ok(flags)) = (rest[n].parse::<u32>(), rest[n + 1].parse::<u32>())
                else {
                    return Self::out(1, String::new(), "Failed to create bus message: Invalid argument");
                };
                // NetworkManager's restriction, measured on Rocky 9.8 (1.54.3)
                // and Rocky 10.2 (1.56.0) in P8-R2.
                if flags & 0x4 != 0 && n > 0 {
                    return Self::out(
                        1,
                        String::new(),
                        "Call failed: the DISCONNECT_NEW_DEVICES flag can only be used with an empty device list",
                    );
                }
                self.checkpoint_flags = flags;
                let devs: Vec<String> = rest[..n].iter().map(|s| s.to_string()).collect();
                let p = format!(
                    "/org/freedesktop/NetworkManager/Checkpoint/{}",
                    self.next_checkpoint
                );
                self.next_checkpoint += 1;
                self.checkpoint = Some((
                    p.clone(),
                    devs,
                    self.profiles.clone(),
                    self.active.clone(),
                ));
                Self::out(0, format!("o \"{}\"\n", p), "")
            }
            ("call", ["CheckpointDestroy", "o", p]) => {
                self.checkpoint_calls.push("destroy".into());
                if self.destroy_fails {
                    return Self::out(1, String::new(), "Call failed: destroy refused");
                }
                match &self.checkpoint {
                    Some((cp, _, _, _)) if cp == p => {
                        self.checkpoint = None;
                        Self::out(0, String::new(), "")
                    }
                    _ => Self::out(1, String::new(), "Call failed: no such checkpoint"),
                }
            }
            ("call", ["CheckpointRollback", "o", p]) => {
                self.checkpoint_calls.push("rollback".into());
                let Some((cp, devs, profiles, active)) = self.checkpoint.clone() else {
                    return Self::out(1, String::new(), "Call failed: no such checkpoint");
                };
                if cp != *p {
                    return Self::out(1, String::new(), "Call failed: no such checkpoint");
                }
                match self.rollback {
                    FakeRollback::Fails => Self::out(1, String::new(), "Call failed: rollback"),
                    mode => {
                        if mode == FakeRollback::Works {
                            self.restore(profiles, active);
                        }
                        self.checkpoint = None;
                        let mut t = format!("a{{su}} {}", devs.len());
                        for d in &devs {
                            t.push_str(&format!(" \"{}\" 0", d));
                        }
                        t.push('\n');
                        Self::out(0, t, "")
                    }
                }
            }
            _ => Self::out(2, String::new(), "unmodeled busctl invocation"),
        }
    }
}
