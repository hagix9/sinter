//! Scripted OS base-setting tools for the in-process fake target (test
//! support): `timedatectl set-timezone`, over the link `/etc/localtime` on
//! the scripted filesystem; `localectl set-locale` over the locale file on
//! the scripted filesystem and `locale -a` over a list; `modprobe -n -v`
//! and `modprobe` over a set of available modules and the directories
//! `/sys/module/<name>` on the scripted filesystem.
//!
//! The model is deliberately small. It answers only the commands Sinter
//! sends, refuses everything else with a non-zero exit so a test notices an
//! unexpected command, and its texts and exit codes are NOT confirmed on a
//! real host.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::executor::{Completion, FakeTarget, Output};
use crate::fake_el::{FakeChange, FakeElHandle};
use crate::fake_host::FakeRead;
use crate::fakesys::FakeFs;

/// The scripted state of these tools. It lives inside the shared
/// [`crate::fake_el::FakeEl`] state, so clones of a [`FakeTarget`] share it
/// and a test reads what a run left behind.
#[derive(Debug, Default)]
pub struct FakeOsBase {
    /// How `timedatectl set-timezone` behaves.
    pub timezone_set: FakeChange,
    /// `set-timezone` writes the absolute target
    /// `/usr/share/zoneinfo/<zone>` instead of `../usr/share/zoneinfo/<zone>`.
    pub timezone_absolute_link: bool,
    /// Every `timedatectl` argv received, in order.
    pub timedatectl_calls: Vec<Vec<String>>,
    /// The locale file `localectl` rewrites (`/etc/locale.conf` or
    /// `/etc/default/locale`).
    pub locale_conf: String,
    /// How `localectl set-locale` behaves.
    pub locale_set: FakeChange,
    /// `set-locale` replaces the whole set: keys it is not given are
    /// dropped. Otherwise they are kept.
    pub locale_replaces_all: bool,
    /// What `locale -a` lists, in order.
    pub locales: Vec<String>,
    /// Answers of the next `locale -a` calls, in order; `Normal` once
    /// empty.
    pub locale_list_reads: VecDeque<FakeRead>,
    /// Every `localectl` argv received, in order.
    pub localectl_calls: Vec<Vec<String>>,
    /// Every `locale` argv received, in order.
    pub locale_calls: Vec<Vec<String>>,
    /// Modules `modprobe` can load (normalized names).
    pub modules: BTreeSet<String>,
    /// How `modprobe -- <name>` behaves.
    pub module_load: FakeChange,
    /// Answers of the next `modprobe -n -v` calls, in order; `Normal`
    /// once empty.
    pub module_dry_reads: VecDeque<FakeRead>,
    /// Every `modprobe` argv received, in order.
    pub modprobe_calls: Vec<Vec<String>>,
    /// The SELinux booleans of the loaded policy: (current, pending).
    pub sebools: BTreeMap<String, (bool, Option<bool>)>,
    /// How `setsebool` behaves.
    pub sebool_set: FakeChange,
    /// `setsebool -P` changes the running value but writes no local
    /// customization (a model of a store that does not record it).
    pub sebool_persist_skips_store: bool,
    /// Answers of the next `getsebool -a` calls, in order; `Normal` once
    /// empty.
    pub getsebool_reads: VecDeque<FakeRead>,
    /// Every `getsebool` argv received, in order.
    pub getsebool_calls: Vec<Vec<String>>,
    /// Every `setsebool` argv received, in order.
    pub setsebool_calls: Vec<Vec<String>>,
    /// The ports of the policy itself, as `semanage port -l -n` prints them.
    pub policy_ports: String,
    /// How a change with `semanage` behaves, and the answers of the next
    /// `semanage port -l -n` calls.
    pub semanage_set: FakeChange,
    pub semanage_reads: VecDeque<FakeRead>,
    /// Every `semanage` argv that changes something, in order.
    pub semanage_calls: Vec<Vec<String>>,
}

pub(crate) fn exited(code: i32, stdout: &str, stderr: &str) -> Output {
    Output {
        completion: Completion::Exited(code),
        stdout: stdout.as_bytes().to_vec(),
        stderr: stderr.as_bytes().to_vec(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

fn interrupted(completion: Completion) -> Output {
    Output {
        completion,
        stdout: Vec::new(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

fn timeout() -> Output {
    interrupted(Completion::Indeterminate {
        started: true,
        reason: "injected timeout".to_string(),
    })
}

/// The outcome of a scripted change whose normal effect `change` performs.
fn scripted(mode: FakeChange, tool: &str, change: impl FnOnce() -> Output) -> Output {
    match mode {
        FakeChange::Normal => change(),
        FakeChange::Fail => exited(1, "", &format!("{}: injected failure\n", tool)),
        FakeChange::SucceedWithoutChange => exited(0, "", ""),
        FakeChange::KilledAfterChange => {
            let _ = change();
            interrupted(Completion::Signaled(9))
        }
        FakeChange::IndeterminateAfterChange => {
            let _ = change();
            timeout()
        }
    }
}

/// One scripted read: `body` is the normal standard output.
fn read(mode: FakeRead, tool: &str, body: &str) -> Output {
    match mode {
        FakeRead::Normal => exited(0, body, ""),
        FakeRead::Fail => exited(1, "", &format!("{}: injected failure\n", tool)),
        FakeRead::ExtraLines => exited(0, &format!("{}synthetic second line\n", body), ""),
        FakeRead::Empty => exited(0, "", ""),
        FakeRead::WithStderr => exited(0, body, &format!("{}: synthetic warning\n", tool)),
        FakeRead::Truncated => {
            let mut out = exited(0, body, "");
            out.stdout_truncated = true;
            out
        }
        FakeRead::Killed => interrupted(Completion::Signaled(9)),
        FakeRead::Indeterminate => timeout(),
    }
}

fn is_file(fs: &FakeFs, path: &str) -> bool {
    fs.file_bytes(path).is_some()
}

/// Serve `timedatectl set-timezone <zone>`: the zone file must exist; the
/// link `/etc/localtime` is replaced.
pub(crate) fn timedatectl(
    el: &FakeElHandle,
    fs: Option<&mut FakeFs>,
    is_root: bool,
    args: &[String],
) -> Output {
    let mut el = el.lock().unwrap_or_else(|e| e.into_inner());
    let st = &mut el.osbase;
    st.timedatectl_calls.push(args.to_vec());
    let Some(fs) = fs else {
        return exited(1, "", "fake timedatectl: no modeled filesystem\n");
    };
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["set-timezone", zone] => {
            if !is_root {
                return exited(
                    1,
                    "",
                    "Failed to set time zone: Interactive authentication required.\n",
                );
            }
            if !is_file(fs, &crate::timezone::zone_file(zone)) {
                return exited(
                    1,
                    "",
                    &format!(
                        "Failed to set time zone: Invalid or not installed time zone '{}'\n",
                        zone
                    ),
                );
            }
            let target = if st.timezone_absolute_link {
                format!("/usr/share/zoneinfo/{}", zone)
            } else {
                format!("../usr/share/zoneinfo/{}", zone)
            };
            scripted(st.timezone_set, "timedatectl", || {
                fs.nodes.remove(crate::timezone::LOCALTIME);
                fs.put_symlink(crate::timezone::LOCALTIME, &target, 0, 0);
                exited(0, "", "")
            })
        }
        _ => exited(2, "", "fake timedatectl: unmodeled command\n"),
    }
}

/// Serve `locale -a`.
pub(crate) fn locale(el: &FakeElHandle, args: &[String]) -> Output {
    let mut el = el.lock().unwrap_or_else(|e| e.into_inner());
    let st = &mut el.osbase;
    st.locale_calls.push(args.to_vec());
    match args {
        [a] if a == "-a" => {
            let mode = st.locale_list_reads.pop_front().unwrap_or_default();
            let body: String = st.locales.iter().map(|l| format!("{}\n", l)).collect();
            read(mode, "locale", &body)
        }
        _ => exited(2, "", "fake locale: unmodeled command\n"),
    }
}

/// Serve `localectl set-locale KEY=value ...`: the locale file is rewritten
/// as `KEY=value` lines (`LANG` first), keeping or dropping the keys it was
/// not given ([`FakeOsBase::locale_replaces_all`]). Comments are dropped.
pub(crate) fn localectl(
    el: &FakeElHandle,
    fs: Option<&mut FakeFs>,
    is_root: bool,
    args: &[String],
) -> Output {
    let mut el = el.lock().unwrap_or_else(|e| e.into_inner());
    let st = &mut el.osbase;
    st.localectl_calls.push(args.to_vec());
    let Some(fs) = fs else {
        return exited(1, "", "fake localectl: no modeled filesystem\n");
    };
    let Some((first, rest)) = args.split_first() else {
        return exited(2, "", "fake localectl: unmodeled command\n");
    };
    if first != "set-locale" || rest.is_empty() {
        return exited(2, "", "fake localectl: unmodeled command\n");
    }
    if !is_root {
        return exited(
            1,
            "",
            "Failed to issue method call: Interactive authentication required.\n",
        );
    }
    let mut given = BTreeMap::new();
    for a in rest {
        let Some((k, v)) = a.split_once('=') else {
            return exited(1, "", "Failed to set locale: Invalid locale assignment\n");
        };
        given.insert(k.to_string(), v.to_string());
    }
    let path = st.locale_conf.clone();
    let mut keys: BTreeMap<String, String> = if st.locale_replaces_all {
        BTreeMap::new()
    } else {
        fs.file_bytes(&path)
            .and_then(|b| crate::locale::parse_conf(&b).ok())
            .unwrap_or_default()
    };
    keys.extend(given);
    let mut body = String::new();
    if let Some(v) = keys.remove("LANG") {
        body.push_str(&format!("LANG={}\n", v));
    }
    for (k, v) in &keys {
        body.push_str(&format!("{}={}\n", k, v));
    }
    scripted(st.locale_set, "localectl", || {
        fs.nodes.remove(&path);
        fs.put_file(&path, body.as_bytes(), 0o644, 0, 0);
        exited(0, "", "")
    })
}

/// Serve `modprobe -n -v -- <name>` (a dry run) and `modprobe -- <name>`
/// (the load: `/sys/module/<name>` appears).
pub(crate) fn modprobe(
    el: &FakeElHandle,
    fs: Option<&mut FakeFs>,
    is_root: bool,
    args: &[String],
) -> Output {
    const DIR: &str = "/lib/modules/6.0.0-synthetic";
    let mut el = el.lock().unwrap_or_else(|e| e.into_inner());
    let st = &mut el.osbase;
    st.modprobe_calls.push(args.to_vec());
    let Some(fs) = fs else {
        return exited(1, "", "fake modprobe: no modeled filesystem\n");
    };
    let not_found = |name: &str| {
        exited(
            1,
            "",
            &format!(
                "modprobe: FATAL: Module {} not found in directory {}\n",
                name, DIR
            ),
        )
    };
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["-n", "-v", "--", name] => {
            let mode = st.module_dry_reads.pop_front().unwrap_or_default();
            if mode != FakeRead::Normal {
                return read(mode, "modprobe", "synthetic\n");
            }
            let norm = crate::kmod::normalize(name);
            if !st.modules.contains(&norm) {
                return not_found(name);
            }
            exited(
                0,
                &format!("insmod {}/kernel/synthetic/{}.ko.xz \n", DIR, norm),
                "",
            )
        }
        ["--", name] => {
            let norm = crate::kmod::normalize(name);
            if !st.modules.contains(&norm) {
                return not_found(name);
            }
            if !is_root {
                return exited(
                    1,
                    "",
                    &format!(
                        "modprobe: ERROR: could not insert '{}': Operation not permitted\n",
                        norm
                    ),
                );
            }
            scripted(st.module_load, "modprobe", || {
                let path = crate::kmod::sys_path(&norm);
                if !fs.nodes.contains_key(&path) {
                    fs.mkdir_node(&path, 0o755, 0, 0);
                }
                exited(0, "", "")
            })
        }
        _ => exited(2, "", "fake modprobe: unmodeled command\n"),
    }
}

/// The local customization file of the fake policy store.
pub const FAKE_BOOLEANS_LOCAL: &str = "/var/lib/selinux/targeted/active/booleans.local";

/// Serve `getsebool -a`.
pub(crate) fn getsebool(el: &FakeElHandle, args: &[String]) -> Output {
    let mut el = el.lock().unwrap_or_else(|e| e.into_inner());
    let st = &mut el.osbase;
    st.getsebool_calls.push(args.to_vec());
    match args {
        [a] if a == "-a" => {
            let mode = st.getsebool_reads.pop_front().unwrap_or_default();
            let body: String = st
                .sebools
                .iter()
                .map(|(n, (cur, pending))| match pending {
                    Some(p) if p != cur => format!(
                        "{} --> {} pending: {}\n",
                        n,
                        crate::selinux_boolean::on_off(*cur),
                        crate::selinux_boolean::on_off(*p)
                    ),
                    _ => format!("{} --> {}\n", n, crate::selinux_boolean::on_off(*cur)),
                })
                .collect();
            read(mode, "getsebool", &body)
        }
        _ => exited(2, "", "fake getsebool: unmodeled command\n"),
    }
}

/// Serve `setsebool [-P] NAME on|off`: the running value changes; with
/// `-P` the local customization file of the store is rewritten with the
/// entry (other entries kept).
pub(crate) fn setsebool(
    el: &FakeElHandle,
    fs: Option<&mut FakeFs>,
    is_root: bool,
    args: &[String],
) -> Output {
    let mut el = el.lock().unwrap_or_else(|e| e.into_inner());
    let st = &mut el.osbase;
    st.setsebool_calls.push(args.to_vec());
    let Some(fs) = fs else {
        return exited(1, "", "fake setsebool: no modeled filesystem\n");
    };
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let (persist, name, value) = match a.as_slice() {
        ["-P", name, v] => (true, *name, *v),
        [name, v] if !name.starts_with('-') => (false, *name, *v),
        _ => return exited(2, "", "fake setsebool: unmodeled command\n"),
    };
    let value = match value {
        "on" => true,
        "off" => false,
        _ => return exited(1, "", "setsebool: illegal value\n"),
    };
    if !is_root {
        return exited(
            1,
            "",
            "Could not change active booleans: Permission denied\n",
        );
    }
    if !st.sebools.contains_key(name) {
        return exited(1, "", &format!("Boolean {} is not defined\n", name));
    }
    let skip_store = st.sebool_persist_skips_store;
    let sebools = &mut st.sebools;
    scripted(st.sebool_set, "setsebool", || {
        sebools.insert(name.to_string(), (value, None));
        if persist && !skip_store {
            let mut local = fs
                .file_bytes(FAKE_BOOLEANS_LOCAL)
                .and_then(|b| {
                    crate::selinux_boolean::parse_booleans_local(&String::from_utf8_lossy(&b)).ok()
                })
                .unwrap_or_default();
            local.insert(name.to_string(), value);
            let body: String = local
                .iter()
                .map(|(k, v)| format!("{}={}\n", k, u8::from(*v)))
                .collect();
            fs.nodes.remove(FAKE_BOOLEANS_LOCAL);
            fs.put_file(FAKE_BOOLEANS_LOCAL, body.as_bytes(), 0o600, 0, 0);
        }
        exited(0, "", "")
    })
}

/// The local rules of the fake policy store.
pub const FAKE_PORTS_LOCAL: &str = "/var/lib/selinux/targeted/active/ports.local";
pub const FAKE_FCONTEXTS_LOCAL: &str = "/var/lib/selinux/targeted/active/file_contexts.local";

/// Serve `semanage port -l -n` and `semanage port|fcontext -a|-m|-d …`, as
/// measured on Rocky Linux 9 and 10: `-a` covers a rule of the policy without
/// a word, `-d` refuses what is not local. A file context rule becomes the
/// policy default of the modeled files at and below its fixed part.
pub(crate) fn semanage(
    el: &FakeElHandle,
    fs: Option<&mut FakeFs>,
    is_root: bool,
    args: &[String],
) -> Output {
    let mut el = el.lock().unwrap_or_else(|e| e.into_inner());
    let st = &mut el.osbase;
    let Some(fs) = fs else {
        return exited(1, "", "fake semanage: no modeled filesystem\n");
    };
    if !is_root {
        return exited(
            1,
            "",
            "ValueError: SELinux policy is not managed or store cannot be accessed.\n",
        );
    }
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    if a == ["port", "-l", "-n"] {
        let mode = st.semanage_reads.pop_front().unwrap_or_default();
        return read(mode, "semanage", &st.policy_ports);
    }
    st.semanage_calls.push(args.to_vec());
    // The rule without its context, as the local file writes it: a range of
    // ports with spaces around the dash.
    let ports = |p: &str| p.replace('-', " - ");
    let (path, key, type_) = match a.as_slice() {
        ["port", _, "-t", t, "-p", proto, port] => (
            FAKE_PORTS_LOCAL,
            format!("portcon {proto} {}", ports(port)),
            Some(*t),
        ),
        ["port", "-d", "-p", proto, port] => (
            FAKE_PORTS_LOCAL,
            format!("portcon {proto} {}", ports(port)),
            None,
        ),
        ["fcontext", _, "-f", "a", "-t", t, p] => (FAKE_FCONTEXTS_LOCAL, p.to_string(), Some(*t)),
        ["fcontext", "-d", "-f", "a", p] => (FAKE_FCONTEXTS_LOCAL, p.to_string(), None),
        ["fcontext", _, "-f", "f", "-t", t, p] => {
            (FAKE_FCONTEXTS_LOCAL, format!("{p} --"), Some(*t))
        }
        _ => return exited(2, "", "fake semanage: unmodeled command\n"),
    };
    scripted(st.semanage_set, "semanage", || {
        let text = fs
            .file_bytes(path)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        let before = lines.len();
        lines.retain(|l| l.rsplit_once(' ').is_none_or(|(k, _)| k.trim_end() != key));
        match type_ {
            Some(t) => lines.push(format!("{key} system_u:object_r:{t}:s0")),
            None if lines.len() == before => {
                return exited(1, "", "ValueError: it is not defined\n")
            }
            None => {}
        }
        fs.nodes.remove(path);
        fs.put_file(
            path,
            format!("{}\n", lines.join("\n")).as_bytes(),
            0o600,
            0,
            0,
        );
        if let (FAKE_FCONTEXTS_LOCAL, Some(t)) = (path, type_) {
            let fixed = crate::selinux_rules::fixed_path(key.trim_end_matches(" --"));
            let below: Vec<String> = fs
                .nodes
                .keys()
                .filter(|p| crate::selinux_rules::below(p, &fixed))
                .cloned()
                .collect();
            for p in below {
                fs.policy_labels
                    .insert(p, format!("system_u:object_r:{t}:s0"));
            }
        }
        exited(0, "", "")
    })
}

/// Create `path` and its missing parents as root-owned 0755 directories.
fn mkdirs(fs: &mut FakeFs, path: &str) {
    let mut cur = String::new();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        cur.push('/');
        cur.push_str(part);
        if !fs.nodes.contains_key(&cur) {
            fs.mkdir_node(&cur, 0o755, 0, 0);
        }
    }
}

impl FakeTarget {
    /// A host with `/usr/sbin/modprobe` that can load `available`, the
    /// directories `/etc/modules-load.d`, `/etc/modprobe.d` and
    /// `/sys/module`, and `loaded` loaded (`/sys/module/<name>`). Needs
    /// `with_fake_fs` first.
    pub fn with_modules(mut self, available: &[&str], loaded: &[&str]) -> Self {
        self.executables.insert(crate::kmod::TOOL.to_string());
        {
            let mut el = self.el.lock().unwrap_or_else(|e| e.into_inner());
            el.osbase.modules = available
                .iter()
                .map(|m| crate::kmod::normalize(m))
                .collect();
        }
        let fs = self
            .fs
            .as_mut()
            .expect("with_modules needs with_fake_fs first");
        for dir in [
            crate::kmod::LOAD_DIR,
            crate::kmod::BLACKLIST_DIR,
            crate::kmod::SYS_MODULE,
        ] {
            mkdirs(fs, dir);
        }
        for m in loaded {
            mkdirs(fs, &crate::kmod::sys_path(&crate::kmod::normalize(m)));
        }
        self
    }

    /// A host with `/usr/bin/localectl` and `/usr/bin/locale`, these
    /// locales in `locale -a`, and the locale file of the target's OS
    /// family (`/etc/default/locale` for Ubuntu, `/etc/locale.conf`
    /// otherwise) with `content` (`None`: no file). Needs `with_fake_fs`
    /// first.
    pub fn with_locales(mut self, locales: &[&str], content: Option<&str>) -> Self {
        self.executables.insert(crate::locale::TOOL.to_string());
        self.executables
            .insert(crate::locale::LIST_TOOL.to_string());
        let path = if self.os_release.contains("ID_LIKE=debian") {
            crate::locale::DEBIAN_CONF
        } else {
            crate::locale::RHEL_CONF
        };
        {
            let mut el = self.el.lock().unwrap_or_else(|e| e.into_inner());
            el.osbase.locale_conf = path.to_string();
            el.osbase.locales = locales.iter().map(|l| l.to_string()).collect();
        }
        let fs = self
            .fs
            .as_mut()
            .expect("with_locales needs with_fake_fs first");
        if let Some((dir, _)) = path.rsplit_once('/') {
            mkdirs(fs, dir);
        }
        if let Some(c) = content {
            fs.put_file(path, c.as_bytes(), 0o644, 0, 0);
        }
        self
    }

    /// A Debian-family host whose `/etc/default/locale` is the link `link`
    /// (Ubuntu 24.04 and later: `../locale.conf`), with `/etc/locale.conf`
    /// holding `content` (`None`: absent, a dangling link). `localectl`
    /// writes `writes` (`/etc/locale.conf`: through the link as the OS does;
    /// `/etc/default/locale`: it replaces the link with a file). Needs
    /// `with_fake_fs` first.
    pub fn with_locales_linked(
        self,
        locales: &[&str],
        content: Option<&str>,
        link: &str,
        writes: &str,
    ) -> Self {
        let mut t = self.with_locales(locales, None);
        {
            let mut el = t.el.lock().unwrap_or_else(|e| e.into_inner());
            el.osbase.locale_conf = writes.to_string();
        }
        let fs =
            t.fs.as_mut()
                .expect("with_locales_linked needs with_fake_fs first");
        if let Some(c) = content {
            fs.put_file(crate::locale::RHEL_CONF, c.as_bytes(), 0o644, 0, 0);
        }
        fs.put_symlink(crate::locale::DEBIAN_CONF, link, 0, 0);
        t
    }

    /// An SELinux host (`getenforce` reports `mode`) with `getsebool` and
    /// `setsebool`, these booleans with their running values,
    /// `/etc/selinux/config` naming the `targeted` policy and, when
    /// `local` is given, the store's `booleans.local` with that content.
    /// Needs `with_fake_fs` first.
    pub fn with_selinux_booleans(
        mut self,
        mode: &str,
        booleans: &[(&str, bool)],
        local: Option<&str>,
    ) -> Self {
        self = self.with_selinux(mode);
        self.executables
            .insert(crate::selinux_boolean::GETSEBOOL.to_string());
        self.executables
            .insert(crate::selinux_boolean::SETSEBOOL.to_string());
        {
            let mut el = self.el.lock().unwrap_or_else(|e| e.into_inner());
            el.osbase.sebools = booleans
                .iter()
                .map(|(n, v)| (n.to_string(), (*v, None)))
                .collect();
        }
        let fs = self
            .fs
            .as_mut()
            .expect("with_selinux_booleans needs with_fake_fs first");
        mkdirs(fs, "/etc/selinux");
        fs.put_file(
            crate::selinux_boolean::SELINUX_CONFIG,
            b"SELINUX=enforcing\nSELINUXTYPE=targeted\n",
            0o644,
            0,
            0,
        );
        mkdirs(fs, "/var/lib/selinux/targeted/active");
        if let Some(c) = local {
            fs.put_file(FAKE_BOOLEANS_LOCAL, c.as_bytes(), 0o600, 0, 0);
        }
        self
    }

    /// An SELinux host with `semanage` and `restorecon`, a small targeted
    /// policy of file contexts and ports, and these local file context and
    /// port rules (empty: no local file). Needs `with_fake_fs` first.
    pub fn with_selinux_rules(mut self, mode: &str, fcontexts: &str, ports: &str) -> Self {
        self = self.with_selinux_booleans(mode, &[], None);
        for t in [
            crate::selinux_rules::SEMANAGE,
            crate::selinux_rules::RESTORECON,
        ] {
            self.executables.insert(t.to_string());
        }
        self.el
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .osbase
            .policy_ports = "http_cache_port_t              tcp      8080, 10001-10010\n\
             http_port_t                    tcp      80, 443, 9000\n\
             ssh_port_t                     tcp      22\n\
             reserved_port_t                tcp      1-511\n\
             unreserved_port_t              tcp      61000-65535, 1024-32767\n\
             unreserved_port_t              udp      61000-65535, 1024-32767\n"
            .to_string();
        let fs = self
            .fs
            .as_mut()
            .expect("with_selinux_rules needs with_fake_fs first");
        let dir = "/etc/selinux/targeted/contexts/files";
        mkdirs(fs, dir);
        for (name, text) in [
            ("file_contexts", "/srv/.*\tsystem_u:object_r:var_t:s0\n/var/www(/.*)?\tsystem_u:object_r:httpd_sys_content_t:s0\n/var/www/x\t--\tsystem_u:object_r:etc_t:s0\n/srv/([^/]*/)?ftp(/.*)?\tsystem_u:object_r:public_content_t:s0\n/var/lib/pg/data(/.*)?\tsystem_u:object_r:postgresql_db_t:s0\n/var/lib/pg/log.*\t--\tsystem_u:object_r:postgresql_log_t:s0\n/var/lib/pg/fixed\tsystem_u:object_r:etc_t:s0\n"),
            ("file_contexts.homedirs", "/home/[^/]+/.+\tunconfined_u:object_r:user_home_t:s0\n/home/[^/]+/\\.ssh(/.*)?\tunconfined_u:object_r:ssh_home_t:s0\n"),
            ("file_contexts.subs_dist", "/run /var/run\n/usr/lib64 /usr/lib\n"),
            ("file_contexts.subs", ""),
        ] {
            fs.put_file(&format!("{dir}/{name}"), text.as_bytes(), 0o644, 0, 0);
        }
        for (path, text) in [(FAKE_FCONTEXTS_LOCAL, fcontexts), (FAKE_PORTS_LOCAL, ports)] {
            if !text.is_empty() {
                fs.put_file(path, text.as_bytes(), 0o600, 0, 0);
            }
        }
        self
    }

    /// A host with `/usr/bin/timedatectl`, these zone files below
    /// `/usr/share/zoneinfo` and `/etc/localtime` as the link
    /// `../usr/share/zoneinfo/<current>` (`None`: no link). Needs
    /// `with_fake_fs` first.
    pub fn with_timezones(mut self, zones: &[&str], current: Option<&str>) -> Self {
        self.executables.insert(crate::timezone::TOOL.to_string());
        let fs = self
            .fs
            .as_mut()
            .expect("with_timezones needs with_fake_fs first");
        mkdirs(fs, crate::timezone::ZONEINFO);
        for zone in zones {
            let path = crate::timezone::zone_file(zone);
            if let Some((dir, _)) = path.rsplit_once('/') {
                mkdirs(fs, dir);
            }
            fs.put_file(&path, b"TZif synthetic\n", 0o644, 0, 0);
        }
        if let Some(cur) = current {
            fs.put_symlink(
                crate::timezone::LOCALTIME,
                &format!("../usr/share/zoneinfo/{}", cur),
                0,
                0,
            );
        }
        self
    }
}
