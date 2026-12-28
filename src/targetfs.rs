use crate::allowance::AllowState;
use crate::error::{Result, SinterError};
use crate::executor::{Completion, ExecRequest, Executor, Output};
use crate::paths::{ancestor_dirs, mode_to_string, parent_and_name};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjKind {
    Absent,
    File,
    Dir,
    Symlink,
    Other,
}

impl ObjKind {
    pub fn describe(self) -> &'static str {
        match self {
            ObjKind::Absent => "absent",
            ObjKind::File => "file",
            ObjKind::Dir => "directory",
            ObjKind::Symlink => "symlink",
            ObjKind::Other => "other",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Stat {
    pub kind: ObjKind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub dev: u64,
    pub ino: u64,
    pub mtime: String,
    pub ctime: String,
}

/// The fixed observations of `sinter discover` (DESIGN §46.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DiscoverQuery {
    AptMarkShowmanual,
    ListUnitFiles,
    GetentPasswd,
    GetentGroup,
    /// At most `MAX_FILE + 1` bytes of a regular file, never through a
    /// symbolic link (`dd iflag=nofollow`).
    Read(String),
    /// v1.18.0 MIG-E5: `dnf -C -q repoquery --userinstalled --qf
    /// '%{name}\n'` (cache only), used only on measured OS versions.
    DnfUserinstalled,
    /// v1.19.0 MIG-03: `dpkg-query -S -- <path>` (owner of one path). The
    /// path passed [`crate::discover::valid_include_path`] and holds no glob
    /// character (`dpkg-query -S` reads its operand as a pattern).
    DpkgOwner(String),
    /// v1.19.0 MIG-03: `dpkg-query -W -f=${Conffiles}\n -- <package>` (the
    /// configuration files of one package and their recorded MD5).
    DpkgConffiles(String),
    /// v1.19.0 batch 2 MIG-03 (RPM side): `rpm -qf --qf '%{NAME}\n' --
    /// <path>` (owner of one path; rpmdb read only). Used only on a
    /// measured OS version (`RPM_FORM_MEASURED`).
    RpmOwner(String),
    /// v1.19.0 batch 2 MIG-03 (RPM side): `rpm -qc -- <package>` (the
    /// configuration files of one installed package). Measured versions only.
    RpmConfigFiles(String),
    /// v1.19.0 batch 2 MIG-03 (RPM side): `rpm -V --nodeps --noscripts
    /// --nomtime -- <package>` (which files differ from the package; no
    /// scriptlet runs, nothing is written). Measured versions only.
    RpmVerify(String),
}

impl DiscoverQuery {
    /// The fixed argv of a query without a path operand (for provenance).
    pub(crate) fn argv(&self) -> Vec<String> {
        match self {
            DiscoverQuery::DnfUserinstalled => [
                "/usr/bin/dnf",
                "-C",
                "-q",
                "repoquery",
                "--userinstalled",
                "--qf",
                "%{name}\\n",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            _ => Vec::new(),
        }
    }

    /// The full fixed argv of an rpm query (program first), or `None` when
    /// the query is not an rpm form or its operand is not one Sinter sends:
    /// a path must pass [`crate::discover::valid_include_path`] and hold no
    /// glob character, a package name must pass
    /// [`crate::discover::valid_package_name`]. Only read-only forms exist
    /// (no `-i`, `-U`, `-e`, `--rebuilddb`, `--setperms`, scripts off for
    /// `-V`).
    pub(crate) fn rpm_argv(&self) -> Option<Vec<String>> {
        let v = |a: &[&str], operand: &str| {
            let mut out: Vec<String> = a.iter().map(|s| s.to_string()).collect();
            out.push("--".into());
            out.push(operand.to_string());
            out
        };
        match self {
            DiscoverQuery::RpmOwner(path) => (crate::discover::valid_include_path(path)
                && !path.contains(['*', '?', '[', ']']))
            .then(|| v(&["/usr/bin/rpm", "-qf", "--qf", "%{NAME}\\n"], path)),
            DiscoverQuery::RpmConfigFiles(name) => {
                crate::discover::valid_package_name(name).then(|| v(&["/usr/bin/rpm", "-qc"], name))
            }
            DiscoverQuery::RpmVerify(name) => {
                crate::discover::valid_package_name(name).then(|| {
                    v(
                        &["/usr/bin/rpm", "-V", "--nodeps", "--noscripts", "--nomtime"],
                        name,
                    )
                })
            }
            _ => None,
        }
    }
}

/// The fixed observations of encrypted collection (v1.18.0 MIG-E2, design
/// §5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CollectQuery {
    /// `find -P <root> -xdev -maxdepth 17 -printf <12 NUL-terminated fields>`.
    Walk(String),
    /// One `stat --printf=<format with %h>\0 -- <paths…>`.
    Stat(Vec<String>),
    /// `readlink -n -- <path>`.
    Readlink(String),
    /// `getfattr -h -d -m - -e base64 --absolute-names -- <path>`.
    Getfattr(String),
    /// `getfacl -p -c -- <path>` (only for an entry with an ACL attribute).
    Getfacl(String),
    /// `getfacl -p -c -d -- <path>` (default ACL of a directory).
    GetfaclDefault(String),
    /// `getent -s files passwd <name or uid>`.
    GetentPasswd(String),
    /// `getent -s files group`.
    GetentGroup,
    /// `find -P /var/backups -maxdepth 1 -name '*shadow*' -printf '%p\0'`.
    ListShadowBackups,
    /// `find -P /etc/ssh -maxdepth 1 -name 'ssh_host_*_key' -printf '%p\0'`.
    ListHostKeys,
    /// `sshd -T`: the effective sshd configuration, of which only the
    /// `hostkey` lines are used (MIG-R1 F-07). Run as root only.
    SshdHostKeys,
    /// `ssh-keygen -y -P "" -f <HostKey path>`: the public half of one
    /// HostKey of `sshd -T`, derived from the private key on the target (the
    /// private key never leaves it). Run as root only (V19-MIG-14).
    HostKeyPublic(String),
    /// `ssh-keyscan -T 10 -p <port> <address>`: the public keys the running
    /// sshd offers on its own listener (V19-MIG-14, RR-MIG-01). The address
    /// is an IP literal taken from `sshd -T` (a wildcard as loopback).
    Keyscan { addr: std::net::IpAddr, port: u16 },
    /// `cat -- /etc/sudo.conf`.
    SudoConf,
    /// `grep -r -l -s -E '^[[:space:]]*\[session_recording\]' /etc/sssd`.
    SssdRecording,
}

/// The secret reads of encrypted collection (design §5.1, §7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CollectSecret {
    /// `dd if=<path> iflag=nofollow,nonblock bs=<size+1> count=1 status=none`.
    Read { path: String, size: u64 },
    /// `getent -s files shadow <name>`.
    Shadow(String),
}

/// The reading identity of one collection command (design §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadAs {
    /// The connection (root on a root login or with `--sudo`).
    Connection,
    /// An unprivileged account, through `setpriv`.
    Account { uid: u32, gid: u32 },
}

/// The `stat` format of collection: the nine fields of the existing batched
/// form plus `%h` (link count), then the name, NUL-terminated.
pub(crate) const COLLECT_STAT_FORMAT: &str = "--printf=%F|%a|%u|%g|%s|%d|%i|%y|%z|%h|%n\\0";

/// The `find -printf` format of the walk (12 NUL-terminated fields).
pub(crate) const COLLECT_WALK_FORMAT: &str =
    "%y\\0%m\\0%U\\0%G\\0%s\\0%D\\0%i\\0%n\\0%T@\\0%C@\\0%d\\0%p\\0";

fn collect_argv(q: &CollectQuery) -> Result<(&'static str, Vec<String>)> {
    let path_ok = |p: &str| {
        if crate::collect_format::valid_path(p) {
            Ok(())
        } else {
            Err(SinterError::apply("internal error: not a collection path"))
        }
    };
    let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    Ok(match q {
        CollectQuery::Walk(root) => {
            path_ok(root)?;
            let mut a = v(&["-P"]);
            a.push(root.clone());
            a.extend(v(&[
                "-xdev",
                "-maxdepth",
                "17",
                "-printf",
                COLLECT_WALK_FORMAT,
            ]));
            ("/usr/bin/find", a)
        }
        CollectQuery::Stat(paths) => {
            if paths.is_empty() {
                return Err(SinterError::apply("internal error: empty stat"));
            }
            let mut a = v(&[COLLECT_STAT_FORMAT, "--"]);
            for p in paths {
                path_ok(p)?;
                a.push(p.clone());
            }
            ("/usr/bin/stat", a)
        }
        CollectQuery::Readlink(p) => {
            path_ok(p)?;
            (
                "/usr/bin/readlink",
                vec!["-n".into(), "--".into(), p.clone()],
            )
        }
        CollectQuery::Getfattr(p) => {
            path_ok(p)?;
            // `-h`: never through a symbolic link (the link's own
            // attributes; a dangling link is still answered).
            let mut a = v(&[
                "-h",
                "-d",
                "-m",
                "-",
                "-e",
                "base64",
                "--absolute-names",
                "--",
            ]);
            a.push(p.clone());
            ("/usr/bin/getfattr", a)
        }
        CollectQuery::Getfacl(p) => {
            path_ok(p)?;
            (
                "/usr/bin/getfacl",
                vec!["-p".into(), "-c".into(), "--".into(), p.clone()],
            )
        }
        CollectQuery::GetfaclDefault(p) => {
            path_ok(p)?;
            (
                "/usr/bin/getfacl",
                vec![
                    "-p".into(),
                    "-c".into(),
                    "-d".into(),
                    "--".into(),
                    p.clone(),
                ],
            )
        }
        CollectQuery::GetentPasswd(key) => {
            let ok = crate::collect_format::valid_account_name(key)
                || (!key.is_empty() && key.len() <= 10 && key.bytes().all(|b| b.is_ascii_digit()));
            if !ok {
                return Err(SinterError::apply("internal error: not an account key"));
            }
            (
                "/usr/bin/getent",
                vec!["-s".into(), "files".into(), "passwd".into(), key.clone()],
            )
        }
        CollectQuery::GetentGroup => ("/usr/bin/getent", v(&["-s", "files", "group"])),
        CollectQuery::ListShadowBackups => (
            "/usr/bin/find",
            v(&[
                "-P",
                "/var/backups",
                "-maxdepth",
                "1",
                "-name",
                "*shadow*",
                "-printf",
                "%p\\0",
            ]),
        ),
        CollectQuery::ListHostKeys => (
            "/usr/bin/find",
            v(&[
                "-P",
                "/etc/ssh",
                "-maxdepth",
                "1",
                "-name",
                "ssh_host_*_key",
                "-printf",
                "%p\\0",
            ]),
        ),
        CollectQuery::SshdHostKeys => ("/usr/sbin/sshd", v(&["-T"])),
        CollectQuery::HostKeyPublic(p) => {
            path_ok(p)?;
            // An absolute path is never taken as an option.
            let mut a = v(&["-y", "-P", "", "-f"]);
            a.push(p.clone());
            ("/usr/bin/ssh-keygen", a)
        }
        CollectQuery::Keyscan { addr, port } => {
            if *port == 0 {
                return Err(SinterError::apply("internal error: no keyscan port"));
            }
            (
                "/usr/bin/ssh-keyscan",
                vec![
                    "-T".into(),
                    "10".into(),
                    "-p".into(),
                    port.to_string(),
                    addr.to_string(),
                ],
            )
        }
        CollectQuery::SudoConf => ("/usr/bin/cat", v(&["--", "/etc/sudo.conf"])),
        CollectQuery::SssdRecording => (
            "/usr/bin/grep",
            v(&[
                "-r",
                "-l",
                "-s",
                "-E",
                "^[[:space:]]*\\[session_recording\\]",
                "/etc/sssd",
            ]),
        ),
    })
}

#[derive(Debug, Clone, Default)]
pub struct Xattrs {
    pub attrs: BTreeMap<String, String>,
    /// True when the enumeration was performed successfully.
    pub inspected: bool,
}

impl Xattrs {
    /// Return the first access/label-affecting attribute that makes replacement
    /// unsafe under DESIGN §24.4, and the attribute rule of the DESIGN §23
    /// parent walk. One judgement for apply, plan and encrypted collection.
    ///
    /// `security.selinux` is deliberately NOT unsafe: a MAC label can only
    /// restrict access (never grant discretionary write, so it is irrelevant
    /// to the parent trust boundary), and the captured label is restored on
    /// the staged file before atomic publication via `preserved_attrs`.
    ///
    /// `security.sehash` (exact name only; migration design R3 F-6, main
    /// session decision) is not unsafe either: it is the digest `restorecon`
    /// / `setfiles -D` records on a directory of the specfile entries used to
    /// label it, so a later run can skip an unchanged tree. Like every
    /// `security.*` attribute it can be written only with CAP_SYS_ADMIN, and
    /// it grants or changes no access and no labelling permission. It is not
    /// carried over by `preserved_attrs` (a stale digest would only make a
    /// later restorecon skip a relabel); a replaced object simply has none,
    /// and restorecon recomputes it.
    ///
    /// `security.restorecon_last` (exact name only; v1.21.1 R1) is the same
    /// digest under the name libselinux used before 3.0, as `restorecon -R`
    /// of EL 8 (libselinux 2.9) writes it, for example on `/` after an
    /// autorelabel. It is judged exactly like `security.sehash`: accepted,
    /// never carried over.
    ///
    /// Every other `security.*`/`trusted.*` attribute and all POSIX/NFSv4
    /// ACL attributes remain disqualifying because they cannot be safely
    /// preserved through replacement. `user.*` attributes are preserved.
    pub fn unsafe_attr(&self) -> Option<String> {
        self.unsafe_attr_except(&[
            "security.selinux",
            "security.sehash",
            "security.restorecon_last",
        ])
    }

    fn unsafe_attr_except(&self, accepted: &[&str]) -> Option<String> {
        for name in self.attrs.keys() {
            if accepted.contains(&name.as_str()) {
                continue;
            }
            if name.starts_with("security.")
                || name.starts_with("trusted.")
                || name.starts_with("system.posix_acl")
                || name.starts_with("system.nfs4_acl")
                || name == "system.posix_acl_access"
                || name == "system.posix_acl_default"
            {
                return Some(name.clone());
            }
        }
        None
    }

    pub fn user_attrs(&self) -> impl Iterator<Item = (&String, &String)> {
        self.attrs.iter().filter(|(k, _)| k.starts_with("user."))
    }

    /// Attributes carried over to the replacement object before publication:
    /// all `user.*` attributes plus the `security.selinux` label. Other
    /// security/ACL attributes are never copied — they are disqualifying via
    /// `unsafe_attr` instead.
    pub fn preserved_attrs(&self) -> impl Iterator<Item = (&String, &String)> {
        self.attrs
            .iter()
            .filter(|(k, _)| k.starts_with("user.") || k.as_str() == "security.selinux")
    }
}

/// Classification of a getfacl capture under DESIGN §24.4.
enum AclClass {
    /// All three base entries are present and well-formed.
    Complete { extended: bool },
    /// Required base entries are missing (including empty output).
    Incomplete,
    /// A base entry is present but malformed (e.g. `user::garbage`).
    Malformed,
}

fn is_valid_acl_perm(p: &str) -> bool {
    // POSIX ACL permission string is exactly three positional slots:
    //   position 1: r or -
    //   position 2: w or -
    //   position 3: x or -
    let mut it = p.chars();
    match (it.next(), it.next(), it.next(), it.next()) {
        (Some(r), Some(w), Some(x), None) => {
            matches!(r, 'r' | '-') && matches!(w, 'w' | '-') && matches!(x, 'x' | '-')
        }
        _ => false,
    }
}

/// Whether a getfattr `-e base64` value can be authoritatively interpreted.
fn is_valid_xattr_encoded(v: &str) -> bool {
    if v.is_empty() {
        return true;
    }
    if let Some(rest) = v.strip_prefix("0s") {
        return rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=');
    }
    if let Some(rest) = v.strip_prefix("0x") {
        return rest.chars().all(|c| c.is_ascii_hexdigit());
    }
    false
}

/// Interpret one single-operand `getfattr -d -m - -e base64` capture. Only a
/// complete, successful enumeration is authoritative: any abnormal completion,
/// truncation, invalid UTF-8 or uninterpretable attribute line yields
/// `inspected == false`, which callers must treat as a refusal, never as "no
/// attributes".
fn interpret_getfattr_capture(out: &Output) -> Xattrs {
    let code = match out.completion {
        Completion::Exited(c) => c,
        _ => {
            return Xattrs {
                attrs: BTreeMap::new(),
                inspected: false,
            }
        }
    };
    if code != 0 {
        return Xattrs {
            attrs: BTreeMap::new(),
            inspected: false,
        };
    }
    if out.stdout_truncated || out.stderr_truncated {
        return Xattrs {
            attrs: BTreeMap::new(),
            inspected: false,
        };
    }
    let text = match std::str::from_utf8(&out.stdout) {
        Ok(text) => text,
        Err(_) => {
            return Xattrs {
                attrs: BTreeMap::new(),
                inspected: false,
            }
        }
    };
    parse_getfattr_text(text)
}

/// A single-operand `getfattr -d -m - -e base64` capture of encrypted
/// collection: `None` unless the enumeration is complete and authoritative.
pub(crate) fn parse_getfattr_output(out: &Output) -> Option<Xattrs> {
    let x = interpret_getfattr_capture(out);
    if x.inspected && out.stderr.is_empty() {
        Some(x)
    } else {
        None
    }
}

/// Parse the attribute lines of one object's `getfattr -e base64` output.
/// The same predicate serves the single-operand capture and each attributed
/// block of a batched capture, so a batch can never be more permissive than
/// the sequential observation.
fn parse_getfattr_text(text: &str) -> Xattrs {
    let mut attrs = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Xattrs {
                attrs,
                inspected: false,
            };
        };
        if k.trim().is_empty() {
            return Xattrs {
                attrs,
                inspected: false,
            };
        }
        let value = v.trim();
        // getfattr -e base64 emits `0s<base64>` (or empty). Reject values
        // that cannot be authoritatively interpreted (DESIGN §24.4).
        if !is_valid_xattr_encoded(value) {
            return Xattrs {
                attrs,
                inspected: false,
            };
        }
        attrs.insert(k.trim().to_string(), value.to_string());
    }
    Xattrs {
        attrs,
        inspected: true,
    }
}

/// Parse a getfacl `-c -p` capture. Distinguishes a complete ACL (possibly
/// without extended entries) from empty/incomplete/malformed output.
fn classify_acl_text(text: &str) -> AclClass {
    let mut has_user = false;
    let mut has_group = false;
    let mut has_other = false;
    let mut extended = false;
    let mut saw_any = false;

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        saw_any = true;
        let fields: Vec<&str> = line.split(':').collect();
        match fields.as_slice() {
            ["user", "", perm] => {
                if !is_valid_acl_perm(perm) {
                    return AclClass::Malformed;
                }
                has_user = true;
            }
            ["group", "", perm] => {
                if !is_valid_acl_perm(perm) {
                    return AclClass::Malformed;
                }
                has_group = true;
            }
            ["other", "", perm] => {
                if !is_valid_acl_perm(perm) {
                    return AclClass::Malformed;
                }
                has_other = true;
            }
            ["user", name, perm] => {
                if name.is_empty() || perm.is_empty() {
                    return AclClass::Malformed;
                }
                extended = true;
            }
            ["group", name, perm] => {
                if name.is_empty() || perm.is_empty() {
                    return AclClass::Malformed;
                }
                extended = true;
            }
            ["mask", "", perm] => {
                if !is_valid_acl_perm(perm) {
                    return AclClass::Malformed;
                }
                extended = true;
            }
            ["default", rest @ ..] => {
                if rest.is_empty() {
                    return AclClass::Malformed;
                }
                extended = true;
            }
            _ => return AclClass::Malformed,
        }
    }

    if !saw_any || !(has_user && has_group && has_other) {
        return AclClass::Incomplete;
    }
    AclClass::Complete { extended }
}

/// Zero-cost capability token proving a `TargetFs` may mutate the target.
///
/// The defense is layered, not a single compile-time promise, and each layer
/// is stated exactly:
///
/// * The type has a private field and a private constructor, and it is not
///   `Clone`/`Copy`. Outside of `TargetFs::mutation_permit` there is no way to
///   *construct* a value of this type, so code which never calls that method
///   (the entire Audit control path) cannot obtain one — that is a
///   compile-time property of the Audit path specifically.
/// * `TargetFs::mutation_permit` is `pub(crate)` and returns `Err` at runtime
///   unless the `TargetFs` was constructed with mutation allowed. It is the
///   authority boundary for the rest of the crate: reaching it does not by
///   itself grant mutation, and on a read-only (Plan/Audit) target it always
///   fails closed.
/// * Raw command execution (`TargetFs::exec`) is `pub(crate)` and requires a
///   borrowed `&MutationPermit`, so it inherits the same runtime check.
/// * Every mutating helper (`chmod`, `chown`, `mkdir`, `rmdir`, `rm`, `ln`,
///   `mv`, `write_bytes`, `set_xattr`, ...) takes `&MutationPermit` as well.
/// * `Engine::run_audit` refuses to start when a permit is obtainable at all,
///   and Audit never dispatches through the Plan/Apply control flow.
///
/// So the accurate claim is: an Audit runner has no reachable construction of
/// the token, and every mutation channel additionally re-checks authority at
/// runtime and fails closed. It is *not* claimed that an arbitrary
/// crate-internal call site is literally rejected by the type system —
/// `mutation_permit` is the runtime authority gate that backstops the
/// structural one.
pub struct MutationPermit(());

/// The exact property list requested for a service/unit observation. The
/// answer must contain each of these four properties exactly once.
/// `NeedDaemonReload` is a limited observation: `no` does not prove the
/// loaded definition equals the bytes on disk.
pub const SERVICE_SHOW_PROPERTIES: &str = "LoadState,ActiveState,UnitFileState,NeedDaemonReload";

impl MutationPermit {
    // Only `TargetFs::mutation_permit` may construct this. Private field +
    // private constructor = code which does not call that method cannot name
    // a value of this type; the runtime check in `mutation_permit` remains
    // the authority gate for call sites that can reach it.
    fn new() -> Self {
        MutationPermit(())
    }
}

/// The program that drops privileges for file operations inside another
/// account's tree.
const SETPRIV: &str = "/usr/bin/setpriv";

/// FS-3: the identity file operations run under inside a directory tree that
/// belongs to another, unprivileged account (see
/// [`TargetFs::check_trusted_parents`]). Everything Sinter does below `root`
/// (observing, creating, writing, renaming, `chown`, `chmod`) is done by a
/// process that is that account, so an attacker who controls the tree can
/// redirect it only within what the account itself can already write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeIdentity {
    pub uid: u32,
    pub gid: u32,
    /// The first ancestor owned by `uid` (its outermost directory).
    pub root: String,
    /// `root` is a direct entry of a shared directory (sticky, trusted owner,
    /// group- or other-writable: `/tmp`, `/var/tmp`). Any local account can
    /// have created such a directory first, so nothing says it is the one the
    /// recipe's author meant: Sinter then manages an entry in it only when the
    /// recipe names the owner (FS-3 C-1, DESIGN §23.2).
    pub in_shared: bool,
}

/// Outcome of [`TargetFs::observed`].
#[derive(Debug)]
pub enum Observed<T> {
    /// The parent walk accepted the path; this is what the observation saw.
    Value(T),
    /// The parent chain does not exist (yet), so nothing exists at the path.
    ParentAbsent,
    /// The parent walk refused the path; nothing was observed.
    Refused(SinterError),
    /// Directly in a shared directory (FS-2): the entry was not there when the
    /// entry gate looked, so a read of its content or link text is not made
    /// (whatever appeared since is not vetted). Only [`TargetFs::observed`]
    /// returns it; [`TargetFs::observed_stat`] reports the absence itself.
    Gone,
}

/// How a staged object takes its final name (FS-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PublishKind {
    /// Only if nothing is at the name: a hard link (`ln -T`) that fails with
    /// `EEXIST` and never replaces or follows.
    New,
    /// Replace what is at the name by a rename (`mv -T -f`).
    Replace,
}

/// A staging directory made by [`TargetFs::stage_file`] or
/// [`TargetFs::stage_link`] and left in place until it is published or
/// discarded.
#[derive(Debug, Clone)]
pub struct StagedObject {
    dir: String,
    staged: crate::fsstage::Staged,
    link: bool,
    sensitive: bool,
}

impl StagedObject {
    /// The path of the staging directory, for messages.
    pub(crate) fn path(&self) -> String {
        format!("{}/{}", self.dir, self.staged.name)
    }

    /// The path of the staged payload file inside the staging directory. The
    /// fixed staging script always names the payload `payload` (DESIGN §23.4),
    /// so this is the file a pre-publication `validate` command reads. It is
    /// never the production path.
    pub(crate) fn payload_path(&self) -> String {
        format!("{}/payload", self.path())
    }
}

/// What a staging step did.
#[derive(Debug)]
pub(crate) enum StageStep {
    Staged(StagedObject),
    /// The script refused before writing anything: the staging directory could
    /// not be proven to be Sinter's own (for example the directory has the
    /// setgid bit, or others could rename entries in it).
    Rejected(String),
}

/// What the unpacking script did.
#[derive(Debug)]
pub(crate) enum UnpackStep {
    Done,
    /// Nothing is at the path; why.
    NotUnpacked(String),
}

/// A download that gave nothing to publish.
#[derive(Debug)]
pub(crate) struct NotFetched {
    pub why: String,
    pub cleanup: Cleanup,
}

/// Where the content of a staged file comes from.
#[derive(Clone, Copy)]
enum StagedContent<'a> {
    Bytes(&'a [u8]),
    Fetch(&'a crate::fetch::Fetch),
}

/// What a publication step did. Whether the name was published and what became
/// of the staging directory are separate facts.
#[derive(Debug)]
pub(crate) enum PublishStep {
    /// The final name exists. The cleanup may still need attention.
    Published(Cleanup),
    /// Nothing was published (the exclusive link found the name taken, or the
    /// rename failed).
    NotPublished { cleanup: Cleanup, why: String },
    /// The script refused: the staging directory was not proven to be Sinter's
    /// own. Nothing was published; the directory is left as it is.
    Rejected(String),
}

pub use crate::fsstage::Cleanup;

pub struct TargetFs {
    // The raw executor is private: command execution reaches the target only
    // through the observation methods or the permit-gated `exec` below, so a
    // read-only TargetFs cannot be turned into a mutation channel (RA-01).
    ex: Executor,
    pub sudo: bool,
    pub target_uid: u32,
    pub target_gid: u32,
    pub home: String,
    /// Package backend selected from the detected platform. `None` means the
    /// platform has no supported package manager; package resources must fail
    /// explicitly rather than guessing a backend.
    pub pkg_backend: Option<crate::platform::PackageBackend>,
    has_getfattr: bool,
    /// v1.22.0 P2D-F04: what a `package` resource of this run found about the
    /// missing program, said at the end of its refusals.
    missing_getfattr_context: Option<String>,
    has_getfacl: bool,
    allow_mutation: bool,
    /// What must be recorded on the host before the first change of the
    /// resource being handled (`crate::owed`), and whether it was.
    owed_intent: (Vec<Vec<String>>, Option<u64>),
    fault: Option<String>,
    /// Owner and mode of each ancestor directory the last successful parent
    /// walk accepted, for the plan-time privilege note (FS-0d). Filled by the
    /// walk itself: it costs no command.
    parents_seen: BTreeMap<String, (u32, u32)>,
    /// Set by a successful parent walk whose path lies in another account's
    /// tree; cleared at the start of every walk and of every resource.
    identity: Option<TreeIdentity>,
    /// Set by a successful parent walk whose *direct* parent is a shared
    /// (sticky, trusted-owner, group- or other-writable) directory; cleared at
    /// the start of every walk and of every resource (FS-2). It is never set
    /// together with `identity`: a shared directory is accepted only before a
    /// walk enters another account's tree.
    shared_parent: bool,
    /// The resource being handled is sensitive: refusals of the shared
    /// directory rules name neither the path nor the uid (FS-2).
    redact: bool,
    /// Successful, non-sensitive account lookups already made by this
    /// `TargetFs` (performance WP-P1). See [`IdentityMemo`].
    identity_memo: IdentityMemo,
    /// v1.19.0 OD-4 (c): account names the name service answered with a
    /// record whose name is not byte-identical to the name asked for (see
    /// [`NssNameMismatch`]). Drained per resource by the engine and audit;
    /// [`Self::clear_identity`] drops what nobody drained.
    nss_mismatches: Vec<NssNameMismatch>,
    /// How `accept_risk` writable-parent (DESIGN §63, v1.22.0 §1.6) stands
    /// for the resource being handled: the exception applies only when it
    /// is [`AllowState::Enabled`]. Reset by the dispatcher for every
    /// resource.
    writable_allow: AllowState,
    /// Audit only (DESIGN §63.3): a group- or other-writable *direct* parent
    /// that passes every other condition is accepted for read-only
    /// observation without following anything.
    audit_writable: bool,
    /// Audit only: every object [`Self::observed_stat`] saw, by path.
    pub(crate) audit_stats: BTreeMap<String, Stat>,
    /// A directory above a managed path has an SELinux label: what is made
    /// gets the type of the policy (`crate::fslabel`).
    labels: bool,
    /// What could not be labelled since the last [`Self::take_label_notes`].
    label_notes: Vec<String>,
    /// What the resource being handled may do in a listed directory others
    /// can write to. Reset by the dispatcher for every resource.
    writable_use: WritableUse,
    /// Set by a successful parent walk that accepted the direct parent under
    /// the exception of DESIGN §63 (or for audit); cleared at the start of
    /// every walk and of every resource. Implies `shared_parent`.
    writable_parent: Option<String>,
    /// The listed directory the exception was used for by the resource being
    /// handled (for the note on its result); reset by the dispatcher.
    writable_used: Option<String>,
    /// Every directory a walk accepted under the exception in this run: a
    /// content read, digest or attribute read of an entry in one of them never
    /// follows a link and is checked by an `lstat` before and after. Never
    /// shrinks.
    nofollow_dirs: std::collections::BTreeSet<String>,
    /// Observation batching state (DESIGN §69); inert unless enabled.
    batch: ObsBatch,
    /// v1.18.0 AB1: while one resource of an approval-path apply runs, what
    /// the approval allows it (`None` outside such a resource). A resource
    /// the approval planned no change for gets no mutation permit.
    approval_gate: Option<crate::approved_plan::Gate>,
    /// A mutation permit the gate refused for the running resource.
    gate_tripped: std::sync::atomic::AtomicBool,
    /// v1.18.0 F3: while probes are taken, the shorter timeout of each
    /// command ([`crate::probes::COMMAND_TIMEOUT_SECS`]); `None` otherwise.
    observation_timeout: Option<u64>,
}

/// v1.18.0 F3: the fixed observations a probe makes beyond the ones every
/// resource already makes (closed set; a recipe value is only ever the path
/// operand, never a program, an option or shell text).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProbeQuery<'a> {
    /// `find <dir> -mindepth 1 -maxdepth 1 -print -quit`: one entry of a
    /// directory, if there is any (`find` never follows a link without `-L`
    /// or `-H`; the directory itself was seen by `lstat` first).
    FirstEntry(&'a str),
    /// `dd if=<path> iflag=nofollow,nonblock bs=<n> count=1 status=none`: at
    /// most `n` bytes of a regular file, never through a link.
    ReadNoFollow(&'a str, usize),
    /// `head -c <n> -- /proc/self/mountinfo`.
    MountInfo(usize),
    /// `stat -f -c %a|%S|%b|%T -- <path>`.
    StatFs(&'a str),
}

/// What the resource being handled may do in a directory that other accounts
/// can write to when it has the allowance `writable-parent` (DESIGN §63.2,
/// v1.22.0 §1.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WritableUse {
    /// Publishing a whole regular file through the staging script, or
    /// removing one (`file`, `template`, `file_merge`).
    Publish,
    /// Anything else, named for the refusal.
    Refuse(&'static str),
}

/// What the resource being handled is called in a refusal of DESIGN §63 when
/// the dispatcher did not name it.
pub(crate) const DEFAULT_WRITABLE_OPERATION: &str = "this operation";

/// The verdict of the parent walk on one ancestor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParentVerdict {
    /// Nobody else can write to it.
    Plain,
    /// A shared (sticky, trusted-owner) directory (FS-2).
    Shared,
    /// A group- or other-writable direct parent accepted under DESIGN §63.
    Writable,
}

/// The outcome of the DESIGN §63 conditions for one writable ancestor.
enum WritableCheck {
    Accepted,
    /// Every condition holds except that the resource does something other
    /// than publishing or removing a whole file there.
    Operation(&'static str),
    /// A condition does not hold; the sentence names it.
    Unmet(String),
}

/// DESIGN §63.2: the refusal of an operation that the exception does not allow.
pub(crate) fn writable_operation_refusal(entry: &str, dir: &str, operation: &str) -> SinterError {
    SinterError::apply(format!(
        "{} is in {}, a directory other accounts can write to (accept_risk writable-parent \
         allows only publishing a whole file or removing one there): {} is not supported there",
        entry, dir, operation
    ))
}

/// The note of a resource whose parent was accepted under DESIGN §63.
pub fn writable_parent_note(dir: &str) -> String {
    format!(
        "parent {} is writable by other accounts; allowed by accept_risk writable-parent",
        dir
    )
}

/// v1.19.0 OD-4 (c) (accounts uppercase OD-4): the name service answered a
/// lookup by name with a record whose name field differs from the name asked
/// for. The numeric id it returned is used unchanged; this is only reported.
/// `specified` and `returned` are account names and are withheld from output
/// for a sensitive resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NssNameMismatch {
    /// `"user"` or `"group"`.
    pub kind: &'static str,
    /// The two names differ only in ASCII letter case.
    pub case_only: bool,
    pub specified: String,
    pub returned: String,
    pub sensitive: bool,
}

/// Memo of account lookups (`getent passwd|group <key>`) that already
/// succeeded on this target, so a recipe whose resources share an owner or a
/// group does not repeat the same remote round trip per resource.
///
/// * **Scope:** a field of one `TargetFs`, which is owned by one `Engine`,
///   which is built for one (recipe, host). It is never static, never shared
///   between engines or hosts, and dies with the engine.
/// * **Key:** `(database, key, field)`. `passwd foo` and `group foo` are
///   different entries, and "the uid of user `foo`" (field 2) is different from
///   "the primary gid of uid `foo`" (field 3).
/// * **Value:** the single parsed number the caller asked for. The raw record
///   (home directory, shell, GECOS, ...) is never kept.
/// * **Only successes are stored.** An unknown account, a non-zero exit, an
///   indeterminate completion and a malformed record all stay live: the next
///   lookup asks the target again. "Not found" is deliberately not cached
///   because an earlier resource may create the account.
/// * **Sensitive lookups bypass the memo** (read and write), so a name that
///   came from a secret is never held here and its command is still issued
///   exactly as before.
/// * **Invalidation:** every operation that holds a [`MutationPermit`] — the
///   raw `exec` channel and every mutating helper — empties the memo before it
///   is dispatched, because any of them may change the account databases
///   (`useradd`, `groupmod`, a package scriptlet, a file written to
///   `/etc/passwd`, ...). Plan and audit hold no permit, so their memo stays
///   valid for the whole run.
#[derive(Debug, Default)]
struct IdentityMemo {
    entries: BTreeMap<(&'static str, String, usize), u32>,
    /// The verdicts of the parent walks that gated observations (see
    /// [`TargetFs::observed`]), by the directory that holds the observed path.
    /// Observations never change the target, so a verdict stays valid until
    /// the first mutation, which drops it with the account lookups. Safety does
    /// not rest on the verdict staying true: inside another account's tree
    /// the observation runs as that account, and any other accepted chain is
    /// one nobody else can write to.
    walks: BTreeMap<(String, &'static str), GateOutcome>,
    /// The `lstat` of every present entry the entry gate (FS-2, DESIGN §63)
    /// passed for the resource being handled, by path. A read of an entry in
    /// a directory others can write to must see exactly this object (DESIGN
    /// §63.2 "Reads in D"). Dropped with the walks at the first mutation (the
    /// resource's own publication changes the entry) and at the start and
    /// end of every resource ([`TargetFs::clear_identity`]); a read with no
    /// entry here runs the gate first.
    gated: BTreeMap<String, Stat>,
}

/// What the parent walk concluded about one path (L-1/L-2).
#[derive(Debug, Clone)]
enum GateOutcome {
    /// The walk accepted the path: the tree account it settled (if any), what
    /// it saw of the ancestors (for the plan's privilege note) and whether the
    /// direct parent is a shared directory (FS-2: the entry gate applies),
    /// and the direct parent it accepted under DESIGN §63, if any.
    Open(
        Option<TreeIdentity>,
        BTreeMap<String, (u32, u32)>,
        bool,
        Option<String>,
    ),
    /// The first ancestor the walk could not accept does not exist.
    ParentAbsent(SinterError),
    /// The walk refused the path.
    Refused(SinterError),
}

impl IdentityMemo {
    fn get(&self, database: &'static str, key: &str, field: usize) -> Option<u32> {
        self.entries
            .get(&(database, key.to_string(), field))
            .copied()
    }

    fn insert(&mut self, database: &'static str, key: &str, field: usize, value: u32) {
        self.entries
            .insert((database, key.to_string(), field), value);
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.walks.clear();
        self.gated.clear();
    }
}

fn base_env() -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert(
        "PATH".to_string(),
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
    );
    env.insert("LANG".to_string(), "C.UTF-8".to_string());
    env.insert("LC_ALL".to_string(), "C.UTF-8".to_string());
    env
}

/// What became of a staged backup copy ([`crate::fsdedup`]). The text is the
/// suffix of a dated name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Settled {
    New,
    Unchanged,
    Updated(String),
    Older(String),
}

/// A regular file about to be kept encrypted: what its copy is bound to.
pub(crate) struct SourceState {
    /// Device, inode, change time, size and modification time.
    pub identity: String,
    pub size: u64,
}

impl TargetFs {
    #[allow(clippy::too_many_arguments)]
    pub fn new_for(
        ex: Executor,
        sudo: bool,
        target_uid: u32,
        target_gid: u32,
        home: String,
        pkg_backend: Option<crate::platform::PackageBackend>,
        has_getfattr: bool,
        has_getfacl: bool,
        allow_mutation: bool,
        fault: Option<String>,
    ) -> Self {
        TargetFs {
            ex,
            sudo,
            target_uid,
            target_gid,
            home,
            pkg_backend,
            has_getfattr,
            missing_getfattr_context: None,
            has_getfacl,
            allow_mutation,
            owed_intent: Default::default(),
            fault,
            parents_seen: BTreeMap::new(),
            identity: None,
            shared_parent: false,
            redact: false,
            identity_memo: IdentityMemo::default(),
            nss_mismatches: Vec::new(),
            writable_allow: AllowState::Neither,
            audit_writable: false,
            audit_stats: BTreeMap::new(),
            labels: false,
            label_notes: Vec::new(),
            writable_use: WritableUse::Refuse(DEFAULT_WRITABLE_OPERATION),
            writable_parent: None,
            writable_used: None,
            nofollow_dirs: std::collections::BTreeSet::new(),
            batch: ObsBatch::default(),
            approval_gate: None,
            gate_tripped: std::sync::atomic::AtomicBool::new(false),
            observation_timeout: None,
        }
    }

    /// v1.18.0 F3: the timeout of every command while probes are taken
    /// (`None` restores the default of each request).
    pub(crate) fn set_observation_timeout(&mut self, secs: Option<u64>) {
        self.observation_timeout = secs;
    }

    /// v1.18.0 F3: one fixed probe observation ([`ProbeQuery`]); the caller
    /// interprets the answer. Read-only: no permit, no mutation.
    pub(crate) fn f3_observe(&mut self, q: ProbeQuery<'_>) -> Result<Output> {
        let s = |a: &str| a.to_string();
        match q {
            ProbeQuery::FirstEntry(dir) => self.run_argv(
                FIND,
                &[
                    s(dir),
                    s("-mindepth"),
                    s("1"),
                    s("-maxdepth"),
                    s("1"),
                    s("-print"),
                    s("-quit"),
                ],
            ),
            ProbeQuery::ReadNoFollow(path, n) => self.run_argv(
                "/usr/bin/dd",
                &[
                    format!("if={}", path),
                    s("iflag=nofollow,nonblock"),
                    format!("bs={}", n),
                    s("count=1"),
                    s("status=none"),
                ],
            ),
            ProbeQuery::MountInfo(n) => self.run_argv(
                "/usr/bin/head",
                &[s("-c"), n.to_string(), s("--"), s("/proc/self/mountinfo")],
            ),
            ProbeQuery::StatFs(path) => self.run_argv(
                "/usr/bin/stat",
                &[
                    s("-f"),
                    s("-c"),
                    s(crate::probes::STATFS_FORMAT),
                    s("--"),
                    s(path),
                ],
            ),
        }
    }

    /// v1.18.0 AB1: the gate of the resource about to run on an approval
    /// path (`None` once it has run). Clears the tripped flag.
    pub(crate) fn set_approval_gate(&mut self, gate: Option<crate::approved_plan::Gate>) {
        self.approval_gate = gate;
        self.gate_tripped
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether the gate refused a mutation permit since it was set.
    pub(crate) fn approval_gate_tripped(&self) -> bool {
        self.gate_tripped.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// How `accept_risk` writable-parent stands for the resource being
    /// handled (DESIGN §63, v1.22.0 §1.6); the dispatcher sets it for every
    /// resource and resets it to [`AllowState::Neither`] after it.
    pub(crate) fn set_writable_allowance(&mut self, state: AllowState) {
        self.writable_allow = state;
    }

    /// The exception of DESIGN §63.2 is in effect for the resource being
    /// handled.
    fn writable_listed(&self) -> bool {
        self.writable_allow == AllowState::Enabled
    }

    /// Audit only (DESIGN §63.3): accept a group- or other-writable direct
    /// parent for observation without following anything.
    pub(crate) fn set_audit_writable(&mut self, on: bool) {
        self.audit_writable = on;
    }

    /// What the resource being handled may do in a listed writable directory.
    pub(crate) fn set_writable_use(&mut self, u: WritableUse) {
        self.writable_use = u;
    }

    /// Forget which listed directory the last resource used, and return it.
    pub(crate) fn take_writable_used(&mut self) -> Option<String> {
        self.writable_used.take()
    }

    /// The direct parent the last accepted walk took under DESIGN §63, if any.
    pub fn writable_parent(&self) -> Option<&str> {
        self.writable_parent.as_deref()
    }

    /// DESIGN §63.2: an operation other than publishing a whole file or
    /// removing one, on a path whose parent the last walk accepted under
    /// `accept_risk` writable-parent, is refused with this error. `None` when the
    /// last walk did not use the exception.
    pub(crate) fn writable_refusal(&self, path: &str, operation: &str) -> Option<SinterError> {
        let dir = self.writable_parent.as_deref()?;
        Some(writable_operation_refusal(
            if self.redact { "the entry" } else { path },
            dir,
            operation,
        ))
    }

    pub fn fault(&self) -> Option<&str> {
        self.fault.as_deref()
    }

    /// Runtime authority gate for the mutation boundary. Returns a mutation
    /// permit only when this `TargetFs` was constructed with mutation allowed.
    /// Every mutating method — and the raw `exec` channel — requires the
    /// resulting `&MutationPermit`, so a read-only (Plan/Audit) `TargetFs`
    /// fails closed here even if a caller somehow reached a mutation path.
    /// `pub(crate)` so Apply-only resource code in `resources.rs` can obtain
    /// the permit it must then thread into each mutation call; Audit code
    /// never calls this.
    pub(crate) fn mutation_permit(&mut self) -> Result<MutationPermit> {
        // The lock of this run on the target is gone: another apply may be
        // at work there (docs/design/v1.24.0/apply-lock.md §6).
        if self.ex.apply_lock_lost() {
            return Err(crate::applylock::lost());
        }
        // v1.18.0 AB1: on an approval path, a resource the approval planned
        // no change for gets no permit (it would change something that was
        // not approved). Nothing has been changed for it.
        if let Some(g) = self.approval_gate.as_ref().filter(|g| !g.allow_mutation) {
            self.gate_tripped
                .store(true, std::sync::atomic::Ordering::SeqCst);
            return Err(SinterError::apply(crate::approved_plan::refusal(
                &g.resource,
                "no_change_approved",
                "no change was approved for it, but the apply would change it",
            )));
        }
        if self.allow_mutation {
            // Without that record a handler could be lost unseen, so the
            // resource is not changed. It stays to be made for the next try.
            while let Some(args) = self.owed_intent.0.first().cloned() {
                if let Err(mut e) = self.owed_write(&args) {
                    e.message = format!(
                        "the handler it notifies could not be recorded on the host, so the resource was not changed: {}",
                        e.message
                    );
                    return Err(e);
                }
                self.owed_intent.0.remove(0);
                self.owed_intent.1 = Some(self.ex.mutations());
            }
            Ok(MutationPermit::new())
        } else {
            Err(SinterError::plan(
                "internal error: observation attempted a mutation",
            ))
        }
    }

    pub(crate) fn set_owed_intent(&mut self, puts: Vec<Vec<String>>) {
        self.owed_intent = (puts, None);
    }

    /// Whether the intent was recorded; it is not made any more after this.
    /// With it: whether no command that may change something was sent since.
    pub(crate) fn take_owed_intent(&mut self) -> (bool, bool) {
        let at = std::mem::take(&mut self.owed_intent).1;
        (at.is_some(), at == Some(self.ex.mutations()))
    }

    /// Every handler that is owed on the host (read-only).
    pub(crate) fn owed_list(&mut self) -> Result<Output> {
        self.ex.run(&crate::owed::request(&self.home, &["list"]))
    }

    /// Change the record of owed handlers: `put` or `drop`.
    pub(crate) fn owed_write(&mut self, args: &[String]) -> Result<()> {
        if !self.allow_mutation {
            return Err(SinterError::plan(
                "internal error: observation attempted a mutation",
            ));
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let req = crate::owed::request(&self.home, &args);
        let out = self.ex.run_mutating(&req, None)?;
        match crate::owed::failure(&out) {
            None => Ok(()),
            Some(why) => Err(SinterError::apply(format!(
                "the record of owed handlers was not written: {why}"
            ))),
        }
    }

    /// Whether the service runs, and which start of it this is.
    pub(crate) fn owed_unit(&mut self, unit: &str) -> (bool, Option<String>) {
        let args = ["show", "--property=ActiveState,InvocationID", "--", unit];
        match self.check_observe("/usr/bin/systemctl", &args) {
            Ok(o) if o.completion == Completion::Exited(0) => {
                crate::owed::parse_unit(&String::from_utf8_lossy(&o.stdout))
            }
            _ => (false, None),
        }
    }

    /// Raw command execution is a mutation-capable operation: the same
    /// channel runs recipe commands, package mutations, service mutations,
    /// and handler actions. It therefore requires a `MutationPermit`, which
    /// only a mutation-enabled TargetFs can produce (RA-01).
    pub(crate) fn exec(&mut self, permit: &MutationPermit, req: &ExecRequest) -> Result<Output> {
        self.exec_with_observer(permit, req, None)
    }

    /// [`exec`](Self::exec) with an observation-only consumer of the raw
    /// output chunks. The permit is required and checked exactly as for
    /// `exec`; the observer only watches the bytes the command already
    /// produces and cannot change the request, the result, the timeout or any
    /// subsequent command.
    pub(crate) fn exec_with_observer(
        &mut self,
        _permit: &MutationPermit,
        req: &ExecRequest,
        observer: Option<std::sync::Arc<dyn crate::executor::ExecObserver>>,
    ) -> Result<Output> {
        self.identity_memo.clear();
        self.ex.run_mutating(req, observer)
    }

    /// The one read-only command channel `postgresql_role` observes a role
    /// through: `setpriv ... -- <psql> ... -c "SELECT 'sinter-pgrole-1', ..."`
    /// with no standard input. The request is checked to be exactly that
    /// shape, so this cannot become a general way around the mutation
    /// permit: anything else is refused before dispatch (RA-01).
    pub(crate) fn observe_postgresql(&mut self, req: &ExecRequest) -> Result<Output> {
        let a = &req.args;
        let sep = a.iter().position(|x| x == "--");
        let query = a.windows(2).find(|w| w[0] == "-c").map(|w| w[1].as_str());
        let is_observation = req.program == SETPRIV
            && req.stdin.is_none()
            && sep.is_some_and(|i| a.get(i + 1).is_some_and(|p| crate::pgrole::allowed_psql(p)))
            && query.is_some_and(|q| {
                q.starts_with("SELECT 'sinter-pgrole-1', ")
                    && !q.contains(';')
                    && q.contains(" FROM (SELECT 1) AS one LEFT JOIN pg_catalog.pg_authid AS r ")
            })
            && !a.iter().any(|x| x == "-f");
        if !is_observation {
            return Err(SinterError::apply(
                "internal error: not a PostgreSQL role observation",
            ));
        }
        self.batch.forget();
        self.ex.run(req)
    }

    /// The read-only plugin channel (DESIGN §38.8). It takes no program or
    /// argv, only a call built by `plugin::exec` from a verified observe
    /// operation that the Owner attested, with operands checked again. It
    /// needs no permit, so plan and audit can observe; it is the only way a
    /// plugin observation reaches the target. The request uses the baseline
    /// environment and never a tree identity.
    pub(crate) fn plugin_observe(
        &mut self,
        call: &crate::plugin::exec::ObserveCall,
    ) -> Result<Output> {
        let req = self.plugin_request(
            call.program(),
            call.argv(),
            call.sensitive(),
            call.timeout_secs(),
        );
        self.batch.forget();
        self.ex.run(&req)
    }

    /// The mutating plugin channel: like [`Self::plugin_observe`] but for an
    /// allowed mutate operation, and it requires the mutation permit exactly
    /// as [`Self::exec`] does, so a read-only (plan/audit) target can never
    /// reach it.
    pub(crate) fn plugin_mutate(
        &mut self,
        _permit: &MutationPermit,
        call: &crate::plugin::exec::MutateCall,
    ) -> Result<Output> {
        self.identity_memo.clear();
        let req = self.plugin_request(
            call.program(),
            call.argv(),
            call.sensitive(),
            call.timeout_secs(),
        );
        self.ex.run_mutating(&req, None)
    }

    fn plugin_request(
        &self,
        program: &str,
        argv: &[String],
        sensitive: bool,
        timeout_secs: u64,
    ) -> ExecRequest {
        let mut req = ExecRequest::new(program);
        req.args = argv.to_vec();
        req.env = base_env();
        req.env.insert("HOME".to_string(), self.home_env());
        req.sensitive = sensitive;
        req.timeout_secs = timeout_secs;
        req
    }

    // -----------------------------------------------------------------------
    // v1.18.0 P2: the staged validation tree, the validator channel and the
    // effect-probe observations (plugin-platform §6.3–§6.8, OD-P5, OD-P11)
    // -----------------------------------------------------------------------

    /// Run one step of the fixed tree script (`crate::fsvtree`). It always
    /// runs as the invocation's own identity (never a tree account): the
    /// configuration roots it works in are trusted directories.
    fn fsvtree_run(&mut self, op_args: &[String], stdin: Option<Vec<u8>>) -> Result<Output> {
        self.identity_memo.clear();
        let args = crate::fsvtree::argv(op_args);
        let mut req = ExecRequest::new(crate::fsvtree::PROGRAM);
        req.args = args;
        req.env = base_env();
        req.env.insert("HOME".to_string(), self.home_env());
        req.stdin = stdin;
        self.ex.run_mutating(&req, None)
    }

    /// `fsvtree.sh make`: a fresh private tree directly in `root` (whose
    /// `device:inode` the caller observed). Requires the mutation permit.
    pub(crate) fn vtree_make(
        &mut self,
        _permit: &MutationPermit,
        root: &str,
        root_id: &str,
    ) -> std::result::Result<crate::fsvtree::Tree, crate::plugin::publish::Fail> {
        use crate::plugin::publish::Fail;
        let a = crate::fsvtree::make_args(root, root_id)
            .ok_or_else(|| Fail::failed("the configuration root is not a valid tree root"))?;
        let out = self
            .fsvtree_run(&a, None)
            .map_err(|e| vtree_error_fail(&e))?;
        match out.completion {
            Completion::Exited(0) => {
                crate::fsvtree::parse_made(&out, root, root_id).ok_or_else(|| {
                    Fail::unknown(
                        "making the validation tree gave an answer that was not understood; a \
                     .sinter-vtree.* directory may remain",
                    )
                })
            }
            Completion::Exited(c) if c == crate::fsvtree::EXIT_REJECT => Err(Fail::failed(
                crate::fsvtree::reject_reason(&out)
                    .unwrap_or_else(|| "the configuration root could not be proven".to_string()),
            )),
            Completion::Exited(c) => Err(Fail::failed(format!(
                "making the validation tree failed (exit {}): {}",
                c,
                Self::fsstage_diagnostic(&out, self.redact)
            ))),
            Completion::Signaled(s) => Err(Fail::unknown(format!(
                "making the validation tree was terminated by signal {}",
                s
            ))),
            Completion::Indeterminate { ref reason, .. } => Err(Fail::unknown(reason.clone())),
        }
    }

    /// `fsvtree.sh put`: one new file in the tree (content on standard input).
    pub(crate) fn vtree_put(
        &mut self,
        _permit: &MutationPermit,
        tree: &crate::fsvtree::Tree,
        rel: &str,
        mode: u32,
        bytes: &[u8],
    ) -> std::result::Result<(), crate::plugin::publish::Fail> {
        use crate::plugin::publish::Fail;
        if bytes.len() > crate::fsvtree::MAX_PUT_BYTES {
            return Err(Fail::failed(
                "a file is larger than the validation tree limit",
            ));
        }
        let a = crate::fsvtree::put_args(tree, rel, mode)
            .ok_or_else(|| Fail::failed("not a valid path or mode in the validation tree"))?;
        let out = self
            .fsvtree_run(&a, Some(bytes.to_vec()))
            .map_err(|e| vtree_error_fail(&e))?;
        match out.completion {
            Completion::Exited(0) => Ok(()),
            Completion::Exited(c) if c == crate::fsvtree::EXIT_REJECT => Err(Fail::failed(
                crate::fsvtree::reject_reason(&out)
                    .unwrap_or_else(|| "the validation tree could not be proven".to_string()),
            )),
            Completion::Exited(c) => Err(Fail::failed(format!(
                "writing the validation tree failed (exit {}): {}",
                c,
                Self::fsstage_diagnostic(&out, self.redact)
            ))),
            Completion::Signaled(s) => Err(Fail::unknown(format!(
                "writing the validation tree was terminated by signal {}",
                s
            ))),
            Completion::Indeterminate { ref reason, .. } => Err(Fail::unknown(reason.clone())),
        }
    }

    /// `fsvtree.sh discard`: empty the tree through its held descriptor and
    /// remove it by name only after proving its identity. Never reports a
    /// success it did not prove.
    pub(crate) fn vtree_discard(
        &mut self,
        _permit: &MutationPermit,
        tree: &crate::fsvtree::Tree,
    ) -> Cleanup {
        let a = crate::fsvtree::discard_args(tree);
        match self.fsvtree_run(&a, None) {
            Ok(out) => match out.completion {
                // C-06: the exit code and the CLEANUP line must agree.
                Completion::Exited(c @ (0 | 5)) => match crate::fsstage::agreed_cleanup(c, &out) {
                    Cleanup::LinkRemains(_) => Cleanup::Unknown,
                    other => other,
                },
                _ => Cleanup::Unknown,
            },
            Err(_) => Cleanup::Unknown,
        }
    }

    /// The validator channel: like [`Self::plugin_mutate`], only for a
    /// [`crate::plugin::exec::ValidatorCall`] (an attested validator whose
    /// only value is the staged main file) and only with the mutation permit,
    /// so plan, audit and MCP can never reach it.
    pub(crate) fn plugin_validate(
        &mut self,
        _permit: &MutationPermit,
        call: &crate::plugin::exec::ValidatorCall,
    ) -> Result<Output> {
        self.identity_memo.clear();
        let req = self.plugin_request(
            call.program(),
            call.argv(),
            call.sensitive(),
            call.timeout_secs(),
        );
        self.ex.run_mutating(&req, None).map_err(|mut e| {
            e.message = format!("validator {}: {}", call.op_id(), e.message);
            e
        })
    }

    /// The read-only effect-probe channel (OD-P5): only the fixed shapes of
    /// [`crate::plugin::probe::ProbeCommand`] (`ps`, `tail -c +<offset>`,
    /// `matchpathcon -n`), checked again here.
    pub(crate) fn probe_observe(
        &mut self,
        cmd: &crate::plugin::probe::ProbeCommand,
    ) -> Result<Output> {
        if !crate::plugin::probe::is_probe_shape(cmd.program(), cmd.args()) {
            return Err(SinterError::apply(
                "internal error: not an effect-probe observation",
            ));
        }
        self.batch.forget();
        let req = self.argv_request(cmd.program(), cmd.args(), cmd.is_sensitive());
        self.ex.run(&req)
    }

    /// The read-only APT install-simulation channel plan uses to show what an
    /// install would also change (v1.22.0 Phase 2-D, OD-V0-1): only the exact
    /// argv of [`crate::platform::PackageBackend::apt_install_simulation_args`]
    /// (`apt-get [-o APT::Install-Recommends=…] -o Dir::Cache::pkgcache= -o
    /// Dir::Cache::srcpkgcache= -s install <name>`), checked again here, so
    /// this cannot become a way around the mutation permit. `apt-get -s`
    /// takes no lock and changes nothing; the empty cache values keep it from
    /// writing apt's binary caches. It runs with the observation environment.
    pub(crate) fn observe_apt_install_simulation(
        &mut self,
        args: &[String],
        sensitive: bool,
    ) -> Result<Output> {
        if !crate::platform::PackageBackend::is_apt_install_simulation(args) {
            return Err(SinterError::apply(
                "internal error: not an apt install simulation",
            ));
        }
        let mut req = self.argv_request(
            crate::platform::PackageBackend::Apt.manager_program(),
            args,
            sensitive,
        );
        req.timeout_secs = match self.observation_timeout {
            Some(t) => t.min(120),
            None => 120,
        };
        self.ex.run(&req)
    }

    /// The SELinux mode of the target (`getenforce`); anything not understood
    /// is `Unknown`, which the label check reports as NOT VERIFIED.
    pub(crate) fn selinux_mode(&mut self) -> crate::plugin::publish::SelinuxMode {
        use crate::plugin::publish::SelinuxMode;
        match self.run_argv(GETENFORCE, &[]) {
            Ok(out) if matches!(out.completion, Completion::Exited(0)) => {
                match String::from_utf8_lossy(&out.stdout).trim() {
                    "Enforcing" => SelinuxMode::Enforcing,
                    "Permissive" => SelinuxMode::Permissive,
                    "Disabled" => SelinuxMode::Disabled,
                    _ => SelinuxMode::Unknown,
                }
            }
            _ => SelinuxMode::Unknown,
        }
    }

    /// Whether this run saw an SELinux label on the target.
    pub(crate) fn labels_seen(&self) -> bool {
        self.labels
    }

    /// Notes about types that could not be set, each once.
    pub(crate) fn take_label_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.label_notes)
    }

    fn note_label(&mut self, l: &crate::fslabel::Label) {
        if let Some(n) = l.note().filter(|n| !self.label_notes.contains(n)) {
            self.label_notes.push(n);
        }
    }

    /// The present contexts of objects that were seen, in this order; links
    /// are not followed.
    pub(crate) fn contexts(&mut self, paths: &[&str]) -> std::result::Result<Vec<String>, String> {
        self.context_lines("/usr/bin/stat", &["-c", "%C", "--"], paths)
    }

    /// What the policy, with its local rules, gives these paths.
    pub(crate) fn policy_contexts(
        &mut self,
        paths: &[&str],
    ) -> std::result::Result<Vec<String>, String> {
        self.context_lines(crate::plugin::probe::MATCHPATHCON, &["-n", "--"], paths)
    }

    fn context_lines(
        &mut self,
        program: &str,
        options: &[&str],
        paths: &[&str],
    ) -> std::result::Result<Vec<String>, String> {
        let name = program.rsplit('/').next().unwrap_or(program);
        let args: Vec<String> = options.iter().chain(paths).map(|s| s.to_string()).collect();
        let out = self
            .run_argv(program, &args)
            .map_err(|_| format!("{name} did not run"))?;
        let lines: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::to_string)
            .collect();
        if out.completion != Completion::Exited(0)
            || out.stdout_truncated
            || lines.len() != paths.len()
        {
            return Err(format!("{name} gave no complete answer"));
        }
        Ok(lines)
    }

    /// Whether files at this path have labels of their own. A mount without
    /// the option `seclabel` (nfs, `context=`) has one for all of them. What
    /// cannot be found out counts as yes.
    pub(crate) fn keeps_labels(&mut self, path: &str) -> bool {
        let args = ["-n", "-o", "OPTIONS", "-T", path].map(str::to_string);
        match self.run_argv("/usr/bin/findmnt", &args) {
            Ok(out) if out.completion == Completion::Exited(0) => {
                String::from_utf8_lossy(&out.stdout)
                    .trim()
                    .split(',')
                    .any(|o| o == "seclabel")
            }
            _ => true,
        }
    }

    /// The policy default context of a path (`matchpathcon -n`).
    pub(crate) fn policy_default_label(
        &mut self,
        path: &str,
    ) -> std::result::Result<String, String> {
        let cmd = crate::plugin::probe::ProbeCommand::matchpathcon(path)
            .ok_or_else(|| "not a path matchpathcon is asked about".to_string())?;
        match self.probe_observe(&cmd) {
            Ok(out) if matches!(out.completion, Completion::Exited(0)) => {
                let text = String::from_utf8_lossy(&out.stdout);
                let line = text.trim();
                if line.is_empty() || line.contains('\n') || line.contains(char::is_whitespace) {
                    Err("matchpathcon gave an answer that was not understood".to_string())
                } else {
                    Ok(line.to_string())
                }
            }
            Ok(out) => Err(format!("matchpathcon failed ({:?})", out.completion)),
            Err(e) => Err(e.message),
        }
    }

    /// The names directly in a trusted directory (leftover check, unmanaged
    /// files of a managed include directory): `find -P <dir> -mindepth 1
    /// -maxdepth 1 -printf '%f\0'`, never following a link. A name with a
    /// byte outside the portable set is returned as it is; callers match
    /// names, they never build paths from an unchecked one.
    pub(crate) fn dir_entries(&mut self, dir: &str) -> Result<Vec<String>> {
        self.check_trusted_parents_observed(dir)?;
        // The directory itself, never followed: a link or anything else
        // would list nothing and hide a leftover.
        let st = self.inspect(dir)?;
        if st.kind != ObjKind::Dir {
            return Err(SinterError::apply(format!(
                "{} is not a directory (a {}); its entries are not listed",
                if self.redact { "the entry" } else { dir },
                st.kind.describe()
            )));
        }
        let out = self.run_argv(
            FIND,
            &[
                "-P".to_string(),
                dir.to_string(),
                "-mindepth".to_string(),
                "1".to_string(),
                "-maxdepth".to_string(),
                "1".to_string(),
                "-printf".to_string(),
                "%f\\0".to_string(),
            ],
        )?;
        match out.completion {
            Completion::Exited(0) => Ok(out
                .stdout
                .split(|b| *b == 0)
                .filter(|n| !n.is_empty())
                .map(|n| String::from_utf8_lossy(n).into_owned())
                .collect()),
            Completion::Indeterminate { ref reason, .. } => {
                Err(SinterError::indeterminate(reason.clone()))
            }
            _ => Err(SinterError::apply(format!(
                "the entries of {} could not be listed",
                if self.redact { "the directory" } else { dir }
            ))),
        }
    }

    /// The statistics handle of the executor (performance measurement).
    pub fn exec_stats(&self) -> crate::executor::ExecStatsHandle {
        self.ex.stats_handle()
    }

    /// Label the commands that follow for the statistics. Diagnostic only.
    pub(crate) fn set_stats_scope(&self, scope: &'static str) {
        self.ex.stats_handle().set_scope(scope);
    }

    pub fn log(&self) -> Vec<crate::executor::CommandRecord> {
        self.ex.log()
    }

    /// The scripted filesystem as it is now (test support; `None` on a real
    /// target).
    pub fn fake_pg(&self) -> Option<crate::fakesys::FakePostgres> {
        self.ex.fake_pg()
    }
    pub fn fake_fs(&self) -> Option<crate::fakesys::FakeFs> {
        self.ex.fake_fs()
    }
    /// The scripted target's recorded wait time (test support; `None` on a
    /// real target).
    pub fn fake_clock_secs(&self) -> Option<u64> {
        self.ex.fake_clock_secs()
    }

    pub fn target_uid(&self) -> u32 {
        self.target_uid
    }

    /// Whether `path` is an executable on the target: `test -x` with a fixed
    /// argv, an observation (it needs no mutation permit). Used to refuse,
    /// with a plain reason, before a program is run; the answer is "not
    /// executable" for anything but a clean exit 0. When `sensitive` the path
    /// is withheld from the recorded command and from the error text, exactly
    /// as the run itself is.
    pub(crate) fn executable_present(&mut self, path: &str, sensitive: bool) -> Result<bool> {
        // DESIGN §69: a read-only run asks the target once per program.
        let memo = self.batch.enabled && !sensitive;
        if memo {
            if let Some(present) = self.batch.executables.get(path) {
                return Ok(*present);
            }
        }
        let out = self.run_argv_sensitivity(
            "/usr/bin/test",
            &["-x".to_string(), path.to_string()],
            sensitive,
        )?;
        if memo {
            if let Completion::Exited(c) = out.completion {
                self.batch.executables.insert(path.to_string(), c == 0);
            }
        }
        match out.completion {
            Completion::Exited(0) => Ok(true),
            Completion::Exited(_) => Ok(false),
            _ => Err(SinterError::apply(if sensitive {
                "could not determine whether the program is executable on the target".to_string()
            } else {
                format!(
                    "could not determine whether {} is executable on the target",
                    path
                )
            })),
        }
    }

    pub fn target_gid(&self) -> u32 {
        self.target_gid
    }

    pub fn sudo(&self) -> bool {
        self.sudo
    }

    /// Whether Sinter treats the target operations as running with effective
    /// uid 0: `--sudo` (every command is sent as `sudo -n -u root`, so sudo
    /// runs it as root or refuses it; the uid of a wrapped command is not
    /// measured, and the `--sudo` flag itself is not a measurement) or a
    /// target user that is root itself (measured at connect with `id -u`, no
    /// sudo). `sudo()` is only whether `--sudo` was given.
    pub fn runs_as_root(&self) -> bool {
        self.sudo || self.target_uid == 0
    }

    /// Forget the tree identity (the next resource starts as the invocation's
    /// own identity).
    pub fn clear_identity(&mut self) {
        self.identity = None;
        self.shared_parent = false;
        self.writable_parent = None;
        self.identity_memo.gated.clear();
        self.nss_mismatches.clear();
    }

    /// The name mismatches recorded since the last call (or since
    /// [`Self::clear_identity`]), in order, without repeats.
    pub fn take_nss_mismatches(&mut self) -> Vec<NssNameMismatch> {
        let mut out: Vec<NssNameMismatch> = Vec::new();
        for m in self.nss_mismatches.drain(..) {
            if !out.contains(&m) {
                out.push(m);
            }
        }
        out
    }

    /// Mark the resource being handled as sensitive (or not): the refusals of
    /// the shared directory rules then withhold the path and the uid.
    pub fn set_redact(&mut self, redact: bool) {
        self.redact = redact;
    }

    /// Whether the direct parent of the path the last walk accepted is a
    /// shared directory (FS-2).
    pub fn shared_parent(&self) -> bool {
        self.shared_parent
    }

    /// The trusted principals of this invocation (DESIGN §23): root always;
    /// the connecting user too unless `--sudo` is in use.
    pub(crate) fn is_trusted_owner(&self, uid: u32) -> bool {
        uid == 0 || (!self.sudo && uid == self.target_uid)
    }

    fn trusted_owner_words(&self) -> &'static str {
        if self.sudo || self.target_uid == 0 {
            "root"
        } else {
            "root or the connecting user"
        }
    }

    /// Observe `path` only through a parent path that the walk of DESIGN §23
    /// accepted (L-1/L-2). `observe` runs as the identity the walk settled:
    /// the account's own inside its tree, the invocation's otherwise. The
    /// identity is dropped again afterwards, so nothing after the observation
    /// inherits it. A path whose parent chain does not exist yet is
    /// [`Observed::ParentAbsent`] (nothing exists to observe, and nothing was
    /// followed); any other refusal of the walk is [`Observed::Refused`], and
    /// then nothing at all is observed: the invocation never follows a path
    /// component another account controls.
    ///
    /// Paths in one directory share one walk until something is mutated.
    pub fn observed<T>(
        &mut self,
        path: &str,
        observe: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<Observed<T>> {
        match self.gate(path)? {
            GateOutcome::Open(identity, _, shared, writable) => {
                self.take_writable_outcome(writable);
                if shared {
                    // FS-2: the parent is a shared directory, so the entry
                    // itself is judged (by `lstat`, never followed) before
                    // anything about it is read. `observe` reads content or a
                    // link text, which only an entry that is there and passed
                    // the gate may be read for: an entry that was absent at the
                    // gate and appears later was not vetted.
                    match self.entry_gate(path) {
                        Ok(st) if st.kind == ObjKind::Absent => return Ok(Observed::Gone),
                        Ok(_) => {}
                        Err(e) if e.kind == crate::error::ErrorKind::Indeterminate => {
                            return Err(e)
                        }
                        Err(e) => return Ok(Observed::Refused(e)),
                    }
                }
                self.identity = identity;
                let r = observe(self);
                self.identity = None;
                r.map(Observed::Value)
            }
            GateOutcome::ParentAbsent(_) => Ok(Observed::ParentAbsent),
            GateOutcome::Refused(e) => Ok(Observed::Refused(e)),
        }
    }

    /// [`Self::observed`] for the `lstat` of the path itself (type, owner,
    /// mode, size). Directly in a shared directory the observation **is** the
    /// entry gate's own `lstat`: the metadata returned is that of the entry the
    /// gate judged (absent, or owned by a trusted principal), never that of an
    /// entry which appeared between the gate and a second `lstat` (FS2-A1).
    /// Elsewhere it is the `lstat` as the identity the walk settled.
    pub fn observed_stat(&mut self, path: &str) -> Result<Observed<Stat>> {
        let r = self.observed_stat_once(path);
        if let (true, Ok(Observed::Value(st))) = (self.audit_writable, &r) {
            self.audit_stats.insert(path.to_string(), st.clone());
        }
        r
    }

    fn observed_stat_once(&mut self, path: &str) -> Result<Observed<Stat>> {
        match self.gate(path)? {
            GateOutcome::Open(identity, _, shared, writable) => {
                self.take_writable_outcome(writable);
                if shared {
                    return match self.entry_gate(path) {
                        Ok(st) => Ok(Observed::Value(st)),
                        Err(e) if e.kind == crate::error::ErrorKind::Indeterminate => Err(e),
                        Err(e) => Ok(Observed::Refused(e)),
                    };
                }
                self.identity = identity;
                let r = self.inspect(path);
                self.identity = None;
                r.map(Observed::Value)
            }
            GateOutcome::ParentAbsent(_) => Ok(Observed::ParentAbsent),
            GateOutcome::Refused(e) => Ok(Observed::Refused(e)),
        }
    }

    /// The walk for [`Self::observed`], or the verdict it reached for the
    /// directory of this path since the last mutation.
    fn gate(&mut self, path: &str) -> Result<GateOutcome> {
        let key = self.walk_key(path);
        if let Some(outcome) = self.identity_memo.walks.get(&key) {
            return Ok(outcome.clone());
        }
        let outcome = match self.walk_ancestors(path, true) {
            Ok(()) => GateOutcome::Open(
                self.identity.take(),
                self.parents_seen.clone(),
                self.shared_parent,
                self.writable_parent.clone(),
            ),
            Err(e) if e.kind == crate::error::ErrorKind::Indeterminate => return Err(e),
            Err(e) => {
                if self.parent_chain_ends_absent(path) {
                    GateOutcome::ParentAbsent(e)
                } else {
                    GateOutcome::Refused(e)
                }
            }
        };
        if let GateOutcome::Open(None, _, _, None) = &outcome {
            self.prefetch_entries(&key.0);
        }
        self.identity_memo.walks.insert(key, outcome.clone());
        Ok(outcome)
    }

    /// The memo key of the walk for `path`: its directory and, only where the
    /// resource has the allowance writable-parent in effect, what it may do
    /// there (the verdict of DESIGN §63 depends on it).
    fn walk_key(&self, path: &str) -> (String, &'static str) {
        let (dir, _) = parent_and_name(path);
        let scope = if self.writable_listed() {
            match self.writable_use {
                WritableUse::Publish => "publish",
                WritableUse::Refuse(op) => op,
            }
        } else {
            ""
        };
        (dir, scope)
    }

    /// Take up the DESIGN §63 verdict of a walk answered from the memo.
    fn take_writable_outcome(&mut self, writable: Option<String>) {
        if let Some(d) = &writable {
            self.writable_used = Some(d.clone());
        }
        self.writable_parent = writable;
    }

    /// [`Self::check_trusted_parents`] for plan, answering with the verdict the
    /// walk that gated the observation of this path reached when there is one
    /// (plan only decides; apply always walks afresh).
    pub fn check_trusted_parents_observed(&mut self, path: &str) -> Result<()> {
        let key = self.walk_key(path);
        match self.identity_memo.walks.get(&key).cloned() {
            Some(GateOutcome::Open(identity, seen, shared, writable)) => {
                self.identity = identity;
                self.parents_seen = seen;
                self.shared_parent = shared;
                self.take_writable_outcome(writable);
                if shared {
                    // The same entry gate as at apply: plan does not rely on
                    // the observation having passed it.
                    self.entry_gate(path)?;
                }
                Ok(())
            }
            Some(GateOutcome::ParentAbsent(e)) | Some(GateOutcome::Refused(e)) => {
                self.identity = None;
                self.shared_parent = false;
                self.writable_parent = None;
                self.parents_seen.clear();
                Err(e)
            }
            None => self.check_trusted_parents(path),
        }
    }

    /// Whether the first ancestor of `path` the walk cannot accept simply does
    /// not exist, every ancestor above it being acceptable. Only decides
    /// between "nothing there" and "refused": it reads ancestors with the
    /// invocation's own identity, never the path itself.
    fn parent_chain_ends_absent(&mut self, path: &str) -> bool {
        let mut tree: Option<(String, u32)> = None;
        for dir in ancestor_dirs(path) {
            let Ok(st) = self.inspect(&dir) else {
                return false;
            };
            if st.kind == ObjKind::Absent {
                return true;
            }
            if self
                .check_parent_stat(path, &dir, &st, &mut tree, true)
                .is_err()
            {
                return false;
            }
        }
        false
    }

    /// v1.14.1 (BK-PARENT-ABSENT): whether `path` is absent because an
    /// ancestor of it does not exist, every ancestor above the first missing
    /// one passing the full trust walk of DESIGN §23 (owner, mode, ACLs and the
    /// shared-directory rules, the batched walk where it applies). The first
    /// missing ancestor is found with single `stat`s as the invocation, so a
    /// parent that cannot be read, a symbolic link or an untrusted ancestor
    /// answers `false` and the caller keeps its error. Nothing is read below
    /// the missing ancestor and nothing is created. No tree identity is left
    /// behind: the next walk starts from the invocation again.
    pub(crate) fn absent_below_trusted_ancestors(&mut self, path: &str) -> bool {
        if !self.parent_chain_ends_absent(path) {
            return false;
        }
        let mut first_missing = None;
        for dir in ancestor_dirs(path) {
            match self.inspect(&dir) {
                Ok(st) if st.kind == ObjKind::Absent => {
                    first_missing = Some(dir);
                    break;
                }
                Ok(_) => {}
                Err(_) => return false,
            }
        }
        let Some(missing) = first_missing else {
            return false;
        };
        // The ancestors of the missing directory are exactly the ancestors of
        // `path` above it: the same walk as for any path, on them only.
        let walked = self.check_trusted_parents(&missing).is_ok();
        self.identity = None;
        self.shared_parent = false;
        self.writable_parent = None;
        self.parents_seen.clear();
        walked
    }

    /// The account file operations currently run as, if not the invocation.
    pub fn tree_identity(&self) -> Option<&TreeIdentity> {
        self.identity.as_ref()
    }

    /// Take `identity` up again for the file operations that follow. A walk
    /// that fails drops the identity of the tree it was walking; a caller that
    /// has staged something in that tree (and nothing else) uses this to take
    /// its staging down as the account that made it, never as root.
    pub(crate) fn resume_identity(&mut self, identity: Option<TreeIdentity>) {
        self.identity = identity;
    }

    /// Owner and group a new entry gets when the recipe does not say: the
    /// account of the tree when operating inside one, else the invocation's.
    pub fn default_owner(&self) -> (u32, u32) {
        match &self.identity {
            Some(t) => (t.uid, t.gid),
            None => (self.target_uid, self.target_gid),
        }
    }

    /// Inside another account's tree only that account can own what is
    /// created: the operations run as it and cannot hand anything to a third
    /// uid. `None` when `desired_uid` is fine.
    ///
    /// `explicit` is the owner the recipe asks for (none when it does not
    /// say); `existing` is the owner of the entry already there, which an
    /// unspecified owner would preserve.
    pub fn tree_owner_conflict(
        &self,
        path: &str,
        explicit: Option<u32>,
        existing: Option<u32>,
    ) -> Option<SinterError> {
        let t = self.identity.as_ref()?;
        if explicit.is_none() && t.in_shared {
            // FS-3 C-1. A directory directly inside `/tmp` may have been made
            // by any local account before the recipe's author did: without an
            // `owner` there is nothing to compare it with, and what Sinter
            // wrote there would belong to, and be readable and replaceable
            // by, that account. An `owner` of anyone else is refused below.
            // Checked before `existing`: an entry that is already there says
            // nothing either (the account may have made it too).
            return Some(SinterError::apply(if self.redact {
                "an owner must be set for an entry inside another account's directory in a \
                 shared directory (details withheld: sensitive resource)"
                    .to_string()
            } else {
                format!(
                    "{} lies in {}, a directory of uid {} directly inside a shared directory: \
                     any local account may have created it first, so Sinter manages an entry in it \
                     only when the recipe sets `owner` (to that account, if the directory is really \
                     its own); to write as root create the directory with a directory resource \
                     owned by root, or use a root-owned location such as /opt or /srv",
                    path, t.root, t.uid
                )
            }));
        }
        let uid = match (explicit, existing) {
            (Some(u), _) => u,
            (None, Some(u)) => u,
            (None, None) => return None,
        };
        if uid == t.uid {
            return None;
        }
        if self.redact {
            return Some(SinterError::apply(
                "the owner asked for is not supported inside another account's directory (details \
                 withheld: sensitive resource)",
            ));
        }
        Some(SinterError::apply(format!(
            "cannot give {} to uid {}: it lies in {}, which belongs to uid {}, and Sinter operates \
             there as that account; only entries owned by uid {} are supported in it (set owner to \
             that account, or use a location that is not inside its directory)",
            path, uid, t.root, t.uid, t.uid
        )))
    }

    /// Run `req` as the tree account (when one is set) through `setpriv`:
    /// real, effective and saved uid and gid become the account's, its
    /// supplementary groups are initialized, capabilities are gone and
    /// `no_new_privs` is set. The working directory is `/` (the account may
    /// not be able to enter the invocation's).
    fn apply_identity(&self, req: &mut ExecRequest) {
        let Some(t) = &self.identity else {
            return;
        };
        let mut args = vec![
            "--reuid".to_string(),
            t.uid.to_string(),
            "--regid".to_string(),
            t.gid.to_string(),
            "--init-groups".to_string(),
            "--no-new-privs".to_string(),
            "--".to_string(),
            req.program.clone(),
        ];
        args.extend(req.args.iter().cloned());
        req.program = SETPRIV.to_string();
        req.args = args;
        req.cwd = Some("/".to_string());
    }

    /// The primary gid of the account `uid`, from the account database. The
    /// directory's group is not it, and borrowing that group would give the
    /// operations a group the account may not have.
    fn account_primary_gid(&mut self, uid: u32) -> Result<u32> {
        let out = self.run_argv("/usr/bin/getent", &["passwd".to_string(), uid.to_string()])?;
        let refuse = || {
            SinterError::apply(format!(
                "cannot operate inside a directory owned by uid {}: that uid has no entry in the \
                 account database, so its groups cannot be determined",
                uid
            ))
        };
        if out.completion != Completion::Exited(0) {
            return Err(refuse());
        }
        let line = String::from_utf8_lossy(&out.stdout);
        let f: Vec<&str> = line.trim().split(':').collect();
        if f.len() < 4 || f[2].parse::<u32>().ok() != Some(uid) {
            return Err(refuse());
        }
        f[3].parse::<u32>().map_err(|_| refuse())
    }

    /// Plan-time note (FS-0d): the target user cannot write to the directory
    /// that holds `path`, so a change that creates, replaces or removes the
    /// entry would be refused by the operating system at apply.
    ///
    /// It states a fact only when the walk that just accepted the ancestors
    /// proves it from what that walk already saw: the parent is root's (or the
    /// user's own without the owner write bit) and, having been accepted, no
    /// group or other write bit and no ACL. Anything else, including a path
    /// the walk did not see, gives no note. Never runs a command.
    pub fn plan_write_note(&self, path: &str) -> Option<String> {
        if self.runs_as_root() {
            return None;
        }
        let (dir, _) = parent_and_name(path);
        let (uid, mode) = *self.parents_seen.get(&dir)?;
        if mode & 0o022 != 0 {
            // A shared directory: the target user can create entries in it.
            return None;
        }
        if uid == 0 && self.target_uid != 0 {
            Some(format!(
                "needs root: {} belongs to root and is not writable by group or others, so uid {} cannot create, replace or remove entries in it; apply will fail unless the connection is root or --sudo is used",
                dir, self.target_uid
            ))
        } else if uid == self.target_uid && mode & 0o200 == 0 {
            Some(format!(
                "{} has no owner write permission ({}), so uid {} cannot create, replace or remove entries in it",
                dir,
                mode_to_string(mode),
                self.target_uid
            ))
        } else {
            None
        }
    }
}

impl TargetFs {
    pub fn home_env(&self) -> String {
        if self.sudo {
            crate::paths::ROOT_HOME.to_string()
        } else {
            self.home.clone()
        }
    }

    /// Run a program with exact argv and no shell, under the baseline
    /// environment. Recipe-controlled values must only ever be passed through
    /// this path so they can never become shell syntax in internal operations.
    /// Private: arbitrary argv is a mutation-capable channel, so only the
    /// fixed-argv observation wrappers below (or permit-gated mutating
    /// helpers) may reach it (RA-01).
    fn run_argv(&mut self, program: &str, args: &[String]) -> Result<Output> {
        self.run_argv_sensitivity(program, args, false)
    }

    fn run_argv_sensitivity(
        &mut self,
        program: &str,
        args: &[String],
        sensitive: bool,
    ) -> Result<Output> {
        self.run_argv_as(program, args, sensitive, false)
    }

    fn run_argv_as(
        &mut self,
        program: &str,
        args: &[String],
        sensitive: bool,
        mutating: bool,
    ) -> Result<Output> {
        let req = self.argv_request(program, args, sensitive);
        if let Some(captured) = self.batch.capture.as_mut() {
            captured.push(req);
            return Err(SinterError::plan(
                "internal: request captured, not dispatched",
            ));
        }
        let out = match self.take_prefetched(&req) {
            Some(out) => out,
            None if mutating => self.ex.run_mutating(&req, None)?,
            None => self.ex.run(&req)?,
        };
        // An observation as the tree account needs `setpriv` just like a
        // change does: say so instead of leaving an unrecognized diagnostic.
        if self.identity.is_some()
            && matches!(out.completion, Completion::Exited(126 | 127))
            && String::from_utf8_lossy(&out.stderr).contains("setpriv")
        {
            return Err(SinterError::apply(format!(
                "target operation {} could not run as the account that owns the directory: {} \
                 (setpriv from util-linux is required to operate inside another account's \
                 directory; install it, or use a location outside that directory)",
                if sensitive { "[redacted]" } else { program },
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(out)
    }

    /// The exact request `run_argv_sensitivity` dispatches for this program and
    /// argv: fixed argv, no shell, baseline environment. Building it is a pure
    /// local operation, so a caller can measure a request before deciding
    /// whether to dispatch it (see [`TargetFs::batched_parent_walk_applies`]).
    fn argv_request(&self, program: &str, args: &[String], sensitive: bool) -> ExecRequest {
        let mut req = ExecRequest::new(program);
        req.args = args.to_vec();
        req.env = base_env();
        req.env.insert("HOME".to_string(), self.home_env());
        req.sensitive = sensitive;
        if let Some(t) = self.observation_timeout {
            req.timeout_secs = req.timeout_secs.min(t);
        }
        self.apply_identity(&mut req);
        req
    }

    /// Query dpkg for a package's status using exact argv.
    pub fn dpkg_query(&mut self, name: &str) -> Result<Output> {
        self.dpkg_query_sensitive(name, false)
    }

    pub fn dpkg_query_sensitive(&mut self, name: &str, sensitive: bool) -> Result<Output> {
        self.run_argv_sensitivity(
            "/usr/bin/dpkg-query",
            &[
                "-W".to_string(),
                "-f=${Status}".to_string(),
                "--".to_string(),
                name.to_string(),
            ],
            sensitive,
        )
    }

    /// Query dpkg for every instance (architecture) of a package, one
    /// tab-separated record per line: status, package, architecture.
    pub fn dpkg_query_instances_sensitive(
        &mut self,
        name: &str,
        sensitive: bool,
    ) -> Result<Output> {
        self.run_argv_sensitivity(
            "/usr/bin/dpkg-query",
            &[
                "-W".to_string(),
                "-f=${Status}\\t${Package}\\t${Architecture}\\n".to_string(),
                "--".to_string(),
                name.to_string(),
            ],
            sensitive,
        )
    }

    /// Query the detected platform's package database for a package using
    /// exact argv. The backend was selected from /etc/os-release metadata at
    /// capability-detection time; `None` (unsupported platform) is an explicit
    /// error, never a silent fallback (DESIGN §27).
    pub fn package_query_sensitive(&mut self, name: &str, sensitive: bool) -> Result<Output> {
        match self.pkg_backend {
            Some(crate::platform::PackageBackend::Apt) => {
                self.dpkg_query_sensitive(name, sensitive)
            }
            Some(crate::platform::PackageBackend::Dnf) => self.rpm_query_sensitive(name, sensitive),
            None => Err(SinterError::apply(
                "package resources require a supported target platform",
            )),
        }
    }

    /// Query rpm for a package's presence using exact argv. The query uses
    /// the fixed [`crate::platform::RPM_OBSERVATION_QUERYFORMAT`]: one
    /// terminated `NAME|EPOCH|VERSION|RELEASE|ARCH` record per installed
    /// instance, so the caller can prove every installed instance *is* the
    /// requested package by whole-field equality instead of inferring
    /// identity from human-readable NEVRA text (RA2-01, revised 2026-12-01).
    /// `rpm -q` exits 0 when installed and 1 otherwise; callers must
    /// distinguish confirmed "not installed" from a broken query (see
    /// PackageBackend::classify_observation).
    pub fn rpm_query_sensitive(&mut self, name: &str, sensitive: bool) -> Result<Output> {
        self.run_argv_sensitivity(
            "/usr/bin/rpm",
            &[
                "-q".to_string(),
                "--queryformat".to_string(),
                crate::platform::RPM_OBSERVATION_QUERYFORMAT.to_string(),
                "--".to_string(),
                name.to_string(),
            ],
            sensitive,
        )
    }

    /// Show a systemd unit's relevant properties using exact argv.
    pub fn systemctl_show(&mut self, name: &str) -> Result<Output> {
        self.systemctl_show_sensitive(name, false)
    }

    pub fn systemctl_show_sensitive(&mut self, name: &str, sensitive: bool) -> Result<Output> {
        // The unit name follows `--`: option parsing ends there, so a
        // manifest-controlled name like `-H…` can never become an option.
        self.run_argv_sensitivity(
            "/usr/bin/systemctl",
            &[
                "show".to_string(),
                format!("--property={}", SERVICE_SHOW_PROPERTIES),
                "--".to_string(),
                name.to_string(),
            ],
            sensitive,
        )
    }

    /// `SSH_CONNECTION` of the connection (DESIGN §43.3), read once without
    /// `env -i`; `None` for a local target or when it cannot be read.
    pub(crate) fn probe_ssh_connection(&mut self) -> Option<String> {
        self.ex.probe_ssh_connection()
    }

    /// The runtime-first probe: a new, host-key-verified connection that runs
    /// `/usr/bin/true` (DESIGN §43.6).
    pub(crate) fn probe_new_connection(&mut self) -> bool {
        self.ex.probe_new_connection()
    }

    pub(crate) fn host_key_sha256(&self) -> Option<String> {
        self.ex.host_key_sha256()
    }

    pub(crate) fn ssh_user(&self) -> Option<String> {
        self.ex.ssh_user()
    }

    /// The target's `/etc/machine-id` (v1.18.0 MIG-E4, design §8.4, R2
    /// RL-3), read through the executor's secret sink (`sensitive`, no
    /// observer, no recorded output) with the fixed `dd` form discover
    /// already uses. `Some` only for exactly 32 lowercase hex digits and a
    /// newline; anything else (absent, unreadable, a local or scripted
    /// target outside unit tests, another shape) is `None` = unavailable.
    /// The value is compared in memory by the caller and never shown.
    pub(crate) fn read_machine_id_secret(&mut self) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
        let mut req = ExecRequest::new("/usr/bin/dd");
        req.args = vec![
            "if=/etc/machine-id".to_string(),
            "iflag=nofollow,nonblock".to_string(),
            "bs=65".to_string(),
            "count=1".to_string(),
            "status=none".to_string(),
        ];
        req.sensitive = true;
        req.timeout_secs = 60;
        let mut sink = crate::executor::SecretSink::new(33, 64)?;
        let run = match self.ex.run_secret(&req, &mut sink) {
            Ok(r) => r,
            Err(_) => return Ok(None),
        };
        if !run.is_success() || run.overflow || sink.len() != 33 {
            return Ok(None);
        }
        let b = sink.bytes();
        if b[32] != b'\n'
            || !b[..32]
                .iter()
                .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Ok(None);
        }
        let mut v = sink.into_zeroizing();
        v.truncate(32);
        Ok(Some(v))
    }

    /// A read-only observation of the management path (DESIGN §43.3). Only
    /// the programs of that check are accepted (`ss`, `ip`, `firewall-cmd`);
    /// the arguments are fixed by the caller or values Sinter checked (IP
    /// addresses it parsed, names that passed the plugin `ident` rule). No
    /// mutation permit is taken; the forms are the read-only shapes of
    /// DESIGN §47.1.
    pub(crate) fn risk_observe(&mut self, program: &str, args: &[&str]) -> Result<Output> {
        if !matches!(
            program,
            "/usr/bin/ss"
                | "/usr/sbin/ss"
                | "/usr/sbin/ip"
                | "/usr/bin/firewall-cmd"
                | "/usr/bin/nmcli"
        ) {
            return Err(SinterError::apply(format!(
                "internal error: {} is not a management-path observation",
                program
            )));
        }
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        self.run_argv(program, &args)
    }

    /// One observation of an audit check (v1.23.0, [`crate::checks`]). Only
    /// these programs, with arguments the caller fixes or that passed the
    /// check's own rules; `timeout` runs only the three that wait for another
    /// host. No mutation permit is taken. Times are printed in UTC.
    pub(crate) fn check_observe(&mut self, program: &str, args: &[&str]) -> Result<Output> {
        let ok = match program {
            "/usr/bin/ss" | "/usr/sbin/ss" => {
                matches!(args, ["-H", "-l", "-n", "-p", "-t" | "-u"])
            }
            "/usr/sbin/ip" => args == ["-j", "addr", "show"],
            "/usr/bin/cat" => {
                matches!(args, ["--", p] if p.starts_with("/proc/") && p.ends_with("/cgroup"))
            }
            "/usr/bin/readlink" => matches!(args, ["-e", "--", _]),
            "/usr/bin/find" => args.first() == Some(&"/proc") && args.contains(&"-printf"),
            "/usr/bin/systemctl" => {
                matches!(args, ["show", p, "--", _] if p.starts_with("--property="))
            }
            "/usr/bin/timeout" => match args {
                ["-k", "2", _, "/usr/bin/getent", "ahosts", _] => true,
                ["-k", "2", _, "/usr/bin/bash", "-c", s, "sinter", _, _] => {
                    *s == crate::checks::TCP_SCRIPT
                }
                ["-k", "2", _, "/usr/bin/curl", "-q", ..] => true,
                _ => false,
            },
            _ => false,
        };
        if !ok {
            return Err(SinterError::apply(format!(
                "internal error: {program} is not a check observation in this form"
            )));
        }
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let mut req = self.argv_request(program, &args, false);
        req.env.insert("TZ".to_string(), "UTC".to_string());
        req.timeout_secs = req.timeout_secs.min(90);
        self.ex.run(&req)
    }

    /// A read-only NetworkManager observation (`nm_connection`, DESIGN
    /// §45.3, §45.7). Only the terse escaped `nmcli ... connection show`
    /// queries and the `busctl` introspection, `GetPermissions` and
    /// `GetDeviceByIpIface` calls are accepted; anything else is refused
    /// before dispatch. No mutation permit is taken.
    pub(crate) fn nm_read(
        &mut self,
        program: &str,
        args: &[String],
        sensitive: bool,
    ) -> Result<Output> {
        let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let ok = match program {
            crate::nm::NMCLI => match a.as_slice() {
                ["-t", "-e", "yes", "-f", "DEVICE,TYPE", "device"]
                | ["-t", "-e", "yes", "-f", _, "connection", "show"]
                | ["-t", "-e", "yes", "-f", _, "connection", "show", "--active"] => true,
                ["-t", "-e", "yes", "-f", _, "connection", "show", "uuid", u] => {
                    crate::nm::valid_uuid(u)
                }
                _ => false,
            },
            crate::nm::BUSCTL => {
                let base = crate::nm::introspect_argv();
                let call = crate::nm::call_argv("GetPermissions", &[]);
                args == base.as_slice()
                    || args == call.as_slice()
                    || (a.len() == 8
                        && args[..6] == crate::nm::call_argv("GetDeviceByIpIface", &[])[..]
                        && a[6] == "s"
                        && crate::plugin::ifname_ok(a[7], 15))
            }
            _ => false,
        };
        if !ok {
            return Err(SinterError::apply(
                "internal error: not a NetworkManager observation",
            ));
        }
        self.run_argv_sensitivity(program, args, sensitive)
    }

    /// A NetworkManager change: `nmcli connection add|modify|up|down|delete`
    /// or a `busctl` checkpoint call (`CheckpointCreate`, `CheckpointDestroy`,
    /// `CheckpointRollback`). It requires the mutation permit, so a read-only
    /// (plan/audit) target can never reach it; argv only, never a shell.
    pub(crate) fn nm_change(
        &mut self,
        _permit: &MutationPermit,
        program: &str,
        args: &[String],
        sensitive: bool,
    ) -> Result<Output> {
        let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let ok = match program {
            crate::nm::NMCLI => matches!(
                a.as_slice(),
                [
                    "connection",
                    "add" | "modify" | "up" | "down" | "delete",
                    ..
                ]
            ),
            crate::nm::BUSCTL => {
                a.len() >= 7
                    && args[..5] == crate::nm::call_argv("", &[])[..5]
                    && matches!(
                        a[5],
                        "CheckpointCreate" | "CheckpointDestroy" | "CheckpointRollback"
                    )
            }
            _ => false,
        };
        if !ok || a.iter().any(|x| x.contains('\0')) {
            return Err(SinterError::apply(
                "internal error: not a NetworkManager change",
            ));
        }
        self.identity_memo.clear();
        self.run_argv_as(program, args, sensitive, true)
    }

    /// Take the lock of this run on the target ([`crate::applylock`]).
    pub(crate) fn take_apply_lock(
        &mut self,
        r: &crate::applylock::Request,
    ) -> Result<crate::applylock::HostLockReport> {
        crate::engine::take_host_lock(&mut self.ex, r)
    }

    /// End the lock of this run on the target ([`crate::applylock`]).
    pub(crate) fn release_apply_lock(&mut self) -> Option<crate::applylock::LockEnd> {
        self.ex.release_apply_lock()
    }

    /// Whether the original connection still answers (checkpoint, §45.7).
    pub(crate) fn original_alive(&mut self) -> bool {
        self.ex.original_alive()
    }

    /// Wait for a checkpoint's rollback timeout (§45.7).
    pub(crate) fn wait_secs(&mut self, secs: u64) {
        self.ex.wait_secs(secs)
    }

    /// Replace the connection after a checkpoint rollback wait (§45.7).
    pub(crate) fn reconnect(&mut self) -> bool {
        self.ex.reconnect()
    }

    /// A read-only observation of `sinter discover` (DESIGN §46.2). Only
    /// these fixed argv forms exist; nothing comes from a command line or a
    /// recipe except a checked absolute path for [`DiscoverQuery::Read`]. No
    /// mutation permit is taken, and nothing else calls this.
    pub(crate) fn discover_observe(&mut self, q: &DiscoverQuery) -> Result<Output> {
        let (program, args): (&str, Vec<String>) = match q {
            DiscoverQuery::AptMarkShowmanual => {
                ("/usr/bin/apt-mark", vec!["showmanual".to_string()])
            }
            DiscoverQuery::ListUnitFiles => (
                "/usr/bin/systemctl",
                [
                    "list-unit-files",
                    "--type=service",
                    "--type=timer",
                    "--state=enabled",
                    "--no-legend",
                    "--plain",
                    "--no-pager",
                ]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            ),
            DiscoverQuery::GetentPasswd => (
                "/usr/bin/getent",
                vec!["-s".into(), "files".into(), "passwd".into()],
            ),
            DiscoverQuery::GetentGroup => (
                "/usr/bin/getent",
                vec!["-s".into(), "files".into(), "group".into()],
            ),
            DiscoverQuery::DnfUserinstalled => {
                let a = q.argv();
                ("/usr/bin/dnf", a[1..].to_vec())
            }
            DiscoverQuery::DpkgOwner(path) => {
                if !crate::discover::valid_include_path(path) || path.contains(['*', '?', '[']) {
                    return Err(SinterError::apply("internal error: not a dpkg-query path"));
                }
                (
                    "/usr/bin/dpkg-query",
                    vec!["-S".into(), "--".into(), path.clone()],
                )
            }
            DiscoverQuery::DpkgConffiles(name) => {
                if !crate::discover::valid_package_name(name) {
                    return Err(SinterError::apply(
                        "internal error: not a discover package name",
                    ));
                }
                (
                    "/usr/bin/dpkg-query",
                    vec![
                        "-W".into(),
                        "-f=${Conffiles}\\n".into(),
                        "--".into(),
                        name.clone(),
                    ],
                )
            }
            DiscoverQuery::RpmOwner(_)
            | DiscoverQuery::RpmConfigFiles(_)
            | DiscoverQuery::RpmVerify(_) => {
                let Some(argv) = q.rpm_argv() else {
                    return Err(SinterError::apply(
                        "internal error: not a discover rpm operand",
                    ));
                };
                ("/usr/bin/rpm", argv[1..].to_vec())
            }
            DiscoverQuery::Read(path) => {
                if !crate::discover::valid_include_path(path) {
                    return Err(SinterError::apply("internal error: not a discover path"));
                }
                (
                    "/usr/bin/dd",
                    vec![
                        format!("if={}", path),
                        "iflag=nofollow,nonblock".into(),
                        format!("bs={}", crate::discover::MAX_FILE + 1),
                        "count=1".into(),
                        "status=none".into(),
                    ],
                )
            }
        };
        self.run_argv(program, &args)
    }

    /// A read-only observation of encrypted collection (v1.18.0 MIG-E2,
    /// design §5.1). Only these fixed argv forms exist; paths are checked by
    /// the caller with [`crate::collect_format::valid_path`] and are always
    /// passed after `--` or as `if=`. `as_` selects the reading identity:
    /// the connection's, or an unprivileged account through `setpriv`. No
    /// mutation permit is taken, and only [`crate::collect`] calls this.
    pub(crate) fn collect_observe(&mut self, q: &CollectQuery, as_: ReadAs) -> Result<Output> {
        let (program, args) = collect_argv(q)?;
        let ident = match as_ {
            ReadAs::Connection => None,
            ReadAs::Account { uid, gid } => Some(TreeIdentity {
                uid,
                gid,
                root: String::new(),
                in_shared: false,
            }),
        };
        let saved = std::mem::replace(&mut self.identity, ident);
        let r = self.run_argv_sensitivity(program, &args, false);
        self.identity = saved;
        r
    }

    /// A secret read of encrypted collection (design §5.3): the command's
    /// standard output goes into `sink` only. Always `sensitive`, never with
    /// standard input; the per-read timeout is 120 s.
    pub(crate) fn collect_secret(
        &mut self,
        q: &CollectSecret,
        as_: ReadAs,
        sink: &mut crate::executor::SecretSink,
    ) -> Result<crate::executor::SecretRun> {
        let (program, args): (&str, Vec<String>) = match q {
            CollectSecret::Read { path, size } => {
                if !crate::collect_format::valid_path(path)
                    || *size > crate::collect_format::MAX_FILE_BYTES
                {
                    return Err(SinterError::apply("internal error: not a collection read"));
                }
                (
                    "/usr/bin/dd",
                    vec![
                        format!("if={}", path),
                        "iflag=nofollow,nonblock".into(),
                        format!("bs={}", size + 1),
                        "count=1".into(),
                        "status=none".into(),
                    ],
                )
            }
            CollectSecret::Shadow(name) => {
                if !crate::collect_format::valid_account_name(name) {
                    return Err(SinterError::apply("internal error: not an account name"));
                }
                (
                    "/usr/bin/getent",
                    vec!["-s".into(), "files".into(), "shadow".into(), name.clone()],
                )
            }
        };
        let ident = match as_ {
            ReadAs::Connection => None,
            ReadAs::Account { uid, gid } => Some(TreeIdentity {
                uid,
                gid,
                root: String::new(),
                in_shared: false,
            }),
        };
        let saved = std::mem::replace(&mut self.identity, ident);
        let mut req = self.argv_request(program, &args, true);
        self.identity = saved;
        req.timeout_secs = req
            .timeout_secs
            .min(crate::collect_format::READ_TIMEOUT_SECS);
        self.ex.run_secret(&req, sink)
    }

    /// `sudo -n -l` of the connecting account, run without the sudo wrapper
    /// (the recording check of design §5.5). `None` when the run does not
    /// go through sudo.
    pub(crate) fn collect_sudo_policy(&mut self) -> Result<Option<Output>> {
        if !self.ex.wraps_sudo() {
            return Ok(None);
        }
        let req = self.sudo_list_request();
        self.ex.run_without_sudo(&req).map(Some)
    }

    /// The `sudo -n -l` request of the recording check. It runs as the
    /// connecting (unprivileged) account, so it must not start in root's
    /// working directory: `env -C /root` fails there before sudo runs (seen on
    /// Rocky 10, R3 E2E). `/` is readable by every account.
    fn sudo_list_request(&self) -> ExecRequest {
        let mut req = self.argv_request("/usr/bin/sudo", &["-n".into(), "-l".into()], false);
        req.cwd = Some("/".to_string());
        req
    }

    /// The parent-walk verdicts of the last [`Self::check_trusted_parents`]
    /// for encrypted collection: whether the direct parent is a shared
    /// directory or a directory others can write to.
    pub(crate) fn collect_parent_flags(&self) -> (bool, bool) {
        (self.shared_parent, self.writable_parent.is_some())
    }

    /// Whether commands go through the `sudo -n` wrapper (a non-root login
    /// with `--sudo`).
    pub(crate) fn collect_wraps_sudo(&self) -> bool {
        self.ex.wraps_sudo()
    }

    /// Whether `getfattr` is available (a hard requirement of collection).
    pub(crate) fn collect_has_getfattr(&self) -> bool {
        self.has_getfattr
    }

    /// The verified SSH host key type of the connection.
    pub(crate) fn host_key_algorithm(&self) -> Option<String> {
        self.ex.host_key_algorithm()
    }

    /// One read-only fact query of F1 ([`crate::facts::FactQuery`]): only
    /// its fixed argv, no recipe value, no mutation permit. A batched answer
    /// (see [`Self::prefetch_facts`]) is served when there is one.
    pub(crate) fn fact_observe(&mut self, q: crate::facts::FactQuery) -> Result<Output> {
        let (program, args) = q.argv();
        self.run_argv(program, &args)
    }

    /// Batch every fact query of `qs` (DESIGN §69) when this run batches its
    /// observations; otherwise nothing. Each answer is used once, by
    /// [`Self::fact_observe`] of the same query.
    pub(crate) fn prefetch_facts(&mut self, qs: &[crate::facts::FactQuery]) {
        if !self.batch.enabled {
            return;
        }
        let reqs: Vec<ExecRequest> = qs
            .iter()
            .map(|q| {
                let (program, args) = q.argv();
                self.argv_request(program, &args, false)
            })
            .collect();
        self.prefetch(reqs);
    }

    /// Where a unit's definition comes from (`systemd_timer`, DESIGN §42.3):
    /// its fragment path and drop-in paths. Read-only, exact argv, the unit
    /// name after `--`; no mutation permit is needed.
    pub fn systemctl_show_unit_files_sensitive(
        &mut self,
        name: &str,
        sensitive: bool,
    ) -> Result<Output> {
        self.run_argv_sensitivity(
            "/usr/bin/systemctl",
            &[
                "show".to_string(),
                "--property=FragmentPath,DropInPaths".to_string(),
                "--".to_string(),
                name.to_string(),
            ],
            sensitive,
        )
    }

    /// The system-wide crypto policy the host reports (`crypto_policy`):
    /// `update-crypto-policies --show` prints it and changes nothing.
    /// Read-only, fixed argv without any recipe value; no mutation permit
    /// is needed.
    pub fn update_crypto_policies_show(&mut self) -> Result<Output> {
        self.run_argv(crate::cryptopol::TOOL, &["--show".to_string()])
    }

    /// The running value of one kernel parameter (`sysctl`):
    /// `sysctl -n -- <name>` prints it and changes nothing. Read-only, fixed
    /// argv; `name` passed the type's name grammar (no `*`, no leading `-`,
    /// no `=`; a `/` only inside a segment), so it cannot be read as an
    /// option or as an assignment. No mutation permit is needed.
    pub fn sysctl_read(&mut self, name: &str, sensitive: bool) -> Result<Output> {
        if !crate::sysctl::valid_name(name) {
            return Err(SinterError::apply(
                "refusing to read a kernel parameter whose name is not in the accepted form",
            ));
        }
        self.run_argv_sensitivity(
            crate::sysctl::TOOL,
            &crate::sysctl::SysctlSpec::read_args(name),
            sensitive,
        )
    }

    /// The boot-time sysctl configuration in the order systemd-sysctl
    /// applies it (`sysctl`): `systemd-analyze cat-config sysctl.d` prints
    /// the files and changes nothing (it never applies a setting). Read-only,
    /// fixed argv without any recipe value; no mutation permit is needed.
    pub fn systemd_analyze_cat_config_sysctl(&mut self) -> Result<Output> {
        self.run_argv(
            crate::sysctl::ANALYZE,
            &crate::sysctl::CAT_CONFIG_ARGS.map(String::from),
        )
    }

    /// One host name the host reports (`hostname`): `hostnamectl --static`
    /// or `hostnamectl --transient` prints it and changes nothing.
    /// Read-only, fixed argv without any recipe value; no mutation permit
    /// is needed.
    pub fn hostnamectl_show(&mut self, which: crate::hostname::Which) -> Result<Output> {
        self.run_argv(crate::hostname::TOOL, &[which.flag().to_string()])
    }

    /// The locales the host has (`locale`): `locale -a` lists them and
    /// changes nothing. Read-only, fixed argv without any recipe value; no
    /// mutation permit is needed.
    pub fn locale_list(&mut self) -> Result<Output> {
        self.run_argv(crate::locale::LIST_TOOL, &["-a".to_string()])
    }

    /// Whether `modprobe` could load a kernel module (`kernel_module`):
    /// `modprobe -n -v -- <name>` is modprobe's documented dry run. Fixed
    /// argv; `name` passed the module name grammar (letters, digits, `_`,
    /// `-`) and follows `--`. No mutation permit is needed. That the dry run
    /// changes nothing on every OS is NOT proven (DESIGN §62).
    pub fn modprobe_dry_run(&mut self, name: &str) -> Result<Output> {
        if !crate::kmod::valid_name(name) {
            return Err(SinterError::apply(
                "refusing to ask about a kernel module whose name is not in the accepted form",
            ));
        }
        self.run_argv(crate::kmod::TOOL, &crate::kmod::dry_run_args(name))
    }

    /// The profile TuneD recommends for the host (`tuned`):
    /// `tuned-adm recommend` prints it and changes nothing. Read-only, fixed
    /// argv without any recipe value; no mutation permit is needed.
    pub fn tuned_adm_recommend(&mut self) -> Result<Output> {
        self.run_argv(crate::tuned::TOOL, &["recommend".to_string()])
    }

    /// The running values of every SELinux boolean (`selinux_boolean`):
    /// `getsebool -a` prints them and changes nothing. Read-only, fixed argv
    /// without any recipe value; no mutation permit is needed.
    pub(crate) fn getsebool_all(&mut self) -> Result<Output> {
        self.run_argv(crate::selinux_boolean::GETSEBOOL, &["-a".to_string()])
    }

    /// The ports of the whole SELinux policy (`selinux_port`):
    /// `semanage port -l -n` lists them; it opens the lock file of the policy
    /// store and changes no rule. Fixed argv.
    pub(crate) fn semanage_ports(&mut self) -> Result<Output> {
        let args = ["port", "-l", "-n"].map(str::to_string);
        self.run_argv(crate::selinux_rules::SEMANAGE, &args)
    }

    /// The lines of the policy's file contexts that hold `text`
    /// (`selinux_fcontext`): `grep -h -F -e TEXT -- FILE…`. Read-only.
    pub(crate) fn selinux_policy_lines(&mut self, text: &str, files: &[String]) -> Result<Output> {
        let mut args = ["-h", "-F", "-e", text, "--"].map(str::to_string).to_vec();
        args.extend_from_slice(files);
        self.run_argv("/usr/bin/grep", &args)
    }

    /// What `restorecon` would relabel at and below `path`, a checked
    /// absolute path (`selinux_fcontext`): `-n` changes nothing, `-x` stays
    /// on the file system, no link is followed. A large tree takes longer
    /// than other reads.
    pub(crate) fn restorecon_dry_run(&mut self, path: &str) -> Result<Output> {
        let args = ["-R", "-x", "-n", "-v", "--", path].map(str::to_string);
        let mut req = self.argv_request(crate::selinux_rules::RESTORECON, &args, false);
        let limit = crate::selinux_rules::RELABEL_TIMEOUT_SECS;
        req.timeout_secs = self.observation_timeout.map_or(limit, |t| t.min(limit));
        self.ex.run(&req)
    }

    /// Whether TuneD reports its selected profile as applied (`tuned`):
    /// `tuned-adm verify` compares and sets nothing. Fixed argv without any
    /// recipe value; no mutation permit is needed. Whether the call is free
    /// of side effects is not measured, so the type runs it only on request
    /// and never in plan.
    pub fn tuned_adm_verify(&mut self) -> Result<Output> {
        self.run_argv(crate::tuned::TOOL, &["verify".to_string()])
    }

    /// Check one `OnCalendar` expression with the target's own systemd
    /// (`systemd_timer`, DESIGN §42.4). The expression was checked by Sinter
    /// first (printable ASCII, no leading `-`, no `\` or `%`), so it cannot
    /// become an option. Read-only: it parses and prints, and needs no
    /// mutation permit.
    pub fn systemd_analyze_calendar(&mut self, expr: &str, sensitive: bool) -> Result<Output> {
        self.run_argv_sensitivity(
            "/usr/bin/systemd-analyze",
            &["calendar".to_string(), expr.to_string()],
            sensitive,
        )
    }

    /// Read the system manager's unit load path. Read-only; the argv is
    /// fixed and carries no recipe-controlled value. The property is a
    /// manager property, so no unit operand (and no `--`) is present.
    pub fn systemctl_show_unit_path(&mut self) -> Result<Output> {
        self.run_argv(
            "/usr/bin/systemctl",
            &["show".to_string(), "--property=UnitPath".to_string()],
        )
    }

    /// The host's clock in seconds since 1970 (`date -u +%s`). Read-only.
    pub(crate) fn utc_seconds(&mut self) -> Result<Output> {
        self.run_argv(
            crate::plugin::probe::DATE,
            &["-u".to_string(), "+%s".to_string()],
        )
    }

    /// Read-only account database lookup for the `user`/`group` resources,
    /// exact argv, no shell. `local_only` selects glibc's `-s files`, which
    /// consults only the local /etc/passwd or /etc/group; otherwise the
    /// ordinary NSS-wide lookup runs (used only to tell a local-only absence
    /// from an account some other identity source provides). `key` of `None`
    /// enumerates the database. `database` is always a fixed literal and
    /// `key` is a validated account name or a decimal id, never an option.
    pub(crate) fn account_getent(
        &mut self,
        local_only: bool,
        database: &str,
        key: Option<&str>,
        sensitive: bool,
    ) -> Result<Output> {
        let mut args: Vec<String> = Vec::new();
        if local_only {
            args.push("-s".to_string());
            args.push("files".to_string());
        }
        args.push(database.to_string());
        if let Some(k) = key {
            args.push(k.to_string());
        }
        self.run_argv_sensitivity("/usr/bin/getent", &args, sensitive)
    }

    fn run_argv_ok(&mut self, program: &str, args: &[String]) -> Result<Output> {
        self.run_argv_ok_sensitivity(program, args, false, false)
    }

    /// Mutating helper operations: after dispatch, abnormal completion must not
    /// be reported as a definite non-mutation.
    fn run_argv_ok_mutating(&mut self, program: &str, args: &[String]) -> Result<Output> {
        self.run_argv_ok_sensitivity(program, args, true, false)
    }

    fn run_argv_ok_mutating_sensitive(
        &mut self,
        program: &str,
        args: &[String],
        sensitive: bool,
    ) -> Result<Output> {
        self.run_argv_ok_sensitivity(program, args, true, sensitive)
    }

    fn run_argv_ok_sensitivity(
        &mut self,
        program: &str,
        args: &[String],
        mutating: bool,
        sensitive: bool,
    ) -> Result<Output> {
        let out = self.run_argv_as(program, args, sensitive, mutating)?;
        match out.completion {
            Completion::Exited(0) => Ok(out),
            Completion::Exited(c) => {
                let mut msg = format!(
                    "target operation {} failed (exit {}): {}",
                    if sensitive { "[redacted]" } else { program },
                    c,
                    String::from_utf8_lossy(&out.stderr).trim()
                );
                if self.identity.is_some()
                    && (c == 126 || c == 127)
                    && String::from_utf8_lossy(&out.stderr).contains("setpriv")
                {
                    msg.push_str(
                        " (setpriv from util-linux is required to operate inside another \
                         account's directory; install it, or use a location outside that directory)",
                    );
                }
                // Nonzero exit is a definite command failure. Mutating helpers
                // that need extra conservatism use `.changed()` at the call site
                // after a prior successful step.
                Err(SinterError::apply(msg))
            }
            Completion::Signaled(s) => {
                let msg = format!(
                    "target operation {} terminated by signal {}",
                    if sensitive { "[redacted]" } else { program },
                    s
                );
                // Dispatched then killed: mutation completion unknown.
                Err(SinterError::indeterminate(msg))
            }
            Completion::Indeterminate { reason, .. } => Err(SinterError::indeterminate(reason)),
        }
    }

    /// Inspect an object without following a final symlink. See
    /// [`interpret_stat`] for the strict observation contract: absence is a
    /// positive result and any ambiguous or incomplete capture is an error.
    pub fn inspect(&mut self, path: &str) -> Result<Stat> {
        let out = self.run_argv(
            "/usr/bin/stat",
            &[
                "-c".to_string(),
                "%F|%a|%u|%g|%s|%d|%i|%y|%z".to_string(),
                "--".to_string(),
                path.to_string(),
            ],
        )?;
        interpret_stat(&out, path).map_err(|e| {
            // Only a completed, failing `stat`: a capture that did not complete
            // or was signalled keeps its own message and error kind.
            if matches!(out.completion, Completion::Exited(c) if c != 0)
                && is_permission_denied(&out, path, "/usr/bin/stat")
            {
                SinterError::apply(self.permission_denied_message(path))
            } else {
                e
            }
        })
    }

    /// DESIGN §63.2: the `lstat` of [`Self::inspect`] and the hard link count
    /// of the same object in one `stat` call (`%h` appended), so the two
    /// cannot describe different objects. Absence is `(absent, 0)`.
    fn inspect_with_links(&mut self, path: &str) -> Result<(Stat, u64)> {
        let out = self.run_argv(
            "/usr/bin/stat",
            &[
                "-c".to_string(),
                STAT_WITH_LINKS_FORMAT.to_string(),
                "--".to_string(),
                path.to_string(),
            ],
        )?;
        interpret_stat_with_links(&out, path)
    }

    /// The `lstat` the entry gate passed for `path` while handling this
    /// resource, or — when there is none (nothing gated it yet, or a mutation
    /// since) — the verdict of running the gate now.
    fn gated_entry(&mut self, path: &str) -> Result<Stat> {
        if let Some(st) = self.identity_memo.gated.get(path) {
            return Ok(st.clone());
        }
        self.entry_gate(path)
    }

    /// DESIGN §63.2: the `lstat` (with link count) that opens a read of an
    /// entry in a directory others can write to. The entry must be owned by a
    /// trusted principal, a regular file must have exactly one link, and it
    /// must be the very object the entry gate judged for this resource
    /// (device, inode, ctime and the rest of [`same_observation`]): an entry
    /// renamed or linked in after the gate is refused, never read.
    fn open_checked_read(&mut self, path: &str, shown: &str) -> Result<(Stat, u64)> {
        let gate = self.gated_entry(path)?;
        let (st, links) = self.inspect_with_links(path)?;
        if st.kind != ObjKind::Absent && !self.is_trusted_owner(st.uid) {
            return Err(SinterError::apply(format!(
                "{} is not owned by {}; in a directory other accounts can write to it is not read",
                shown,
                self.trusted_owner_words()
            )));
        }
        if st.kind == ObjKind::File && links != 1 {
            return Err(SinterError::apply(format!(
                "{} has {} hard links; in a directory other accounts can write to it is not read",
                shown, links
            )));
        }
        if !same_observation(&gate, &st) {
            return Err(SinterError::apply(format!(
                "{} changed after it was checked (in a directory other accounts can write to); \
                 nothing is read",
                shown
            )));
        }
        Ok((st, links))
    }

    /// LED-025: `stat` refused with exactly the coreutils "Permission denied"
    /// record. Still an observation error (fail closed, same kind), but said
    /// in words, with the privilege it ran with: a hint to use root only when
    /// the observation did not already run as root.
    fn permission_denied_message(&self, path: &str) -> String {
        if self.runs_as_root() {
            format!(
                "cannot inspect {}: permission denied even with root privilege (for example a \
                 network filesystem that maps root to an unprivileged user); nothing was assumed \
                 about this path",
                path
            )
        } else {
            format!(
                "cannot inspect {}: permission denied: the target user (uid {}) cannot look up \
                 this path, usually because a parent directory is not searchable by it; nothing \
                 was assumed about this path. If it is meant to be managed with root privilege, \
                 connect as root or use --sudo",
                path, self.target_uid
            )
        }
    }

    /// Strict `readlink -n` observation contract (IA-01):
    ///
    /// * exit 0, no truncation, valid UTF-8, empty stderr, exactly one target
    ///   record -> the complete link target string
    /// * any other completion or an ambiguous capture -> an observation error
    ///
    /// The target object's existence is deliberately not implied by this call; a
    /// dangling symlink whose declared target string matches remains compliant.
    pub fn readlink(&mut self, path: &str) -> Result<String> {
        let out = self.run_argv_ok(
            "/usr/bin/readlink",
            &["-n".to_string(), "--".to_string(), path.to_string()],
        )?;
        readlink_record(&out, path)
    }

    pub fn read_file(&mut self, path: &str) -> Result<Vec<u8>> {
        if self.reads_without_following(path) {
            return self.read_nofollow_checked(path);
        }
        let out = self.run_argv_ok("/bin/cat", &["--".to_string(), path.to_string()])?;
        if out.stdout_truncated {
            return Err(SinterError::apply(format!(
                "file {} exceeds the readable capture limit",
                path
            )));
        }
        Ok(out.stdout)
    }

    /// Strict `sha256sum` observation contract (IA-01):
    ///
    /// Returns `Some(digest)` only when the capture is complete, stderr is
    /// empty, and exactly one well-formed `<64 lowercase-hex>  <name>`
    /// record is present. A truncated capture, a diagnostic on stderr, a
    /// malformed digest, a wrong separator, an unexpected extra record, or
    /// a record about a different path is an observation error — a captured
    /// prefix is never compared against the expected digest.
    ///
    /// A command failure returns `None`, which means "no trustworthy digest
    /// was obtained"; callers must treat that as an observation failure, never
    /// as a digest mismatch and never as absence (the object's existence is
    /// established separately by `inspect`).
    pub fn sha256(&mut self, path: &str) -> Result<Option<String>> {
        if self.reads_without_following(path) {
            // DESIGN §63: `sha256sum` would follow a link another account
            // swapped in; the digest is taken on the controller of what a
            // read that never follows one returned.
            let bytes = self.read_nofollow_checked(path)?;
            return Ok(Some(crate::resources::sha256_hex(&bytes)));
        }
        let out = self.run_argv("/usr/bin/sha256sum", &["--".to_string(), path.to_string()])?;
        interpret_sha256(&out, path)
    }

    /// Whether `path` lies directly in a directory that other accounts can
    /// write to and that a parent walk of this run accepted under DESIGN §63
    /// (every read of an entry follows such a walk, which records the
    /// directory before anything of the entry is read): then its content,
    /// digest and attributes are read
    /// only by [`Self::read_nofollow_checked`] and [`Self::xattrs`]'s checked
    /// form, never through a command that follows a link.
    pub(crate) fn reads_without_following(&self, path: &str) -> bool {
        let (dir, _) = parent_and_name(path);
        self.nofollow_dirs.contains(&dir)
    }

    /// DESIGN §63.2: whether `path` lies directly in a directory other
    /// accounts can write to that a walk of this run accepted (with
    /// `accept_risk` writable-parent, or for audit). Another account can put any
    /// file it can rename there — a root-only file included — so Sinter never
    /// shows the existing content of such a path (plan diff, apply result,
    /// audit detail), whatever the resource's sensitivity.
    pub(crate) fn content_withheld(&self, path: &str) -> bool {
        let (dir, _) = parent_and_name(path);
        self.reads_without_following(path) || self.writable_parent.as_deref() == Some(dir.as_str())
    }

    /// DESIGN §63.3: the whole content of the regular file at `path`, read
    /// without following anything, bracketed by two `lstat`s that must agree.
    ///
    /// * `lstat` first, with the link count (`%h`): owned by a trusted
    ///   principal, one link, and the very object the entry gate judged for
    ///   this resource (see [`Self::open_checked_read`]); a regular file of at
    ///   most [`crate::resources::PARTIAL_EDIT_MAX_BYTES`] bytes, else refused;
    /// * `dd if=<path> iflag=nofollow,nonblock bs=<limit+1> count=1
    ///   status=none` (fixed argv; a symbolic link fails with ELOOP and a FIFO
    ///   does not block);
    /// * `lstat` again: device, inode, size, mtime, ctime, mode, owner and
    ///   group as before, still one link, and the number of bytes read equal
    ///   to the size.
    ///
    /// Renaming, linking or unlinking a file changes its ctime, so an entry
    /// that another account took away and put back while it was read is seen.
    /// Any failure is an error, never absence and never a content.
    pub(crate) fn read_nofollow_checked(&mut self, path: &str) -> Result<Vec<u8>> {
        let limit = crate::resources::PARTIAL_EDIT_MAX_BYTES;
        let shown = if self.redact { "the entry" } else { path }.to_string();
        let (before, _) = self.open_checked_read(path, &shown)?;
        if before.kind != ObjKind::File {
            return Err(SinterError::apply(format!(
                "{} is not a regular file; in a directory other accounts can write to it is not \
                 read",
                shown
            )));
        }
        if before.size > limit {
            return Err(SinterError::apply(format!(
                "{} is larger than {} bytes; in a directory other accounts can write to Sinter \
                 reads a file only up to that size",
                shown, limit
            )));
        }
        let out = self.run_argv(
            "/usr/bin/dd",
            &[
                format!("if={}", path),
                "iflag=nofollow,nonblock".to_string(),
                format!("bs={}", limit + 1),
                "count=1".to_string(),
                "status=none".to_string(),
            ],
        )?;
        match out.completion {
            Completion::Exited(0)
                if out.stderr.is_empty() && !out.stdout_truncated && !out.stderr_truncated => {}
            Completion::Indeterminate { ref reason, .. } => {
                return Err(SinterError::indeterminate(format!(
                    "the read of {} did not complete: {}",
                    shown, reason
                )))
            }
            _ => {
                return Err(SinterError::apply(format!(
                    "could not read {} without following links: {}",
                    shown,
                    if self.redact {
                        "details withheld: sensitive resource".to_string()
                    } else {
                        let text = String::from_utf8_lossy(&out.stderr);
                        let line = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
                        crate::diff::sanitize_line(line.trim())
                    }
                )))
            }
        }
        let (after, links) = self.inspect_with_links(path)?;
        if !same_observation(&before, &after)
            || links != 1
            || out.stdout.len() as u64 != before.size
        {
            return Err(SinterError::apply(format!(
                "{} changed while it was read (in a directory other accounts can write to); \
                 nothing read is used",
                shown
            )));
        }
        Ok(out.stdout)
    }

    /// The actionable reason extended-attribute inspection is unavailable on
    /// this target, when it is. `/usr/bin/getfattr` is a target requirement
    /// for managing filesystem paths: without it Sinter cannot enumerate the
    /// access metadata that proves a path is safe to write (DESIGN §24.4), so
    /// every resource that reads or writes a path must fail closed. Minimal
    /// and cloud images (Ubuntu, Rocky 8 in the v1.22.0 V0 run) ship no
    /// `attr` package, so the message names the program and the package
    /// instead of leaving the refusal unexplained. `None` means inspection is
    /// available; a refusal then means a genuine inspection failure, not a
    /// missing tool.
    pub fn xattr_inspection_unavailable(&self) -> Option<String> {
        if self.has_getfattr {
            return None;
        }
        Some(format!(
            "; the target has no {}, so access metadata cannot be inspected ({})",
            crate::target_deps::GETFATTR,
            self.attr_install_words()
        ))
    }

    /// v1.22.0 P2C-F01: whether the target lacks `/usr/bin/getfattr` (as
    /// detected when the run connected, or by [`Self::redetect_getfattr`]).
    pub fn lacks_getfattr(&self) -> bool {
        !self.has_getfattr
    }

    /// v1.22.0 P2D-F04: look for `/usr/bin/getfattr` again, with the probe
    /// used when the run connected (read-only). Every verdict reached
    /// without the program is dropped: the next walk observes everything
    /// anew. `getfacl` is not looked for again: it is optional, and without
    /// it the walk reads the ACL attributes through `getfattr` (same safety).
    pub(crate) fn redetect_getfattr(&mut self) -> Result<bool> {
        let found = crate::engine::command_present(&mut self.ex, crate::target_deps::GETFATTR)?;
        self.identity_memo.clear();
        self.clear_identity();
        self.parents_seen.clear();
        self.has_getfattr = found;
        Ok(found)
    }

    /// See the field of the same name.
    pub(crate) fn set_missing_getfattr_context(&mut self, words: String) {
        self.missing_getfattr_context = Some(words);
    }

    /// v1.22.0 P2C-F01: "install the 'attr' package on the managed host:
    /// <command for the detected family>; Sinter never installs it".
    fn attr_install_words(&self) -> String {
        let family = match self.pkg_backend {
            Some(crate::platform::PackageBackend::Dnf) => "redhat",
            Some(crate::platform::PackageBackend::Apt) => "debian",
            None => "",
        };
        format!(
            "install the '{}' package on the managed host: {}; Sinter never installs it",
            crate::target_deps::ATTR_PACKAGE,
            crate::target_deps::attr_install_hint(family)
        )
    }

    /// v1.22.0 P2C-F01: the refusal for `what` on a target without
    /// `/usr/bin/getfattr`. It says that the program is missing, not that the
    /// path was found unsafe; the refusal itself is unchanged.
    pub fn missing_getfattr_refusal(&self, what: &str) -> String {
        format!(
            "the target has no {}, so the access metadata (POSIX ACLs, SELinux labels, other \
             extended attributes) of {} cannot be inspected and Sinter refuses to read or \
             change the path; this is a missing program on the target, not an unsafe path \
             ({}){}",
            crate::target_deps::GETFATTR,
            what,
            self.attr_install_words(),
            match &self.missing_getfattr_context {
                Some(c) => format!("; {}", c),
                None => String::new(),
            }
        )
    }

    /// Enumerate extended attributes and POSIX ACLs. Values are returned in
    /// getfattr base64 form (`0s...`) so arbitrary bytes round-trip exactly.
    /// `inspected` is true only when the required inspections completed; an
    /// inspection failure is reported honestly and must be treated as a refusal
    /// by callers, never as "no metadata".
    pub fn xattrs(&mut self, path: &str) -> Result<Xattrs> {
        if !self.reads_without_following(path) {
            return self.xattrs_inner(path);
        }
        // DESIGN §63: `getfattr` and `getfacl` follow a final link. The entry
        // must be the object the entry gate judged (no link, one hard link
        // for a file, a trusted owner) before and after they ran.
        let shown = if self.redact { "the entry" } else { path }.to_string();
        let before = match self.open_checked_read(path, &shown) {
            Ok((st, _)) => st,
            Err(e) if e.kind == crate::error::ErrorKind::Indeterminate => return Err(e),
            Err(_) => {
                return Ok(Xattrs {
                    attrs: BTreeMap::new(),
                    inspected: false,
                })
            }
        };
        if !matches!(before.kind, ObjKind::File | ObjKind::Dir) {
            return Ok(Xattrs {
                attrs: BTreeMap::new(),
                inspected: false,
            });
        }
        let x = self.xattrs_inner(path)?;
        let (after, links) = self.inspect_with_links(path)?;
        if !same_observation(&before, &after) || (after.kind == ObjKind::File && links != 1) {
            return Ok(Xattrs {
                attrs: BTreeMap::new(),
                inspected: false,
            });
        }
        Ok(x)
    }

    fn xattrs_inner(&mut self, path: &str) -> Result<Xattrs> {
        if !self.has_getfattr {
            return Ok(Xattrs {
                attrs: BTreeMap::new(),
                inspected: false,
            });
        }
        let out = self.run_argv(
            "/usr/bin/getfattr",
            &[
                "-d".to_string(),
                "-m".to_string(),
                "-".to_string(),
                "-e".to_string(),
                "base64".to_string(),
                "--absolute-names".to_string(),
                "--".to_string(),
                path.to_string(),
            ],
        )?;
        // Only a complete successful enumeration is authoritative. Abnormal
        // or incomplete output must fail closed rather than become "no attrs".
        let parsed = interpret_getfattr_capture(&out);
        if !parsed.inspected {
            return Ok(parsed);
        }
        let mut attrs = parsed.attrs;

        // Detect POSIX ACLs honestly. getfattr may not surface
        // system.posix_acl_access on all filesystems, so use getfacl explicitly.
        if self.has_getfacl {
            let acl = self.run_argv(
                "/usr/bin/getfacl",
                &[
                    "-p".to_string(),
                    "-c".to_string(),
                    "--".to_string(),
                    path.to_string(),
                ],
            );
            match acl {
                Ok(o) => match o.completion {
                    Completion::Exited(0) if !o.stdout_truncated && !o.stderr_truncated => {
                        let Ok(acl_text) = std::str::from_utf8(&o.stdout) else {
                            return Ok(Xattrs {
                                attrs,
                                inspected: false,
                            });
                        };
                        // A successful getfacl capture must include the three
                        // well-formed base entries. Empty, incomplete, or
                        // malformed base entries mean the observation is not
                        // authoritative (DESIGN §24.4).
                        match classify_acl_text(acl_text) {
                            AclClass::Complete { extended } => {
                                if extended {
                                    attrs
                                        .entry("system.posix_acl_access".to_string())
                                        .or_insert_with(|| "present".to_string());
                                }
                            }
                            AclClass::Incomplete | AclClass::Malformed => {
                                return Ok(Xattrs {
                                    attrs,
                                    inspected: false,
                                });
                            }
                        }
                    }
                    _ => {
                        return Ok(Xattrs {
                            attrs,
                            inspected: false,
                        })
                    }
                },
                Err(_) => {
                    return Ok(Xattrs {
                        attrs,
                        inspected: false,
                    })
                }
            }
        }

        Ok(Xattrs {
            attrs,
            inspected: true,
        })
    }

    /// Apply publication metadata to a staging object. Ownership is applied
    /// before mode so that a mode carrying set-ID bits is never transiently
    /// held while owned by the wrong principal.
    pub fn set_metadata(&mut self, path: &str, mode: u32, uid: u32, gid: u32) -> Result<()> {
        let permit = self.mutation_permit()?;
        self.chown(&permit, path, uid, gid)?;
        // chown already mutated. Any later chmod failure — including
        // Indeterminate — must preserve the known change.
        if let Err(e) = self.chmod(&permit, path, mode) {
            return Err(e.changed());
        }
        Ok(())
    }

    pub fn chmod(&mut self, _permit: &MutationPermit, path: &str, mode: u32) -> Result<()> {
        self.identity_memo.clear();
        // Permit required: this method is unreachable on a read-only TargetFs.
        self.run_argv_ok_mutating(
            "/bin/chmod",
            &[mode_to_string(mode), "--".to_string(), path.to_string()],
        )?;
        // Controlled injection: real chmod already applied, then completion is
        // reported as abnormal. Mutation is known.
        if self.fault() == Some("chmod_success_then_abnormal") {
            return Err(SinterError::indeterminate(
                "injected abnormal completion after successful chmod",
            )
            .changed());
        }
        Ok(())
    }

    pub fn chown(
        &mut self,
        _permit: &MutationPermit,
        path: &str,
        uid: u32,
        gid: u32,
    ) -> Result<()> {
        self.identity_memo.clear();
        if let Some(e) = self.tree_owner_conflict(path, Some(uid), None) {
            return Err(e);
        }
        if let Some(e) = self.shared_owner_conflict(path, Some(uid)) {
            return Err(e);
        }
        self.run_argv_ok_mutating(
            "/bin/chown",
            &[
                format!("{}:{}", uid, gid),
                "--".to_string(),
                path.to_string(),
            ],
        )?;
        if self.fault() == Some("chown_success_then_abnormal") {
            return Err(SinterError::indeterminate(
                "injected abnormal completion after successful chown",
            )
            .changed());
        }
        Ok(())
    }

    pub fn mkdir(&mut self, _permit: &MutationPermit, path: &str) -> Result<()> {
        if !self.mkdir_labelled(&["--", path])? {
            self.note_label(&NOT_LABELLED);
        }
        Ok(())
    }

    /// `-Z`: a new directory has the type of the policy from the start. Only
    /// on a host with labels, so that other hosts see the command they know.
    /// When it cannot set the type `mkdir` makes the directory all the same,
    /// writes a warning and ends with 0: `false`.
    fn mkdir_labelled(&mut self, args: &[&str]) -> Result<bool> {
        self.identity_memo.clear();
        let label = self.labels.then_some("-Z");
        let args: Vec<String> = label.iter().chain(args).map(|a| a.to_string()).collect();
        let out = self.run_argv_ok_mutating("/bin/mkdir", &args)?;
        Ok(label.is_none() || out.stderr.is_empty())
    }

    /// `mkdir -m 0700 -- path`: with GNU coreutils the directory is created
    /// with mode 0700 by the `mkdir` call itself, so it is never visible with
    /// the mode its creator's umask would give (with umask 000 that is
    /// world-writable). Other implementations (BusyBox, some uutils releases)
    /// may set the mode right after creating it; the caller's `chmod 0700`
    /// follows either way. Used for missing
    /// parents of a managed directory. A name that already exists is an error, exactly like a
    /// plain `mkdir`; nothing is created with `-p`.
    pub(crate) fn mkdir_private(&mut self, _permit: &MutationPermit, path: &str) -> Result<()> {
        if !self.mkdir_labelled(&["-m", "0700", "--", path])? {
            self.note_label(&NOT_LABELLED);
        }
        Ok(())
    }

    /// [`Self::mkdir_private`] for the backup store. It belongs to no
    /// resource and only root reads it: its type is not worth a note.
    pub(crate) fn mkdir_store(&mut self, _permit: &MutationPermit, path: &str) -> Result<()> {
        self.mkdir_labelled(&["-m", "0700", "--", path]).map(|_| ())
    }

    /// `mkdir -p` for directories inside a freshly created private backup
    /// run directory (never used on managed paths).
    pub(crate) fn mkdir_p(&mut self, _permit: &MutationPermit, path: &str) -> Result<()> {
        self.identity_memo.clear();
        self.run_argv_ok_mutating(
            "/bin/mkdir",
            &["-p".to_string(), "--".to_string(), path.to_string()],
        )?;
        Ok(())
    }

    /// Copy `src` to exactly `dest` for a pre-apply backup: `cp -a` never
    /// follows a symlink and recurses into directories; the explicit
    /// `--preserve` list makes a failure to keep mode (incl. ACLs), ownership
    /// or timestamps fatal. Any completion other than exit 0 is an error.
    /// Output is not captured into results; only stderr text of a failure is
    /// reported (it never contains file content).
    pub(crate) fn backup_copy(
        &mut self,
        _permit: &MutationPermit,
        src: &str,
        dest: &str,
    ) -> Result<()> {
        self.identity_memo.clear();
        let mut req = ExecRequest::new("/bin/cp");
        req.args = vec![
            "-a".to_string(),
            "--preserve=mode,ownership,timestamps".to_string(),
            "--no-target-directory".to_string(),
            "--".to_string(),
            src.to_string(),
            dest.to_string(),
        ];
        req.env = base_env();
        req.env.insert("HOME".to_string(), self.home_env());
        req.timeout_secs = BACKUP_COPY_TIMEOUT_SECS;
        let out = self.ex.run_mutating(&req, None)?;
        match out.completion {
            Completion::Exited(0) => Ok(()),
            Completion::Exited(c) => Err(SinterError::apply(format!(
                "copy failed (exit {}): {}",
                c,
                crate::diff::sanitize_line(String::from_utf8_lossy(&out.stderr).trim())
            ))),
            Completion::Signaled(s) => Err(SinterError::apply(format!(
                "copy terminated by signal {}; the backup copy may be incomplete",
                s
            ))),
            Completion::Indeterminate { reason, .. } => Err(SinterError::apply(format!(
                "copy did not complete ({}); the backup copy may be incomplete",
                reason
            ))),
        }
    }

    /// One operation of the fixed script [`crate::fsdedup`]; its answer line
    /// without `OK`.
    fn dedup(&mut self, op: &str, dir: &str, rest: &[&str]) -> Result<String> {
        let out = self.dedup_output(op, dir, rest, None)?;
        String::from_utf8_lossy(&out)
            .lines()
            .next()
            .and_then(|l| l.strip_prefix("OK"))
            .map(|l| l.trim().to_string())
            .ok_or_else(|| SinterError::apply("the backup store gave no answer"))
    }

    fn dedup_output(
        &mut self,
        op: &str,
        dir: &str,
        rest: &[&str],
        stdin: Option<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        if self.identity.is_some() {
            return Err(SinterError::apply(
                "internal error: the backup store would be used as a tree's account",
            ));
        }
        let mut req = ExecRequest::new(crate::fsdedup::PROGRAM);
        req.args = crate::fsdedup::argv(op, dir, rest);
        req.stdin = stdin;
        req.env = base_env();
        req.env.insert("HOME".to_string(), self.home_env());
        req.timeout_secs = BACKUP_COPY_TIMEOUT_SECS;
        // `check`, `seen`, `plain` and `list` only read.
        let out = if matches!(op, "check" | "seen" | "plain" | "list") {
            self.ex.run(&req)?
        } else {
            self.ex.run_mutating(&req, None)?
        };
        match out.completion {
            Completion::Exited(0) if out.stdout_truncated => {
                Err(SinterError::apply("the backup store's answer is too long"))
            }
            Completion::Exited(0) => Ok(out.stdout),
            Completion::Exited(c) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let reason = stderr.lines().find_map(|l| l.strip_prefix("REJECT: "));
                Err(SinterError::apply(match reason {
                    Some(r) => format!("backup store: {}", crate::diff::sanitize_line(r)),
                    None => format!("the backup store operation failed (exit {c})"),
                }))
            }
            Completion::Signaled(s) => Err(SinterError::apply(format!(
                "the backup store operation was terminated by signal {s}"
            ))),
            Completion::Indeterminate { reason, .. } => Err(SinterError::apply(format!(
                "the backup store operation did not complete ({reason})"
            ))),
        }
    }

    /// Whether `dir` is the backup directory of `host` on this machine and
    /// every path of `rels` can be kept there. Read-only.
    pub(crate) fn dedup_check(&mut self, dir: &str, host: &str, rels: &[String]) -> Result<()> {
        let mut rest = vec![host];
        rest.extend(rels.iter().map(String::as_str));
        self.dedup("check", dir, &rest).map(|_| ())
    }

    /// [`TargetFs::dedup_check`], and the marker of a directory that is new.
    /// Answers the target's time, in seconds.
    pub(crate) fn dedup_open(
        &mut self,
        _permit: &MutationPermit,
        dir: &str,
        host: &str,
        rels: &[String],
    ) -> Result<String> {
        let mut rest = vec![host];
        rest.extend(rels.iter().map(String::as_str));
        self.identity_memo.clear();
        self.dedup("open", dir, &rest)
    }

    /// Whether the last encrypted copy `rel` is of this very state of the
    /// regular file `src` (`None`), else that state. Read-only. Without `rel`
    /// there is no last copy to ask about.
    pub(crate) fn dedup_seen(
        &mut self,
        dir: &str,
        rel: Option<&str>,
        src: &str,
        recipients: &str,
        clock: &str,
    ) -> Result<Option<SourceState>> {
        let answer = self.dedup("seen", dir, &[rel.unwrap_or("-"), src, recipients, clock])?;
        let mut w = answer.split_whitespace();
        match (w.next(), w.next()) {
            (Some("UNCHANGED"), _) => Ok(None),
            (Some("READ"), Some(id)) => {
                let size = id.split(':').nth(3).and_then(|s| s.parse().ok());
                Ok(Some(SourceState {
                    identity: id.to_string(),
                    size: size.ok_or_else(|| {
                        SinterError::apply("the backup store gave an unknown answer")
                    })?,
                }))
            }
            _ => Err(SinterError::apply(
                "the backup store gave an unknown answer",
            )),
        }
    }

    /// Store ciphertext as `rel` of the private run directory `run`, with the
    /// attributes of `src`, which must still have the identity `id`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn dedup_put(
        &mut self,
        _permit: &MutationPermit,
        dir: &str,
        run: &str,
        rel: &str,
        src: &str,
        id: &str,
        sealed: Vec<u8>,
    ) -> Result<()> {
        self.identity_memo.clear();
        let bytes = sealed.len().to_string();
        self.dedup_output("put", dir, &[run, rel, src, id, &bytes], Some(sealed))
            .map(|_| ())
    }

    /// Copy `/etc/security`, or a file of old password hashes in it, as `rel` of
    /// the private run directory `run` without reading those files, which must
    /// be empty.
    pub(crate) fn dedup_bare(
        &mut self,
        _permit: &MutationPermit,
        dir: &str,
        run: &str,
        rel: &str,
        src: &str,
    ) -> Result<()> {
        self.identity_memo.clear();
        self.dedup("bare", dir, &[run, rel, src]).map(|_| ())
    }

    /// Whether the program for files of this kind accepts `candidate` as `dest`
    /// (DESIGN §40.14). Changes nothing. The answer is one line per check:
    /// what was checked, the command and its result, separated by tabs.
    pub(crate) fn access_check(
        &mut self,
        kind: crate::fsaccess::Checked,
        candidate: &str,
        dest: &str,
    ) -> Result<Vec<String>> {
        self.access_run("check", &[kind.kind(), candidate, dest])
            .map(|(_, lines)| lines)
    }

    /// Put a staged sudoers file in place, check the real configuration and the
    /// access of the connecting account, and put the previous file back when a
    /// check fails: one process on the target. `Err` whose `changed` is not set:
    /// the destination is as it was.
    pub(crate) fn access_swap(
        &mut self,
        _permit: &MutationPermit,
        staged: &StagedObject,
        base: &str,
        present: Option<(u64, u64)>,
    ) -> Result<Vec<String>> {
        let present = present.map_or("-".to_string(), |(d, i)| format!("{d}:{i}"));
        let account = self.ex.sudo_account().unwrap_or_else(|| "-".to_string());
        let args = [
            staged.dir.as_str(),
            base,
            staged.staged.name.as_str(),
            staged.staged.payload_id.as_str(),
            &present,
            &account,
        ];
        self.access_run("swap", &args).map(|(_, lines)| lines)
    }

    fn access_run(&mut self, op: &str, rest: &[&str]) -> Result<(i32, Vec<String>)> {
        if self.identity.is_some() {
            return Err(SinterError::apply(
                "internal error: a file of root would be checked as a tree's account",
            ));
        }
        self.identity_memo.clear();
        let mut req = ExecRequest::new(crate::fsaccess::PROGRAM);
        req.args = crate::fsaccess::argv(op, rest);
        req.env = base_env();
        req.env.insert("HOME".to_string(), self.home_env());
        req.timeout_secs = BACKUP_COPY_TIMEOUT_SECS;
        let out = self.ex.run_mutating(&req, None)?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        let said = |tag: &str| {
            stderr
                .lines()
                .find_map(|l| l.strip_prefix(tag))
                .map(crate::diff::sanitize_line)
        };
        match out.completion {
            Completion::Exited(0) => Ok((
                0,
                String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .map(str::to_string)
                    .collect(),
            )),
            Completion::Exited(crate::fsaccess::EXIT_REJECT) => Err(SinterError::apply(
                said("REJECT: ").unwrap_or_else(|| "the check did not run".to_string()),
            )),
            Completion::Exited(crate::fsaccess::EXIT_PUT_BACK) => Err(SinterError::apply(format!(
                "{}; the previous state was put back",
                said("PUTBACK: ").unwrap_or_else(|| "a check failed".to_string())
            ))),
            _ if op == "check" => Err(SinterError::apply("the check did not complete")),
            Completion::Exited(crate::fsaccess::EXIT_UNWRITTEN) => Err(SinterError::apply(format!(
                "{}; look at the disk of the host",
                said("UNWRITTEN: ").unwrap_or_else(|| "the disk did not confirm the replacement".to_string())
            ))
            .changed()),
            Completion::Exited(_) => Err(SinterError::apply(format!(
                "{}; the previous file could NOT be put back: look at it now, over a connection that is still open",
                said("STUCK: ").unwrap_or_else(|| "the replacement did not end as it should".to_string())
            ))
            .changed()),
            Completion::Signaled(_) | Completion::Indeterminate { .. } => {
                Err(SinterError::indeterminate(
                    "the answer of the replacement was lost: the new file or the previous one is in place; look at it before anything else",
                )
                .changed())
            }
        }
    }

    /// How many plaintext copies of a path the store holds, and the first.
    /// Read-only.
    pub(crate) fn dedup_plain(&mut self, dir: &str, rel: &str) -> Result<(u64, String)> {
        let answer = self.dedup("plain", dir, &[rel])?;
        let (n, first) = answer.split_once(' ').unwrap_or((&answer, ""));
        match n.parse() {
            Ok(n) => Ok((n, first.to_string())),
            Err(_) => Err(SinterError::apply(
                "the backup store gave an unknown answer",
            )),
        }
    }

    /// Every copy of a path (`-`: of all) as the records of the script's `list`.
    /// Read-only.
    pub(crate) fn dedup_list(&mut self, dir: &str, path: &str) -> Result<Vec<String>> {
        let out = self
            .dedup_output("list", dir, &[path], None)
            .map_err(|mut e| {
                if e.message.contains("answer is too long") {
                    e.message = "the store holds more copies than one list can show; name a path"
                        .to_string();
                }
                e
            })?;
        Ok(out
            .split(|b| *b == 0)
            .filter(|r| !r.is_empty())
            .map(|r| String::from_utf8_lossy(r).to_string())
            .collect())
    }

    /// Put every attribute of `src` on the staged file `dest`, not its content.
    pub(crate) fn copy_attributes(
        &mut self,
        _permit: &MutationPermit,
        src: &str,
        dest: &str,
    ) -> Result<()> {
        self.identity_memo.clear();
        let args = [
            "--attributes-only",
            "--preserve=all",
            "--no-dereference",
            "--no-target-directory",
            "--",
            src,
            dest,
        ];
        self.run_argv_ok_mutating("/bin/cp", &args.map(str::to_string))
            .map(|_| ())
    }

    /// The owner and group of a staged link itself.
    pub(crate) fn set_link_owner(
        &mut self,
        _permit: &MutationPermit,
        path: &str,
        uid: u32,
        gid: u32,
    ) -> Result<()> {
        self.identity_memo.clear();
        let args = ["-h", "--", &format!("{uid}:{gid}"), path].map(str::to_string);
        self.run_argv_ok_mutating("/bin/chown", &args).map(|_| ())
    }

    /// The modification time (as `stat` prints it) of a staged object itself.
    pub(crate) fn set_mtime(
        &mut self,
        _permit: &MutationPermit,
        path: &str,
        time: &str,
    ) -> Result<()> {
        self.identity_memo.clear();
        let args = ["-h", "-m", "-d", time, "--", path].map(str::to_string);
        self.run_argv_ok_mutating("/usr/bin/touch", &args)
            .map(|_| ())
    }

    /// Read a regular file of `size` bytes into memory that is cleared when it
    /// is dropped, without following a link: for the controller to encrypt, or
    /// to open an encrypted copy.
    /// More than `max` bytes are refused.
    pub(crate) fn read_private(
        &mut self,
        path: &str,
        size: u64,
        max: usize,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let size = usize::try_from(size)
            .ok()
            .filter(|s| *s <= max)
            .ok_or_else(|| {
                SinterError::apply(format!(
                    "the file is larger than {max} bytes, the most that passes through the controller"
                ))
            })?;
        let mut sink = crate::executor::SecretSink::new(size, max)?;
        let args = [
            format!("if={path}"),
            "iflag=nofollow,nonblock".to_string(),
            format!("bs={}", size + 1),
            "count=1".to_string(),
            "status=none".to_string(),
        ];
        let mut req = self.argv_request("/usr/bin/dd", &args, true);
        req.timeout_secs = BACKUP_COPY_TIMEOUT_SECS;
        let run = self.ex.read_private(&req, &mut sink)?;
        match run.completion {
            Completion::Exited(0) if !run.overflow && sink.len() == size => {
                Ok(sink.into_zeroizing())
            }
            Completion::Exited(0) => Err(SinterError::apply(
                "the file changed while it was being read",
            )),
            _ => Err(SinterError::apply("the file could not be read")),
        }
    }

    /// Publish the staged copy of `rel` unless it is the same as the last
    /// backup; `false` when the two could not be compared in full. `source` is
    /// the regular file it was copied from and the target's time before that;
    /// `recipients` marks an encrypted copy.
    pub(crate) fn dedup_settle(
        &mut self,
        _permit: &MutationPermit,
        dir: &str,
        stage: &str,
        rel: &str,
        source: Option<(&str, &str)>,
        recipients: Option<&str>,
    ) -> Result<(Settled, bool)> {
        self.identity_memo.clear();
        let mut rest = vec![stage, rel];
        rest.extend(source.iter().flat_map(|(path, clock)| [*path, *clock]));
        rest.extend(recipients);
        let answer = self.dedup("settle", dir, &rest)?;
        let mut w = answer.split_whitespace();
        let (what, suffix, note) = (w.next(), w.next(), w.next());
        // The suffix becomes part of a path in the report: only its own form.
        let suffix = suffix.filter(|s| {
            s.len() >= 16
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || b == b'-' || b == b'Z')
        });
        let settled = match (what, suffix) {
            (Some("NEW"), _) => Settled::New,
            (Some("UNCHANGED"), _) => Settled::Unchanged,
            (Some("UPDATED"), Some(s)) => Settled::Updated(s.to_string()),
            (Some("OLDER"), Some(s)) => Settled::Older(s.to_string()),
            _ => {
                return Err(SinterError::apply(
                    "the backup store gave an unknown answer",
                ))
            }
        };
        Ok((settled, note.is_none()))
    }

    /// Remove the working directory of this run from a host's directory.
    pub(crate) fn dedup_drop(
        &mut self,
        _permit: &MutationPermit,
        dir: &str,
        stage: &str,
    ) -> Result<()> {
        self.leave_tree();
        self.identity_memo.clear();
        self.dedup("drop", dir, &[stage]).map(|_| ())
    }

    /// Forget the tree identity the last parent walk settled. The operations that
    /// follow are the invocation's own.
    pub(crate) fn leave_tree(&mut self) {
        self.identity = None;
    }

    /// Hard link count of a regular file, observed as the current identity.
    pub(crate) fn hard_links(&mut self, path: &str) -> Result<u64> {
        self.stat_nlink(path)
    }

    /// Copy one regular file out of another account's tree into a private run
    /// directory: read as the account, written as root (DESIGN §40.7, the fixed
    /// script `fsbackup`). The invocation's identity must already be its own.
    pub(crate) fn backup_tree_copy(
        &mut self,
        _permit: &MutationPermit,
        tree: &TreeIdentity,
        src: &str,
        dest: &str,
        acl: bool,
    ) -> Result<()> {
        if self.identity.is_some() {
            return Err(SinterError::apply(
                "internal error: the backup store would be written as the tree's account",
            ));
        }
        self.identity_memo.clear();
        let mut req = ExecRequest::new(crate::fsbackup::PROGRAM);
        req.args = crate::fsbackup::argv(tree.uid, tree.gid, src, dest, acl);
        req.env = base_env();
        req.env.insert("HOME".to_string(), self.home_env());
        req.timeout_secs = BACKUP_COPY_TIMEOUT_SECS;
        let out = self.ex.run_mutating(&req, None)?;
        match out.completion {
            Completion::Exited(0) => {
                let text = String::from_utf8_lossy(&out.stdout);
                if text.starts_with("OK ") {
                    Ok(())
                } else {
                    Err(SinterError::apply(
                        "the copy reported no result; the backup copy may be incomplete",
                    ))
                }
            }
            Completion::Exited(c) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let reason = stderr
                    .lines()
                    .find_map(|l| l.strip_prefix("REJECT: "))
                    .map(str::to_string);
                let setpriv = stderr.contains("setpriv");
                Err(SinterError::apply(match reason {
                    Some(r) => format!("refused: {}", crate::diff::sanitize_line(&r)),
                    None if setpriv => "setpriv from util-linux is required to read a file as the \
                                        account of its directory tree"
                        .to_string(),
                    None => format!("copy failed (exit {c})"),
                }))
            }
            Completion::Signaled(s) => Err(SinterError::apply(format!(
                "copy terminated by signal {s}; the backup copy may be incomplete"
            ))),
            Completion::Indeterminate { reason, .. } => Err(SinterError::apply(format!(
                "copy did not complete ({reason}); the backup copy may be incomplete"
            ))),
        }
    }

    pub fn rmdir(&mut self, _permit: &MutationPermit, path: &str) -> Result<()> {
        self.identity_memo.clear();
        self.run_argv_ok_mutating("/bin/rmdir", &["--".to_string(), path.to_string()])?;
        Ok(())
    }

    /// Whether the directory `path` has any entry, observed read-only with
    /// `find <path> -mindepth 1 -maxdepth 1 -print -quit`, which prints at
    /// most one name. `None` when the answer is not a clean one (a non-zero
    /// exit, a diagnostic): the caller must not guess.
    pub fn dir_has_entries(&mut self, path: &str) -> Result<Option<bool>> {
        let args: Vec<String> = [path, "-mindepth", "1", "-maxdepth", "1", "-print", "-quit"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let out = self.run_argv("/usr/bin/find", &args)?;
        Ok(match out.completion {
            Completion::Exited(0) if out.stderr.is_empty() => Some(!out.stdout.is_empty()),
            _ => None,
        })
    }

    /// Remove a file only if it is the exact object we created (regular file).
    pub fn remove_file(&mut self, _permit: &MutationPermit, path: &str) -> Result<()> {
        self.identity_memo.clear();
        self.run_argv_ok_mutating(
            "/bin/rm",
            &["-f".to_string(), "--".to_string(), path.to_string()],
        )?;
        Ok(())
    }

    /// Remove a symlink only, refusing to follow it.
    pub fn remove_symlink(&mut self, _permit: &MutationPermit, path: &str) -> Result<()> {
        self.identity_memo.clear();
        self.run_argv_ok_mutating(
            "/bin/rm",
            &["-f".to_string(), "--".to_string(), path.to_string()],
        )?;
        Ok(())
    }

    pub fn symlink(
        &mut self,
        _permit: &MutationPermit,
        target: &str,
        link_path: &str,
    ) -> Result<()> {
        self.identity_memo.clear();
        if target.contains('\0') {
            return Err(SinterError::schema(
                "symlink target may not contain NUL bytes",
            ));
        }
        // Target may be derived from sensitive values; never log raw argv.
        // `-T`: the link path is a name, never a directory to create the link
        // in. Without it, a symlink to a directory that someone put at
        // `link_path` in a shared directory would make the link appear inside
        // that directory. An existing `link_path` is an error (`EEXIST`).
        self.run_argv_ok_mutating_sensitive(
            "/bin/ln",
            &[
                "-sT".to_string(),
                "--".to_string(),
                target.to_string(),
                link_path.to_string(),
            ],
            true,
        )?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // FS-2: staging, publication and discard by the fixed staging script
    // -----------------------------------------------------------------------

    /// Run one step of the fixed staging script (`crate::fsstage`) as the
    /// identity the current walk settled (the invocation's own, or the tree
    /// account's). One process per step: the script opens the directory and the
    /// staging directory once and keeps working on them.
    fn fsstage_run(
        &mut self,
        op_args: Vec<String>,
        stdin: Option<Vec<u8>>,
        sensitive: bool,
    ) -> Result<Output> {
        self.fsstage_run_within(op_args, stdin, sensitive, None)
    }

    fn fsstage_run_within(
        &mut self,
        op_args: Vec<String>,
        stdin: Option<Vec<u8>>,
        sensitive: bool,
        timeout_secs: Option<u64>,
    ) -> Result<Output> {
        let args = crate::fsstage::argv(&op_args);
        self.fixed_script_run(args, stdin, sensitive, timeout_secs)
    }

    /// Run a fixed script that changes something, as the account that owns the
    /// place it works in.
    fn fixed_script_run(
        &mut self,
        args: Vec<String>,
        stdin: Option<Vec<u8>>,
        sensitive: bool,
        timeout_secs: Option<u64>,
    ) -> Result<Output> {
        self.identity_memo.clear();
        let mut req = self.argv_request(crate::fsstage::PROGRAM, &args, sensitive);
        req.stdin = stdin;
        if let Some(t) = timeout_secs {
            req.timeout_secs = t;
        }
        let out = self.ex.run_mutating(&req, None)?;
        if self.identity.is_some()
            && matches!(out.completion, Completion::Exited(126 | 127))
            && String::from_utf8_lossy(&out.stderr).contains("setpriv")
        {
            return Err(SinterError::apply(format!(
                "target operation {} could not run as the account that owns the directory: {} \
                 (setpriv from util-linux is required to operate inside another account's \
                 directory; install it, or use a location outside that directory)",
                if sensitive { "[redacted]" } else { "staging" },
                Self::fsstage_diagnostic(&out, sensitive || self.redact)
            )));
        }
        Ok(out)
    }

    /// The first line of a diagnostic, for a message. A sensitive step names
    /// nothing the target said.
    fn fsstage_diagnostic(out: &Output, sensitive: bool) -> String {
        if sensitive {
            return "details withheld: sensitive resource".to_string();
        }
        let text = String::from_utf8_lossy(&out.stderr);
        let line = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
        crate::diff::sanitize_line(line.trim())
    }

    /// Stage a regular file: a private directory beside the final path holding
    /// the content, with owner, mode and extended attributes already applied
    /// (one script call, content on its standard input). `for_path` is the final
    /// path, for the messages of the owner rules.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stage_file(
        &mut self,
        _permit: &MutationPermit,
        dir: &str,
        for_path: &str,
        bytes: &[u8],
        mode: u32,
        uid: u32,
        gid: u32,
        xattrs: &[(String, String)],
    ) -> Result<StageStep> {
        let content = StagedContent::Bytes(bytes);
        let out = self.stage_content(dir, for_path, content, mode, uid, gid, xattrs)?;
        self.staged_answer(dir, &out, false)
    }

    /// [`Self::stage_file`] with content the target downloads itself and
    /// checks (`crate::fetch`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stage_fetch(
        &mut self,
        _permit: &MutationPermit,
        dir: &str,
        for_path: &str,
        fetch: &crate::fetch::Fetch,
        mode: u32,
        uid: u32,
        gid: u32,
        xattrs: &[(String, String)],
    ) -> Result<std::result::Result<StageStep, NotFetched>> {
        let content = StagedContent::Fetch(fetch);
        let out = self.stage_content(dir, for_path, content, mode, uid, gid, xattrs)?;
        if out.completion == Completion::Exited(crate::fsstage::EXIT_NOT_FETCHED) {
            return Ok(Err(NotFetched {
                why: crate::fetch::failure(&crate::fsstage::not_fetched(&out), fetch),
                cleanup: crate::fsstage::parse_cleanup(&out),
            }));
        }
        self.staged_answer(dir, &out, false).map(Ok)
    }

    #[allow(clippy::too_many_arguments)]
    fn stage_content(
        &mut self,
        dir: &str,
        for_path: &str,
        content: StagedContent<'_>,
        mode: u32,
        uid: u32,
        gid: u32,
        xattrs: &[(String, String)],
    ) -> Result<Output> {
        if dir.contains('\0') || for_path.contains('\0') {
            return Err(SinterError::schema("path may not contain NUL bytes"));
        }
        if let Some(e) = self.tree_owner_conflict(for_path, Some(uid), None) {
            return Err(e);
        }
        if let Some(e) = self.shared_owner_conflict(for_path, Some(uid)) {
            return Err(e);
        }
        let op = match content {
            StagedContent::Bytes(_) => "stage",
            StagedContent::Fetch(_) => "fetch",
        };
        let mut a = vec![
            op.to_string(),
            dir.to_string(),
            "-".to_string(),
            mode_to_string(mode),
            uid.to_string(),
            gid.to_string(),
            // An existing file brings its label among the attributes.
            if xattrs.iter().any(|(n, _)| n == "security.selinux") {
                "-".to_string()
            } else {
                new_label(for_path)
            },
        ];
        if let StagedContent::Fetch(f) = content {
            a.extend([
                f.url.clone(),
                f.sha256.clone(),
                f.max_bytes.to_string(),
                f.seconds.to_string(),
            ]);
        }
        for (name, value) in xattrs {
            a.push(name.clone());
            a.push(value.clone());
        }
        match content {
            StagedContent::Bytes(bytes) => self.fsstage_run(a, Some(bytes.to_vec()), false),
            // The script ends the transfer itself; this limit is for a target
            // that no longer answers, and leaves time to digest a large file.
            StagedContent::Fetch(f) => {
                self.fsstage_run_within(a, None, self.redact, Some(f.seconds + 300))
            }
        }
    }

    /// Stage a symlink (`ln -s` inside the private directory). The target may be
    /// derived from a sensitive value, so the step is recorded redacted.
    /// `replaces`: the link at `for_path` is replaced, and its label is kept.
    pub(crate) fn stage_link(
        &mut self,
        _permit: &MutationPermit,
        for_path: &str,
        target: &str,
        replaces: bool,
    ) -> Result<StageStep> {
        let (dir, _) = parent_and_name(for_path);
        let dir = dir.as_str();
        if dir.contains('\0') || target.contains('\0') {
            return Err(SinterError::schema(
                "symlink target may not contain NUL bytes",
            ));
        }
        let a = vec![
            "stagelink".to_string(),
            dir.to_string(),
            "-".to_string(),
            target.to_string(),
            if replaces {
                kept_label(for_path)
            } else {
                new_label(for_path)
            },
        ];
        let out = self.fsstage_run(a, None, true)?;
        self.staged_answer(dir, &out, true)
    }

    /// After another program wrote to a staged file (`cp -a` of a backup copy
    /// brings the label of the copy): its label for `for_path` once more, and
    /// its content on the disk.
    pub(crate) fn settle_staged(
        &mut self,
        _permit: &MutationPermit,
        staged: &StagedObject,
        for_path: &str,
        replaces: bool,
    ) -> Result<()> {
        let a = vec![
            "settle".to_string(),
            staged.dir.clone(),
            "-".to_string(),
            staged.staged.name.clone(),
            staged.staged.group.clone(),
            staged.staged.dir_id.clone(),
            staged.staged.payload_id.clone(),
            if replaces {
                kept_label(for_path)
            } else {
                new_label(for_path)
            },
        ];
        let out = self.fsstage_run(a, None, staged.sensitive)?;
        let text = String::from_utf8_lossy(&out.stdout);
        let label = text
            .strip_prefix("LABEL:")
            .and_then(|l| crate::fslabel::Label::parse(l.trim_end()));
        match (&out.completion, label) {
            (Completion::Exited(0), Some(l)) => {
                self.note_label(&l);
                Ok(())
            }
            (Completion::Indeterminate { reason, .. }, _) => {
                Err(SinterError::indeterminate(reason.clone()))
            }
            _ => Err(SinterError::apply(format!(
                "the staged file could not be finished: {}",
                Self::fsstage_diagnostic(&out, staged.sensitive || self.redact)
            ))),
        }
    }

    /// Make the directory `path` from an archive on the target. Nothing may be
    /// at `path`; it appears in one step, complete.
    pub(crate) fn unpack(
        &mut self,
        _permit: &MutationPermit,
        path: &str,
        u: &crate::unpack::Unpack,
        mode: u32,
        uid: u32,
        gid: u32,
    ) -> Result<UnpackStep> {
        let (dir, base) = match path.rsplit_once('/') {
            Some(("", b)) => ("/", b),
            Some((d, b)) => (d, b),
            None => return Err(SinterError::schema("path must be absolute")),
        };
        let mut args: Vec<String> = ["-c", crate::unpack::SCRIPT, "sh", "unpack", dir, "-", base]
            .iter()
            .map(|s| s.to_string())
            .collect();
        args.extend([
            u.archive.clone(),
            u.sha256.clone(),
            u.kind.to_string(),
            u8::from(u.strip_top).to_string(),
            u.max_bytes.to_string(),
            u.max_entries.to_string(),
            u.seconds.to_string(),
            mode_to_string(mode),
            uid.to_string(),
            gid.to_string(),
        ]);
        // The script ends the unpacking itself; the rest is for copying,
        // reading back and a target that no longer answers.
        let limit = Some(u.seconds + 900);
        let out = self.fixed_script_run(args, None, self.redact, limit)?;
        let (word, left) = crate::unpack::answer(&String::from_utf8_lossy(&out.stdout));
        let remains = if left {
            " (a directory .sinter-unpack.* remains beside it)"
        } else {
            ""
        };
        match out.completion {
            Completion::Exited(0) if word == "done" => {
                self.note_label(&crate::unpack::label(&String::from_utf8_lossy(&out.stdout)));
                Ok(UnpackStep::Done)
            }
            Completion::Exited(crate::unpack::EXIT_NOT_UNPACKED) => Ok(UnpackStep::NotUnpacked(
                format!("{}{remains}", crate::unpack::failure(&word, u)),
            )),
            Completion::Exited(crate::fsstage::EXIT_REJECT) => Ok(UnpackStep::NotUnpacked(
                crate::fsstage::reject_reason(&out)
                    .unwrap_or_else(|| "the place could not be proven".to_string()),
            )),
            Completion::Indeterminate { ref reason, .. } => {
                Err(SinterError::indeterminate(reason.clone()))
            }
            _ => Err(SinterError::indeterminate(format!(
                "a step of the unpacking failed: {}{remains}",
                Self::fsstage_diagnostic(&out, self.redact)
            ))),
        }
    }

    /// Whether the directory at `path` is the unpacked archive. Reads the
    /// whole tree, changes nothing.
    pub(crate) fn unpacked(
        &mut self,
        path: &str,
        u: &crate::unpack::Unpack,
        mode: u32,
        uid: u32,
        gid: u32,
    ) -> Result<crate::unpack::Found> {
        let mut args: Vec<String> = ["-c", crate::unpack::SCRIPT, "sh", "check", path, &u.sha256]
            .iter()
            .map(|s| s.to_string())
            .collect();
        args.extend([
            u8::from(u.strip_top).to_string(),
            mode_to_string(mode),
            uid.to_string(),
            gid.to_string(),
        ]);
        let mut req = self.argv_request(crate::fsstage::PROGRAM, &args, self.redact);
        req.timeout_secs = req.timeout_secs.max(u.seconds);
        let out = self.ex.run(&req)?;
        let (word, _) = crate::unpack::answer(&String::from_utf8_lossy(&out.stdout));
        let known = match out.completion {
            Completion::Exited(0) => crate::unpack::found(&word),
            _ => None,
        };
        known.ok_or_else(|| {
            SinterError::apply(if self.redact {
                "the unpacked directory could not be compared (details withheld: sensitive resource)".to_string()
            } else {
                format!("{path} could not be compared with what was unpacked: not every part of it could be read")
            })
        })
    }

    fn staged_answer(&mut self, dir: &str, out: &Output, sensitive: bool) -> Result<StageStep> {
        match out.completion {
            Completion::Exited(0) => match crate::fsstage::parse_staged(out) {
                Some(staged) => {
                    self.note_label(&staged.label);
                    Ok(StageStep::Staged(StagedObject {
                        dir: dir.to_string(),
                        staged,
                        link: sensitive,
                        sensitive,
                    }))
                }
                None => Err(SinterError::apply(
                    "staging gave an answer that was not understood; a stray .sinter-stage.* \
                     directory may remain beside the file",
                )),
            },
            Completion::Exited(c) if c == crate::fsstage::EXIT_REJECT => Ok(StageStep::Rejected(
                crate::fsstage::reject_reason(out)
                    .unwrap_or_else(|| "the staging directory could not be proven".to_string()),
            )),
            Completion::Exited(c) => {
                let cleanup = crate::fsstage::parse_cleanup(out);
                Err(SinterError::apply(format!(
                    "staging failed (exit {}): {} ({})",
                    c,
                    Self::fsstage_diagnostic(out, sensitive || self.redact),
                    if cleanup.is_clean() {
                        "staging cleanup succeeded".to_string()
                    } else {
                        format!("staging cleanup failed: {}", cleanup.describe())
                    }
                )))
            }
            Completion::Signaled(s) => Err(SinterError::indeterminate(format!(
                "staging was terminated by signal {}; a stray .sinter-stage.* directory may remain",
                s
            ))),
            Completion::Indeterminate { ref reason, .. } => {
                Err(SinterError::indeterminate(reason.clone()))
            }
        }
    }

    /// Give the staged object its final name `base` in the directory it was
    /// staged in: `New` only if nothing is there (`ln -T`), `Replace` by a
    /// rename (`mv -T -f`), then remove the staging directory. Whether the name
    /// was published and what became of the staging directory are reported
    /// separately (see [`PublishStep`]); a cleanup that fails never changes the
    /// first.
    pub(crate) fn publish_staged(
        &mut self,
        permit: &MutationPermit,
        staged: &StagedObject,
        kind: PublishKind,
        base: &str,
    ) -> Result<PublishStep> {
        if base.contains('\0') {
            return Err(SinterError::schema("path may not contain NUL bytes"));
        }
        // Controlled failure injection in the publication step (replace only,
        // as the rename was the only step they ever covered).
        if kind == PublishKind::Replace {
            if self.fault() == Some("rename_fail") {
                let cleanup = self.discard_staged(permit, staged);
                return Ok(PublishStep::NotPublished {
                    cleanup,
                    why: "injected rename failure".to_string(),
                });
            }
            if self.fault() == Some("rename_indeterminate") {
                return Err(SinterError::indeterminate("injected rename indeterminate"));
            }
        }
        let a = vec![
            "publish".to_string(),
            match kind {
                PublishKind::New => "new".to_string(),
                PublishKind::Replace => "replace".to_string(),
            },
            if staged.link { "link" } else { "file" }.to_string(),
            staged.dir.clone(),
            "-".to_string(),
            staged.staged.name.clone(),
            staged.staged.group.clone(),
            staged.staged.dir_id.clone(),
            staged.staged.payload_id.clone(),
            base.to_string(),
        ];
        let out = self.fsstage_run(a, None, staged.sensitive)?;
        match out.completion {
            Completion::Exited(c @ (0 | 5)) => {
                let mut cleanup = crate::fsstage::parse_cleanup(&out);
                // The two answers must agree: 5 means a second name remains or
                // the state is unknown; 0 means neither. Anything else is not
                // trusted.
                if (c == 5) != cleanup.needs_attention() {
                    cleanup = Cleanup::Unknown;
                }
                // Controlled injection: the staging could not be removed.
                if self.fault() == Some("cleanup_stage") {
                    cleanup = Cleanup::LinkRemains(staged.path());
                }
                if kind == PublishKind::Replace
                    && self.fault() == Some("rename_success_then_abnormal")
                {
                    return Err(SinterError::indeterminate(
                        "injected abnormal completion after successful rename",
                    )
                    .changed());
                }
                Ok(PublishStep::Published(cleanup))
            }
            Completion::Exited(c) if c == crate::fsstage::EXIT_REJECT => Ok(PublishStep::Rejected(
                crate::fsstage::reject_reason(&out)
                    .unwrap_or_else(|| "the staging directory could not be proven".to_string()),
            )),
            // Only the script's own "publication failed" code proves that the
            // name was not published (it is returned right after the failed
            // `ln -T` / `mv -T`, before anything else can have happened).
            Completion::Exited(c) if c == crate::fsstage::EXIT_PUBLISH_FAILED => {
                Ok(PublishStep::NotPublished {
                    cleanup: crate::fsstage::parse_cleanup(&out),
                    why: format!(
                        "exit {}: {}",
                        c,
                        Self::fsstage_diagnostic(&out, staged.sensitive || self.redact)
                    ),
                })
            }
            // Any other exit may follow a successful `ln` / `mv` (the script
            // failed afterwards), so the name may exist: not a failure before
            // publication, and not something to clean up by guessing.
            Completion::Exited(c) => {
                let said = Self::fsstage_diagnostic(&out, staged.sensitive || self.redact);
                Err(SinterError::indeterminate(format!(
                    "publication ended with an unexpected exit {}; the file may have been \
                     published and a stray .sinter-stage.* directory may remain{}",
                    c,
                    if said.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", said)
                    }
                )))
            }
            // Dispatched, then lost: whether the name exists is unknown, and a
            // cleanup now could destroy the evidence.
            Completion::Signaled(s) => Err(SinterError::indeterminate(format!(
                "publication was terminated by signal {}",
                s
            ))),
            Completion::Indeterminate { reason, .. } => Err(SinterError::indeterminate(reason)),
        }
    }

    /// Remove a staging directory that was never published: its payload, then
    /// the directory, by name only where the directory it lives in cannot be
    /// changed by others (otherwise it is left and reported). Never reports a
    /// success it did not prove.
    pub(crate) fn discard_staged(
        &mut self,
        _permit: &MutationPermit,
        staged: &StagedObject,
    ) -> Cleanup {
        if matches!(
            self.fault(),
            Some("cleanup_stage") | Some("symlink_drift_cleanup_fail")
        ) {
            return Cleanup::LinkRemains(staged.path());
        }
        let a = vec![
            "discard".to_string(),
            staged.dir.clone(),
            "-".to_string(),
            staged.staged.name.clone(),
            staged.staged.group.clone(),
            staged.staged.dir_id.clone(),
        ];
        match self.fsstage_run(a, None, staged.sensitive) {
            Ok(out) => match out.completion {
                // C-06: the exit code and the CLEANUP line must agree.
                Completion::Exited(c @ (0 | 5)) => crate::fsstage::agreed_cleanup(c, &out),
                _ => Cleanup::Unknown,
            },
            Err(_) => Cleanup::Unknown,
        }
    }

    /// A link where nothing is. On a host with SELinux labels it is staged,
    /// so that it has the type of the policy before it has its name; where
    /// staging is refused (a setgid directory) it is made in place and keeps
    /// the type of its directory. The note is a staging directory left behind.
    pub(crate) fn symlink_new(
        &mut self,
        permit: &MutationPermit,
        target: &str,
        link_path: &str,
    ) -> Result<Option<String>> {
        if !self.labels {
            return self.symlink(permit, target, link_path).map(|()| None);
        }
        let staged = match self.stage_link(permit, link_path, target, false)? {
            StageStep::Staged(s) => s,
            StageStep::Rejected(_) => {
                self.symlink(permit, target, link_path)?;
                self.label_notes.push(
                    "the link has the SELinux type of its directory: it could not be prepared beside its place (audit compares the type)".to_string(),
                );
                return Ok(None);
            }
        };
        let (_, name) = parent_and_name(link_path);
        match self.publish_staged(permit, &staged, PublishKind::New, &name)? {
            PublishStep::Published(c) if c.needs_attention() => Err(SinterError::apply(format!(
                "the link was made, but {}",
                c.describe()
            ))
            .changed()),
            PublishStep::Published(c) => Ok((!c.is_clean()).then(|| c.describe())),
            PublishStep::NotPublished { why, cleanup } => Err(SinterError::apply(format!(
                "the link was not made: {why} ({})",
                cleanup.describe()
            ))),
            PublishStep::Rejected(why) => {
                Err(SinterError::apply(format!("the link was not made: {why}")))
            }
        }
    }

    /// Atomically replace a symlink: the new link is staged privately, then
    /// renamed over the old one, then the staging directory is removed.
    ///
    /// Publication state and cleanup state are separate facts. Cleanup must
    /// never rewrite whether the destination was published. `Ok(Some(note))`
    /// is a published link with a harmless empty staging directory left.
    pub fn symlink_replace(
        &mut self,
        permit: &MutationPermit,
        target: &str,
        link_path: &str,
        observed: &Stat,
    ) -> Result<Option<String>> {
        self.identity_memo.clear();
        let (_, name) = parent_and_name(link_path);
        let staged = match self.stage_link(permit, link_path, target, true)? {
            StageStep::Staged(s) => s,
            StageStep::Rejected(reason) => {
                return Err(SinterError::apply(format!(
                    "cannot replace the link: staged publication was refused: {}",
                    reason
                )))
            }
        };
        let checked = (|| -> Result<()> {
            if self.fault() == Some("symlink_drift_before_publish")
                || self.fault() == Some("symlink_drift_cleanup_fail")
            {
                self.remove_symlink(permit, link_path)?;
                self.symlink(permit, "/sinter-injected-drift", link_path)?;
            }
            let current = self.inspect(link_path)?;
            if !same_identity(observed, &current) {
                return Err(SinterError::apply(format!(
                    "target drift detected at {} before symlink publication",
                    link_path
                )));
            }
            Ok(())
        })();
        if let Err(mut e) = checked {
            // Nothing was published: take the staging down, and keep the
            // original failure as it was.
            if e.kind != crate::error::ErrorKind::Indeterminate {
                let cleanup = self.discard_staged(permit, &staged);
                if !cleanup.is_clean() {
                    e.message = format!("{} (staging cleanup: {})", e.message, cleanup.describe());
                }
            }
            return Err(e);
        }
        match self.publish_staged(permit, &staged, PublishKind::Replace, &name)? {
            PublishStep::Published(mut cleanup) => {
                // Controlled injection of a cleanup that failed or is unknown.
                if self.fault() == Some("symlink_cleanup_fail") {
                    cleanup = Cleanup::LinkRemains(staged.path());
                } else if self.fault() == Some("symlink_cleanup_rm_indeterminate") {
                    cleanup = Cleanup::Unknown;
                }
                match cleanup {
                    Cleanup::Clean => Ok(None),
                    Cleanup::Left(p) => Ok(Some(format!(
                        "symlink published; {}",
                        Cleanup::Left(p).describe()
                    ))),
                    Cleanup::LinkRemains(p) => Err(SinterError::apply(format!(
                        "symlink published but staging cleanup failed: {}",
                        Cleanup::LinkRemains(p).describe()
                    ))
                    .changed()),
                    Cleanup::Unknown => Err(SinterError::indeterminate(
                        "symlink published but staging cleanup completion is unknown",
                    )
                    .changed()),
                }
            }
            PublishStep::NotPublished { cleanup, why } => Err(SinterError::apply(format!(
                "the link could not be replaced: {} (staging cleanup {})",
                why,
                if cleanup.is_clean() {
                    "succeeded".to_string()
                } else {
                    format!("failed: {}", cleanup.describe())
                }
            ))),
            PublishStep::Rejected(reason) => Err(SinterError::apply(format!(
                "the link could not be replaced: staged publication was refused: {} (a stray \
                 .sinter-stage.* directory may remain)",
                reason
            ))),
        }
    }

    pub fn resolve_uid(&mut self, spec: &str) -> Result<u32> {
        self.resolve_uid_sensitive(spec, false)
    }

    pub fn resolve_uid_sensitive(&mut self, spec: &str, sensitive: bool) -> Result<u32> {
        if let Ok(n) = spec.parse::<u32>() {
            return Ok(n);
        }
        self.memoized_getent_field("passwd", spec, 2, 7, "user", sensitive)
    }

    pub fn resolve_gid(&mut self, spec: &str) -> Result<u32> {
        self.resolve_gid_sensitive(spec, false)
    }

    pub fn resolve_gid_sensitive(&mut self, spec: &str, sensitive: bool) -> Result<u32> {
        if let Ok(n) = spec.parse::<u32>() {
            return Ok(n);
        }
        self.memoized_getent_field("group", spec, 2, 4, "group", sensitive)
    }

    pub fn primary_gid_of_uid(&mut self, uid: u32) -> Result<u32> {
        self.primary_gid_of_uid_sensitive(uid, false)
    }

    /// The primary gid of `uid`. A lookup made for a sensitive resource is
    /// redacted and bypasses the memo, like the owner and group lookups.
    pub fn primary_gid_of_uid_sensitive(&mut self, uid: u32, sensitive: bool) -> Result<u32> {
        self.memoized_getent_field("passwd", &uid.to_string(), 3, 7, "uid", sensitive)
    }

    /// [`Self::getent_field`] with the [`IdentityMemo`]: a repeat of a lookup
    /// that already succeeded, with no mutation in between, is answered
    /// without a target command. Failures are returned unchanged and never
    /// stored; sensitive lookups never touch the memo.
    fn memoized_getent_field(
        &mut self,
        database: &'static str,
        key: &str,
        field: usize,
        expected_fields: usize,
        what: &str,
        sensitive: bool,
    ) -> Result<u32> {
        if !sensitive {
            if let Some(v) = self.identity_memo.get(database, key, field) {
                return Ok(v);
            }
        }
        let before = self.nss_mismatches.len();
        let v = self.getent_field(database, key, field, expected_fields, what, sensitive)?;
        // A mismatched answer is never memoized: every lookup of that name
        // observes it again and records it again, so the warning cannot be
        // lost to the memo (OD-4 (c)).
        if !sensitive && self.nss_mismatches.len() == before {
            self.identity_memo.insert(database, key, field, v);
        }
        Ok(v)
    }

    /// Strict `getent <db> <key>` observation contract (IA-01): a complete,
    /// valid, single-line record whose field count is exactly the database's.
    /// A truncated capture, invalid bytes, a second record, or an entry whose
    /// shape does not match the database cannot identify the account and is an
    /// observation error rather than a guessed value.
    fn getent_field(
        &mut self,
        database: &str,
        key: &str,
        field: usize,
        expected_fields: usize,
        what: &str,
        sensitive: bool,
    ) -> Result<u32> {
        let out = self.run_argv_sensitivity(
            "/usr/bin/getent",
            &[database.to_string(), key.to_string()],
            sensitive,
        )?;
        let unknown = || {
            if sensitive {
                SinterError::apply(format!("unknown {} (value redacted)", what))
            } else {
                SinterError::apply(format!("unknown {}: {}", what, key))
            }
        };
        match out.completion {
            Completion::Exited(0) => {
                require_complete(&out, key)?;
                // A diagnostic next to the record makes the answer ambiguous.
                if !out.stderr.is_empty() {
                    return Err(SinterError::apply(format!(
                        "account lookup for {} returned an unexpected diagnostic",
                        if sensitive { "[redacted]" } else { key }
                    )));
                }
                let text = utf8_stream(&out.stdout, key)?;
                // getent terminates its single record with exactly one
                // newline; an unterminated capture, a second record, or any
                // surrounding whitespace is not the defined answer and is
                // never trimmed into one (RA2-01).
                let Some(line) = text.strip_suffix('\n') else {
                    return Err(unknown());
                };
                if line.is_empty() || line.contains('\n') || line.contains('\r') {
                    return Err(unknown());
                }
                let parts: Vec<&str> = line.split(':').collect();
                if parts.len() != expected_fields {
                    return Err(unknown());
                }
                let id = parts[field].parse::<u32>().map_err(|_| unknown())?;
                // v1.19.0 OD-4 (c): a lookup by name whose record carries a
                // different name (a directory service that ignores letter
                // case, an alias, ...) keeps its id unchanged (compatibility:
                // no case folding, no second lookup) and is recorded for a
                // warning. Lookups by number (primary gid of a uid) have no
                // name to compare.
                if key.parse::<u32>().is_err() && parts[0] != key {
                    self.nss_mismatches.push(NssNameMismatch {
                        kind: if database == "group" { "group" } else { "user" },
                        case_only: parts[0].eq_ignore_ascii_case(key),
                        specified: key.to_string(),
                        returned: parts[0].to_string(),
                        sensitive,
                    });
                }
                Ok(id)
            }
            Completion::Indeterminate { reason, .. } => Err(SinterError::indeterminate(format!(
                "account lookup for {} did not complete: {}",
                if sensitive { "[redacted]" } else { key },
                reason
            ))),
            _ => Err(unknown()),
        }
    }

    pub fn same_filesystem(&mut self, a: &str, b: &str) -> Result<bool> {
        let sa = self.inspect(a)?;
        let sb = self.inspect(b)?;
        if sa.kind == ObjKind::Absent || sb.kind == ObjKind::Absent {
            // Compare against the parent directory of the missing side.
            let (pa, _) = parent_and_name(a);
            let (pb, _) = parent_and_name(b);
            let sa = if sa.kind == ObjKind::Absent {
                self.inspect(&pa)?
            } else {
                sa
            };
            let sb = if sb.kind == ObjKind::Absent {
                self.inspect(&pb)?
            } else {
                sb
            };
            if sa.kind == ObjKind::Absent || sb.kind == ObjKind::Absent {
                return Ok(false);
            }
            return Ok(sa.dev == sb.dev);
        }
        Ok(sa.dev == sb.dev)
    }

    /// Check the parent-path trust boundary (DESIGN §23).
    ///
    /// On a target whose `getfacl` capability is absent (and when the pre-dispatch
    /// guard of [`TargetFs::batched_parent_walk_applies`] passes) the ancestors
    /// are observed with one `stat` batch followed, only if every record is
    /// acceptable, by one `getfattr` batch. Every other case runs the sequential
    /// walk unchanged. The choice is made before the first command is sent and a
    /// dispatched batch is never retried through the sequential walk.
    pub fn check_trusted_parents(&mut self, path: &str) -> Result<()> {
        self.check_trusted_parents_with(path, true)
    }

    /// The same walk, but a directory owned by another account is never
    /// accepted (no file operations as that account). For operations that
    /// cannot run inside another account's tree, such as the backup store.
    pub fn check_trusted_parents_strict(&mut self, path: &str) -> Result<()> {
        self.check_trusted_parents_with(path, false)
    }

    /// FS-3. The walk always runs as the invocation's own identity and clears
    /// any identity left by an earlier resource. If every ancestor is trusted
    /// (the rule of DESIGN §23) nothing else happens. If the invocation is
    /// root (a root login or `--sudo`) and the *first* untrusted ancestor is
    /// a plain directory of an unprivileged account (not group- or
    /// other-writable, no ACL, every ancestor above it trusted, none below it
    /// owned by a third account), the walk succeeds and the path is
    /// *inside that account's tree*: [`TargetFs::tree_identity`] is set and
    /// every later file operation runs as that account. Nothing in such a tree
    /// can then be used to make root write somewhere only root could.
    fn check_trusted_parents_with(&mut self, path: &str, allow_tree: bool) -> Result<()> {
        self.walk_ancestors(path, allow_tree)?;
        if self.shared_parent {
            // FS-2. The direct parent is a shared directory: other accounts
            // may create entries in it, so the entry itself is judged before
            // anything is read, changed or removed.
            self.entry_gate(path)?;
        }
        Ok(())
    }

    /// The walk over the ancestors only (DESIGN §23): it never looks at the
    /// path itself. On success `identity` is settled and `shared_parent` tells
    /// whether the direct parent is a shared directory.
    fn walk_ancestors(&mut self, path: &str, allow_tree: bool) -> Result<()> {
        let r = self.walk_ancestors_inner(path, allow_tree);
        match &r {
            Err(_) => {
                self.shared_parent = false;
                self.writable_parent = None;
            }
            Ok(()) => {
                if let Some(d) = &self.writable_parent {
                    // DESIGN §63: what is read of an entry in this directory
                    // from now on is read without following anything.
                    self.nofollow_dirs.insert(d.clone());
                    self.writable_used = Some(d.clone());
                }
            }
        }
        r
    }

    /// Record the verdict of `check_parent_stat` for one ancestor (both
    /// walks): the last ancestor, the direct parent, decides whether the path
    /// is in a shared directory (FS-2) or in a writable directory accepted
    /// under DESIGN §63 (which the entry gate then also judges).
    fn take_parent_verdict(&mut self, dir: &str, v: ParentVerdict) {
        self.shared_parent = v != ParentVerdict::Plain;
        self.writable_parent = (v == ParentVerdict::Writable).then(|| dir.to_string());
    }

    fn walk_ancestors_inner(&mut self, path: &str, allow_tree: bool) -> Result<()> {
        self.identity = None;
        self.shared_parent = false;
        self.writable_parent = None;
        self.parents_seen.clear();
        let mut tree: Option<(String, u32)> = None;
        let dirs = ancestor_dirs(path);
        if self.batched_parent_walk_applies(&dirs) {
            self.check_trusted_parents_batched(path, &dirs, &mut tree, allow_tree)?;
            return self.enter_tree(tree);
        }
        for dir in dirs {
            let st = self.inspect(&dir)?;
            let v = self.check_parent_stat(path, &dir, &st, &mut tree, allow_tree)?;
            self.take_parent_verdict(&dir, v);
            self.parents_seen.insert(dir.clone(), (st.uid, st.mode));
            // Effective writability cannot be proven from mode bits alone when
            // extended access metadata (ACLs) is present. If inspection cannot
            // be completed, fail closed rather than assume safety.
            let x = if self.fault.as_deref() == Some("uninspectable_parent") {
                Xattrs {
                    attrs: std::collections::BTreeMap::new(),
                    inspected: false,
                }
            } else {
                self.xattrs(&dir)?
            };
            self.check_parent_xattrs(&dir, &x)?;
        }
        self.enter_tree(tree)
    }

    /// FS-2. The entry gate for a path whose direct parent is a shared
    /// directory. Other accounts can create entries there, and an entry they
    /// own can be replaced by them at any moment, so the invocation never
    /// reads, changes or removes one. `lstat` only (a final symlink is never
    /// followed), run as the invocation (a shared directory is never inside
    /// another account's tree, so no identity is set):
    ///
    /// * absent: passes (a new entry is created exclusively, see
    ///   `link_noreplace`);
    /// * owned by a principal that is not trusted: refused;
    /// * a regular file with more than one hard link: refused (an account can
    ///   link a file it cannot read into a shared directory when the kernel
    ///   does not forbid it; reading or `chmod`-ing that name would reach the
    ///   other file).
    ///
    /// The `Stat` it returns is that `lstat`: the metadata of the entry that was
    /// judged. An entry owned by a trusted principal cannot be removed, renamed
    /// or replaced by anyone else in a sticky directory, so what passes here
    /// stays the same object until the invocation changes it.
    ///
    /// A present entry that passes is recorded for the resource being handled
    /// (see `IdentityMemo::gated`): a read of it in a directory others can
    /// write to must see that very object.
    pub(crate) fn entry_gate(&mut self, path: &str) -> Result<Stat> {
        self.identity_memo.gated.remove(path);
        let st = self.entry_gate_inner(path)?;
        if st.kind != ObjKind::Absent {
            self.identity_memo
                .gated
                .insert(path.to_string(), st.clone());
        }
        Ok(st)
    }

    fn entry_gate_inner(&mut self, path: &str) -> Result<Stat> {
        let st = self.inspect(path)?;
        if st.kind == ObjKind::Absent {
            return Ok(st);
        }
        let (dir, _) = parent_and_name(path);
        if !self.is_trusted_owner(st.uid) {
            return Err(SinterError::apply(if self.redact {
                "an entry in a shared directory belongs to another account; Sinter reads, \
                 changes and removes only entries owned by a trusted principal there \
                 (details withheld: sensitive resource)"
                    .to_string()
            } else {
                format!(
                    "{} belongs to uid {}: in {} Sinter reads, changes and \
                     removes only entries owned by {} (paths below a directory of that account \
                     can still be managed as that account when the recipe sets `owner`)",
                    path,
                    st.uid,
                    self.shared_place_clause(&dir),
                    self.trusted_owner_words()
                )
            }));
        }
        if let Some(wdir) = self.writable_parent.clone() {
            // DESIGN §63: in a directory others can write to without the
            // sticky bit, any account can rename or replace even a trusted
            // principal's entry. A symbolic link (or a device, socket or
            // FIFO) there is never read through, changed or removed.
            if !matches!(st.kind, ObjKind::File | ObjKind::Dir) {
                return Err(SinterError::apply(if self.redact {
                    "an entry in a directory other accounts can write to is not a regular file \
                     or a directory; Sinter does not follow, read or change it there (details \
                     withheld: sensitive resource)"
                        .to_string()
                } else {
                    format!(
                        "{} is a {} in {}, a directory other accounts can write to: Sinter \
                         does not follow, read or change it there",
                        path,
                        st.kind.describe(),
                        wdir
                    )
                }));
            }
        }
        if st.kind == ObjKind::File {
            let links = self.stat_nlink(path)?;
            if links != 1 {
                return Err(SinterError::apply(if self.redact {
                    "an entry in a shared directory has more than one hard link; Sinter does \
                     not read or change it (details withheld: sensitive resource)"
                        .to_string()
                } else {
                    format!(
                        "{} has {} hard links: in {} Sinter does not read \
                         or change a file that is also reachable under another name (find the \
                         other names with `find / -xdev -samefile {}`; remove the ones that are \
                         not wanted)",
                        path,
                        links,
                        self.shared_place_clause(&dir),
                        path
                    )
                }));
            }
        }
        Ok(st)
    }

    /// How a message names the direct parent the entry gate judges for: a
    /// shared directory (FS-2), or a directory other accounts can write to
    /// accepted under DESIGN §63.
    fn shared_place(&self, dir: &str) -> String {
        if self.writable_parent.is_some() {
            format!("{}, a directory other accounts can write to", dir)
        } else {
            format!("the shared directory {}", dir)
        }
    }

    /// [`Self::shared_place`] as the opening clause of a sentence.
    fn shared_place_clause(&self, dir: &str) -> String {
        if self.writable_parent.is_some() {
            format!("{},", self.shared_place(dir))
        } else {
            self.shared_place(dir)
        }
    }

    /// Hard link count of a regular file (`stat -c %h`, strict record).
    fn stat_nlink(&mut self, path: &str) -> Result<u64> {
        let out = self.run_argv(
            "/usr/bin/stat",
            &[
                "-c".to_string(),
                "%h".to_string(),
                "--".to_string(),
                path.to_string(),
            ],
        )?;
        let unclear = || {
            SinterError::apply(format!(
                "cannot determine the hard link count of {}; refusing in a shared directory",
                if self.redact { "an entry" } else { path }
            ))
        };
        match out.completion {
            Completion::Exited(0) if out.stderr.is_empty() && !out.stdout_truncated => {
                let text = std::str::from_utf8(&out.stdout).map_err(|_| unclear())?;
                let n = text.strip_suffix('\n').ok_or_else(unclear)?;
                if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(unclear());
                }
                n.parse::<u64>().map_err(|_| unclear())
            }
            Completion::Indeterminate { ref reason, .. } => Err(SinterError::indeterminate(
                format!("hard link count of {} did not complete: {}", path, reason),
            )),
            _ => Err(unclear()),
        }
    }

    /// FS-2 (Q1). In a shared directory only the trusted principals own what
    /// Sinter manages: an `owner` of anyone else is refused in plan and in
    /// apply, with the same reason, because the entry would be refused again
    /// on the next run. Applies only when the direct parent is a shared
    /// directory; inside another account's tree `tree_owner_conflict` decides.
    pub fn shared_owner_conflict(&self, path: &str, explicit: Option<u32>) -> Option<SinterError> {
        if !self.shared_parent {
            return None;
        }
        let uid = explicit?;
        if self.is_trusted_owner(uid) {
            return None;
        }
        let (dir, _) = parent_and_name(path);
        Some(SinterError::apply(if self.redact {
            "the owner asked for is not supported in a shared directory (details withheld: \
             sensitive resource)"
                .to_string()
        } else {
            format!(
                "cannot give {} to uid {}: it lies in {}, where Sinter \
                 manages only entries owned by {} (use a location outside that directory, \
                 or a directory of that account)",
                path,
                uid,
                self.shared_place(&dir),
                self.trusted_owner_words()
            )
        }))
    }

    /// Settle the identity for a walk that found a foreign tree.
    fn enter_tree(&mut self, tree: Option<(String, u32)>) -> Result<()> {
        if let Some((root, uid)) = tree {
            let gid = self.account_primary_gid(uid)?;
            // The walk accepted the directory above the root as a shared
            // directory exactly when it is sticky, owned by a trusted
            // principal and writable by group or others (`check_parent_stat`).
            let (parent, _) = parent_and_name(&root);
            let in_shared = self
                .parents_seen
                .get(&parent)
                .is_some_and(|&(owner, mode)| {
                    self.is_trusted_owner(owner) && mode & 0o1000 != 0 && mode & 0o022 != 0
                });
            self.identity = Some(TreeIdentity {
                uid,
                gid,
                root,
                in_shared,
            });
        }
        Ok(())
    }

    /// Type, owner and mode verdict for one ancestor (shared by the sequential
    /// and the batched walk so both apply exactly the same predicate).
    ///
    /// `Ok(true)` means the ancestor was accepted as a *shared directory*
    /// (FS-2): owned by a trusted principal, sticky, and writable by group or
    /// others. Such a directory is accepted only before the walk enters
    /// another account's tree. Sticky means a non-owner cannot remove or
    /// rename an entry it does not own, so an entry owned by a trusted
    /// principal cannot be replaced by anyone else; it says nothing about
    /// creation, content, or entries of other accounts (see `entry_gate`).
    fn check_parent_stat(
        &self,
        path: &str,
        dir: &str,
        st: &Stat,
        tree: &mut Option<(String, u32)>,
        allow_tree: bool,
    ) -> Result<ParentVerdict> {
        let listed = self.writable_listed();
        match st.kind {
            ObjKind::Absent => {
                return Err(SinterError::apply(format!(
                    "required parent path {} does not exist; create it first, for example with \
                     a directory resource that this resource depends on (a directory resource \
                     with parents: true also creates its missing parent directories)",
                    dir
                )))
            }
            ObjKind::Symlink => {
                return Err(SinterError::apply(format!(
                    "parent path {} is a symlink; refusing to follow it ({}){}",
                    dir,
                    if crate::pkgtrust::is_trust_dir(dir) {
                        "this is a package trust configuration directory: replace the symbolic \
                         link with a real directory and manage the files at this path; the path \
                         the link resolves to is outside Sinter's package trust check"
                    } else {
                        "use the path the symlink resolves to"
                    },
                    if listed {
                        ". accept_risk writable-parent is in effect, but the exception applies \
                         only to a real directory, never to a symbolic link"
                    } else {
                        ""
                    }
                )))
            }
            ObjKind::Dir => {}
            other => {
                return Err(SinterError::apply(format!(
                    "parent path {} has unexpected type {}{}",
                    dir,
                    other.describe(),
                    if listed {
                        ". accept_risk writable-parent is in effect, but the exception applies \
                         only to a real directory"
                    } else {
                        ""
                    }
                )))
            }
        }
        let trusted_owner = self.is_trusted_owner(st.uid);
        if !trusted_owner {
            // FS-3: as root, a directory of an unprivileged account starts that
            // account's tree; file operations below it run as the account.
            if !(allow_tree && self.runs_as_root() && st.uid != 0) {
                return Err(SinterError::apply(format!(
                    "parent path {} is owned by uid {}, outside the trusted set{}",
                    dir,
                    st.uid,
                    if self.sudo {
                        " (with --sudo only root-owned parents are trusted: connect as that user \
                         without --sudo, or use a root-owned location such as /opt or /srv)"
                    } else {
                        " (only directories owned by root or the connecting user are trusted)"
                    }
                )));
            }
            match tree {
                None => *tree = Some((dir.to_string(), st.uid)),
                Some((_, u)) if *u == st.uid => {}
                Some((root, u)) => {
                    return Err(SinterError::apply(format!(
                        "parent path {} is owned by uid {}, but {} above it belongs to uid {}: \
                         Sinter operates inside one other account's tree at a time; refusing",
                        dir, st.uid, root, u
                    )))
                }
            }
        }
        if st.mode & 0o022 != 0 {
            if trusted_owner && st.mode & 0o1000 != 0 && tree.is_none() {
                return Ok(ParentVerdict::Shared);
            }
            // DESIGN §63: with the allowance in effect (or, for audit, any) a
            // directory that is the direct parent, a trusted principal's, outside another account's
            // tree, and (to change anything) used as root for publishing a
            // whole file or removing one. Its access metadata is still judged
            // by `check_parent_xattrs` exactly as for any ancestor.
            let mut unmet = None;
            // v1.22.0 §1.6: without the allowance, say how to allow it when it
            // would apply (the refusal names the missing half).
            let mut hint = None;
            if !listed
                && !self.audit_writable
                && matches!(
                    self.writable_parent_unmet(path, dir, st, trusted_owner, tree.is_some()),
                    WritableCheck::Accepted
                )
            {
                hint = Some(crate::allowance::refusal_hint(
                    crate::allowance::RiskRule::WritableParent,
                    self.writable_allow,
                ));
            }
            if listed || self.audit_writable {
                match self.writable_parent_unmet(path, dir, st, trusted_owner, tree.is_some()) {
                    WritableCheck::Accepted => return Ok(ParentVerdict::Writable),
                    WritableCheck::Operation(op) if listed => {
                        return Err(writable_operation_refusal(
                            if self.redact { "the entry" } else { path },
                            dir,
                            op,
                        ));
                    }
                    WritableCheck::Operation(_) => {}
                    WritableCheck::Unmet(why) => unmet = Some(why),
                }
            }
            let why = if st.mode & 0o1000 == 0 {
                "it has no sticky bit, so another user could replace entries below it: remove \
                 that write access (for example mode 0755), set the sticky bit on a directory \
                 owned by root, or use another location"
            } else if !trusted_owner {
                "it is sticky but owned by another account, which could replace any entry below \
                 it: use a directory owned by root, or another location"
            } else {
                "it lies inside another account's directory, where a shared directory is not \
                 accepted: use another location"
            };
            return Err(SinterError::apply(format!(
                "parent path {} grants group or other write access; refusing unsafe path ({}); {}{}",
                dir,
                mode_to_string(st.mode),
                why,
                match (unmet, hint) {
                    (Some(u), _) if listed => format!(
                        ". accept_risk writable-parent is in effect, but the exception does not \
                         apply to {}: {}",
                        dir, u
                    ),
                    (_, Some(h)) => format!(
                        ". Publishing a whole file directly in such a directory is a rule \
                         (writable-parent) an administrator may accept: {}",
                        h
                    ),
                    _ => String::new(),
                }
            )));
        }
        Ok(ParentVerdict::Plain)
    }

    /// The conditions of DESIGN §63.2 (and, for audit, §63.3) for a group- or
    /// other-writable ancestor `dir` of `path` that is not a shared directory.
    fn writable_parent_unmet(
        &self,
        path: &str,
        dir: &str,
        st: &Stat,
        trusted_owner: bool,
        in_tree: bool,
    ) -> WritableCheck {
        let (parent, _) = parent_and_name(path);
        if parent != dir {
            return WritableCheck::Unmet(format!(
                "it is not the direct parent of {} (a directory that others can write to is \
                 accepted only as the directory that holds the managed path itself)",
                if self.redact { "the path" } else { path }
            ));
        }
        if !trusted_owner {
            return WritableCheck::Unmet(format!(
                "it is owned by uid {}, and only a directory owned by {} is accepted",
                st.uid,
                self.trusted_owner_words()
            ));
        }
        if in_tree {
            return WritableCheck::Unmet("it lies inside another account's directory".to_string());
        }
        if self.audit_writable {
            return WritableCheck::Accepted;
        }
        if !self.runs_as_root() {
            return WritableCheck::Unmet(
                "the run is not as root (connect as root or use --sudo): an unprivileged \
                 account cannot prove a staging directory is its own in such a directory"
                    .to_string(),
            );
        }
        match self.writable_use {
            WritableUse::Publish => WritableCheck::Accepted,
            WritableUse::Refuse(op) => WritableCheck::Operation(op),
        }
    }

    /// Extended access metadata verdict for one ancestor (shared by both walks).
    fn check_parent_xattrs(&mut self, dir: &str, x: &Xattrs) -> Result<()> {
        self.labels |= x.attrs.contains_key("security.selinux");
        if !x.inspected {
            // v1.22.0 P2C-F01: a missing program is said as such; the
            // refusal is the same.
            if !self.has_getfattr {
                return Err(SinterError::apply(
                    self.missing_getfattr_refusal(&format!("parent path {}", dir)),
                ));
            }
            return Err(SinterError::apply(format!(
                "cannot inspect access metadata of parent path {}; refusing unsafe path",
                dir
            )));
        }
        if x.unsafe_attr().is_some() {
            return Err(SinterError::apply(format!(
                "parent path {} carries extended access metadata; cannot prove it is non-writable \
                 (an ACL can grant write access that the mode does not show: remove it, \
                 for example with setfacl -b, or use another location)",
                dir
            )));
        }
        Ok(())
    }

    /// Whether this walk uses the batched observation. Decided **before** any
    /// command is dispatched and only from local facts:
    ///
    /// * the target's existing `getfacl` capability snapshot is negative (the
    ///   per-ancestor `getfacl` of the sequential walk cannot be batched, and
    ///   interposing it would reintroduce the ordering problems rejected in
    ///   WP-P2 research), and `getfattr` is present (otherwise the sequential
    ///   walk produces its existing actionable refusal);
    /// * no fault injection that targets the sequential walk is active;
    /// * every ancestor is made only of characters whose `stat`/`getfattr`
    ///   batch grammar is proven (no control character other than TAB and LF);
    /// * both completed remote commands fit the conservative size guard
    ///   [`BATCHED_WALK_MAX_COMMAND_BYTES`].
    ///
    /// No remote probe is made and nothing is sent when this returns `false`.
    pub(crate) fn batched_parent_walk_applies(&self, dirs: &[String]) -> bool {
        if self.has_getfacl || !self.has_getfattr {
            return false;
        }
        if self.fault.as_deref() == Some("uninspectable_parent") {
            return false;
        }
        if dirs.is_empty() {
            return false;
        }
        if dirs
            .iter()
            .any(|d| d.chars().any(|c| c.is_control() && c != '\t' && c != '\n'))
        {
            return false;
        }
        let stat = self.argv_request("/usr/bin/stat", &batched_stat_args(dirs), false);
        let getfattr = self.argv_request("/usr/bin/getfattr", &batched_getfattr_args(dirs), false);
        [stat, getfattr].iter().all(|req| {
            crate::executor::build_remote_command(req, self.sudo, &self.home_env()).len()
                <= BATCHED_WALK_MAX_COMMAND_BYTES
        })
    }

    /// Path-C walk: one `stat` for every ancestor, a complete gate over all of
    /// its records, then (only on success) one `getfattr` for every ancestor.
    /// Any failure, anomaly or unacceptable record refuses; nothing is retried
    /// and nothing falls back to the sequential walk after dispatch.
    fn check_trusted_parents_batched(
        &mut self,
        path: &str,
        dirs: &[String],
        tree: &mut Option<(String, u32)>,
        allow_tree: bool,
    ) -> Result<()> {
        let out = self.run_argv("/usr/bin/stat", &batched_stat_args(dirs))?;
        let stats = interpret_stat_batch(&out, path, dirs)?;
        // Complete stat gate: every record is validated before getfattr exists.
        for (dir, st) in dirs.iter().zip(stats.iter()) {
            let v = self.check_parent_stat(path, dir, st, tree, allow_tree)?;
            self.take_parent_verdict(dir, v);
            self.parents_seen.insert(dir.clone(), (st.uid, st.mode));
        }
        let out = self.run_argv("/usr/bin/getfattr", &batched_getfattr_args(dirs))?;
        let xs = interpret_getfattr_batch(&out, path, dirs)?;
        for (dir, x) in dirs.iter().zip(xs.iter()) {
            self.check_parent_xattrs(dir, x)?;
        }
        Ok(())
    }

    /// Reject an unexpected final-component symlink for a managed mutation.
    pub fn reject_final_symlink(&mut self, path: &str) -> Result<()> {
        let st = self.inspect(path)?;
        if st.kind == ObjKind::Symlink {
            return Err(SinterError::apply(format!(
                "final path {} is a symlink; refusing to follow it",
                path
            )));
        }
        Ok(())
    }
}

/// The identity of a request for the observation batch cache: everything
/// that decides what the target runs (program, argv, working directory,
/// environment and time budget). Only non-sensitive requests without
/// standard input are ever cached.
type RequestKey = (
    String,
    Vec<String>,
    Option<String>,
    BTreeMap<String, String>,
    u64,
);

fn request_key(req: &ExecRequest) -> RequestKey {
    (
        req.program.clone(),
        req.args.clone(),
        req.cwd.clone(),
        req.env.clone(),
        req.timeout_secs,
    )
}

/// Observation batching state of one read-only run (DESIGN §69).
///
/// * **Enabled only on a read-only target** (plan and audit: no mutation
///   permit can exist), over SSH, without fault injection, and unless
///   switched off. Apply, including its pre-mutation checks and the
///   re-observation of an approved Tunnel apply, never uses it.
/// * **Cache:** the reconstructed output of a batched item, by its exact
///   request ([`RequestKey`]). It is consumed by the first identical request
///   and then gone: a repeated observation runs its own command again.
/// * **Lifetime:** one engine run. Nothing mutates during it; the foreign
///   read-only channels (plugin observations, the PostgreSQL role query) drop
///   the cache before they run all the same.
#[derive(Debug, Default)]
struct ObsBatch {
    enabled: bool,
    cache: BTreeMap<RequestKey, Output>,
    /// Paths of upcoming path resources, by the directory that holds them:
    /// their `lstat` is batched when the walk of that directory opened it.
    pending_paths: BTreeMap<String, Vec<String>>,
    /// While set, an observation wrapper records its request instead of
    /// dispatching it (see [`TargetFs::capture_request`]).
    capture: Option<Vec<ExecRequest>>,
    /// `test -x` answers of this run, by program path.
    executables: BTreeMap<String, bool>,
}

impl ObsBatch {
    /// Drop every cached answer (nothing observed earlier is served after).
    fn forget(&mut self) {
        self.cache.clear();
        self.executables.clear();
    }
}

impl TargetFs {
    /// Turn observation batching on or off for this run (DESIGN §69). It is
    /// only ever on for a read-only target whose executor takes part and
    /// that has no fault injection; turning it off drops everything cached.
    pub(crate) fn enable_observation_batching(&mut self, on: bool) {
        self.batch.enabled =
            on && !self.allow_mutation && self.fault.is_none() && self.ex.observation_batching();
        if !self.batch.enabled {
            self.batch.forget();
            self.batch.pending_paths.clear();
        }
    }

    /// Whether observation batching is on for this run.
    pub fn observation_batching(&self) -> bool {
        self.batch.enabled
    }

    /// The batched answer to exactly `req`, consumed.
    fn take_prefetched(&mut self, req: &ExecRequest) -> Option<Output> {
        if !self.batch.enabled || !crate::obsbatch::batchable(req) {
            return None;
        }
        self.batch.cache.remove(&request_key(req))
    }

    /// The single request `observe` would dispatch first, built by the very
    /// wrapper that dispatches it, without dispatching anything. `None` when
    /// the wrapper refused before building a request.
    pub(crate) fn capture_request<T>(
        &mut self,
        observe: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Option<ExecRequest> {
        if self.identity.is_some() {
            return None;
        }
        self.batch.capture = Some(Vec::new());
        let _ = observe(self);
        let captured = self.batch.capture.take().unwrap_or_default();
        captured.into_iter().next()
    }

    /// Remember the paths of the upcoming path resources: when a walk opens
    /// their directory, their `lstat` is batched (see [`Self::gate`]).
    pub(crate) fn register_observation_paths(&mut self, paths: &[String]) {
        if !self.batch.enabled {
            return;
        }
        for p in paths {
            let (dir, _) = parent_and_name(p);
            let list = self.batch.pending_paths.entry(dir).or_default();
            if !list.contains(p) {
                list.push(p.clone());
            }
        }
    }

    /// Batch the `lstat` of every registered path in `dir`, right after the
    /// walk that opened `dir` as the invocation's own identity. Never for a
    /// directory read without following links (DESIGN §63).
    fn prefetch_entries(&mut self, dir: &str) {
        if !self.batch.enabled || self.nofollow_dirs.contains(dir) {
            return;
        }
        let Some(paths) = self.batch.pending_paths.remove(dir) else {
            return;
        };
        let identity = self.identity.take();
        let reqs: Vec<ExecRequest> = paths
            .iter()
            .filter_map(|p| self.capture_request(|fs| fs.inspect(p)))
            .collect();
        self.identity = identity;
        self.prefetch(reqs);
    }

    /// Run `reqs` as observation batches and keep each accepted answer for
    /// the identical request (DESIGN §69). Requests of one shape (program and
    /// argv but the last argument, working directory, environment, budget)
    /// share batches of at most [`crate::obsbatch::MAX_ITEMS`] items and
    /// [`crate::obsbatch::MAX_COMMAND_BYTES`]. A rejected batch, or a refused
    /// item, leaves nothing cached: the ordinary command runs for it later.
    /// Nothing is ever reported from here; a batch only saves round trips.
    pub(crate) fn prefetch(&mut self, reqs: Vec<ExecRequest>) {
        if !self.batch.enabled || self.identity.is_some() {
            return;
        }
        let mut groups: Vec<Vec<ExecRequest>> = Vec::new();
        let mut seen: std::collections::BTreeSet<RequestKey> = std::collections::BTreeSet::new();
        for r in reqs {
            if !crate::obsbatch::batchable(&r) || !seen.insert(request_key(&r)) {
                continue;
            }
            if self.batch.cache.contains_key(&request_key(&r)) {
                continue;
            }
            match groups
                .iter_mut()
                .find(|g| crate::obsbatch::same_shape(&g[0], &r))
            {
                Some(g) => g.push(r),
                None => groups.push(vec![r]),
            }
        }
        for group in groups {
            // A lone request gains nothing from a batch.
            if group.len() < 2 {
                continue;
            }
            let prefix = crate::obsbatch::prefix_of(&group[0]);
            let Some(item_command) = self.ex.batch_item_command(&prefix) else {
                return;
            };
            let mut chunk: Vec<&ExecRequest> = Vec::new();
            let mut bytes = item_command.len();
            for r in &group {
                let last = r.args.last().expect("batchable");
                let cost = crate::executor::shell_quote(last).len() + 1;
                if !chunk.is_empty()
                    && (chunk.len() >= crate::obsbatch::MAX_ITEMS
                        || bytes + cost > crate::obsbatch::MAX_COMMAND_BYTES)
                {
                    self.run_batch(&item_command, &chunk);
                    chunk.clear();
                    bytes = item_command.len();
                }
                if item_command.len() + cost > crate::obsbatch::MAX_COMMAND_BYTES {
                    continue;
                }
                chunk.push(r);
                bytes += cost;
            }
            if chunk.len() >= 2 {
                self.run_batch(&item_command, &chunk);
            }
        }
    }

    /// One batch: dispatch, strict parse, keep the accepted items.
    fn run_batch(&mut self, item_command: &str, items: &[&ExecRequest]) {
        let values: Vec<String> = items
            .iter()
            .map(|r| r.args.last().expect("batchable").clone())
            .collect();
        let shape = crate::obsbatch::request(item_command, &values);
        let mut req = self.argv_request(&shape.program, &shape.args, false);
        req.timeout_secs = shape.timeout_secs;
        let Ok(out) = self.ex.run(&req) else {
            return;
        };
        let Ok(parsed) = crate::obsbatch::parse(&out, items.len()) else {
            return;
        };
        for (r, answer) in items.iter().zip(parsed) {
            if let Some(answer) = answer {
                self.batch.cache.insert(request_key(r), answer);
            }
        }
    }
}

pub fn absent_stat() -> Stat {
    Stat {
        kind: ObjKind::Absent,
        mode: 0,
        uid: 0,
        gid: 0,
        size: 0,
        dev: 0,
        ino: 0,
        mtime: String::new(),
        ctime: String::new(),
    }
}

/// Interpret exactly one `readlink -n` record: the complete target string.
///
/// `readlink -n` prints the target bytes with **no terminator and nothing
/// else**, so the *complete capture* is the record: the whole stdout byte
/// content is the link target string. Consequently no line-splitting,
/// trimming, or prefix acceptance may touch it (RA2-01):
///
/// * a capture whose bytes contain any line terminator (`\n`, `\r`) is not
///   the single defined record — it either carries a second record or
///   unexpected trailing bytes — and is an observation error, never a target
///   string that happens to match the desired value;
/// * an empty capture is not a target record;
/// * truncation, invalid UTF-8, or an unexpected diagnostic is an error.
///
/// A captured prefix is therefore never returned as the target. Note that a
/// target string containing a line terminator can never be observed as
/// compliant under this contract; that is the intended fail-closed behavior,
/// and recipe targets containing line terminators are not representable.
pub(crate) fn readlink_record(out: &Output, path: &str) -> Result<String> {
    require_complete(out, path)?;
    // A diagnostic next to the target string makes the record ambiguous.
    if !out.stderr.is_empty() {
        return Err(SinterError::apply(format!(
            "cannot read link {}: the capture carried an unexpected diagnostic",
            path
        )));
    }
    let text = utf8_stream(&out.stdout, path)?;
    // The capture is exactly one unterminated record. Any line terminator is
    // output the contract does not define, so it must not be normalized away
    // into a string that could be compared toward PASS.
    if text.is_empty() {
        return Err(SinterError::apply(format!(
            "readlink of {} produced no target record",
            path
        )));
    }
    if text.contains('\n') || text.contains('\r') {
        return Err(SinterError::apply(format!(
            "readlink of {} produced output outside the single target record",
            path
        )));
    }
    Ok(text.to_string())
}

/// Strict `stat -c` observation contract (IA-01 / RA2-01):
///
/// * exit 0, no truncation, valid UTF-8, empty stderr, exactly one
///   newline-terminated nine-field record whose every field matches the
///   defined grammar -> a complete `Stat`
/// * a nonzero exit whose capture is *exactly* one recognized missing-object
///   diagnostic with no stdout -> `ObjKind::Absent`
/// * anything else (truncation, a missing or extra terminator, extra output,
///   malformed fields, a marker mixed with another diagnostic, an
///   unrecognized error) -> an observation error, because the object's state
///   could not be determined
///
/// A syntactically plausible prefix is never compared against expected state,
/// and the record is never normalized (trimmed) before validation: the record
/// boundary is part of the contract.
pub(crate) fn interpret_stat(out: &Output, path: &str) -> Result<Stat> {
    interpret_stat_record(out, path, parse_stat_line, absent_stat)
}

/// `stat -c` format of [`TargetFs::inspect_with_links`]: the nine fields of
/// [`TargetFs::inspect`], then the hard link count.
const STAT_WITH_LINKS_FORMAT: &str = "%F|%a|%u|%g|%s|%d|%i|%y|%z|%h";

/// [`interpret_stat`] for [`STAT_WITH_LINKS_FORMAT`]: the same contract, one
/// more field (decimal digits only). Absence is `(absent, 0)`.
fn interpret_stat_with_links(out: &Output, path: &str) -> Result<(Stat, u64)> {
    interpret_stat_record(out, path, parse_stat_links_line, || (absent_stat(), 0))
}

fn parse_stat_links_line(text: &str) -> std::result::Result<(Stat, u64), String> {
    let line = text.strip_suffix('\n').ok_or_else(|| {
        "stat output is not terminated by the expected record newline".to_string()
    })?;
    if line.contains('\n') || line.contains('\r') {
        return Err("stat produced unexpected additional output".to_string());
    }
    let parts: Vec<&str> = line.split('|').collect();
    if parts.len() != 10 {
        return Err(format!("unexpected stat output: {:?}", line));
    }
    let links = parts[9];
    if links.is_empty() || !links.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("unexpected hard link count: {:?}", links));
    }
    let links = links.parse::<u64>().map_err(|e| e.to_string())?;
    Ok((parse_stat_fields(&parts[..9])?, links))
}

fn interpret_stat_record<T>(
    out: &Output,
    path: &str,
    parse: impl FnOnce(&str) -> std::result::Result<T, String>,
    absent: impl FnOnce() -> T,
) -> Result<T> {
    match out.completion {
        Completion::Exited(0) => {
            require_complete(out, path)?;
            // stderr is not part of the success contract: a diagnostic
            // alongside the record makes the observation ambiguous.
            if !out.stderr.is_empty() {
                return Err(SinterError::apply(format!(
                    "cannot inspect {}: the capture carried an unexpected diagnostic",
                    path
                )));
            }
            let text = utf8_stream(&out.stdout, path)?;
            parse(text).map_err(|e| SinterError::apply(format!("cannot inspect {}: {}", path, e)))
        }
        Completion::Exited(_) => {
            // Absence is a positive observation, not a fallback: only the
            // narrow, complete absence contract may become `Absent`.
            match classify_absence(out, path, "/usr/bin/stat") {
                AbsenceVerdict::Absent => Ok(absent()),
                AbsenceVerdict::Ambiguous => Err(SinterError::apply(format!(
                    "cannot inspect {}: {}",
                    path,
                    diagnostic_summary(&out.stderr)
                ))),
            }
        }
        Completion::Signaled(s) => Err(SinterError::apply(format!(
            "inspection of {} terminated by signal {}",
            path, s
        ))),
        Completion::Indeterminate { ref reason, .. } => Err(SinterError::indeterminate(format!(
            "inspection of {} did not complete: {}",
            path, reason
        ))),
    }
}

/// Largest completed remote command (as built by
/// [`crate::executor::build_remote_command`], i.e. including the `env -i`
/// baseline, the optional `sudo -n -u root --` wrapper and all quoting) that the
/// batched parent walk will send. A walk whose `stat` or `getfattr` command
/// would be larger runs the sequential walk instead, decided before anything
/// is dispatched.
///
/// This is an internal, conservative safety margin, **not** a transport
/// contract. 16 KiB is far below every limit known on the path: the Linux
/// per-argument limit (`MAX_ARG_STRLEN`, 131,072 bytes; commands up to 131,070
/// bytes were measured to run through OpenSSH on all eight reference targets)
/// and the 32,768-byte payload / 35,000-byte packet every SSH implementation
/// must accept (RFC 4253 §6.1), which also bounds an unproven libssh2 request
/// path. Typical walks are a few hundred bytes to a few KiB; only
/// pathologically deep or long paths fall back, and falling back costs nothing
/// but the optimisation.
pub(crate) const BATCHED_WALK_MAX_COMMAND_BYTES: usize = 16 * 1024;

/// `stat` format of the batched observation: the nine sequential fields, then
/// the operand name, NUL-terminated. NUL cannot occur in a path, so a record
/// boundary is unambiguous for any file name.
const BATCHED_STAT_FORMAT: &str = "--printf=%F|%a|%u|%g|%s|%d|%i|%y|%z|%n\\0";

fn batched_stat_args(dirs: &[String]) -> Vec<String> {
    let mut args = vec![BATCHED_STAT_FORMAT.to_string(), "--".to_string()];
    args.extend(dirs.iter().cloned());
    args
}

fn batched_getfattr_args(dirs: &[String]) -> Vec<String> {
    let mut args: Vec<String> = ["-d", "-m", "-", "-e", "base64", "--absolute-names", "--"]
        .iter()
        .map(|a| a.to_string())
        .collect();
    args.extend(dirs.iter().cloned());
    args
}

/// Interpret one batched `stat --printf` capture covering `dirs`, in order.
///
/// The capture is accepted only when it is the complete, clean answer: exit 0,
/// not truncated, empty stderr, valid UTF-8, NUL-terminated, exactly one
/// record per operand, each record naming the operand it must describe, and
/// every record passing the same nine-field grammar as the sequential
/// observation. Any other outcome — a non-zero exit (including a partial
/// answer), a signal, an indeterminate completion, a missing, extra, duplicate
/// or misattributed record — is an error: nothing is salvaged from a prefix.
pub(crate) fn interpret_stat_batch(out: &Output, path: &str, dirs: &[String]) -> Result<Vec<Stat>> {
    let what = format!("the parent paths of {}", path);
    match out.completion {
        Completion::Exited(0) => {}
        Completion::Exited(c) => {
            return Err(SinterError::apply(format!(
                "cannot inspect {}: stat exited with status {} (a parent directory may be missing or inaccessible)",
                what, c
            )))
        }
        Completion::Signaled(s) => {
            return Err(SinterError::apply(format!(
                "inspection of {} terminated by signal {}",
                what, s
            )))
        }
        Completion::Indeterminate { ref reason, .. } => {
            return Err(SinterError::indeterminate(format!(
                "inspection of {} did not complete: {}",
                what, reason
            )))
        }
    }
    require_complete(out, &what)?;
    if !out.stderr.is_empty() {
        return Err(SinterError::apply(format!(
            "cannot inspect {}: the capture carried an unexpected diagnostic",
            what
        )));
    }
    let text = utf8_stream(&out.stdout, &what)?;
    let body = text.strip_suffix('\0').ok_or_else(|| {
        SinterError::apply(format!(
            "cannot inspect {}: the stat output is not terminated by the expected record separator",
            what
        ))
    })?;
    let records: Vec<&str> = body.split('\0').collect();
    if records.len() != dirs.len() {
        return Err(SinterError::apply(format!(
            "cannot inspect {}: expected {} stat records, got {}",
            what,
            dirs.len(),
            records.len()
        )));
    }
    let mut stats = Vec::with_capacity(dirs.len());
    for (dir, record) in dirs.iter().zip(records) {
        // Nine fields, then the operand name (which may itself contain `|`).
        let parts: Vec<&str> = record.splitn(10, '|').collect();
        if parts.len() != 10 {
            return Err(SinterError::apply(format!(
                "cannot inspect {}: malformed stat record",
                dir
            )));
        }
        if parts[9] != dir {
            return Err(SinterError::apply(format!(
                "cannot inspect {}: the stat record describes a different operand",
                dir
            )));
        }
        let st = parse_stat_fields(&parts[..9])
            .map_err(|e| SinterError::apply(format!("cannot inspect {}: {}", dir, e)))?;
        stats.push(st);
    }
    Ok(stats)
}

/// The name `getfattr` prints in a `# file:` header: the operand with
/// backslash, line feed and carriage return written as octal escapes.
fn getfattr_header_name(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for c in path.chars() {
        match c {
            '\\' => out.push_str("\\134"),
            '\n' => out.push_str("\\012"),
            '\r' => out.push_str("\\015"),
            _ => out.push(c),
        }
    }
    out
}

/// Interpret one batched `getfattr -d -m - -e base64` capture covering
/// `dirs`, in order, returning one [`Xattrs`] per operand.
///
/// `getfattr` prints a block only for an object that has attributes, so an
/// operand without a block is an object without attributes — but only when the
/// whole capture is complete and clean (exit 0, not truncated, empty stderr,
/// valid UTF-8, every block terminated). Each block must be headed by one of
/// the expected operands, in operand order and at most once. A non-zero exit,
/// signal, indeterminate completion, unknown / duplicate / out-of-order header,
/// stray line or unterminated block is an error; nothing is salvaged. Each
/// block is then interpreted by the same predicate as the sequential capture.
pub(crate) fn interpret_getfattr_batch(
    out: &Output,
    path: &str,
    dirs: &[String],
) -> Result<Vec<Xattrs>> {
    let what = format!("the access metadata of the parent paths of {}", path);
    match out.completion {
        Completion::Exited(0) => {}
        Completion::Exited(c) => {
            return Err(SinterError::apply(format!(
                "cannot inspect {}: getfattr exited with status {}",
                what, c
            )))
        }
        Completion::Signaled(s) => {
            return Err(SinterError::apply(format!(
                "inspection of {} terminated by signal {}",
                what, s
            )))
        }
        Completion::Indeterminate { ref reason, .. } => {
            return Err(SinterError::indeterminate(format!(
                "inspection of {} did not complete: {}",
                what, reason
            )))
        }
    }
    require_complete(out, &what)?;
    if !out.stderr.is_empty() {
        return Err(SinterError::apply(format!(
            "cannot inspect {}: the capture carried an unexpected diagnostic",
            what
        )));
    }
    let text = utf8_stream(&out.stdout, &what)?;
    let malformed =
        |why: &str| SinterError::apply(format!("cannot inspect {}: getfattr output {}", what, why));
    let mut blocks: Vec<Option<String>> = vec![None; dirs.len()];
    if !text.is_empty() {
        if !text.ends_with("\n\n") {
            return Err(malformed("is not terminated"));
        }
        let expected: BTreeMap<String, usize> = dirs
            .iter()
            .enumerate()
            .map(|(i, d)| (getfattr_header_name(d), i))
            .collect();
        let mut lines: Vec<&str> = text.split('\n').collect();
        lines.pop(); // the empty remainder after the final line feed
        let mut current: Option<(usize, String)> = None;
        let mut last: Option<usize> = None;
        for line in lines {
            if let Some(name) = line.strip_prefix("# file: ") {
                if current.is_some() {
                    return Err(malformed("has an unterminated block"));
                }
                let Some(&idx) = expected.get(name) else {
                    return Err(malformed("names an unexpected object"));
                };
                if blocks[idx].is_some() {
                    return Err(malformed("repeats an object"));
                }
                if last.is_some_and(|l| idx <= l) {
                    return Err(malformed("is out of operand order"));
                }
                last = Some(idx);
                current = Some((idx, format!("{}\n", line)));
            } else if line.is_empty() {
                let Some((idx, block)) = current.take() else {
                    return Err(malformed("has a stray blank line"));
                };
                blocks[idx] = Some(block);
            } else {
                let Some((_, block)) = current.as_mut() else {
                    return Err(malformed("has a line outside any block"));
                };
                block.push_str(line);
                block.push('\n');
            }
        }
        if current.is_some() {
            return Err(malformed("has an unterminated block"));
        }
    }
    Ok(blocks
        .into_iter()
        .map(|b| match b {
            Some(text) => parse_getfattr_text(&text),
            None => Xattrs {
                attrs: BTreeMap::new(),
                inspected: true,
            },
        })
        .collect())
}

/// Interpret a `sha256sum` capture. See [`TargetFs::sha256`] for the
/// contract: a complete, single, well-formed record yields the digest; a
/// command failure yields `None` (no trustworthy digest); everything else is
/// an observation error.
pub(crate) fn interpret_sha256(out: &Output, path: &str) -> Result<Option<String>> {
    match out.completion {
        Completion::Exited(0) => Ok(Some(parse_sha256_record(out, path)?)),
        Completion::Exited(_) => Ok(None),
        Completion::Signaled(_) | Completion::Indeterminate { .. } => Err(
            SinterError::indeterminate(format!("digest of {} did not complete", path)),
        ),
    }
}

/// Interpret exactly one `<digest>  <name>` record from a successful
/// `sha256sum` capture. The grammar is fixed and every part of it is
/// validated; no part of the record is inferred from a prefix (IA-01).
pub(crate) fn parse_sha256_record(out: &Output, path: &str) -> Result<String> {
    require_complete(out, path)?;
    // stderr is not part of the success contract: a diagnostic alongside
    // the record makes the observation ambiguous, so it is never ignored
    // or normalized into a trustworthy digest.
    if !out.stderr.is_empty() {
        return Err(SinterError::apply(format!(
            "digest of {} carried an unexpected diagnostic",
            path
        )));
    }
    let text = utf8_stream(&out.stdout, path)?;
    // `sha256sum` terminates its single record with exactly one newline. The
    // terminator is part of the contract: an unterminated capture or a second
    // record is output the contract does not define and is never normalized
    // into a record (RA2-01).
    let line = text
        .strip_suffix('\n')
        .ok_or_else(|| SinterError::apply(format!("digest of {} produced no output", path)))?;
    if line.contains('\n') || line.contains('\r') {
        return Err(SinterError::apply(format!(
            "digest of {} produced unexpected additional output",
            path
        )));
    }
    let b = line.as_bytes();
    // 64 digest characters, exactly two separator spaces, then a name.
    if b.len() < 67 {
        return Err(SinterError::apply(format!(
            "digest output for {} is malformed",
            path
        )));
    }
    let digest = &b[..64];
    if !digest
        .iter()
        .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
    {
        return Err(SinterError::apply(format!(
            "digest output for {} is not a valid SHA-256 digest",
            path
        )));
    }
    if &b[64..66] != b"  " {
        return Err(SinterError::apply(format!(
            "digest output for {} has an unexpected record structure",
            path
        )));
    }
    // Index 66 is a char boundary: every byte before it is ASCII.
    let name = &line[66..];
    if name.is_empty() {
        return Err(SinterError::apply(format!(
            "digest output for {} is malformed",
            path
        )));
    }
    // The record must describe the path that was actually hashed.
    if name != path && name != coreutils_escaped_name(path) {
        return Err(SinterError::apply(format!(
            "digest output for {} names a different path",
            path
        )));
    }
    Ok(String::from_utf8(digest.to_vec()).expect("validated ASCII"))
}

/// Two `lstat`s of one name saw the same, unchanged object (DESIGN §63.3).
fn same_observation(a: &Stat, b: &Stat) -> bool {
    a.kind == b.kind
        && a.dev == b.dev
        && a.ino == b.ino
        && a.size == b.size
        && a.mtime == b.mtime
        && a.ctime == b.ctime
        && a.mode == b.mode
        && a.uid == b.uid
        && a.gid == b.gid
}

fn same_identity(previous: &Stat, current: &Stat) -> bool {
    previous.kind == current.kind
        && previous.dev == current.dev
        && previous.ino == current.ino
        && previous.mtime == current.mtime
        && previous.ctime == current.ctime
}

/// Verdict for a failed observation that may or may not prove absence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AbsenceVerdict {
    /// The capture positively and unambiguously reports the object is missing.
    Absent,
    /// The capture is ambiguous or unrecognized: the object's state cannot be
    /// determined, so the caller must fail closed instead of guessing.
    Ambiguous,
}

/// Strict filesystem-absence contract (IA-01 / RA2-01). Absence is a
/// *positive* observation, never a fallback for an unreadable error stream:
/// the capture must be complete, must carry no stdout, and must consist of
/// exactly one recognized missing-object diagnostic on stderr whose every
/// field — program identity, operand path, and message — matches the exact
/// form coreutils emits for the path being inspected.
///
/// `program` is the argv[0] Audit actually dispatched (for example
/// `/usr/bin/stat`): coreutils echoes argv[0] verbatim, so the diagnostic's
/// program field must be that exact path or its basename. A diagnostic
/// attributed to any other program does not prove this observation's object
/// is absent.
///
/// Anything else leaves the object's state undetermined and is reported as
/// `Ambiguous`, which callers must turn into an observation error — never
/// into absence and never into a compliance answer:
///
/// * the recognized message as a substring of a longer diagnostic (e.g. a
///   permission refusal that merely contains the wording)
/// * the recognized wording for a different path
/// * a diagnostic attributed to a program Audit did not dispatch
/// * the marker mixed with another diagnostic on the same stream
/// * an extra blank record or any trailing/leading junk
/// * a truncated stream (the diagnostic may continue past the capture limit)
/// * invalid bytes (lossy decoding could repair the message)
/// * non-empty stdout alongside the diagnostic
/// * an unrecognized error
pub(crate) fn classify_absence(out: &Output, path: &str, program: &str) -> AbsenceVerdict {
    if out.stdout_truncated || out.stderr_truncated {
        return AbsenceVerdict::Ambiguous;
    }
    if !out.stdout.is_empty() {
        return AbsenceVerdict::Ambiguous;
    }
    let Ok(text) = std::str::from_utf8(&out.stderr) else {
        return AbsenceVerdict::Ambiguous;
    };
    // Exactly one complete diagnostic line: coreutils terminates it with a
    // single newline and emits nothing else. A missing terminator means the
    // capture is not the defined record; a second line — blank or not — is
    // extra evidence the observation is not the single missing-object answer.
    let Some(line) = text.strip_suffix('\n') else {
        return AbsenceVerdict::Ambiguous;
    };
    if line.is_empty() || line.contains('\n') || line.contains('\r') {
        return AbsenceVerdict::Ambiguous;
    }
    // coreutils writes `<program>: <subject>: <message>`. Every field is
    // validated; the message is never matched as a substring of other text.
    let Some((program_field, rest)) = line.split_once(": ") else {
        return AbsenceVerdict::Ambiguous;
    };
    // The diagnostic must be attributed to the program this observation
    // dispatched, in the exact argv[0] form or its basename.
    let basename = program.rsplit('/').next().unwrap_or(program);
    if program_field != program && program_field != basename {
        return AbsenceVerdict::Ambiguous;
    }
    // The recognized operand/subject forms for that program, byte-exact.
    let subjects: &[String] = match basename {
        // GNU coreutils `stat` reports `cannot statx '<path>'` (8.x) or
        // `cannot stat '<path>'` (older releases).
        "stat" => &[
            format!("cannot statx {}", q(path)),
            format!("cannot stat {}", q(path)),
        ],
        // GNU coreutils `readlink` prints the operand path unquoted.
        "readlink" => &[path.to_string()],
        _ => return AbsenceVerdict::Ambiguous,
    };
    for subject in subjects {
        // Whole-field equality, with one narrow extension: Rust coreutils
        // (uutils, the default on Ubuntu 26.04) renders OS errors through
        // Rust's io::Error Display, which appends ` (os error N)` where N is
        // the errno. Accept that suffix only when N is the errno the message
        // itself names — never an arbitrary error number or trailing text.
        for (message, errno) in [("No such file or directory", 2), ("Not a directory", 20)] {
            // A permission diagnostic such as
            // `...: Permission denied: no such file or directory` does not
            // match, because its subject field is longer.
            if rest == format!("{}: {}", subject, message)
                || rest == format!("{}: {} (os error {})", subject, message, errno)
            {
                return AbsenceVerdict::Absent;
            }
        }
    }
    AbsenceVerdict::Ambiguous
}

/// LED-025: the capture is exactly one complete coreutils record saying that
/// `program` was refused access to `path` (`Permission denied`, EACCES), in
/// the same strict form [`classify_absence`] requires for absence: complete
/// capture, empty stdout, one line, the dispatched program, the exact subject
/// for the path. Only used to word the observation error; it never turns a
/// failure into a result.
fn is_permission_denied(out: &Output, path: &str, program: &str) -> bool {
    if out.stdout_truncated || out.stderr_truncated || !out.stdout.is_empty() {
        return false;
    }
    let Ok(text) = std::str::from_utf8(&out.stderr) else {
        return false;
    };
    let Some(line) = text.strip_suffix('\n') else {
        return false;
    };
    if line.is_empty() || line.contains('\n') || line.contains('\r') {
        return false;
    }
    let Some((program_field, rest)) = line.split_once(": ") else {
        return false;
    };
    let basename = program.rsplit('/').next().unwrap_or(program);
    if program_field != program && program_field != basename {
        return false;
    }
    let subjects: &[String] = match basename {
        "stat" => &[
            format!("cannot statx {}", q(path)),
            format!("cannot stat {}", q(path)),
        ],
        _ => return false,
    };
    subjects.iter().any(|subject| {
        rest == format!("{}: Permission denied", subject)
            || rest == format!("{}: Permission denied (os error 13)", subject)
    })
}

/// Render an uninterpretable diagnostic stream for an error message without
/// lossy UTF-8 repair and without trimming (RA2-01: no normalization of
/// captured bytes; invalid bytes are described, never repaired into text).
/// The audit layer redacts this whole message for sensitive resources.
fn diagnostic_summary(stderr: &[u8]) -> String {
    match std::str::from_utf8(stderr) {
        Ok("") => "the capture carried an unrecognized diagnostic".to_string(),
        Ok(text) => format!("the capture carried an unrecognized diagnostic: {:?}", text),
        Err(_) => "the capture carried an unrecognized diagnostic with invalid UTF-8".to_string(),
    }
}

/// Reject an incomplete capture. A truncated stream can never prove a
/// complete observation, and comparing a captured prefix against expected
/// state can never produce a PASS (IA-01).
fn require_complete(out: &Output, what: &str) -> Result<()> {
    if out.stdout_truncated || out.stderr_truncated {
        return Err(SinterError::apply(format!(
            "observation of {} captured truncated output: the result is incomplete",
            what
        )));
    }
    Ok(())
}

/// Strictly decode a capture stream as UTF-8. Observation grammars here are
/// textual: lossy decoding could turn malformed bytes into a syntactically
/// valid record, so invalid UTF-8 is an observation failure (IA-01 §10).
fn utf8_stream<'a>(bytes: &'a [u8], what: &str) -> Result<&'a str> {
    std::str::from_utf8(bytes).map_err(|_| {
        SinterError::apply(format!(
            "observation of {} captured invalid UTF-8 output",
            what
        ))
    })
}

/// Whether a field is a coreutils `%y`/`%z` timestamp
/// (`YYYY-MM-DD HH:MM:SS[.frac] [+-]HHMM`). GNU coreutils formats these with
/// `strftime`'s numeric timezone, so the offset is always present and always
/// four digits. A field that does not match this shape means the record is not
/// the observation the contract defines, so it is rejected instead of silently
/// carried into a comparison (IA-01).
fn is_timestamp_field(s: &str) -> bool {
    fn digits(b: &[u8]) -> bool {
        !b.is_empty() && b.iter().all(|c| c.is_ascii_digit())
    }
    fn range(b: &[u8], lo: u8, hi: u8) -> bool {
        let n = (b[0] - b'0') * 10 + (b[1] - b'0');
        n >= lo && n <= hi
    }
    let b = s.as_bytes();
    // YYYY-MM-DD HH:MM:SS is 19 characters; a numeric offset follows.
    if b.len() < 25 {
        return false;
    }
    if !(digits(&b[0..4])
        && b[4] == b'-'
        && digits(&b[5..7])
        && range(&b[5..7], 1, 12)
        && b[7] == b'-'
        && digits(&b[8..10])
        && range(&b[8..10], 1, 31)
        && b[10] == b' '
        && digits(&b[11..13])
        && range(&b[11..13], 0, 23)
        && b[13] == b':'
        && digits(&b[14..16])
        && range(&b[14..16], 0, 59)
        && b[16] == b':'
        && digits(&b[17..19])
        && range(&b[17..19], 0, 60))
    {
        return false;
    }
    let mut i = 19;
    // Optional fractional seconds.
    if b[i] == b'.' {
        i += 1;
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    if i >= b.len() || b[i] != b' ' {
        return false;
    }
    i += 1;
    // Numeric UTC offset, exactly `[+-]HHMM`.
    b.len() == i + 5 && (b[i] == b'+' || b[i] == b'-') && digits(&b[i + 1..])
}

/// The form GNU coreutils uses for a name that contains a backslash or a
/// newline: a leading backslash with C-style escapes. `sha256sum` prints this
/// form so its record boundary stays unambiguous.
fn coreutils_escaped_name(name: &str) -> String {
    if !name.contains('\\') && !name.contains('\n') {
        return name.to_string();
    }
    let mut out = String::from("\\");
    for c in name.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            _ => out.push(c),
        }
    }
    out
}

fn parse_stat_line(text: &str) -> std::result::Result<Stat, String> {
    // Exactly one record, terminated by the single newline `stat -c` always
    // emits. The terminator is part of the contract: an unterminated capture
    // is not the defined record, and a capture with any further line is
    // output the contract does not define, so the whole observation is
    // ambiguous (IA-01/RA2-01). Nothing is trimmed: trimming would fold a
    // forbidden extra blank record into a valid-looking one.
    let line = text.strip_suffix('\n').ok_or_else(|| {
        "stat output is not terminated by the expected record newline".to_string()
    })?;
    if line.contains('\n') || line.contains('\r') {
        return Err("stat produced unexpected additional output".to_string());
    }
    // Exactly nine fields in a fixed order. A missing or extra field is an
    // ambiguous observation, never a partially-parsed one.
    let parts: Vec<&str> = line.split('|').collect();
    if parts.len() != 9 {
        return Err(format!("unexpected stat output: {:?}", line));
    }
    parse_stat_fields(&parts)
}

/// Validate and convert the nine `stat` fields (`%F|%a|%u|%g|%s|%d|%i|%y|%z`).
/// This is the single field grammar for both the one-record `stat -c`
/// observation and each record of a batched `stat --printf` capture, so a
/// batch is exactly as strict as the sequential observation (IA-01).
fn parse_stat_fields(parts: &[&str]) -> std::result::Result<Stat, String> {
    debug_assert_eq!(parts.len(), 9);
    let kind = match parts[0] {
        "regular file" | "regular empty file" => ObjKind::File,
        "directory" => ObjKind::Dir,
        "symbolic link" => ObjKind::Symlink,
        _ => ObjKind::Other,
    };
    let mode = u32::from_str_radix(parts[1], 8).map_err(|e| e.to_string())?;
    let uid = parts[2]
        .parse()
        .map_err(|e: std::num::ParseIntError| e.to_string())?;
    let gid = parts[3]
        .parse()
        .map_err(|e: std::num::ParseIntError| e.to_string())?;
    let size = parts[4]
        .parse()
        .map_err(|e: std::num::ParseIntError| e.to_string())?;
    let dev = parts[5]
        .parse()
        .map_err(|e: std::num::ParseIntError| e.to_string())?;
    let ino = parts[6]
        .parse()
        .map_err(|e: std::num::ParseIntError| e.to_string())?;
    // Every field must match the defined grammar; a malformed timestamp or
    // an empty field is not silently ignored.
    if parts[7].is_empty() || parts[8].is_empty() {
        return Err("stat output is missing a timestamp field".to_string());
    }
    if !is_timestamp_field(parts[7]) || !is_timestamp_field(parts[8]) {
        return Err("stat output has a malformed timestamp field".to_string());
    }
    let mtime = parts[7].to_string();
    let ctime = parts[8].to_string();
    Ok(Stat {
        kind,
        mode,
        uid,
        gid,
        size,
        dev,
        ino,
        mtime,
        ctime,
    })
}

pub fn q(s: &str) -> String {
    let mut out = String::from("'");
    for c in s.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

/// Bound for one backup copy (a directory tree may be large).
pub const BACKUP_COPY_TIMEOUT_SECS: u64 = 1800;

pub fn b64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

const NOT_LABELLED: crate::fslabel::Label =
    crate::fslabel::Label::Unknown("mkdir made the directory without it");

/// The label argument of the fixed scripts: the policy's type for this path.
fn new_label(path: &str) -> String {
    format!("new:{}", parent_and_name(path).1)
}

/// The label argument of the fixed scripts: the context of what is there.
fn kept_label(path: &str) -> String {
    format!("keep:{}", parent_and_name(path).1)
}

const GETENFORCE: &str = "/usr/sbin/getenforce";
const FIND: &str = "/usr/bin/find";

/// A tree-script step that did not run to an answer: indeterminate when the
/// error says so.
pub(crate) fn vtree_error_fail(e: &SinterError) -> crate::plugin::publish::Fail {
    if e.kind == crate::error::ErrorKind::Indeterminate {
        crate::plugin::publish::Fail::unknown(e.message.clone())
    } else {
        crate::plugin::publish::Fail::failed(e.message.clone())
    }
}

/// The SELinux label in a `security.selinux` value as `getfattr -e base64`
/// reports it (`0s<base64>`, trailing NUL dropped). `None` when it is not
/// that form or not printable.
pub(crate) fn selinux_label_of(raw: &str) -> Option<String> {
    let b = b64_decode(raw.strip_prefix("0s")?)?;
    let b = b.strip_suffix(&[0]).unwrap_or(&b);
    let s = std::str::from_utf8(b).ok()?;
    (!s.is_empty() && s.bytes().all(|c| c.is_ascii_graphic())).then(|| s.to_string())
}

/// Strict standard-alphabet base64 decoder (padding required). Returns None
/// on any malformed input.
pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let b = s.as_bytes();
    if !b.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    for (i, chunk) in b.chunks(4).enumerate() {
        let last = i == b.len() / 4 - 1;
        let pad = chunk.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut n = 0u32;
        for (j, &c) in chunk.iter().enumerate() {
            let v = if j >= 4 - pad { 0 } else { val(c)? };
            n = (n << 6) | v;
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_decode_roundtrip() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"hello\n", &[0, 255, 1]] {
            assert_eq!(b64_decode(&b64_encode(data)).unwrap(), data);
        }
        assert!(b64_decode("Zg=").is_none());
        assert!(b64_decode("Z===").is_none());
        assert!(b64_decode("Zg==Zg==").is_none());
        assert!(b64_decode("Zm9v!").is_none());
    }

    #[test]
    fn base64_roundtrip_known() {
        assert_eq!(b64_encode(b""), "");
        assert_eq!(b64_encode(b"f"), "Zg==");
        assert_eq!(b64_encode(b"fo"), "Zm8=");
        assert_eq!(b64_encode(b"foo"), "Zm9v");
        assert_eq!(b64_encode(b"hello\n"), "aGVsbG8K");
        assert_eq!(b64_encode(&[0, 255, 1]), "AP8B");
    }

    #[test]
    fn acl_complete_without_extended() {
        let text = "user::rw-\ngroup::r--\nother::r--\n";
        match classify_acl_text(text) {
            AclClass::Complete { extended } => assert!(!extended),
            _ => panic!("expected complete, got incomplete/malformed"),
        }
    }

    #[test]
    fn acl_complete_with_extended() {
        let text = "user::rw-\nuser:alice:r--\ngroup::r--\nmask::r--\nother::r--\n";
        match classify_acl_text(text) {
            AclClass::Complete { extended } => assert!(extended),
            _ => panic!("expected complete extended"),
        }
    }

    #[test]
    fn acl_empty_is_incomplete() {
        assert!(matches!(classify_acl_text(""), AclClass::Incomplete));
        assert!(matches!(
            classify_acl_text("\n# comment only\n"),
            AclClass::Incomplete
        ));
    }

    #[test]
    fn acl_missing_base_entry_is_incomplete() {
        assert!(matches!(
            classify_acl_text("user::rw-\ngroup::r--\n"),
            AclClass::Incomplete
        ));
    }

    #[test]
    fn acl_malformed_base_entry_is_malformed() {
        assert!(matches!(
            classify_acl_text("user::garbage\ngroup::r--\nother::r--\n"),
            AclClass::Malformed
        ));
        assert!(matches!(
            classify_acl_text("user::rw\ngroup::r--\nother::r--\n"),
            AclClass::Malformed
        ));
    }

    #[test]
    fn acl_permission_positions_are_strict() {
        for ok in ["rwx", "rw-", "r-x", "r--", "-wx", "-w-", "--x", "---"] {
            assert!(is_valid_acl_perm(ok), "must accept {:?}", ok);
        }
        for bad in [
            "rrr", "www", "xxx", "xrw", "wr-", "xr-", "rw", "rwx-", "", "rwxr",
        ] {
            assert!(!is_valid_acl_perm(bad), "must reject {:?}", bad);
        }
    }

    #[test]
    fn selinux_label_is_preservable_not_unsafe() {
        // SELinux-enforcing RHEL-family targets label every object; a MAC
        // label cannot grant discretionary write and is restored on the
        // staged file before publication, so it must not disqualify.
        let mut attrs = BTreeMap::new();
        attrs.insert(
            "security.selinux".to_string(),
            "0sdW5jb25maW5lZF91Om9iamVjdF9yOnVzZXJfaG9tZV90OnMw".to_string(),
        );
        let x = Xattrs {
            attrs,
            inspected: true,
        };
        assert_eq!(x.unsafe_attr(), None);
        assert_eq!(
            x.preserved_attrs()
                .map(|(k, _)| k.as_str())
                .collect::<Vec<_>>(),
            vec!["security.selinux"]
        );
    }

    #[test]
    fn other_security_attrs_still_unsafe() {
        for name in [
            "security.capability",
            "security.ima",
            "security.evm",
            "trusted.overlay.opaque",
            "system.posix_acl_access",
        ] {
            let mut attrs = BTreeMap::new();
            attrs.insert(name.to_string(), "0sYQ==".to_string());
            let x = Xattrs {
                attrs,
                inspected: true,
            };
            assert_eq!(x.unsafe_attr().as_deref(), Some(name));
            assert_eq!(x.preserved_attrs().count(), 0);
        }
    }

    #[test]
    fn xattr_encoded_values_validated() {
        assert!(is_valid_xattr_encoded(""));
        assert!(is_valid_xattr_encoded("0sYQ=="));
        assert!(is_valid_xattr_encoded("0s"));
        assert!(is_valid_xattr_encoded("0x6162"));
        assert!(!is_valid_xattr_encoded("garbage"));
        assert!(!is_valid_xattr_encoded("0s!!!"));
        assert!(!is_valid_xattr_encoded("0xzz"));
    }

    /// A target without `/usr/bin/getfattr` cannot prove a path is safe to
    /// write, so the refusal must name the program and the package that
    /// provides it. Stock Ubuntu cloud images ship no `attr` package, which
    /// is why the hint is the only difference between an actionable error
    /// and an unexplained one (DESIGN §24.4 stays fail-closed either way).
    #[test]
    fn missing_getfattr_yields_an_actionable_refusal_reason() {
        let with = TargetFs::new_for(
            Executor::Fake(Box::new(crate::executor::FakeExecutor::new(
                crate::executor::FakeTarget::rocky9(),
                false,
            ))),
            false,
            1000,
            1000,
            crate::executor::FAKE_HOME.to_string(),
            Some(crate::platform::PackageBackend::Dnf),
            true,
            true,
            true,
            None,
        );
        assert!(with.xattr_inspection_unavailable().is_none());

        // Ubuntu 26.04 stock image: no attr package, no inspection.
        let without = TargetFs::new_for(
            Executor::Fake(Box::new(crate::executor::FakeExecutor::new(
                crate::executor::FakeTarget::ubuntu2604(),
                false,
            ))),
            false,
            1000,
            1000,
            crate::executor::FAKE_HOME.to_string(),
            Some(crate::platform::PackageBackend::Apt),
            false,
            false,
            true,
            None,
        );
        let reason = without
            .xattr_inspection_unavailable()
            .expect("a getfattr-less target must explain the refusal");
        assert!(reason.contains("/usr/bin/getfattr"));
        assert!(reason.contains("attr"));
    }

    // -----------------------------------------------------------------
    // IA-01: fail-closed observation contracts. Every case below asserts the
    // semantic result, not merely that a parser rejected input: incomplete,
    // truncated, malformed, or ambiguous evidence can never produce a value
    // that could be compared toward PASS.
    // -----------------------------------------------------------------

    fn out_exit(code: i32, stdout: &[u8], stderr: &[u8]) -> Output {
        Output {
            completion: Completion::Exited(code),
            stdout: stdout.to_vec(),
            stderr: stderr.to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    const STAT_LINE: &str = "regular file|644|1000|1000|12|2051|1234567|2026-09-19 09:30:00.000000000 +0000|2026-09-19 09:30:00.000000000 +0000";

    #[test]
    fn stat_contract_accepts_a_complete_record() {
        let st = parse_stat_line(&format!("{}\n", STAT_LINE)).expect("valid record");
        assert_eq!(st.kind, ObjKind::File);
        assert_eq!(st.mode, 0o644);
        assert_eq!(st.uid, 1000);
        assert_eq!(st.gid, 1000);
        assert_eq!(st.size, 12);
        assert_eq!(st.mtime, "2026-09-19 09:30:00.000000000 +0000");
        assert_eq!(st.kind.describe(), "file");
        // A wrong type is still a valid observation: the caller compares it
        // against the desired type and reports DRIFT.
        let dir_line = STAT_LINE.replacen("regular file", "directory", 1);
        assert_eq!(
            parse_stat_line(&format!("{}\n", dir_line))
                .expect("valid record")
                .kind,
            ObjKind::Dir
        );
    }

    #[test]
    fn stat_contract_rejects_a_missing_terminator() {
        // `stat -c` always terminates its record; an unterminated capture is
        // not the defined observation.
        assert!(parse_stat_line(STAT_LINE).is_err());
    }

    #[test]
    fn stat_contract_rejects_an_extra_blank_record() {
        // A valid record followed by a blank line: trim() would fold this
        // into a valid-looking record, so the framing must be exact (RA2-01).
        assert!(parse_stat_line(&format!("{}\n\n", STAT_LINE)).is_err());
        assert!(parse_stat_line(&format!("{}\r\n", STAT_LINE)).is_err());
        // A leading blank record is equally disqualifying.
        assert!(parse_stat_line(&format!("\n{}\n", STAT_LINE)).is_err());
    }

    #[test]
    fn stat_contract_rejects_trailing_bytes_after_the_record() {
        // Any byte after the single terminating newline is extra output.
        assert!(parse_stat_line(&format!("{}\n ", STAT_LINE)).is_err());
        assert!(parse_stat_line(&format!("{}\nextra\n", STAT_LINE)).is_err());
    }

    #[test]
    fn stat_contract_rejects_a_missing_field() {
        // Eight fields where nine are defined: no partial parse is allowed.
        let bad = "regular file|644|1000|1000|12|2051|1234567|2026-09-19 09:30:00.000000000 +0000";
        assert!(parse_stat_line(bad).is_err());
    }
    #[test]
    fn stat_contract_rejects_an_extra_ambiguous_field() {
        let bad = format!("{}|extra\n", STAT_LINE);
        assert!(parse_stat_line(&bad).is_err());
    }

    #[test]
    fn stat_contract_rejects_an_invalid_numeric_field() {
        let bad = STAT_LINE.replacen("1000|1000", "root|1000", 1);
        assert!(parse_stat_line(&bad).is_err());
        let bad_mode = STAT_LINE.replacen("|644|", "|abc|", 1);
        assert!(parse_stat_line(&bad_mode).is_err());
    }

    #[test]
    fn stat_contract_rejects_unexpected_diagnostic_output() {
        // A valid-looking record plus a second line of output: the capture is
        // not the single defined observation.
        let bad = format!("{}\nwarning: stat: deprecated option\n", STAT_LINE);
        assert!(parse_stat_line(&bad).is_err());
        assert!(parse_stat_line("").is_err());
    }

    #[test]
    fn stat_contract_rejects_a_malformed_timestamp_field() {
        let bad = STAT_LINE.replacen("+0000", "garbage", 1);
        assert!(parse_stat_line(&bad).is_err());
        let empty_ts = STAT_LINE.replacen(
            "2026-09-19 09:30:00.000000000 +0000|2026-09-19 09:30:00.000000000 +0000",
            "|2026-09-19 09:30:00.000000000 +0000",
            1,
        );
        assert!(parse_stat_line(&empty_ts).is_err());
    }

    #[test]
    fn stat_contract_treats_truncated_output_as_incomplete() {
        // The capture limit cut the record mid-field. However plausible the
        // prefix looks, it must never become a Stat the caller could compare.
        let mut o = out_exit(0, STAT_LINE.as_bytes(), b"");
        o.stdout_truncated = true;
        assert!(interpret_stat(&o, "/f").is_err());
        // stderr truncation is equally unusable.
        let mut o = out_exit(0, format!("{}\n", STAT_LINE).as_bytes(), b"");
        o.stderr_truncated = true;
        assert!(interpret_stat(&o, "/f").is_err());
    }

    #[test]
    fn stat_contract_treats_a_valid_wrong_type_as_drift_evidence() {
        // A complete, valid observation proving the object is not the desired
        // type: this is ordinary evidence the caller turns into DRIFT, so the
        // observation itself must succeed.
        let dir_line = STAT_LINE.replacen("regular file", "directory", 1);
        let st = interpret_stat(
            &out_exit(0, format!("{}\n", dir_line).as_bytes(), b""),
            "/f",
        )
        .expect("a complete wrong-type observation is still an observation");
        assert_eq!(st.kind, ObjKind::Dir);
    }

    #[test]
    fn stat_contract_proves_absence_only_with_a_clean_missing_result() {
        let o = out_exit(
            1,
            b"",
            b"stat: cannot statx '/gone': No such file or directory\n",
        );
        assert_eq!(interpret_stat(&o, "/gone").unwrap().kind, ObjKind::Absent);
    }

    #[test]
    fn stat_contract_treats_an_unknown_diagnostic_as_an_error_not_absence() {
        let o = out_exit(1, b"", b"stat: cannot statx '/x': Input/output error\n");
        assert!(interpret_stat(&o, "/x").is_err());
    }

    #[test]
    fn timestamp_field_shape_is_strict() {
        assert!(is_timestamp_field("2026-09-19 09:30:00.000000000 +0000"));
        assert!(is_timestamp_field("2026-09-19 09:30:00 -0500"));
        assert!(is_timestamp_field("2026-01-31 23:59:60 -1200"));
        assert!(!is_timestamp_field(""));
        assert!(!is_timestamp_field("yesterday"));
        assert!(!is_timestamp_field("2026-09-19 09:30:00"));
        assert!(!is_timestamp_field("2026-13-19 09:30:00 +0000"));
        assert!(!is_timestamp_field("2026-00-19 09:30:00 +0000"));
        assert!(!is_timestamp_field("2026-09-32 09:30:00 +0000"));
        assert!(!is_timestamp_field("2026-09-19 24:30:00 +0000"));
        assert!(!is_timestamp_field("2026-09-19 09:60:00 +0000"));
        assert!(!is_timestamp_field("2026-09-19 09:30:00."));
        assert!(!is_timestamp_field("2026-09-19 09:30:00 +00"));
        assert!(!is_timestamp_field("2026-09-19 09:30:00 UTC"));
        assert!(!is_timestamp_field("2026-09-19 09:30:00 0"));
    }

    #[test]
    fn absence_contract_accepts_only_a_clean_recognized_missing_result() {
        // stat on a missing path: one diagnostic line, no stdout, and every
        // field (program, operand path, message) matching the exact form.
        // coreutils echoes argv[0] verbatim, so production emits the full
        // dispatched path.
        let o = out_exit(
            1,
            b"",
            b"/usr/bin/stat: cannot statx '/gone': No such file or directory\n",
        );
        assert_eq!(
            classify_absence(&o, "/gone", "/usr/bin/stat"),
            AbsenceVerdict::Absent
        );
        // The basename form is the same contract.
        let o = out_exit(
            1,
            b"",
            b"stat: cannot statx '/gone': No such file or directory\n",
        );
        assert_eq!(
            classify_absence(&o, "/gone", "/usr/bin/stat"),
            AbsenceVerdict::Absent
        );
        // The legacy coreutils verb form is still the same contract.
        let o = out_exit(
            1,
            b"",
            b"stat: cannot stat '/gone': No such file or directory\n",
        );
        assert_eq!(
            classify_absence(&o, "/gone", "/usr/bin/stat"),
            AbsenceVerdict::Absent
        );
        // readlink on a missing path, under the readlink dispatch.
        let o = out_exit(1, b"", b"readlink: /gone: No such file or directory\n");
        assert_eq!(
            classify_absence(&o, "/gone", "/usr/bin/readlink"),
            AbsenceVerdict::Absent
        );
        // ENOTDIR for a path under a non-directory.
        let o = out_exit(
            1,
            b"",
            b"stat: cannot statx '/etc/hosts/x': Not a directory\n",
        );
        assert_eq!(
            classify_absence(&o, "/etc/hosts/x", "/usr/bin/stat"),
            AbsenceVerdict::Absent
        );
        // A path containing ': ' still splits at the defined field boundary.
        let o = out_exit(
            1,
            b"",
            b"stat: cannot statx '/tmp/a: b': No such file or directory\n",
        );
        assert_eq!(
            classify_absence(&o, "/tmp/a: b", "/usr/bin/stat"),
            AbsenceVerdict::Absent
        );
    }

    #[test]
    fn absence_contract_accepts_the_uutils_errno_suffixed_missing_result() {
        // Rust coreutils (uutils, default on Ubuntu 26.04) renders the OS
        // error through io::Error Display: the same missing-path diagnostic
        // with a ` (os error N)` suffix where N is the errno. The exact form
        // observed on the Ubuntu 26.04 acceptance target.
        let o = out_exit(
            1,
            b"",
            b"stat: cannot stat '/gone': No such file or directory (os error 2)\n",
        );
        assert_eq!(
            classify_absence(&o, "/gone", "/usr/bin/stat"),
            AbsenceVerdict::Absent
        );
        // The full dispatched argv[0] and the statx verb form obey the same
        // contract.
        let o = out_exit(
            1,
            b"",
            b"/usr/bin/stat: cannot statx '/gone': No such file or directory (os error 2)\n",
        );
        assert_eq!(
            classify_absence(&o, "/gone", "/usr/bin/stat"),
            AbsenceVerdict::Absent
        );
        // ENOTDIR pairs with its own errno, 20.
        let o = out_exit(
            1,
            b"",
            b"stat: cannot statx '/etc/hosts/x': Not a directory (os error 20)\n",
        );
        assert_eq!(
            classify_absence(&o, "/etc/hosts/x", "/usr/bin/stat"),
            AbsenceVerdict::Absent
        );
        // The readlink operand form under the readlink dispatch.
        let o = out_exit(
            1,
            b"",
            b"readlink: /gone: No such file or directory (os error 2)\n",
        );
        assert_eq!(
            classify_absence(&o, "/gone", "/usr/bin/readlink"),
            AbsenceVerdict::Absent
        );
        // End to end: the observation boundary reports the object absent.
        let o = out_exit(
            1,
            b"",
            b"stat: cannot stat '/gone': No such file or directory (os error 2)\n",
        );
        assert_eq!(interpret_stat(&o, "/gone").unwrap().kind, ObjKind::Absent);
    }

    #[test]
    fn absence_contract_rejects_a_wrong_errno_suffix() {
        // The suffix must carry the errno the message names: ENOENT is 2.
        for errno in [1, 5, 13, 20, 22] {
            let o = out_exit(
                1,
                b"",
                format!(
                    "stat: cannot stat '/gone': No such file or directory (os error {})\n",
                    errno
                )
                .as_bytes(),
            );
            assert_eq!(
                classify_absence(&o, "/gone", "/usr/bin/stat"),
                AbsenceVerdict::Ambiguous
            );
        }
        // ENOTDIR's errno is 20, not 2.
        let o = out_exit(
            1,
            b"",
            b"stat: cannot statx '/etc/hosts/x': Not a directory (os error 2)\n",
        );
        assert_eq!(
            classify_absence(&o, "/etc/hosts/x", "/usr/bin/stat"),
            AbsenceVerdict::Ambiguous
        );
    }

    #[test]
    fn absence_contract_rejects_a_malformed_or_extended_errno_suffix() {
        for stderr in [
            // Missing close paren.
            "stat: cannot stat '/gone': No such file or directory (os error 2\n",
            // Non-numeric errno field.
            "stat: cannot stat '/gone': No such file or directory (os error x)\n",
            // Duplicated suffix.
            "stat: cannot stat '/gone': No such file or directory (os error 2) (os error 2)\n",
            // Trailing text after the valid suffix.
            "stat: cannot stat '/gone': No such file or directory (os error 2) extra\n",
            // Suffix attached to different wording.
            "stat: cannot stat '/gone': No such file or directories (os error 2)\n",
            // Missing space before the suffix.
            "stat: cannot stat '/gone': No such file or directory(os error 2)\n",
        ] {
            let o = out_exit(1, b"", stderr.as_bytes());
            assert_eq!(
                classify_absence(&o, "/gone", "/usr/bin/stat"),
                AbsenceVerdict::Ambiguous
            );
        }
    }

    #[test]
    fn absence_contract_rejects_a_marker_mixed_with_another_error() {
        let o = out_exit(
            1,
            b"",
            b"stat: cannot statx '/gone': No such file or directory\nerror: I/O failure\n",
        );
        assert_eq!(
            classify_absence(&o, "/gone", "/usr/bin/stat"),
            AbsenceVerdict::Ambiguous
        );
    }

    #[test]
    fn absence_contract_rejects_a_missing_extra_blank_record() {
        // The recognized diagnostic followed by a blank line: the capture is
        // not the single defined missing-object answer (RA2-01).
        let o = out_exit(
            1,
            b"",
            b"stat: cannot statx '/gone': No such file or directory\n\n",
        );
        assert_eq!(
            classify_absence(&o, "/gone", "/usr/bin/stat"),
            AbsenceVerdict::Ambiguous
        );
        // A leading blank record is equally disqualifying.
        let o = out_exit(
            1,
            b"",
            b"\nstat: cannot statx '/gone': No such file or directory\n",
        );
        assert_eq!(
            classify_absence(&o, "/gone", "/usr/bin/stat"),
            AbsenceVerdict::Ambiguous
        );
    }

    #[test]
    fn absence_contract_rejects_the_recognized_wording_for_another_path() {
        // A genuine missing diagnostic, but about a different object: it does
        // not prove this path is absent.
        let o = out_exit(
            1,
            b"",
            b"stat: cannot statx '/other': No such file or directory\n",
        );
        assert_eq!(
            classify_absence(&o, "/gone", "/usr/bin/stat"),
            AbsenceVerdict::Ambiguous
        );
    }

    #[test]
    fn absence_contract_rejects_an_unexpected_program_identity() {
        // The wording is right, but the diagnostic is attributed to a program
        // this observation never dispatched.
        let o = out_exit(
            1,
            b"",
            b"ls: cannot statx '/gone': No such file or directory\n",
        );
        assert_eq!(
            classify_absence(&o, "/gone", "/usr/bin/stat"),
            AbsenceVerdict::Ambiguous
        );
        // A readlink diagnostic cannot answer a stat observation, and vice
        // versa: the operand form differs between the two programs.
        let o = out_exit(1, b"", b"readlink: /gone: No such file or directory\n");
        assert_eq!(
            classify_absence(&o, "/gone", "/usr/bin/stat"),
            AbsenceVerdict::Ambiguous
        );
        let o = out_exit(
            1,
            b"",
            b"stat: cannot statx '/gone': No such file or directory\n",
        );
        assert_eq!(
            classify_absence(&o, "/gone", "/usr/bin/readlink"),
            AbsenceVerdict::Ambiguous
        );
        // The readlink contract does not accept the quoted stat operand form.
        let o = out_exit(1, b"", b"readlink: '/gone': No such file or directory\n");
        assert_eq!(
            classify_absence(&o, "/gone", "/usr/bin/readlink"),
            AbsenceVerdict::Ambiguous
        );
    }

    #[test]
    fn absence_contract_rejects_a_truncated_missing_diagnostic() {
        let mut o = out_exit(
            1,
            b"",
            b"stat: cannot statx '/gone': No such file or directory\n",
        );
        o.stderr_truncated = true;
        assert_eq!(
            classify_absence(&o, "/gone", "/usr/bin/stat"),
            AbsenceVerdict::Ambiguous
        );
        // A truncated stdout is equally unusable.
        let mut o = out_exit(1, b"regular file|644", b"");
        o.stdout_truncated = true;
        assert_eq!(
            classify_absence(&o, "/gone", "/usr/bin/stat"),
            AbsenceVerdict::Ambiguous
        );
    }

    #[test]
    fn absence_contract_rejects_an_unterminated_diagnostic() {
        // No trailing newline: this is not the complete defined record.
        let o = out_exit(
            1,
            b"",
            b"stat: cannot statx '/gone': No such file or directory",
        );
        assert_eq!(
            classify_absence(&o, "/gone", "/usr/bin/stat"),
            AbsenceVerdict::Ambiguous
        );
    }

    #[test]
    fn absence_contract_rejects_an_unknown_diagnostic() {
        let o = out_exit(1, b"", b"stat: cannot statx '/x': Input/output error\n");
        assert_eq!(
            classify_absence(&o, "/x", "/usr/bin/stat"),
            AbsenceVerdict::Ambiguous
        );
        let o = out_exit(1, b"", b"unexpected internal error\n");
        assert_eq!(
            classify_absence(&o, "/x", "/usr/bin/stat"),
            AbsenceVerdict::Ambiguous
        );
        // Empty stderr carries no diagnostic at all.
        let o = out_exit(1, b"", b"");
        assert_eq!(
            classify_absence(&o, "/x", "/usr/bin/stat"),
            AbsenceVerdict::Ambiguous
        );
    }

    #[test]
    fn absence_contract_rejects_a_permission_error_with_misleading_text() {
        // The wording appears inside a permission refusal; the real state is
        // unknown, so absence must not be inferred from a substring.
        let o = out_exit(
            1,
            b"",
            b"stat: cannot statx '/x': Permission denied: no such file or directory\n",
        );
        assert_eq!(
            classify_absence(&o, "/x", "/usr/bin/stat"),
            AbsenceVerdict::Ambiguous
        );
    }

    #[test]
    fn absence_contract_rejects_stdout_alongside_the_marker() {
        let o = out_exit(
            1,
            b"regular file|644|0|0|0|0|0|2026-09-19 09:30:00 +0000|2026-09-19 09:30:00 +0000\n",
            b"stat: cannot statx '/gone': No such file or directory\n",
        );
        assert_eq!(
            classify_absence(&o, "/gone", "/usr/bin/stat"),
            AbsenceVerdict::Ambiguous
        );
    }

    #[test]
    fn absence_contract_rejects_invalid_bytes() {
        let o = out_exit(1, b"", &[0xff, 0xfe]);
        assert_eq!(
            classify_absence(&o, "/x", "/usr/bin/stat"),
            AbsenceVerdict::Ambiguous
        );
    }

    // --- sha256sum contract ---------------------------------------

    fn sha_out(stdout: &str) -> Output {
        out_exit(0, stdout.as_bytes(), b"")
    }

    #[test]
    fn sha256_contract_accepts_a_complete_matching_record() {
        let path = "/etc/motd";
        let digest = crate::resources::sha256_hex(b"hello");
        let o = sha_out(&format!("{}  {}\n", digest, path));
        assert_eq!(parse_sha256_record(&o, path).unwrap(), digest);
    }

    #[test]
    fn sha256_contract_rejects_an_expected_prefix_with_truncated_remainder() {
        // The capture limit cut the record after the digest prefix. The
        // beginning matches the expected digest, which is exactly the
        // false-PASS shape this contract exists to close.
        let path = "/etc/motd";
        let digest = crate::resources::sha256_hex(b"hello");
        let mut o = sha_out(&format!("{}  {}", digest, path));
        o.stdout_truncated = true;
        assert!(interpret_sha256(&o, path).is_err());
        // Truncation of stderr is equally disqualifying.
        let mut o = sha_out(&format!("{}  {}\n", digest, path));
        o.stderr_truncated = true;
        assert!(interpret_sha256(&o, path).is_err());
    }

    #[test]
    fn sha256_contract_rejects_stderr_alongside_a_valid_record() {
        // exit 0 + a perfectly valid record + any stderr diagnostic: the
        // capture is ambiguous and must fail closed rather than accept the
        // record as authoritative.
        let path = "/etc/motd";
        let digest = crate::resources::sha256_hex(b"hello");
        let o = out_exit(
            0,
            format!("{}  {}\n", digest, path).as_bytes(),
            b"sha256sum: WARNING: 1 listed file could not be read\n",
        );
        assert!(interpret_sha256(&o, path).is_err());
        assert!(parse_sha256_record(&o, path).is_err());
        // The diagnostic bytes are rejected, never echoed into the error.
        let e = parse_sha256_record(&o, path).unwrap_err().to_string();
        assert!(
            !e.contains("could not be read"),
            "stderr leaked into the observation error: {e}"
        );
    }

    #[test]
    fn sha256_contract_rejects_a_malformed_short_hash() {
        let path = "/etc/motd";
        let o = sha_out("abc123  /etc/motd\n");
        assert!(parse_sha256_record(&o, path).is_err());
        // Nothing at all.
        assert!(parse_sha256_record(&sha_out(""), path).is_err());
    }

    #[test]
    fn sha256_contract_rejects_a_non_hex_digest() {
        let path = "/etc/motd";
        let bad = "g".repeat(64);
        let o = sha_out(&format!("{}  {}\n", bad, path));
        assert!(parse_sha256_record(&o, path).is_err());
        // Uppercase hex is not the defined GNU output form.
        let upper = crate::resources::sha256_hex(b"hello").to_uppercase();
        let o = sha_out(&format!("{}  {}\n", upper, path));
        assert!(parse_sha256_record(&o, path).is_err());
    }

    #[test]
    fn sha256_contract_rejects_a_valid_digest_with_malformed_trailing_structure() {
        let path = "/etc/motd";
        let digest = crate::resources::sha256_hex(b"hello");
        // One space instead of the two-space record separator.
        let o = sha_out(&format!("{} {}\n", digest, path));
        assert!(parse_sha256_record(&o, path).is_err());
        // No separator at all.
        let o = sha_out(&format!("{}{}\n", digest, path));
        assert!(parse_sha256_record(&o, path).is_err());
        // Empty filename field.
        let o = sha_out(&format!("{}  \n", digest));
        assert!(parse_sha256_record(&o, path).is_err());
    }

    #[test]
    fn sha256_contract_rejects_unexpected_multiple_result_lines() {
        let path = "/etc/motd";
        let digest = crate::resources::sha256_hex(b"hello");
        let o = sha_out(&format!("{}  {}\n{}  {}\n", digest, path, digest, path));
        assert!(parse_sha256_record(&o, path).is_err());
        // A trailing diagnostic line is also a second record.
        let o = sha_out(&format!("{}  {}\nwarning: binary mode\n", digest, path));
        assert!(parse_sha256_record(&o, path).is_err());
    }

    #[test]
    fn sha256_contract_rejects_a_record_without_the_defined_terminator() {
        // `sha256sum` always terminates its record; an unterminated capture is
        // not the defined record, even when the digest itself looks complete
        // (RA2-01).
        let path = "/etc/motd";
        let digest = crate::resources::sha256_hex(b"hello");
        let o = sha_out(&format!("{}  {}", digest, path));
        assert!(parse_sha256_record(&o, path).is_err());
        // A trailing blank record is equally disqualifying.
        let o = sha_out(&format!("{}  {}\n\n", digest, path));
        assert!(parse_sha256_record(&o, path).is_err());
    }

    #[test]
    fn sha256_contract_rejects_a_record_about_a_different_path() {
        let path = "/etc/motd";
        let digest = crate::resources::sha256_hex(b"hello");
        let o = sha_out(&format!("{}  /etc/other\n", digest));
        assert!(parse_sha256_record(&o, path).is_err());
    }

    #[test]
    fn sha256_contract_rejects_invalid_utf8() {
        let path = "/etc/motd";
        let digest = crate::resources::sha256_hex(b"hello");
        let mut bytes = format!("{}  {}\n", digest, path).into_bytes();
        bytes.extend_from_slice(&[0xff, 0xfe]);
        let o = out_exit(0, &bytes, b"");
        assert!(parse_sha256_record(&o, path).is_err());
    }

    #[test]
    fn sha256_contract_accepts_the_coreutils_escaped_name_form() {
        // A path containing a backslash is printed escaped; the record stays
        // unambiguous and is still recognized.
        let path = "/tmp/we\\ird";
        let digest = crate::resources::sha256_hex(b"hello");
        let o = sha_out(&format!("{}  {}\n", digest, coreutils_escaped_name(path)));
        assert_eq!(parse_sha256_record(&o, path).unwrap(), digest);
        assert_eq!(coreutils_escaped_name("/tmp/plain"), "/tmp/plain");
        assert_eq!(coreutils_escaped_name("/tmp/a\nb"), "\\/tmp/a\\nb");
    }

    // --- readlink contract -----------------------------------------

    #[test]
    fn readlink_contract_accepts_a_complete_single_target() {
        let o = out_exit(0, b"/desired/target", b"");
        assert_eq!(readlink_record(&o, "/link").unwrap(), "/desired/target");
    }

    #[test]
    fn readlink_contract_rejects_a_forbidden_trailing_newline() {
        // `readlink -n` emits no terminator, so a trailing newline is output
        // the contract does not define. It must never be normalized away into
        // a target string that could be compared toward PASS (RA2-01).
        let o = out_exit(0, b"/desired/target\n", b"");
        assert!(readlink_record(&o, "/link").is_err());
        let o = out_exit(0, b"/desired/target\r\n", b"");
        assert!(readlink_record(&o, "/link").is_err());
        let o = out_exit(0, b"/desired/target\n\n", b"");
        assert!(readlink_record(&o, "/link").is_err());
        // A trailing byte that is not a line terminator becomes part of the
        // candidate target string, so it can only ever produce a mismatch:
        // the exact comparison can never turn it into a PASS.
        let o = out_exit(0, b"/desired/target ", b"");
        assert_eq!(readlink_record(&o, "/link").unwrap(), "/desired/target ");
        assert_ne!(readlink_record(&o, "/link").unwrap(), "/desired/target");
    }

    #[test]
    fn readlink_contract_rejects_a_target_with_extra_output() {
        // A second line means the capture is not the single target record.
        let o = out_exit(0, b"/etc/alternatives/mta\nextra\n", b"");
        assert!(readlink_record(&o, "/link").is_err());
        let o = out_exit(0, b"", b"");
        assert!(readlink_record(&o, "/link").is_err());
    }

    #[test]
    fn readlink_contract_rejects_a_diagnostic_alongside_the_target() {
        let o = out_exit(0, b"/target\n", b"readlink: warning: something\n");
        assert!(readlink_record(&o, "/link").is_err());
    }

    #[test]
    fn readlink_contract_rejects_truncation_even_when_the_target_matches() {
        // Captured stdout is exactly the expected target, but the capture was
        // truncated: the real target string may continue past the limit, so
        // the prefix must never be compared toward PASS.
        let mut o = out_exit(0, b"/desired/target", b"");
        o.stdout_truncated = true;
        assert!(readlink_record(&o, "/link").is_err());
        let mut o = out_exit(0, b"/desired/target\n", b"");
        o.stderr_truncated = true;
        assert!(readlink_record(&o, "/link").is_err());
    }

    #[test]
    fn readlink_contract_rejects_invalid_utf8() {
        let o = out_exit(0, &[0x2f, 0xff, 0xfe], b"");
        assert!(readlink_record(&o, "/link").is_err());
    }

    // -----------------------------------------------------------------
    // Account-lookup memo (performance WP-P1).
    // -----------------------------------------------------------------

    fn memo_fs(target: crate::executor::FakeTarget) -> TargetFs {
        TargetFs::new_for(
            Executor::Fake(Box::new(crate::executor::FakeExecutor::new(target, false))),
            false,
            1000,
            1000,
            crate::executor::FAKE_HOME.to_string(),
            Some(crate::platform::PackageBackend::Apt),
            true,
            false,
            true,
            None,
        )
    }

    fn memo_target() -> crate::executor::FakeTarget {
        crate::executor::FakeTarget::ubuntu2404()
            .with_fake_fs()
            .with_fs_dir("/d")
            .with_group("app", 990)
            .with_user("app", 990, 990, "/h", "/bin/sh")
    }

    /// `(database, key)` of every `getent` the target received, in order.
    fn getent_calls(fs: &TargetFs) -> Vec<(String, String)> {
        fs.log()
            .iter()
            .filter(|c| c.program.ends_with("getent"))
            .map(|c| (c.args[0].clone(), c.args[1].clone()))
            .collect()
    }

    #[test]
    fn memo_answers_a_repeated_lookup_without_a_second_command() {
        let mut fs = memo_fs(memo_target());
        for _ in 0..5 {
            assert_eq!(fs.resolve_uid("app").unwrap(), 990);
            assert_eq!(fs.resolve_gid("app").unwrap(), 990);
            assert_eq!(fs.primary_gid_of_uid(990).unwrap(), 990);
        }
        assert_eq!(
            getent_calls(&fs),
            [
                ("passwd".to_string(), "app".to_string()),
                ("group".to_string(), "app".to_string()),
                ("passwd".to_string(), "990".to_string()),
            ]
        );
        assert_eq!(fs.exec_stats().snapshot().count_program("getent"), 3);
    }

    #[test]
    fn memo_keeps_user_and_group_namespaces_apart() {
        // The same name in both databases with different numbers: a hit on the
        // wrong namespace would return the other number.
        let t = crate::executor::FakeTarget::ubuntu2404()
            .with_group("shared", 2002)
            .with_group("shared-primary", 1001)
            .with_user("shared", 1001, 1001, "/h", "/bin/sh");
        let mut fs = memo_fs(t);
        for _ in 0..3 {
            assert_eq!(fs.resolve_uid("shared").unwrap(), 1001);
            assert_eq!(fs.resolve_gid("shared").unwrap(), 2002);
        }
        assert_eq!(
            getent_calls(&fs),
            [
                ("passwd".to_string(), "shared".to_string()),
                ("group".to_string(), "shared".to_string()),
            ]
        );
    }

    #[test]
    fn memo_distinguishes_a_uid_from_the_primary_gid_of_that_uid() {
        // `shared`'s uid is 1001 and its primary gid is 3003: "the uid of
        // `shared`" and "the primary gid of uid 1001" are different facts.
        let t = crate::executor::FakeTarget::ubuntu2404()
            .with_group("g3003", 3003)
            .with_user("shared", 1001, 3003, "/h", "/bin/sh");
        let mut fs = memo_fs(t);
        for _ in 0..2 {
            assert_eq!(fs.resolve_uid("shared").unwrap(), 1001);
            assert_eq!(fs.primary_gid_of_uid(1001).unwrap(), 3003);
        }
        assert_eq!(getent_calls(&fs).len(), 2);
    }

    #[test]
    fn memo_looks_up_each_distinct_identity_once() {
        let t = memo_target()
            .with_group("other", 991)
            .with_user("other", 991, 991, "/h", "/bin/sh");
        let mut fs = memo_fs(t);
        for _ in 0..3 {
            assert_eq!(fs.resolve_uid("app").unwrap(), 990);
            assert_eq!(fs.resolve_uid("other").unwrap(), 991);
            assert_eq!(fs.resolve_gid("app").unwrap(), 990);
            assert_eq!(fs.resolve_gid("other").unwrap(), 991);
        }
        assert_eq!(getent_calls(&fs).len(), 4);
    }

    #[test]
    fn memo_does_not_cache_a_missing_account() {
        let mut fs = memo_fs(memo_target());
        assert!(fs.resolve_uid("ghost").is_err());
        assert!(fs.resolve_uid("ghost").is_err());
        assert!(fs.resolve_gid("ghost").is_err());
        assert!(fs.resolve_gid("ghost").is_err());
        assert_eq!(getent_calls(&fs).len(), 4, "every miss asks the target");
        assert!(fs.identity_memo.entries.is_empty());
    }

    #[test]
    fn memo_does_not_cache_failed_or_malformed_lookups() {
        let ok = out_exit(0, b"app:x:990:990::/h:/bin/sh\n", b"");
        let queued = vec![
            // execution failure
            out_exit(2, b"", b""),
            // transport/timeout: completion cannot be established
            Output {
                completion: Completion::Indeterminate {
                    started: true,
                    reason: "timed out".to_string(),
                },
                stdout: Vec::new(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
            },
            // malformed: too few fields, not a number, two records, diagnostic
            out_exit(0, b"app:x:990\n", b""),
            out_exit(0, b"app:x:abc:990::/h:/bin/sh\n", b""),
            out_exit(
                0,
                b"app:x:990:990::/h:/bin/sh\napp:x:990:990::/h:/bin/sh\n",
                b"",
            ),
            out_exit(0, b"app:x:990:990::/h:/bin/sh\n", b"warning\n"),
            // truncated record
            Output {
                stdout_truncated: true,
                ..ok.clone()
            },
        ];
        let n = queued.len();
        let mut fs = memo_fs(memo_target().with_observations("getent", queued));
        for i in 0..n {
            assert!(fs.resolve_uid("app").is_err(), "failure {} must surface", i);
            assert!(
                fs.identity_memo.entries.is_empty(),
                "failure {} must not be stored",
                i
            );
        }
        // The queue is exhausted: the next lookup is live, succeeds, is stored.
        assert_eq!(fs.resolve_uid("app").unwrap(), 990);
        assert_eq!(fs.resolve_uid("app").unwrap(), 990);
        assert_eq!(getent_calls(&fs).len(), n + 1);
    }

    #[test]
    fn memo_never_stores_or_reads_a_sensitive_lookup() {
        let mut fs = memo_fs(memo_target());
        assert_eq!(fs.resolve_uid_sensitive("app", true).unwrap(), 990);
        assert_eq!(fs.resolve_uid_sensitive("app", true).unwrap(), 990);
        assert_eq!(fs.resolve_gid_sensitive("app", true).unwrap(), 990);
        assert!(fs.identity_memo.entries.is_empty());
        // A sensitive request is not answered from a non-sensitive entry.
        assert_eq!(fs.resolve_uid("app").unwrap(), 990);
        assert_eq!(fs.resolve_uid_sensitive("app", true).unwrap(), 990);
        // Four sensitive lookups, each a real (redacted) command; one ordinary.
        let stats = fs.exec_stats().snapshot();
        assert_eq!(stats.count_program("[redacted]"), 4);
        assert_eq!(getent_calls(&fs).len(), 1);
        assert_eq!(fs.identity_memo.entries.len(), 1);
    }

    #[test]
    fn memo_stores_only_a_number_never_the_record() {
        let mut fs = memo_fs(memo_target());
        fs.resolve_uid("app").unwrap();
        let dump = format!("{:?}", fs.identity_memo);
        assert!(!dump.contains("/bin/sh"), "{}", dump);
        assert!(!dump.contains("/h"), "{}", dump);
        assert_eq!(fs.identity_memo.entries.len(), 1);
    }

    // v1.19.0 OD-4 (c): a lookup by name answered with a record under another
    // name keeps its id and is recorded for a warning; nothing else changes.

    fn rec(line: &str) -> Output {
        out_exit(0, format!("{}\n", line).as_bytes(), b"")
    }

    #[test]
    fn nss_exact_name_records_nothing_and_is_memoized() {
        let mut fs = memo_fs(memo_target());
        assert_eq!(fs.resolve_uid("app").unwrap(), 990);
        assert_eq!(fs.resolve_gid("app").unwrap(), 990);
        assert!(fs.take_nss_mismatches().is_empty());
        assert_eq!(fs.resolve_uid("app").unwrap(), 990);
        assert_eq!(
            getent_calls(&fs).len(),
            2,
            "lower-case exact names stay memoized"
        );
    }

    #[test]
    fn nss_case_only_answer_keeps_the_id_and_is_recorded_every_time() {
        let t = memo_target().with_observations(
            "getent",
            vec![
                rec("app:x:990:990::/h:/bin/sh"),
                rec("app:x:990:990::/h:/bin/sh"),
                rec("app:x:990"),
            ],
        );
        let mut fs = memo_fs(t);
        // The id of the record is used unchanged: no case folding, no
        // second lookup under another spelling.
        assert_eq!(fs.resolve_uid("App").unwrap(), 990);
        assert_eq!(fs.resolve_uid("App").unwrap(), 990);
        assert_eq!(
            getent_calls(&fs),
            [
                ("passwd".to_string(), "App".to_string()),
                ("passwd".to_string(), "App".to_string()),
            ],
            "a mismatched answer is never memoized, so it is observed again"
        );
        assert!(fs.identity_memo.entries.is_empty());
        let m = fs.take_nss_mismatches();
        assert_eq!(
            m,
            vec![NssNameMismatch {
                kind: "user",
                case_only: true,
                specified: "App".to_string(),
                returned: "app".to_string(),
                sensitive: false,
            }],
            "two identical observations are reported once"
        );
        assert!(fs.take_nss_mismatches().is_empty(), "drained");
        // The third queued answer is malformed: an error, and no record.
        assert!(fs.resolve_uid("App").is_err());
        assert!(fs.take_nss_mismatches().is_empty());
    }

    #[test]
    fn nss_other_form_and_group_answers_are_recorded_as_different() {
        let t = memo_target().with_observations(
            "getent",
            vec![
                rec("app@corp.example:x:990:990::/h:/bin/sh"),
                rec("App:x:990:"),
            ],
        );
        let mut fs = memo_fs(t);
        assert_eq!(fs.resolve_uid("app").unwrap(), 990);
        assert_eq!(fs.resolve_gid("APP").unwrap(), 990);
        let m = fs.take_nss_mismatches();
        assert_eq!(m.len(), 2);
        assert_eq!((m[0].kind, m[0].case_only), ("user", false));
        assert_eq!(m[0].returned, "app@corp.example");
        assert_eq!((m[1].kind, m[1].case_only), ("group", true));
    }

    #[test]
    fn nss_numeric_lookups_are_never_compared() {
        let t = memo_target().with_observations("getent", vec![rec("app:x:990:990::/h:/bin/sh")]);
        let mut fs = memo_fs(t);
        assert_eq!(
            fs.resolve_uid("990").unwrap(),
            990,
            "a number needs no lookup"
        );
        assert_eq!(fs.resolve_gid("990").unwrap(), 990);
        assert_eq!(
            fs.primary_gid_of_uid(990).unwrap(),
            990,
            "record app for key 990"
        );
        assert!(fs.take_nss_mismatches().is_empty());
    }

    #[test]
    fn nss_failed_or_ambiguous_answers_record_nothing() {
        let t = memo_target().with_observations(
            "getent",
            vec![
                out_exit(2, b"", b""),
                out_exit(
                    0,
                    b"App:x:990:990::/h:/bin/sh\napp:x:991:991::/h:/bin/sh\n",
                    b"",
                ),
                out_exit(0, b"App:x:990:990::/h:/bin/sh\n", b"warning\n"),
                out_exit(0, b"App:x:990:990::/h:/bin/sh", b""),
                out_exit(0, b"App:x:abc:990::/h:/bin/sh\n", b""),
            ],
        );
        let mut fs = memo_fs(t);
        for i in 0..5 {
            assert!(fs.resolve_uid("app").is_err(), "answer {} must fail", i);
        }
        assert!(fs.take_nss_mismatches().is_empty());
    }

    #[test]
    fn nss_sensitive_lookup_is_recorded_as_sensitive_and_cleared_per_resource() {
        let t = memo_target().with_observations(
            "getent",
            vec![
                rec("app:x:990:990::/h:/bin/sh"),
                rec("app:x:990:990::/h:/bin/sh"),
            ],
        );
        let mut fs = memo_fs(t);
        assert_eq!(fs.resolve_uid_sensitive("APP", true).unwrap(), 990);
        let m = fs.take_nss_mismatches();
        assert_eq!(m.len(), 1);
        assert!(m[0].sensitive);
        assert_eq!(fs.resolve_uid("APP").unwrap(), 990);
        fs.clear_identity();
        assert!(
            fs.take_nss_mismatches().is_empty(),
            "clear_identity drops undrained records"
        );
    }

    #[test]
    fn memos_of_two_targets_never_share_an_answer() {
        let a = crate::executor::FakeTarget::ubuntu2404()
            .with_group("app", 1000)
            .with_user("app", 1000, 1000, "/h", "/bin/sh");
        let b = crate::executor::FakeTarget::ubuntu2404()
            .with_group("app", 2000)
            .with_user("app", 2000, 2000, "/h", "/bin/sh");
        let (mut fa, mut fb) = (memo_fs(a), memo_fs(b));
        assert_eq!(fa.resolve_uid("app").unwrap(), 1000);
        assert_eq!(fb.resolve_uid("app").unwrap(), 2000);
        assert_eq!(fa.resolve_uid("app").unwrap(), 1000);
        assert_eq!(fb.resolve_gid("app").unwrap(), 2000);
        assert_eq!(fa.resolve_gid("app").unwrap(), 1000);
        // Each paid for its own first lookups.
        assert_eq!(getent_calls(&fa).len(), 2);
        assert_eq!(getent_calls(&fb).len(), 2);
    }

    #[test]
    fn every_mutating_operation_empties_the_memo() {
        type Op = Box<dyn Fn(&mut TargetFs, &MutationPermit)>;
        let permit_ops: Vec<(&str, Op)> = vec![
            (
                "exec",
                Box::new(|f, p| {
                    let mut r = ExecRequest::new("/bin/true");
                    r.env = base_env();
                    let _ = f.exec(p, &r);
                }),
            ),
            (
                "chmod",
                Box::new(|f, p| {
                    let _ = f.chmod(p, "/d/x", 0o600);
                }),
            ),
            (
                "chown",
                Box::new(|f, p| {
                    let _ = f.chown(p, "/d/x", 0, 0);
                }),
            ),
            (
                "mkdir",
                Box::new(|f, p| {
                    let _ = f.mkdir(p, "/d/new");
                }),
            ),
            (
                "mkdir_p",
                Box::new(|f, p| {
                    let _ = f.mkdir_p(p, "/d/a/b");
                }),
            ),
            (
                "rmdir",
                Box::new(|f, p| {
                    let _ = f.rmdir(p, "/d/new");
                }),
            ),
            (
                "remove_file",
                Box::new(|f, p| {
                    let _ = f.remove_file(p, "/d/x");
                }),
            ),
            (
                "remove_symlink",
                Box::new(|f, p| {
                    let _ = f.remove_symlink(p, "/d/l");
                }),
            ),
            (
                "symlink",
                Box::new(|f, p| {
                    let _ = f.symlink(p, "/t", "/d/l");
                }),
            ),
            (
                "stage_file",
                Box::new(|f, p| {
                    let _ = f.stage_file(p, "/d", "/d/x", b"x", 0o600, 0, 0, &[]);
                }),
            ),
            (
                "stage_link",
                Box::new(|f, p| {
                    let _ = f.stage_link(p, "/d/l", "/t", false);
                }),
            ),
            (
                "backup_copy",
                Box::new(|f, p| {
                    let _ = f.backup_copy(p, "/d/x", "/d/b");
                }),
            ),
            (
                // Delegates to `stage_link`, which clears as well, so this
                // entry proves the outcome, not the direct call alone.
                "symlink_replace",
                Box::new(|f, p| {
                    let observed = f.inspect("/d/l").unwrap();
                    let _ = f.symlink_replace(p, "/t", "/d/l", &observed);
                }),
            ),
        ];
        for (name, op) in permit_ops {
            let mut fs = memo_fs(memo_target());
            let permit = fs.mutation_permit().unwrap();
            fs.resolve_uid("app").unwrap();
            fs.identity_memo.walks.insert(
                ("/d".to_string(), ""),
                GateOutcome::Open(None, BTreeMap::new(), false, None),
            );
            assert_eq!(fs.identity_memo.entries.len(), 1, "{name}: primed");
            assert_eq!(fs.identity_memo.walks.len(), 1, "{name}: walk primed");
            op(&mut fs, &permit);
            assert!(fs.identity_memo.entries.is_empty(), "{name} must clear");
            assert!(
                fs.identity_memo.walks.is_empty(),
                "{name} must drop the walk verdicts too"
            );
        }
        // The helper that obtains its own permit.
        let mut fs = memo_fs(memo_target());
        fs.resolve_uid("app").unwrap();
        fs.identity_memo.walks.insert(
            ("/d".to_string(), ""),
            GateOutcome::Open(None, BTreeMap::new(), false, None),
        );
        let _ = fs.set_metadata("/d/x", 0o600, 0, 0);
        assert!(fs.identity_memo.entries.is_empty(), "set_metadata");
        assert!(fs.identity_memo.walks.is_empty(), "set_metadata: walks");
    }

    fn answer(code: i32, stdout: &str, stderr: &str) -> Output {
        Output {
            completion: Completion::Exited(code),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    #[test]
    fn staging_refuses_an_owner_the_tree_or_the_shared_directory_does_not_allow() {
        // The same rules as before the staging, asked again at the step itself.
        let mut fs = memo_fs(memo_target());
        let permit = fs.mutation_permit().unwrap();
        fs.identity = Some(TreeIdentity {
            uid: 1001,
            gid: 1001,
            root: "/home/alice".to_string(),
            in_shared: false,
        });
        let e = fs
            .stage_file(
                &permit,
                "/home/alice",
                "/home/alice/f",
                b"x",
                0o644,
                0,
                0,
                &[],
            )
            .expect_err("root's ownership inside alice's tree");
        assert!(e.message.contains("cannot give"), "{}", e.message);
        fs.identity = None;
        fs.shared_parent = true;
        let e = fs
            .stage_file(&permit, "/d", "/d/f", b"x", 0o644, 1001, 1001, &[])
            .expect_err("alice's ownership in a shared directory");
        assert!(e.message.contains("shared directory"), "{}", e.message);
        // Nothing reached the target.
        assert!(fs.log().iter().all(|c| c.program != "/bin/sh"));
    }

    #[test]
    fn a_sensitive_resource_gets_no_diagnostic_of_the_target_from_a_staging_step() {
        let canary = "mktemp: cannot create /tmp/topsecret-name CANARYSTDERR";
        // stage
        let mut fs = memo_fs(memo_target());
        fs.redact = true;
        let e = fs
            .staged_answer("/d", &answer(1, "", canary), false)
            .expect_err("a failed step");
        assert!(!e.message.contains("CANARYSTDERR"), "{}", e.message);
        fs.redact = false;
        let e = fs
            .staged_answer("/d", &answer(1, "", canary), false)
            .expect_err("a failed step");
        assert!(
            e.message.contains("CANARYSTDERR"),
            "an ordinary resource keeps the detail"
        );
        // publish: an exit that does not prove "not published" is indeterminate, and the
        // detail is withheld there as well
        let target = memo_target().with_observations("sh", vec![answer(7, "", canary)]);
        let mut fs = memo_fs(target);
        fs.redact = true;
        let permit = fs.mutation_permit().unwrap();
        let staged0 = StagedObject {
            dir: "/d".to_string(),
            staged: crate::fsstage::Staged {
                name: ".sinter-stage.AbCd1234".to_string(),
                group: "-".to_string(),
                dir_id: "2049:1".to_string(),
                payload_id: "2049:2".to_string(),
                label: crate::fslabel::Label::Done,
            },
            link: false,
            sensitive: false,
        };
        let e = fs
            .publish_staged(&permit, &staged0, PublishKind::New, "f")
            .unwrap_err();
        assert_eq!(e.kind, crate::error::ErrorKind::Indeterminate);
        assert!(!e.message.contains("CANARYSTDERR"), "{}", e.message);
        assert!(e.message.contains("exit 7"), "{}", e.message);
        // publish: the script's own "publication failed" exit
        let target = memo_target().with_observations("sh", vec![answer(4, "", canary)]);
        let mut fs = memo_fs(target);
        fs.redact = true;
        let permit = fs.mutation_permit().unwrap();
        let staged = StagedObject {
            dir: "/d".to_string(),
            staged: crate::fsstage::Staged {
                name: ".sinter-stage.AbCd1234".to_string(),
                group: "-".to_string(),
                dir_id: "2049:1".to_string(),
                payload_id: "2049:2".to_string(),
                label: crate::fslabel::Label::Done,
            },
            link: false,
            sensitive: false,
        };
        match fs
            .publish_staged(&permit, &staged, PublishKind::New, "f")
            .unwrap()
        {
            PublishStep::NotPublished { why, .. } => {
                assert!(!why.contains("CANARYSTDERR"), "{why}");
                assert!(why.contains("exit 4"), "{why}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn observations_do_not_empty_the_memo() {
        let mut fs = memo_fs(memo_target());
        fs.resolve_uid("app").unwrap();
        let _ = fs.inspect("/d");
        let _ = fs.sha256("/d/none");
        assert_eq!(fs.identity_memo.entries.len(), 1);
    }

    #[test]
    fn a_mutation_makes_the_next_lookup_live_and_current() {
        let mut fs = memo_fs(memo_target());
        let permit = fs.mutation_permit().unwrap();
        assert_eq!(fs.primary_gid_of_uid(990).unwrap(), 990);
        let mut r = ExecRequest::new("/usr/sbin/groupadd");
        r.args = vec!["-g".to_string(), "995".to_string(), "newg".to_string()];
        fs.exec(&permit, &r).unwrap();
        let mut r = ExecRequest::new("/usr/sbin/usermod");
        r.args = vec!["-g".to_string(), "newg".to_string(), "app".to_string()];
        fs.exec(&permit, &r).unwrap();
        assert_eq!(fs.primary_gid_of_uid(990).unwrap(), 995, "no stale answer");
        assert_eq!(getent_calls(&fs).len(), 2);
    }

    // -----------------------------------------------------------------
    // WP-P1 remediation: the primary-gid lookup carries the sensitivity of
    // the resource it is made for.
    // -----------------------------------------------------------------

    /// A target whose `getent` answers are scripted, in order, one per call.
    fn scripted_getent(lines: &[&str]) -> TargetFs {
        let queued = lines
            .iter()
            .map(|l| out_exit(0, format!("{}\n", l).as_bytes(), b""))
            .collect();
        memo_fs(memo_target().with_observations("getent", queued))
    }

    const APP_PRIMARY_111: &str = "app:x:990:111::/h:/bin/sh";
    const APP_PRIMARY_222: &str = "app:x:990:222::/h:/bin/sh";

    #[test]
    fn a_sensitive_primary_gid_lookup_never_reads_the_memo() {
        // Ordinary lookup first (gid 111, memoized); the target then answers
        // 222. A sensitive lookup must ask again and see 222, not 111.
        let mut fs = scripted_getent(&[APP_PRIMARY_111, APP_PRIMARY_222]);
        assert_eq!(fs.primary_gid_of_uid(990).unwrap(), 111);
        assert_eq!(fs.identity_memo.entries.len(), 1);
        assert_eq!(fs.primary_gid_of_uid_sensitive(990, true).unwrap(), 222);
        // ... and the ordinary entry is untouched by it.
        assert_eq!(fs.primary_gid_of_uid(990).unwrap(), 111);
        let stats = fs.exec_stats().snapshot();
        assert_eq!(stats.count_program("getent"), 1);
        assert_eq!(stats.count_program("[redacted]"), 1);
    }

    #[test]
    fn a_sensitive_primary_gid_lookup_never_writes_the_memo() {
        // Sensitive lookup first (gid 111); the target then answers 222. The
        // ordinary lookup afterwards must ask itself, not reuse 111.
        let mut fs = scripted_getent(&[APP_PRIMARY_111, APP_PRIMARY_222]);
        assert_eq!(fs.primary_gid_of_uid_sensitive(990, true).unwrap(), 111);
        assert!(fs.identity_memo.entries.is_empty());
        assert_eq!(fs.primary_gid_of_uid(990).unwrap(), 222);
        assert_eq!(fs.identity_memo.entries.len(), 1);
        let stats = fs.exec_stats().snapshot();
        assert_eq!(stats.count_program("getent"), 1);
        assert_eq!(stats.count_program("[redacted]"), 1);
    }

    #[test]
    fn a_sensitive_primary_gid_lookup_is_redacted_in_the_log() {
        let mut fs = memo_fs(memo_target());
        assert_eq!(fs.primary_gid_of_uid_sensitive(990, true).unwrap(), 990);
        let log = fs.log();
        let rec = log.last().unwrap();
        assert!(rec.sensitive);
        assert!(!format!("{:?}", rec).contains("990"), "{:?}", rec);
        // The failure message names no uid either.
        let mut fs = memo_fs(memo_target());
        let e = fs.primary_gid_of_uid_sensitive(4321, true).unwrap_err();
        assert!(!e.message.contains("4321"), "{}", e.message);
    }

    // -----------------------------------------------------------------
    // Path C: the batched trusted-parent walk (performance WP-P2).
    // -----------------------------------------------------------------

    use crate::executor::{FakeExecutor, FakeTarget};

    const PC_TS: &str = "2026-09-19 09:30:00.000000000 +0000";

    /// A named scripted-platform preset.
    type PcPlatform = (&'static str, fn() -> FakeTarget);

    fn pc_out(code: i32, stdout: &[u8], stderr: &str) -> Output {
        Output {
            completion: Completion::Exited(code),
            stdout: stdout.to_vec(),
            stderr: stderr.as_bytes().to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    /// One batched `stat` record: nine fields, the operand name, NUL.
    fn pc_rec(kind: &str, mode: &str, uid: &str, name: &str) -> String {
        format!("{kind}|{mode}|{uid}|0|4096|2049|100|{PC_TS}|{PC_TS}|{name}\0")
    }

    fn pc_good_stat(dirs: &[String]) -> String {
        dirs.iter()
            .map(|d| pc_rec("directory", "755", "0", d))
            .collect()
    }

    /// `/`, `/d1`, `/d1/d2`, ... : `n` ancestors.
    fn pc_dirs(n: usize) -> Vec<String> {
        let mut v = vec!["/".to_string()];
        let mut cur = String::new();
        for i in 1..n {
            cur.push_str(&format!("/d{}", i));
            v.push(cur.clone());
        }
        v
    }

    fn pc_path(n: usize) -> String {
        let last = pc_dirs(n).pop().unwrap();
        if last == "/" {
            "/f".to_string()
        } else {
            format!("{}/f", last)
        }
    }

    fn pc_target(n: usize) -> FakeTarget {
        let mut t = FakeTarget::ubuntu2404().with_fake_fs();
        for d in pc_dirs(n).iter().skip(1) {
            t = t.with_fs_dir(d);
        }
        t
    }

    fn pc_fs_with(t: FakeTarget, getfacl: bool, getfattr: bool, sudo: bool) -> TargetFs {
        TargetFs::new_for(
            Executor::Fake(Box::new(FakeExecutor::new(t, sudo))),
            sudo,
            1000,
            1000,
            crate::executor::FAKE_HOME.to_string(),
            Some(crate::platform::PackageBackend::Apt),
            getfattr,
            getfacl,
            false,
            None,
        )
    }

    fn pc_fs(t: FakeTarget) -> TargetFs {
        pc_fs_with(t, false, true, false)
    }

    /// One token per command the target received: `stat-batch:<operands>`,
    /// `stat`, `getfattr:<operands>`, `getfacl`.
    fn pc_trace(fs: &TargetFs) -> Vec<String> {
        fs.log()
            .iter()
            .map(|c| {
                let p = c.program.rsplit('/').next().unwrap();
                match p {
                    "stat" if c.args.first().is_some_and(|a| a.starts_with("--printf=")) => {
                        format!("stat-batch:{}", c.args.len() - 2)
                    }
                    "getfattr" => format!("getfattr:{}", c.args.len() - 7),
                    other => other.to_string(),
                }
            })
            .collect()
    }

    fn pc_stat_override(t: FakeTarget, out: Output) -> FakeTarget {
        t.with_observations("stat", vec![out])
    }

    fn pc_getfattr_override(t: FakeTarget, out: Output) -> FakeTarget {
        t.with_observations("getfattr", vec![out])
    }

    #[test]
    fn path_c_issues_exactly_two_commands_for_any_depth() {
        for n in [1usize, 2, 3, 6] {
            let mut fs = pc_fs(pc_target(n));
            fs.check_trusted_parents(&pc_path(n)).unwrap();
            assert_eq!(
                pc_trace(&fs),
                [format!("stat-batch:{n}"), format!("getfattr:{n}")],
                "n = {n}"
            );
            // The operands are the unchanged ancestor list, in order.
            let log = fs.log();
            assert_eq!(log[0].args[2..], pc_dirs(n)[..], "stat operands, n = {n}");
            assert_eq!(
                log[1].args[7..],
                pc_dirs(n)[..],
                "getfattr operands, n = {n}"
            );
            assert_eq!(pc_dirs(n), ancestor_dirs(&pc_path(n)));
        }
    }

    #[test]
    fn path_c_batch_commands_are_direct_argv() {
        let mut fs = pc_fs(pc_target(3));
        fs.check_trusted_parents(&pc_path(3)).unwrap();
        for rec in fs.log() {
            assert!(rec.program == "/usr/bin/stat" || rec.program == "/usr/bin/getfattr");
            assert!(!rec.sudo);
            assert!(!rec.sensitive);
        }
        let log = fs.log();
        assert_eq!(
            log[0].args[..2],
            [
                "--printf=%F|%a|%u|%g|%s|%d|%i|%y|%z|%n\\0".to_string(),
                "--".to_string()
            ]
        );
        assert_eq!(
            log[1].args[..7],
            ["-d", "-m", "-", "-e", "base64", "--absolute-names", "--"].map(String::from)
        );
    }

    #[test]
    fn path_c_branch_follows_the_getfacl_capability_and_nothing_else() {
        // The same capability decides the branch on every platform: the
        // operating system is never consulted.
        let platforms: [PcPlatform; 4] = [
            ("ubuntu2404", FakeTarget::ubuntu2404),
            ("ubuntu2604", FakeTarget::ubuntu2604),
            ("rocky9", FakeTarget::rocky9),
            ("rocky10", FakeTarget::rocky10),
        ];
        for (name, make) in platforms {
            let target = || {
                make()
                    .with_fake_fs()
                    .with_fs_dir("/d1")
                    .with_fs_dir("/d1/d2")
            };
            let mut absent = pc_fs_with(target(), false, true, false);
            absent.check_trusted_parents("/d1/d2/f").unwrap();
            assert_eq!(pc_trace(&absent), ["stat-batch:3", "getfattr:3"], "{name}");

            let mut present = pc_fs_with(target(), true, true, false);
            present.check_trusted_parents("/d1/d2/f").unwrap();
            assert_eq!(
                pc_trace(&present),
                [
                    "stat",
                    "getfattr:1",
                    "getfacl",
                    "stat",
                    "getfattr:1",
                    "getfacl",
                    "stat",
                    "getfattr:1",
                    "getfacl"
                ],
                "{name}: getfacl present keeps the sequential walk"
            );
        }
    }

    #[test]
    fn path_c_getfacl_present_walk_is_the_unchanged_sequential_walk() {
        // Per ancestor, in order: stat, getfattr, getfacl - one operand each.
        let mut fs = pc_fs_with(pc_target(3), true, true, false);
        fs.check_trusted_parents(&pc_path(3)).unwrap();
        let log = fs.log();
        assert_eq!(log.len(), 9);
        for (i, dir) in pc_dirs(3).iter().enumerate() {
            let (s, g, l) = (&log[3 * i], &log[3 * i + 1], &log[3 * i + 2]);
            assert_eq!(s.args, ["-c", "%F|%a|%u|%g|%s|%d|%i|%y|%z", "--", dir]);
            assert_eq!(g.args.last().unwrap(), dir);
            assert_eq!(l.args, ["-p", "-c", "--", dir]);
        }
    }

    #[test]
    fn path_c_missing_getfattr_keeps_the_existing_actionable_refusal() {
        let mut fs = pc_fs_with(pc_target(2), false, false, false);
        let e = fs.check_trusted_parents(&pc_path(2)).unwrap_err();
        assert!(e.message.contains("attr"), "{}", e.message);
        assert_eq!(
            pc_trace(&fs),
            ["stat"],
            "sequential walk, stopped at the first ancestor"
        );
    }

    #[test]
    fn path_c_uninspectable_parent_fault_uses_the_sequential_walk() {
        let mut fs = TargetFs::new_for(
            Executor::Fake(Box::new(FakeExecutor::new(pc_target(2), false))),
            false,
            1000,
            1000,
            crate::executor::FAKE_HOME.to_string(),
            None,
            true,
            false,
            false,
            Some("uninspectable_parent".to_string()),
        );
        let e = fs.check_trusted_parents(&pc_path(2)).unwrap_err();
        assert!(
            e.message.contains("cannot inspect access metadata"),
            "{}",
            e.message
        );
        assert_eq!(pc_trace(&fs), ["stat"]);
    }

    #[test]
    fn path_c_unsafe_stat_record_never_reaches_getfattr() {
        // An unsafe ancestor at every position, in every way CURRENT refuses.
        let n = 4;
        let dirs = pc_dirs(n);
        let unsafe_records: [(&str, &str, &str, &str); 6] = [
            ("symlink", "symbolic link", "777", "0"),
            ("wrong owner", "directory", "755", "4242"),
            ("group/other writable", "directory", "775", "0"),
            ("other writable", "directory", "757", "0"),
            ("regular file", "regular file", "644", "0"),
            ("fifo", "fifo", "644", "0"),
        ];
        for k in [0usize, 1, n - 2, n - 1] {
            for (what, kind, mode, uid) in unsafe_records {
                let stdout: String = dirs
                    .iter()
                    .enumerate()
                    .map(|(i, d)| {
                        if i == k {
                            pc_rec(kind, mode, uid, d)
                        } else {
                            pc_rec("directory", "755", "0", d)
                        }
                    })
                    .collect();
                let t = pc_stat_override(pc_target(n), pc_out(0, stdout.as_bytes(), ""));
                let mut fs = pc_fs(t);
                let e = fs
                    .check_trusted_parents(&pc_path(n))
                    .expect_err(&format!("{what} at {k} must refuse"));
                assert!(e.message.contains(&dirs[k]), "{what} at {k}: {}", e.message);
                assert_eq!(
                    pc_trace(&fs),
                    [format!("stat-batch:{n}")],
                    "{what} at {k}: getfattr must not run after a failed stat gate"
                );
            }
        }
    }

    #[test]
    fn path_c_first_failing_ancestor_decides_the_reason_in_ancestor_order() {
        let dirs = pc_dirs(3);
        let stdout = format!(
            "{}{}{}",
            pc_rec("directory", "755", "0", &dirs[0]),
            pc_rec("directory", "775", "0", &dirs[1]),
            pc_rec("symbolic link", "777", "0", &dirs[2]),
        );
        let t = pc_stat_override(pc_target(3), pc_out(0, stdout.as_bytes(), ""));
        let mut fs = pc_fs(t);
        let e = fs.check_trusted_parents(&pc_path(3)).unwrap_err();
        assert!(e.message.contains("group or other write"), "{}", e.message);
        assert!(e.message.contains(&dirs[1]), "{}", e.message);
    }

    fn pc_stat_failure_cases(n: usize) -> Vec<(&'static str, Output)> {
        let dirs = pc_dirs(n);
        let good = pc_good_stat(&dirs);
        let mut trunc = pc_out(0, good.as_bytes(), "");
        trunc.stdout_truncated = true;
        let mut err_trunc = pc_out(0, good.as_bytes(), "");
        err_trunc.stderr_truncated = true;
        let without_last: String = dirs[..n - 1]
            .iter()
            .map(|d| pc_rec("directory", "755", "0", d))
            .collect();
        let extra = format!("{}{}", good, pc_rec("directory", "755", "0", "/zz"));
        let duplicate = format!("{}{}", good, pc_rec("directory", "755", "0", &dirs[n - 1]));
        let mut swapped: Vec<String> = dirs.clone();
        swapped.swap(0, n - 1);
        let swapped_stdout: String = swapped
            .iter()
            .map(|d| pc_rec("directory", "755", "0", d))
            .collect();
        let mut v = vec![
            (
                "non-zero with a complete body",
                pc_out(1, good.as_bytes(), ""),
            ),
            (
                "non-zero with a partial body",
                pc_out(
                    1,
                    without_last.as_bytes(),
                    "stat: cannot statx 'x': No such file or directory\n",
                ),
            ),
            (
                "non-zero and empty",
                pc_out(
                    1,
                    b"",
                    "stat: cannot statx 'x': No such file or directory\n",
                ),
            ),
            (
                "exit 0 with stderr",
                pc_out(0, good.as_bytes(), "stat: warning\n"),
            ),
            ("stdout truncated", trunc),
            ("stderr truncated", err_trunc),
            ("record missing", pc_out(0, without_last.as_bytes(), "")),
            ("record extra", pc_out(0, extra.as_bytes(), "")),
            ("record duplicated", pc_out(0, duplicate.as_bytes(), "")),
            (
                "records out of order",
                pc_out(0, swapped_stdout.as_bytes(), ""),
            ),
            ("empty output", pc_out(0, b"", "")),
            (
                "not NUL terminated",
                pc_out(0, good.trim_end_matches('\0').as_bytes(), ""),
            ),
            (
                "cut in the middle of a record",
                pc_out(0, &good.as_bytes()[..good.len() - 30], ""),
            ),
            (
                "newline instead of NUL",
                pc_out(0, good.replace('\0', "\n").as_bytes(), ""),
            ),
            ("invalid UTF-8", pc_out(0, b"\xff\xfe\0", "")),
        ];
        v.push((
            "signal",
            Output {
                completion: Completion::Signaled(9),
                ..pc_out(0, good.as_bytes(), "")
            },
        ));
        v.push((
            "indeterminate",
            Output {
                completion: Completion::Indeterminate {
                    started: true,
                    reason: "timed out".to_string(),
                },
                ..pc_out(0, b"", "")
            },
        ));
        v
    }

    #[test]
    fn path_c_stat_batch_failures_refuse_before_getfattr_and_never_retry() {
        for n in [1usize, 2, 3, 6] {
            for (what, out) in pc_stat_failure_cases(n) {
                if n == 1 && matches!(what, "record missing" | "records out of order") {
                    continue; // one operand has no shorter non-empty or reordered form
                }
                let mut fs = pc_fs(pc_stat_override(pc_target(n), out));
                let r = fs.check_trusted_parents(&pc_path(n));
                assert!(r.is_err(), "n={n} {what}: must refuse");
                // Exactly the one dispatched batch: no getfattr, and no
                // sequential retry that the (healthy) fake would have accepted.
                assert_eq!(pc_trace(&fs), [format!("stat-batch:{n}")], "n={n} {what}");
            }
        }
    }

    #[test]
    fn path_c_indeterminate_stat_batch_is_an_indeterminate_error() {
        let out = Output {
            completion: Completion::Indeterminate {
                started: true,
                reason: "timed out".to_string(),
            },
            ..pc_out(0, b"", "")
        };
        let mut fs = pc_fs(pc_stat_override(pc_target(3), out));
        let e = fs.check_trusted_parents(&pc_path(3)).unwrap_err();
        assert_eq!(e.kind, crate::error::ErrorKind::Indeterminate);
    }

    #[test]
    fn path_c_stat_batch_message_does_not_expose_the_capture() {
        let canary = "CANARY-9d31";
        let body = format!("directory|755|0|0|4096|2049|100|{PC_TS}|{PC_TS}|/{canary}\0");
        let mut fs = pc_fs(pc_stat_override(
            pc_target(1),
            pc_out(0, body.as_bytes(), ""),
        ));
        let e = fs.check_trusted_parents("/f").unwrap_err();
        assert!(!e.message.contains(canary), "{}", e.message);
        let mut fs = pc_fs(pc_stat_override(
            pc_target(1),
            pc_out(1, canary.as_bytes(), canary),
        ));
        let e = fs.check_trusted_parents("/f").unwrap_err();
        assert!(!e.message.contains(canary), "{}", e.message);
    }

    const PC_ATTR: &str = "# file: /d1\nuser.note=0sYQ==\n\n";

    #[test]
    fn path_c_getfattr_batch_failures_refuse_without_retry() {
        let n = 3;
        let dirs = pc_dirs(n);
        let good = pc_good_stat(&dirs);
        let blocks = |header: &str| format!("# file: {header}\nuser.note=0sYQ==\n\n");
        let mut trunc = pc_out(0, PC_ATTR.as_bytes(), "");
        trunc.stdout_truncated = true;
        let cases: Vec<(&str, Output)> = vec![
            (
                "non-zero",
                pc_out(1, b"", "getfattr: /d1: No such file or directory\n"),
            ),
            ("non-zero with a body", pc_out(1, PC_ATTR.as_bytes(), "")),
            ("exit 0 with stderr", pc_out(0, b"", "getfattr: warning\n")),
            ("truncated", trunc),
            (
                "unterminated block",
                pc_out(0, b"# file: /d1\nuser.note=0sYQ==\n", ""),
            ),
            (
                "missing final blank line",
                pc_out(
                    0,
                    b"# file: /d1\nuser.note=0sYQ==\n\n# file: /d1/d2\nuser.n=0sYQ==\n",
                    "",
                ),
            ),
            ("unknown object", pc_out(0, blocks("/other").as_bytes(), "")),
            (
                "repeated object",
                pc_out(
                    0,
                    format!("{}{}", blocks("/d1"), blocks("/d1")).as_bytes(),
                    "",
                ),
            ),
            (
                "out of operand order",
                pc_out(
                    0,
                    format!("{}{}", blocks("/d1/d2"), blocks("/d1")).as_bytes(),
                    "",
                ),
            ),
            ("stray blank line", pc_out(0, b"\n\n", "")),
            (
                "line outside any block",
                pc_out(0, b"user.note=0sYQ==\n\n", ""),
            ),
            (
                "malformed attribute line",
                pc_out(0, b"# file: /d1\nnoequals\n\n", ""),
            ),
            (
                "malformed value",
                pc_out(0, b"# file: /d1\nuser.note=zz!\n\n", ""),
            ),
            (
                "invalid UTF-8",
                pc_out(0, b"# file: /d1\nuser.note=\xff\n\n", ""),
            ),
            (
                "signal",
                Output {
                    completion: Completion::Signaled(15),
                    ..pc_out(0, b"", "")
                },
            ),
        ];
        for (what, out) in cases {
            let t = pc_getfattr_override(
                pc_stat_override(pc_target(n), pc_out(0, good.as_bytes(), "")),
                out,
            );
            let mut fs = pc_fs(t);
            assert!(
                fs.check_trusted_parents(&pc_path(n)).is_err(),
                "{what}: must refuse"
            );
            assert_eq!(
                pc_trace(&fs),
                ["stat-batch:3", "getfattr:3"],
                "{what}: exactly the two dispatched batches, no retry"
            );
        }
    }

    #[test]
    fn path_c_access_affecting_attributes_refuse_and_benign_ones_pass() {
        let n = 3;
        let dirs = pc_dirs(n);
        let good = pc_good_stat(&dirs);
        let unsafe_names = [
            "trusted.overlay.opaque",
            "security.capability",
            "system.posix_acl_access",
            "system.posix_acl_default",
            "system.nfs4_acl",
        ];
        for name in unsafe_names {
            for (idx, dir) in dirs.iter().enumerate() {
                let body = format!("# file: {dir}\n{name}=0sAAAA\n\n");
                let t = pc_getfattr_override(
                    pc_stat_override(pc_target(n), pc_out(0, good.as_bytes(), "")),
                    pc_out(0, body.as_bytes(), ""),
                );
                let mut fs = pc_fs(t);
                let e = fs
                    .check_trusted_parents(&pc_path(n))
                    .expect_err(&format!("{name} on {idx} must refuse"));
                assert!(
                    e.message.contains("extended access metadata"),
                    "{}",
                    e.message
                );
                assert!(
                    e.message.contains(dir.as_str()),
                    "attributed to {dir}: {}",
                    e.message
                );
                assert!(
                    !e.message.contains(name),
                    "no attribute name or value is echoed"
                );
                assert_eq!(pc_trace(&fs), ["stat-batch:3", "getfattr:3"]);
            }
        }
        for name in ["user.note", "security.selinux"] {
            let body = format!("# file: /d1\n{name}=0sYQ==\n\n");
            let t = pc_getfattr_override(
                pc_stat_override(pc_target(n), pc_out(0, good.as_bytes(), "")),
                pc_out(0, body.as_bytes(), ""),
            );
            let mut fs = pc_fs(t);
            fs.check_trusted_parents(&pc_path(n))
                .unwrap_or_else(|e| panic!("{name} must pass: {}", e.message));
        }
    }

    #[test]
    fn the_sudo_listing_runs_outside_roots_home() {
        // R3 E2E: with --sudo the default working directory is /root, which
        // the unprivileged invoker cannot enter; the unwrapped `sudo -n -l`
        // starts in / instead.
        let fs = pc_fs(pc_target(1));
        let req = fs.sudo_list_request();
        assert_eq!(req.cwd.as_deref(), Some("/"));
        let line = crate::executor::build_remote_command_with(&req, true, false, "/root");
        assert!(!line.contains("/root"), "{line}");
        assert!(line.contains("/usr/bin/sudo"), "{line}");
    }

    #[test]
    fn sehash_alone_is_trusted_by_the_shared_walk() {
        // Migration design R3 F-6 (main session decision): `security.sehash`
        // is judged exactly like `security.selinux` by the one shared rule
        // (apply, plan and collection). Exact name only: other security.*,
        // trusted.* and ACL attributes still refuse; user.* passes as
        // before; the owner and mode checks are unchanged.
        let n = 3;
        let dirs = pc_dirs(n);
        let good = pc_good_stat(&dirs);
        let fs_with = |stat: &str, attrs: &str| {
            let body = format!("# file: /d1\n{attrs}\n");
            pc_fs(pc_getfattr_override(
                pc_stat_override(pc_target(n), pc_out(0, stat.as_bytes(), "")),
                pc_out(0, body.as_bytes(), ""),
            ))
        };
        for attrs in [
            "security.sehash=0sAAAA\n",
            "security.sehash=0sAAAA\nsecurity.selinux=0sYQ==\nuser.note=0sYQ==\n",
        ] {
            fs_with(&good, attrs)
                .check_trusted_parents(&pc_path(n))
                .unwrap_or_else(|e| panic!("{attrs}: must pass: {}", e.message));
        }
        for name in [
            "security.sehash2",
            "security.sehas",
            "security.SEHASH",
            "trusted.sehash",
            "security.ima",
            "security.evm",
            "security.capability",
            "trusted.overlay.opaque",
            "system.posix_acl_access",
            "system.nfs4_acl",
        ] {
            let e = fs_with(&good, &format!("security.sehash=0sAAAA\n{name}=0sAAAA\n"))
                .check_trusted_parents(&pc_path(n))
                .expect_err(&format!("{name}: refused"));
            assert!(
                e.message.contains("extended access metadata"),
                "{}",
                e.message
            );
        }
        // The mode rule is unchanged: a world-writable ancestor carrying only
        // sehash is still refused, and not for its attributes.
        let bad: String = dirs
            .iter()
            .map(|d| pc_rec("directory", if d == "/d1" { "777" } else { "755" }, "0", d))
            .collect();
        let e = fs_with(&bad, "security.sehash=0sAAAA\n")
            .check_trusted_parents(&pc_path(n))
            .expect_err("a world-writable ancestor is refused");
        assert!(
            !e.message.contains("extended access metadata"),
            "{}",
            e.message
        );
        // Not carried over to a replacement object.
        let x = Xattrs {
            attrs: [
                ("security.sehash".to_string(), "0sAAAA".to_string()),
                ("security.selinux".to_string(), "0sYQ==".to_string()),
            ]
            .into(),
            inspected: true,
        };
        assert_eq!(x.unsafe_attr(), None);
        assert_eq!(
            x.preserved_attrs()
                .map(|(k, _)| k.as_str())
                .collect::<Vec<_>>(),
            ["security.selinux"]
        );
    }

    /// v1.21.1 R1: `security.restorecon_last` (the digest of `restorecon -R`
    /// on EL 8, libselinux 2.9) is judged exactly like `security.sehash`;
    /// exact name only, and it is never carried over.
    #[test]
    fn restorecon_last_is_judged_like_sehash() {
        let n = 3;
        let dirs = pc_dirs(n);
        let good = pc_good_stat(&dirs);
        let fs_with = |stat: &str, attrs: &str| {
            let body = format!("# file: /d1\n{attrs}\n");
            pc_fs(pc_getfattr_override(
                pc_stat_override(pc_target(n), pc_out(0, stat.as_bytes(), "")),
                pc_out(0, body.as_bytes(), ""),
            ))
        };
        for attrs in [
            "security.restorecon_last=0sAAAA\n",
            "security.restorecon_last=0sAAAA\nsecurity.selinux=0sYQ==\nuser.note=0sYQ==\n",
            "security.restorecon_last=0sAAAA\nsecurity.sehash=0sAAAA\n",
        ] {
            fs_with(&good, attrs)
                .check_trusted_parents(&pc_path(n))
                .unwrap_or_else(|e| panic!("{attrs}: must pass: {}", e.message));
        }
        // Exact name only; the value is never shown.
        for name in [
            "security.restorecon_last2",
            "security.restorecon_las",
            "security.RESTORECON_LAST",
            "trusted.restorecon_last",
            "security.capability",
        ] {
            let e = fs_with(
                &good,
                &format!("security.restorecon_last=0sQUJD\n{name}=0sU0VDUkVU\n"),
            )
            .check_trusted_parents(&pc_path(n))
            .expect_err(&format!("{name}: refused"));
            assert!(
                e.message.contains("extended access metadata"),
                "{}",
                e.message
            );
            assert!(
                !e.message.contains("U0VDUkVU") && !e.message.contains("QUJD"),
                "{}",
                e.message
            );
        }
        // The mode rule is unchanged.
        let bad: String = dirs
            .iter()
            .map(|d| pc_rec("directory", if d == "/d1" { "777" } else { "755" }, "0", d))
            .collect();
        fs_with(&bad, "security.restorecon_last=0sAAAA\n")
            .check_trusted_parents(&pc_path(n))
            .expect_err("a world-writable ancestor is refused");
        // Not carried over to a replacement object; a file carrying it may be replaced.
        let x = Xattrs {
            attrs: [
                ("security.restorecon_last".to_string(), "0sAAAA".to_string()),
                ("security.selinux".to_string(), "0sYQ==".to_string()),
            ]
            .into(),
            inspected: true,
        };
        assert_eq!(x.unsafe_attr(), None);
        assert_eq!(
            x.preserved_attrs()
                .map(|(k, _)| k.as_str())
                .collect::<Vec<_>>(),
            ["security.selinux"]
        );
    }

    #[test]
    fn path_c_empty_clean_getfattr_means_no_attributes() {
        let dirs = pc_dirs(3);
        let xs = interpret_getfattr_batch(&pc_out(0, b"", ""), "/f", &dirs).unwrap();
        assert_eq!(xs.len(), 3);
        assert!(xs.iter().all(|x| x.inspected && x.attrs.is_empty()));
    }

    #[test]
    fn path_c_getfattr_batch_attributes_each_block_to_its_own_ancestor() {
        let dirs = pc_dirs(4);
        let body =
            "# file: /d1\nuser.a=0sQQ==\n\n# file: /d1/d2/d3\nuser.b=0sQg==\nuser.c=0sQw==\n\n";
        let xs = interpret_getfattr_batch(&pc_out(0, body.as_bytes(), ""), "/f", &dirs).unwrap();
        assert!(xs[0].attrs.is_empty());
        assert_eq!(xs[1].attrs.keys().collect::<Vec<_>>(), ["user.a"]);
        assert!(xs[2].attrs.is_empty());
        assert_eq!(xs[3].attrs.keys().collect::<Vec<_>>(), ["user.b", "user.c"]);
        assert!(xs.iter().all(|x| x.inspected));
    }

    #[test]
    fn path_c_batched_grammar_is_as_strict_as_the_sequential_grammar() {
        // Every nine-field variant is judged identically by the one-record
        // `stat -c` parser and by a batched record.
        let fields = |f: [&str; 9]| f.join("|");
        let ok = [
            "directory",
            "755",
            "0",
            "0",
            "4096",
            "2049",
            "100",
            PC_TS,
            PC_TS,
        ];
        let mut corpus: Vec<[&str; 9]> = vec![ok];
        let variants: [(usize, &str); 20] = [
            (1, "9"),
            (1, ""),
            (1, "+755"),
            (2, "-1"),
            (2, "abc"),
            (2, "4294967296"),
            (3, "4294967296"),
            (4, "18446744073709551616"),
            (4, "-5"),
            (5, "18446744073709551616"),
            (5, "x"),
            (6, "18446744073709551616"),
            (6, ""),
            (7, ""),
            (7, "2026-13-01 00:00:00.000000000 +0000"),
            (7, "2026-09-19 09:30:00 +00"),
            (8, ""),
            (8, "garbage"),
            (8, "2026-09-19 25:30:00.000000000 +0000"),
            (0, "regular file"),
        ];
        for (idx, v) in variants {
            let mut f = ok;
            f[idx] = v;
            corpus.push(f);
        }
        for f in corpus {
            let line = fields(f);
            let sequential = parse_stat_line(&format!("{line}\n"));
            let record = format!("{line}|/x\0");
            let batched = interpret_stat_batch(
                &pc_out(0, record.as_bytes(), ""),
                "/x/f",
                &["/x".to_string()],
            );
            assert_eq!(
                sequential.is_ok(),
                batched.is_ok(),
                "grammar divergence for {line:?}: sequential {sequential:?}, batched {batched:?}"
            );
            if let (Ok(a), Ok(b)) = (&sequential, &batched) {
                assert_eq!(
                    (a.kind, a.mode, a.uid, a.gid, a.size, a.dev, a.ino),
                    (b[0].kind, b[0].mode, b[0].uid, b[0].gid, b[0].size, b[0].dev, b[0].ino)
                );
            }
        }
    }

    #[test]
    fn path_c_numeric_and_timestamp_corruption_is_refused_at_every_position() {
        let n = 3;
        let dirs = pc_dirs(n);
        let corruptions = [
            (
                "size overflow",
                "directory|755|0|0|18446744073709551616|2049|100|TS|TS",
            ),
            (
                "inode overflow",
                "directory|755|0|0|4096|2049|18446744073709551616|TS|TS",
            ),
            ("device non-numeric", "directory|755|0|0|4096|x|100|TS|TS"),
            (
                "device overflow",
                "directory|755|0|0|4096|18446744073709551616|100|TS|TS",
            ),
            ("uid negative", "directory|755|-1|0|4096|2049|100|TS|TS"),
            ("malformed mtime", "directory|755|0|0|4096|2049|100|nope|TS"),
            ("empty ctime", "directory|755|0|0|4096|2049|100|TS|"),
            ("mode not octal", "directory|8|0|0|4096|2049|100|TS|TS"),
        ];
        for k in 0..n {
            for (what, rec) in corruptions {
                let rec = rec.replace("TS", PC_TS);
                let stdout: String = dirs
                    .iter()
                    .enumerate()
                    .map(|(i, d)| {
                        if i == k {
                            format!("{rec}|{d}\0")
                        } else {
                            pc_rec("directory", "755", "0", d)
                        }
                    })
                    .collect();
                let mut fs = pc_fs(pc_stat_override(
                    pc_target(n),
                    pc_out(0, stdout.as_bytes(), ""),
                ));
                assert!(
                    fs.check_trusted_parents(&pc_path(n)).is_err(),
                    "{what} at {k}"
                );
                assert_eq!(pc_trace(&fs), ["stat-batch:3"], "{what} at {k}");
            }
        }
    }

    #[test]
    fn path_c_unusual_file_names_are_attributed_exactly() {
        // Names that contain the field separator, a line feed, a backslash,
        // quotes, spaces, a tab and non-ASCII text.
        let dirs: Vec<String> = [
            "/",
            "/a b",
            "/a|b",
            "/a\\b",
            "/a\nb",
            "/it's \"q\" $x",
            "/t\tab",
            "/ünï",
            "/-dash",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let stat_body = pc_good_stat(&dirs);
        let st = interpret_stat_batch(&pc_out(0, stat_body.as_bytes(), ""), "/f", &dirs).unwrap();
        assert_eq!(st.len(), dirs.len());
        assert!(st.iter().all(|s| s.kind == ObjKind::Dir));
        // A record whose name is a different (even similar) operand is refused.
        let wrong = stat_body.replace("/a|b", "/a|c");
        assert!(interpret_stat_batch(&pc_out(0, wrong.as_bytes(), ""), "/f", &dirs).is_err());

        let mut body = String::new();
        for d in &dirs {
            body.push_str(&format!(
                "# file: {}\nuser.k=0sYQ==\n\n",
                getfattr_header_name(d)
            ));
        }
        let xs = interpret_getfattr_batch(&pc_out(0, body.as_bytes(), ""), "/f", &dirs).unwrap();
        assert!(xs.iter().all(|x| x.inspected && x.attrs.len() == 1));
        // getfattr writes a backslash as `\134` and a line feed as `\012`.
        assert_eq!(getfattr_header_name("/a\\b"), "/a\\134b");
        assert_eq!(getfattr_header_name("/a\nb"), "/a\\012b");
        // The unescaped form of a name with a line feed must not match.
        let raw = "# file: /a\nb\nuser.k=0sYQ==\n\n";
        assert!(interpret_getfattr_batch(
            &pc_out(0, raw.as_bytes(), ""),
            "/f",
            &["/".to_string(), "/a\nb".to_string()]
        )
        .is_err());
    }

    /// Length of the longer of the two batch commands for a walk whose single
    /// non-root ancestor has a `len`-character name.
    fn pc_command_len(fs: &TargetFs, name_len: usize) -> usize {
        let dirs = vec!["/".to_string(), format!("/{}", "a".repeat(name_len))];
        [
            fs.argv_request("/usr/bin/stat", &batched_stat_args(&dirs), false),
            fs.argv_request("/usr/bin/getfattr", &batched_getfattr_args(&dirs), false),
        ]
        .iter()
        .map(|r| crate::executor::build_remote_command(r, fs.sudo, &fs.home_env()).len())
        .max()
        .unwrap()
    }

    #[test]
    fn path_c_size_guard_is_exact_and_decided_before_dispatch() {
        for sudo in [false, true] {
            let fs = pc_fs_with(pc_target(1), false, true, sudo);
            // Largest name length whose commands still fit.
            // One plain character adds exactly one byte, so start from the
            // arithmetic estimate and let the loops settle on the boundary.
            let mut inside = BATCHED_WALK_MAX_COMMAND_BYTES - pc_command_len(&fs, 0);
            while pc_command_len(&fs, inside) > BATCHED_WALK_MAX_COMMAND_BYTES {
                inside -= 1;
            }
            while pc_command_len(&fs, inside + 1) <= BATCHED_WALK_MAX_COMMAND_BYTES {
                inside += 1;
            }
            let outside = inside + 1;
            assert!(pc_command_len(&fs, inside) <= BATCHED_WALK_MAX_COMMAND_BYTES);
            assert!(pc_command_len(&fs, outside) > BATCHED_WALK_MAX_COMMAND_BYTES);
            // Exactly one character apart: the guard sits on the boundary.
            assert_eq!(
                pc_command_len(&fs, outside) - pc_command_len(&fs, inside),
                1
            );
            for (len, expect_batch) in [(inside, true), (outside, false)] {
                let dirs = vec!["/".to_string(), format!("/{}", "a".repeat(len))];
                assert_eq!(
                    fs.batched_parent_walk_applies(&dirs),
                    expect_batch,
                    "sudo={sudo} len={len}"
                );
                // Run it: the first command the target ever sees tells which
                // walk was chosen - nothing precedes the decision.
                let mut t = FakeTarget::ubuntu2404().with_fake_fs();
                t = t.with_fs_dir(&dirs[1]);
                let mut run = pc_fs_with(t, false, true, sudo);
                run.check_trusted_parents(&format!("{}/f", dirs[1]))
                    .unwrap();
                let trace = pc_trace(&run);
                if expect_batch {
                    assert_eq!(trace, ["stat-batch:2", "getfattr:2"]);
                } else {
                    assert_eq!(trace, ["stat", "getfattr:1", "stat", "getfattr:1"]);
                }
            }
        }
    }

    #[test]
    fn path_c_guard_counts_the_sudo_wrapper_and_quoting() {
        let plain = pc_fs_with(pc_target(1), false, true, false);
        let sudo = pc_fs_with(pc_target(1), false, true, true);
        assert!(pc_command_len(&sudo, 100) > pc_command_len(&plain, 100));
        // A name made of quotes quadruples under POSIX quoting, so it falls
        // back far earlier than a plain name of the same length.
        let quotes = vec!["/".to_string(), format!("/{}", "'".repeat(5000))];
        let plain_names = vec!["/".to_string(), format!("/{}", "a".repeat(5000))];
        assert!(!plain.batched_parent_walk_applies(&quotes));
        assert!(plain.batched_parent_walk_applies(&plain_names));
    }

    #[test]
    fn path_c_control_characters_select_the_sequential_walk() {
        let fs = pc_fs_with(pc_target(1), false, true, false);
        let with = |name: &str| vec!["/".to_string(), format!("/{name}")];
        for bad in [
            "a\u{1}b",
            "a\rb",
            "a\u{7f}b",
            "a\u{85}b",
            "a\u{1b}[0m",
            "a\u{0c}b",
        ] {
            assert!(!fs.batched_parent_walk_applies(&with(bad)), "{bad:?}");
        }
        for ok in [
            "a b", "a\tb", "a\nb", "a'b", "a\"b", "a\\b", "a|b", "a$b", "ünï", "-dash",
        ] {
            assert!(fs.batched_parent_walk_applies(&with(ok)), "{ok:?}");
        }
    }

    #[test]
    fn path_c_matches_the_sequential_walk_on_every_trust_decision() {
        // Differential test over the whole decision space of one ancestor:
        // kind x owner x mode x privilege. The batched and the sequential
        // walks must agree on accept/refuse for every combination.
        use crate::fakesys::FakeKind;
        let kinds = ["dir", "symlink", "file"];
        let owners = [0u32, 1000, 4242];
        let modes = [0o755u32, 0o700, 0o775, 0o757, 0o777, 0o1777, 0o2755];
        let mut combos = 0;
        for sudo in [false, true] {
            for kind in kinds {
                for uid in owners {
                    for mode in modes {
                        let target = |_: ()| {
                            let mut t = pc_target(3);
                            let fs = t.fs.as_mut().unwrap();
                            let node = fs.nodes.get_mut("/d1").unwrap();
                            node.uid = uid;
                            node.mode = mode;
                            node.kind = match kind {
                                "dir" => FakeKind::Dir,
                                "symlink" => FakeKind::Symlink("/x".to_string()),
                                _ => FakeKind::File(b"x".to_vec()),
                            };
                            t
                        };
                        let mut batched = pc_fs_with(target(()), false, true, sudo);
                        let mut sequential = pc_fs_with(target(()), true, true, sudo);
                        let b = batched.check_trusted_parents(&pc_path(3));
                        let s = sequential.check_trusted_parents(&pc_path(3));
                        assert_eq!(
                            b.is_ok(),
                            s.is_ok(),
                            "sudo={sudo} kind={kind} uid={uid} mode={mode:o}: batched {b:?} vs sequential {s:?}"
                        );
                        if let (Err(b), Err(s)) = (&b, &s) {
                            assert_eq!(
                                b.message, s.message,
                                "same reason, sudo={sudo} {kind} {uid} {mode:o}"
                            );
                        }
                        combos += 1;
                    }
                }
            }
        }
        assert_eq!(combos, 2 * 3 * 3 * 7);
    }

    #[test]
    fn fs2_a_shared_directory_is_accepted_only_when_sticky_and_trusted() {
        // Decision space of one ancestor: owner x mode x privilege x position.
        // A directory that others can write is accepted only if a trusted
        // principal owns it and it is sticky; the direct parent being such a
        // directory is reported by `shared_parent`. Both walks agree.
        use crate::fakesys::FakeKind;
        let modes = [
            0o755u32, 0o777, 0o775, 0o757, 0o1777, 0o1775, 0o1757, 0o1755, 0o1700, 0o2777, 0o3777,
        ];
        let mut combos = 0;
        for sudo in [false, true] {
            for uid in [0u32, 1000, 4242] {
                // With --sudo only root is trusted, and an untrusted owner would
                // start another account's tree (needs an account entry: covered
                // by tests/fs3_user_tree.rs and tests/fs2_shared_directory.rs).
                let trusted = uid == 0 || (!sudo && uid == 1000);
                if !trusted && sudo {
                    continue;
                }
                for mode in modes {
                    for last in [false, true] {
                        let target = || {
                            let mut t = pc_target(3);
                            let fs = t.fs.as_mut().unwrap();
                            let at = if last { "/d1/d2" } else { "/d1" };
                            let node = fs.nodes.get_mut(at).unwrap();
                            node.uid = uid;
                            node.mode = mode;
                            node.kind = FakeKind::Dir;
                            t
                        };
                        let mut batched = pc_fs_with(target(), false, true, sudo);
                        let mut sequential = pc_fs_with(target(), true, true, sudo);
                        let b = batched.check_trusted_parents(&pc_path(3));
                        let s = sequential.check_trusted_parents(&pc_path(3));
                        let writable = mode & 0o022 != 0;
                        let accepted = trusted && (!writable || mode & 0o1000 != 0);
                        let ctx = format!("sudo={sudo} uid={uid} mode={mode:o} last={last}");
                        assert_eq!(b.is_ok(), accepted, "{ctx}: {b:?}");
                        assert_eq!(s.is_ok(), accepted, "{ctx}: {s:?}");
                        if let (Err(b), Err(s)) = (&b, &s) {
                            assert_eq!(b.message, s.message, "{ctx}");
                        }
                        let shared = accepted && writable && last;
                        assert_eq!(batched.shared_parent(), shared, "{ctx}");
                        assert_eq!(sequential.shared_parent(), shared, "{ctx}");
                        combos += 1;
                    }
                }
            }
        }
        assert_eq!(combos, (3 + 1) * 11 * 2);
    }

    #[test]
    fn path_c_missing_ancestor_is_a_refusal_with_one_command() {
        // /d1/d2 does not exist on the target.
        let mut t = FakeTarget::ubuntu2404().with_fake_fs().with_fs_dir("/d1");
        t = t.with_fs_dir("/d1/d3");
        let mut fs = pc_fs(t);
        let e = fs.check_trusted_parents("/d1/d2/d3/f").unwrap_err();
        assert!(
            e.message.contains("parent directory may be missing"),
            "{}",
            e.message
        );
        assert_eq!(pc_trace(&fs), ["stat-batch:4"]);
    }

    #[test]
    fn path_c_does_not_require_one_device_across_the_ancestors() {
        // CURRENT never compared the devices of the ancestors with each other
        // (a mount below the root is legitimate); the batch must not start to.
        let dirs = pc_dirs(3);
        let body: String = dirs
            .iter()
            .enumerate()
            .map(|(i, d)| {
                format!(
                    "directory|755|0|0|4096|{}|100|{PC_TS}|{PC_TS}|{d}\0",
                    2049 + i * 1000
                )
            })
            .collect();
        let mut fs = pc_fs(pc_stat_override(
            pc_target(3),
            pc_out(0, body.as_bytes(), ""),
        ));
        fs.check_trusted_parents(&pc_path(3)).unwrap();
        assert_eq!(pc_trace(&fs), ["stat-batch:3", "getfattr:3"]);
    }

    #[test]
    fn path_c_same_filesystem_stays_a_separate_fresh_observation() {
        let mut t = pc_target(2).with_fs_file("/d1/f", "x");
        t = t.with_fs_dir("/d1/g");
        let mut fs = pc_fs(t);
        fs.check_trusted_parents("/d1/f").unwrap();
        let before = fs.log().len();
        assert!(fs.same_filesystem("/d1", "/d1/f").unwrap());
        let after = pc_trace(&fs);
        // The comparison reads its own single-operand `stat -c` records; it
        // reuses nothing from the batch.
        assert_eq!(after[before..], ["stat", "stat"]);
        assert!(fs.log()[before..].iter().all(|c| c.args[0] == "-c"));
    }

    #[test]
    fn single_operand_getfattr_interpretation_is_unchanged() {
        let ok = |s: &str| interpret_getfattr_capture(&pc_out(0, s.as_bytes(), ""));
        assert!(ok("").inspected && ok("").attrs.is_empty());
        let x = ok("# file: /d\nuser.a=0sYQ==\nsecurity.selinux=0sYQ==\n\n");
        assert!(x.inspected);
        assert_eq!(x.attrs.len(), 2);
        assert!(x.unsafe_attr().is_none());
        assert!(!ok("noequals\n").inspected);
        assert!(!ok("k=zz!\n").inspected);
        assert!(!interpret_getfattr_capture(&pc_out(1, b"", "")).inspected);
        let mut t = pc_out(0, b"", "");
        t.stdout_truncated = true;
        assert!(!interpret_getfattr_capture(&t).inspected);
        assert!(!interpret_getfattr_capture(&pc_out(0, b"\xff", "")).inspected);
    }

    // Captures from real tools on the research hosts (tests/fixtures/path_c).
    macro_rules! pc_capture {
        ($name:literal) => {
            (
                include_str!(concat!("../tests/fixtures/path_c/", $name, ".dirs"))
                    .lines()
                    .map(String::from)
                    .collect::<Vec<String>>(),
                include_bytes!(concat!("../tests/fixtures/path_c/", $name, ".stat.bin")).as_slice(),
                include_bytes!(concat!("../tests/fixtures/path_c/", $name, ".getfattr.bin"))
                    .as_slice(),
            )
        };
    }

    /// A walk context for the capture host's test user (the owner recorded for
    /// the first ancestor of the capture).
    fn pc_capture_fs(uid: u32) -> TargetFs {
        TargetFs::new_for(
            Executor::Fake(Box::new(FakeExecutor::new(FakeTarget::ubuntu2404(), false))),
            false,
            uid,
            uid,
            "/home/tuser".to_string(),
            None,
            true,
            false,
            false,
            None,
        )
    }

    /// Run a captured chain through the production batch interpretation and
    /// the shared per-ancestor verdicts, exactly as the walk does.
    fn pc_walk_captures(dirs: &[String], stat: &[u8], getfattr: &[u8]) -> Result<()> {
        let stats = interpret_stat_batch(&pc_out(0, stat, ""), "/x/f", dirs)?;
        let mut fs = pc_capture_fs(stats[0].uid);
        for (d, st) in dirs.iter().zip(&stats) {
            fs.check_parent_stat("/x/f", d, st, &mut None, false)?;
        }
        let xs = interpret_getfattr_batch(&pc_out(0, getfattr, ""), "/x/f", dirs)?;
        for (d, x) in dirs.iter().zip(&xs) {
            fs.check_parent_xattrs(d, x)?;
        }
        Ok(())
    }

    #[test]
    fn path_c_accepts_real_captures_of_safe_chains_from_every_tool_family() {
        for (host, (dirs, stat, getfattr)) in [
            (
                "ubuntu24 GNU 9.4 / attr 2.5.2",
                pc_capture!("ubuntu24_safe"),
            ),
            (
                "ubuntu26 uutils 0.8.0 / attr 2.5.2",
                pc_capture!("ubuntu26_safe"),
            ),
            (
                "rocky98 GNU 8.32 / attr 2.6.0 + SELinux labels",
                pc_capture!("rocky98_safe"),
            ),
            (
                "rocky102 GNU 9.5 / attr 2.6.0",
                pc_capture!("rocky102_safe"),
            ),
            ("ubuntu24 user xattr", pc_capture!("ubuntu24_xattr")),
        ] {
            assert_eq!(dirs.len(), 3, "{host}");
            pc_walk_captures(&dirs, stat, getfattr)
                .unwrap_or_else(|e| panic!("{host}: {}", e.message));
        }
    }

    #[test]
    fn path_c_attributes_real_getfattr_blocks_to_their_ancestors() {
        let (dirs, _, getfattr) = pc_capture!("rocky98_safe");
        let xs = interpret_getfattr_batch(&pc_out(0, getfattr, ""), "/x/f", &dirs).unwrap();
        assert!(xs.iter().all(|x| x.inspected));
        assert!(xs
            .iter()
            .all(|x| x.attrs.keys().collect::<Vec<_>>() == ["security.selinux"]));
        let (dirs, _, getfattr) = pc_capture!("ubuntu24_xattr");
        let xs = interpret_getfattr_batch(&pc_out(0, getfattr, ""), "/x/f", &dirs).unwrap();
        // Only the middle ancestor carried an attribute.
        assert!(
            xs[0].attrs.is_empty() && xs[2].attrs.is_empty()
                || xs.iter().filter(|x| !x.attrs.is_empty()).count() == 1
        );
        assert_eq!(xs.iter().map(|x| x.attrs.len()).sum::<usize>(), 1);
    }

    #[test]
    fn path_c_refuses_real_captures_of_unsafe_chains() {
        for (what, (dirs, stat, getfattr), needle) in [
            (
                "symlink ancestor",
                pc_capture!("rocky98_symlink"),
                "symlink",
            ),
            (
                "group/other writable ancestor",
                pc_capture!("rocky98_mode"),
                "group or other write",
            ),
            (
                "foreign-owned ancestor",
                pc_capture!("rocky98_owner"),
                "outside the trusted set",
            ),
        ] {
            let e = pc_walk_captures(&dirs, stat, getfattr)
                .expect_err(&format!("{what} must be refused"));
            assert!(e.message.contains(needle), "{what}: {}", e.message);
        }
    }

    #[test]
    fn path_c_refuses_real_acl_captures_at_whichever_gate_sees_them() {
        // A named *access* ACL entry raises the group bits `stat` reports to the
        // ACL mask, so the stat gate already refuses; a *default* ACL leaves the
        // mode alone and only the attribute gate sees it. The attribute gate
        // refuses both on its own, which is what matters when a mask hides
        // nothing.
        for (what, (dirs, stat, getfattr), first_gate) in [
            (
                "access ACL",
                pc_capture!("rocky98_aclc"),
                "group or other write",
            ),
            (
                "default ACL",
                pc_capture!("rocky98_dacl"),
                "extended access metadata",
            ),
        ] {
            let e = pc_walk_captures(&dirs, stat, getfattr).expect_err(what);
            assert!(e.message.contains(first_gate), "{what}: {}", e.message);
            let mut fs = pc_capture_fs(1000);
            let xs = interpret_getfattr_batch(&pc_out(0, getfattr, ""), "/x/f", &dirs).unwrap();
            let refused: Vec<_> = dirs
                .iter()
                .zip(&xs)
                .filter_map(|(d, x)| fs.check_parent_xattrs(d, x).err())
                .collect();
            assert_eq!(
                refused.len(),
                1,
                "{what}: exactly one ancestor carries the ACL"
            );
            assert!(
                refused[0].message.contains("extended access metadata"),
                "{}",
                refused[0].message
            );
        }
    }

    #[test]
    fn path_c_refuses_a_real_partial_stat_failure() {
        let (dirs, stat, _) = pc_capture!("rocky98_missing");
        let stderr = include_str!("../tests/fixtures/path_c/rocky98_missing.stat.stderr");
        assert!(!stat.is_empty(), "the real failure still printed a record");
        let e = interpret_stat_batch(&pc_out(1, stat, stderr), "/x/f", &dirs).unwrap_err();
        assert!(e.message.contains("exited with status 1"), "{}", e.message);
        // Even offered as if it had succeeded, the missing records refuse it.
        assert!(interpret_stat_batch(&pc_out(0, stat, ""), "/x/f", &dirs).is_err());
    }

    #[test]
    fn path_c_walks_are_independent_invocations() {
        // Two walks over the same path send two complete, fresh batch pairs:
        // nothing observed by the first is reused by the second.
        let mut fs = pc_fs(pc_target(3));
        fs.check_trusted_parents(&pc_path(3)).unwrap();
        fs.check_trusted_parents(&pc_path(3)).unwrap();
        fs.check_trusted_parents(&pc_path(3)).unwrap();
        assert_eq!(
            pc_trace(&fs),
            [
                "stat-batch:3",
                "getfattr:3",
                "stat-batch:3",
                "getfattr:3",
                "stat-batch:3",
                "getfattr:3"
            ]
        );
        assert_eq!(fs.exec_stats().snapshot().total(), 6);
    }

    #[test]
    fn path_c_batch_requests_are_counted_as_one_command_each() {
        let mut fs = pc_fs(pc_target(6));
        fs.check_trusted_parents(&pc_path(6)).unwrap();
        let s = fs.exec_stats().snapshot();
        assert_eq!(s.total(), 2);
        assert_eq!(s.count_program("stat"), 1);
        assert_eq!(s.count_program("getfattr"), 1);
        // A failed batch is still one counted command.
        let mut fs = pc_fs(pc_stat_override(pc_target(6), pc_out(1, b"", "x\n")));
        assert!(fs.check_trusted_parents(&pc_path(6)).is_err());
        let s = fs.exec_stats().snapshot();
        assert_eq!(s.total(), 1);
        assert_eq!(s.count_program("stat"), 1);
        assert_eq!(s.not_successful(), 1);
    }
}
