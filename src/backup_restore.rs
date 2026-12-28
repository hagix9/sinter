//! Listing and restoring the copies of `backup.paths` (DESIGN §40.13):
//! `sinter backup list` and `sinter backup restore`, for one host.
//!
//! `list` only reads. `restore` puts one regular file or symbolic link back.
//! Everything that can fail does so before the rename that publishes it: the
//! copy is checked (and decrypted in memory), the new file is made complete in
//! a private directory beside the destination, and the present file is backed
//! up. A failure up to then leaves the destination as it was. No service is
//! reloaded or restarted.
//!
//! No content reaches the output, an error or the command record.

use crate::applylock::{self, HostLockReport, LockEnd};
use crate::backup::{self, BackupReport, Encryption, Settings};
use crate::engine::{Engine, RunOptions};
use crate::error::{MutationState, Result, SinterError};
use crate::executor::shell_quote;
use crate::fsaccess::Checked;
use crate::secrets::{self, Keys};
use crate::targetfs::{
    ObjKind, PublishKind, PublishStep, StageStep, Stat, TargetFs, WritableUse, Xattrs,
};
use std::collections::{BTreeMap, BTreeSet};

/// Where the copies of one host are.
#[derive(Debug, Clone)]
pub struct Place {
    /// A store the operator or the project file names; else the default one.
    pub store: Option<String>,
    /// The host's name in the inventory, which names its directory.
    pub host: String,
}

impl Place {
    fn root(&self, fs: &TargetFs) -> String {
        self.store
            .clone()
            .unwrap_or_else(|| backup::store_root(fs.sudo(), &fs.home_env()))
    }
}

/// One copy in a store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCopy {
    /// The path it is a copy of. In a run directory nothing says whether a
    /// name ending in `.age` is an encrypted copy, so it is given as it is.
    pub path: String,
    pub copy: String,
    /// `latest`, `host` (v1.23.0 without `latest`), `host-run`, or `run`
    /// (v1.22 and earlier).
    pub layout: String,
    /// The newest copy of its layout, not one with a dated name.
    pub newest: bool,
    /// `None`: not known without reading it.
    pub encrypted: Option<bool>,
    /// `file`, `directory`, `symlink` or `other`.
    pub kind: String,
    /// When it was copied, as `<seconds>.<nanoseconds>`, where recorded.
    pub copied: Option<String>,
}

/// `name` without the date an older copy has (`.YYYYMMDD-HHMMSSZ[-n]`).
fn undated(name: &str) -> &str {
    let is_date = |s: &str| {
        let (stamp, n) = match s.match_indices('-').nth(1) {
            Some((i, _)) => (&s[..i], Some(&s[i + 1..])),
            None => (s, None),
        };
        let b = stamp.as_bytes();
        b.len() == 16
            && b[8] == b'-'
            && b[15] == b'Z'
            && b.iter()
                .enumerate()
                .all(|(i, c)| i == 8 || i == 15 || c.is_ascii_digit())
            && n.is_none_or(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
    };
    match name.rsplit_once('.') {
        Some((base, date)) if !base.is_empty() && is_date(date) => base,
        _ => name,
    }
}

/// One record of the script: five fields, the copy and its source path. The
/// copy ends with the source path, so a name with a tab in it is still clear.
fn parse_record(record: &str) -> Option<StoredCopy> {
    let mut f = record.splitn(6, '\t');
    let (layout, state, sealed, kind, time) =
        (f.next()?, f.next()?, f.next()?, f.next()?, f.next()?);
    let rest = f.next()?;
    let (copy, source) = rest
        .match_indices('\t')
        .map(|(i, _)| (&rest[..i], &rest[i + 1..]))
        .find(|(copy, source)| source.starts_with('/') && copy.ends_with(source))?;
    let encrypted = match sealed {
        "encrypted" => Some(true),
        "plain" => Some(false),
        _ if source.ends_with(".age") => None,
        _ => Some(false),
    };
    let base = if state == "old" {
        undated(source)
    } else {
        source
    };
    let path = match encrypted {
        Some(true) => base.strip_suffix(".age").unwrap_or(base),
        _ => base,
    };
    Some(StoredCopy {
        path: path.to_string(),
        copy: copy.to_string(),
        layout: layout.to_string(),
        newest: state == "last",
        encrypted,
        kind: kind.to_string(),
        copied: (time != "-").then(|| time.to_string()),
    })
}

/// The copies in the store, of `path` or of everything; read-only. The store
/// must be one that only trusted accounts can write to.
fn copies(fs: &mut TargetFs, place: &Place, path: Option<&str>) -> Result<Vec<StoredCopy>> {
    let root = place.root(fs);
    if let Err(e) = fs.check_trusted_parents_strict(&root) {
        // No store was ever made there.
        if e.kind != crate::error::ErrorKind::Indeterminate
            && fs.absent_below_trusted_ancestors(&root)
        {
            return Ok(Vec::new());
        }
        return Err(e);
    }
    let dir = format!("{root}/{}", backup::host_component(&place.host));
    for d in [&root, &dir] {
        let st = fs.inspect(d)?;
        match st.kind {
            ObjKind::Absent if *d == root => return Ok(Vec::new()),
            ObjKind::Absent => {}
            ObjKind::Dir => {
                backup::check_existing_store_dir(fs, d, &st)?;
                fs.check_trusted_parents_strict(&format!("{d}/run"))?;
            }
            other => {
                return Err(SinterError::apply(format!(
                    "backup store path {d} is a {}, not a directory",
                    other.describe()
                )))
            }
        }
    }
    let mut out = Vec::new();
    for r in fs.dedup_list(&dir, path.unwrap_or("-"))? {
        out.push(
            parse_record(&r)
                .ok_or_else(|| SinterError::apply("the backup store gave an unknown answer"))?,
        );
    }
    out.sort_by(|a, b| (&a.path, !a.newest, &a.copy).cmp(&(&b.path, !b.newest, &b.copy)));
    Ok(out)
}

/// `sinter backup list`: every copy the store of one host holds.
pub fn list(opts: RunOptions, place: &Place, path: Option<&str>) -> Result<Vec<StoredCopy>> {
    if let Some(p) = path {
        crate::paths::validate_path(p)?;
    }
    let mut engine = Engine::new(crate::discover::empty_model(), opts)?;
    copies(&mut engine.fs, place, path)
}

/// What `restore` is asked for.
pub struct Request<'a> {
    pub path: &'a str,
    /// A copy on the target; else the newest one in `latest`.
    pub from: Option<&'a str>,
    pub place: &'a Place,
    /// Keep a copy of the present file first.
    pub backup: bool,
    /// Age public keys for that copy when it must be encrypted.
    pub recipients: &'a [String],
}

/// What a restore is about to do. Paths and attributes only.
#[derive(Debug, Clone)]
pub struct Preview {
    pub path: String,
    pub copy: String,
    /// `file` or `symlink`.
    pub kind: &'static str,
    pub encrypted: bool,
    /// Of the copy, which the restored file gets.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: String,
    pub size: u64,
    /// What is at the destination now; `None`: nothing.
    pub present: Option<String>,
    /// Where the present file is kept first, and whether encrypted.
    pub backup: Option<(String, bool)>,
    /// The file can cut the connection or the login ([`connection_file`]).
    pub connection: bool,
    /// The program that checks the file before it replaces anything.
    pub check: Option<&'static str>,
    pub notes: Vec<String>,
}

/// How a restore ended.
#[derive(Debug)]
pub enum Outcome {
    /// The answer was no; nothing was changed.
    Declined,
    Restored {
        backup: Option<BackupReport>,
        notes: Vec<String>,
        /// What was checked, the command and its result, separated by tabs.
        checks: Vec<String>,
        lock: Box<HostLockReport>,
    },
}

/// Files whose content decides whether this host can still be reached or
/// logged in to. The connection-risk rules (DESIGN §43) judge resource types;
/// a restore has only a path.
///
/// A path with a part `sudoers` or `sudoers.d` counts wherever it is: sudo can
/// be told to include another directory, which no check here follows.
pub fn connection_file(path: &str) -> bool {
    if path.split('/').any(|c| c == "sudoers" || c == "sudoers.d") {
        return true;
    }
    const TREES: &[&str] = &[
        "/etc/ssh",
        "/etc/firewalld",
        "/usr/lib/firewalld",
        "/etc/nftables",
        "/etc/iptables",
        "/etc/ufw",
        "/etc/netplan",
        "/etc/network",
        "/etc/NetworkManager",
        "/etc/sysconfig/network-scripts",
        "/etc/sysconfig/nftables.conf",
        "/etc/sysconfig/iptables",
        "/etc/sysconfig/ip6tables",
        "/etc/sysconfig/network",
        "/etc/sysconfig/sshd",
        "/etc/systemd/network",
        "/etc/systemd/resolved.conf",
        "/etc/systemd/resolved.conf.d",
        "/etc/nftables.conf",
        "/etc/default/ssh",
        "/etc/default/ufw",
        "/etc/crypto-policies",
        "/etc/selinux",
        "/etc/pam.d",
        "/etc/pam.conf",
        "/etc/security",
        "/etc/sudoers",
        "/etc/sudoers.d",
        "/etc/passwd",
        "/etc/group",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/shells",
        "/etc/nsswitch.conf",
        "/etc/sssd",
        "/etc/krb5.conf",
        "/etc/krb5.keytab",
        "/etc/hosts",
        "/etc/hosts.allow",
        "/etc/hosts.deny",
        "/etc/resolv.conf",
        "/etc/sysctl.conf",
        "/etc/sysctl.d",
        "/etc/fstab",
    ];
    // The units of the services above, wherever a unit or drop-in lies.
    const UNITS: &[&str] = &[
        "ssh",
        "sshd",
        "firewalld",
        "nftables",
        "iptables",
        "ip6tables",
        "ufw",
        "networkmanager",
        "networking",
        "systemd-networkd",
        "systemd-resolved",
    ];
    let unit = |c: &str| {
        let name = c.split_once('.').map_or(c, |(n, _)| n);
        let name = name.split('@').next().unwrap_or(name).to_ascii_lowercase();
        (c.contains(".service") || c.contains(".socket")) && UNITS.contains(&name.as_str())
    };
    TREES.iter().any(|t| backup::inside(path, t)) || path.split('/').any(|c| c == ".ssh" || unit(c))
}

/// The bytes or link text to put back, and what proves them on the target.
enum Content {
    /// Copied on the target; its digest there.
    Plain(String),
    /// Decrypted here.
    Secret(secrets::Secret),
    Link(String),
}

fn same_state(a: &Stat, b: &Stat) -> bool {
    a.kind == b.kind
        && (a.kind == ObjKind::Absent
            || (a.dev, a.ino, a.size, a.mode, a.uid, a.gid)
                == (b.dev, b.ino, b.size, b.mode, b.uid, b.gid)
                && a.mtime == b.mtime
                && a.ctime == b.ctime)
}

fn refuse(what: impl std::fmt::Display) -> SinterError {
    SinterError::apply(format!("{what}; nothing was changed"))
}

/// The copy a restore uses: the one named, else the newest in `latest`.
fn choose(fs: &mut TargetFs, req: &Request<'_>) -> Result<String> {
    if let Some(p) = req.from {
        return Ok(p.to_string());
    }
    let all = copies(fs, req.place, Some(req.path))?;
    let newest = all
        .iter()
        .filter(|c| c.layout == "latest" && c.newest && c.path == req.path)
        // A path that became an encrypted one has a last copy of each kind.
        .max_by_key(|c| {
            let t = c.copied.as_deref().unwrap_or("0.0");
            let (s, n) = t.split_once('.').unwrap_or((t, "0"));
            (s.parse::<u64>().unwrap_or(0), n.parse::<u64>().unwrap_or(0))
        });
    if let Some(c) = newest {
        return Ok(c.copy.clone());
    }
    let above = all
        .iter()
        .find(|c| c.kind == "directory" && c.path != req.path && backup::inside(req.path, &c.path));
    Err(refuse(match (above, all.len()) {
        (Some(d), _) => format!(
            "{} has no copy of its own, but its directory {} has one: name the file in it with --from {}{}",
            req.path,
            d.path,
            d.copy,
            &req.path[d.path.len()..]
        ),
        (None, 0) => format!(
            "the store {} has no copy of {} for host {}; name the store with --store or a copy with --from",
            req.place.root(fs),
            req.path,
            crate::diff::sanitize_line(&req.place.host)
        ),
        (None, n) => format!(
            "{} has no newest copy, but the store has {n} other: see sinter backup list, and name one with --from",
            req.path
        ),
    }))
}

/// Whether the name of a copy says it is an encrypted copy of `path`.
fn is_encrypted_copy(copy: &str, path: &str) -> bool {
    let base = |p: &str| p.rsplit('/').next().unwrap_or(p).to_string();
    let name = undated(copy);
    base(name) == format!("{}.age", base(path))
        || (name.ends_with(".age") && !path.ends_with(".age"))
}

/// Put one copy back. `keys` opens an encrypted one; `ask` is shown what will
/// happen and answers whether to go on. From that answer to the end the run
/// holds the lock an apply takes on the target ([`crate::applylock`]): a
/// question that is not answered holds nobody up.
pub fn restore(
    opts: RunOptions,
    req: &Request<'_>,
    lock: &applylock::Request,
    keys: &mut dyn FnMut(&[u8]) -> Result<Keys>,
    ask: &mut dyn FnMut(&Preview) -> Result<bool>,
) -> Result<Outcome> {
    for p in [Some(req.path), req.from].into_iter().flatten() {
        crate::paths::validate_path(p)?;
        if p == "/" {
            return Err(SinterError::schema("the root directory is not restored"));
        }
    }
    let mut engine = Engine::new(crate::discover::empty_model(), opts)?;
    restore_locked(&mut engine.fs, req, lock, keys, ask)
}

fn restore_locked(
    fs: &mut TargetFs,
    req: &Request<'_>,
    lock: &applylock::Request,
    keys: &mut dyn FnMut(&[u8]) -> Result<Keys>,
    ask: &mut dyn FnMut(&Preview) -> Result<bool>,
) -> Result<Outcome> {
    let mut held = None;
    let mut done = restore_on(fs, req, lock, &mut held, keys, ask);
    let Some(mut held) = held else { return done };
    if let Some(end) = fs.release_apply_lock() {
        held.end = end;
    }
    match &mut done {
        Ok(Outcome::Restored { lock, .. }) if held.end != LockEnd::Lost => **lock = held,
        Ok(_) => {
            let mut e = SinterError::indeterminate(format!(
                "{}: {} was replaced and checked, but {}",
                applylock::LOST,
                req.path,
                held.notes_after().concat()
            ));
            e.code = Some(applylock::LOST);
            return Err(e);
        }
        Err(e) => {
            for n in held.notes_after() {
                e.message = format!("{}; {n}", e.message);
            }
        }
    }
    done
}

fn restore_on(
    fs: &mut TargetFs,
    req: &Request<'_>,
    lock: &applylock::Request,
    held: &mut Option<HostLockReport>,
    keys: &mut dyn FnMut(&[u8]) -> Result<Keys>,
    ask: &mut dyn FnMut(&Preview) -> Result<bool>,
) -> Result<Outcome> {
    let path = req.path;
    let root = req.place.root(fs);
    backup::check_overlap(path, &root)?;
    let copy = choose(fs, req)?;

    // 1. The copy: in directories only trusted accounts can write to.
    fs.check_trusted_parents_strict(&copy)?;
    if fs.shared_parent() {
        return Err(refuse(format!(
            "the copy {copy} is directly in a shared directory, where another account can replace it"
        )));
    }
    let want = fs.inspect(&copy)?;
    let encrypted = want.kind == ObjKind::File && is_encrypted_copy(&copy, path);
    let mut notes: Vec<String> = Vec::new();
    let content = match want.kind {
        ObjKind::Absent => return Err(refuse(format!("there is no copy at {copy}"))),
        ObjKind::Dir => {
            return Err(refuse(format!(
                "{copy} is the copy of a directory, which Sinter does not restore, because files that are in the directory now and not in the copy need a decision; compare the two, then copy what you need as root on the host, for example the whole directory over the present one: cp -a --no-target-directory -- {} {}",
                shell_quote(&copy),
                shell_quote(path)
            )))
        }
        ObjKind::Symlink => Content::Link(fs.readlink(&copy)?),
        ObjKind::File if encrypted => {
            let sealed = fs.read_private(&copy, want.size, secrets::max_file_bytes())?;
            secrets::inspect(&sealed).map_err(|e| refuse(format!("the copy {copy}: {e}")))?;
            let keys = keys(&sealed)?;
            Content::Secret(
                secrets::decrypt(&sealed, &keys)
                    .map_err(|e| refuse(format!("cannot decrypt the copy {copy}: {e}")))?,
            )
        }
        ObjKind::File => Content::Plain(
            fs.sha256(&copy)?
                .ok_or_else(|| refuse(format!("the copy {copy} cannot be read")))?,
        ),
        other => {
            return Err(refuse(format!(
                "{copy} is a {}, not a copy Sinter made",
                other.describe()
            )))
        }
    };
    let check = Checked::of(path);
    if check.is_some() && want.kind != ObjKind::File {
        return Err(refuse(format!(
            "{path} is a file Sinter checks before it is restored, and the copy {copy} is a symbolic link"
        )));
    }
    if check == Some(Checked::Sudoers) && (want.uid != 0 || want.mode & 0o7022 != 0) {
        return Err(refuse(format!(
            "sudo would not accept {path} as the copy has it (mode {:04o}, uid {}): it must belong to root, and no group or other account may write to it",
            want.mode & 0o7777,
            want.uid
        )));
    }
    // Of a link nothing is read: `getfattr` would follow it, to a target that
    // is in the host and not in the store.
    let attrs = if want.kind == ObjKind::File {
        fs.xattrs(&copy)?
    } else {
        Xattrs {
            inspected: true,
            ..Default::default()
        }
    };
    if !attrs.inspected {
        return Err(refuse(format!(
            "the attributes of the copy {copy} cannot be read, so an ACL could be lost"
        )));
    }

    // 2. The destination.
    let walk = |fs: &mut TargetFs| -> Result<Stat> {
        fs.set_writable_use(WritableUse::Refuse("a restore"));
        fs.check_trusted_parents(path)?;
        if fs.shared_parent() || fs.tree_identity().is_some_and(|t| t.in_shared) {
            return Err(refuse(format!(
                "{path} is in a shared directory, where other accounts can make and replace names"
            )));
        }
        fs.inspect(path)
    };
    let before = walk(fs)?;
    let tree = fs.tree_identity().cloned();
    let present = match before.kind {
        ObjKind::Absent => None,
        ObjKind::File | ObjKind::Symlink => Some(format!(
            "{}, mode {:04o}, owner {}:{}, modified {}",
            before.kind.describe(),
            before.mode & 0o7777,
            before.uid,
            before.gid,
            before.mtime
        )),
        other => {
            return Err(refuse(format!(
                "{path} is a {} now; only a regular file or a symbolic link is replaced",
                other.describe()
            )))
        }
    };
    if check.is_some() && (tree.is_some() || before.kind == ObjKind::Symlink) {
        return Err(refuse(format!(
            "{path} is a symbolic link or in a directory another account owns; Sinter checks and replaces only a regular file of root there"
        )));
    }
    if check.is_none() && connection_file(path) {
        notes.push(
            "Sinter has no check for the content of this file; compare it yourself first"
                .to_string(),
        );
    }
    if let Some(t) = &tree {
        if want.uid != t.uid {
            return Err(refuse(format!(
                "{path} is in the directory tree of uid {} at {}, and the copy belongs to uid {}: root does not put another owner's file there",
                t.uid, t.root, want.uid
            )));
        }
    }
    let label = |a: &crate::targetfs::Xattrs| a.attrs.get("security.selinux").cloned();
    let old_label = match before.kind {
        ObjKind::File => label(&fs.xattrs(path)?),
        _ => None,
    };
    if before.kind == ObjKind::Absent && label(&attrs).is_some() {
        notes.push(
            "the file gets the SELinux type of the policy, not the label of the copy".to_string(),
        );
    } else if old_label.is_some() && label(&attrs).is_some() && old_label != label(&attrs) {
        notes.push(
            "the SELinux label of the copy differs from the present one; the present one is kept"
                .to_string(),
        );
    }
    fs.leave_tree();

    // 3. Where the present file is kept, checked before anything is asked.
    let to: BTreeMap<String, Vec<String>> = if req.recipients.is_empty() {
        BTreeMap::new()
    } else {
        [(path.to_string(), req.recipients.to_vec())].into()
    };
    let keep = req.backup && before.kind != ObjKind::Absent;
    // Secret as well: a file the store has an encrypted copy of. Restoring an
    // old plaintext copy must not put the present content in the store.
    // And one whose copy is from another store, which may hold it encrypted:
    // with recipients it is kept encrypted, without them not in plaintext.
    let elsewhere = req.from.is_some_and(|f| !backup::inside(f, &root));
    let kept_encrypted = |fs: &mut TargetFs| -> Result<bool> {
        Ok(copies(fs, req.place, Some(path))?
            .iter()
            .any(|c| c.path == path && c.encrypted == Some(true)))
    };
    let secret = before.kind == ObjKind::File
        && (encrypted || elsewhere && !req.recipients.is_empty() || keep && kept_encrypted(fs)?);
    let declared: BTreeSet<String> = secret.then(|| path.to_string()).into_iter().collect();
    let stores = BTreeMap::new();
    let timestamps = BTreeMap::new();
    let paths = [path.to_string()];
    let mut settings = Settings {
        stores: &stores,
        timestamps: &timestamps,
        named_store: req.place.store.as_deref(),
        timestamp: None,
        host: &req.place.host,
        encryption: Encryption {
            recipients: &to,
            declared: &declared,
            secrets: &[],
        },
    };
    let mut kept = None;
    let run_id = backup::new_run_id();
    if keep {
        let check = |fs: &mut TargetFs, set: &Settings<'_>| {
            backup::check_backup_secrets(&paths, &set.encryption)
                .and_then(|()| backup::check_planned_stores(fs, &paths, set))
        };
        let checked = match check(fs, &settings) {
            Ok(c) => c,
            Err(mut e) => {
                // A file out of a directory that is itself a copy below
                // `latest`: its own copy has no place there, so it gets a
                // directory of this run.
                fs.leave_tree();
                settings.timestamp = Some(true);
                match check(fs, &settings) {
                    Ok(c) => c,
                    Err(_) => {
                        let hint = if e.message.contains("backup_covers_secret") {
                            "; name age public keys with --recipient"
                        } else {
                            ""
                        };
                        e.message = format!(
                            "the present file cannot be kept first: {}{hint}; nothing was changed",
                            e.message
                        );
                        return Err(e);
                    }
                }
            }
        };
        fs.leave_tree();
        let default = backup::store_root(fs.sudo(), &fs.home_env());
        let plan = backup::planned_for(&paths, &settings, &default, &checked);
        kept = plan.entries.into_iter().next().and_then(|e| {
            let end = if e.encrypted { ".age" } else { "" };
            let at = match (e.destination, e.store) {
                (Some(at), _) => at,
                (None, Some(dir)) => format!("{dir}/{run_id}{path}{end}"),
                _ => return None,
            };
            Some((at, e.encrypted))
        });
        if elsewhere && before.kind == ObjKind::File && matches!(kept, Some((_, false))) {
            return Err(refuse(format!(
                "the copy {copy} is not in the backup store {root}, and the present file would be kept there without encryption, although the other store may hold it encrypted; name the store the copy is in with --store, or age public keys with --recipient"
            )));
        }
    }

    let preview = Preview {
        path: path.to_string(),
        copy: copy.clone(),
        kind: match content {
            Content::Link(_) => "symlink",
            _ => "file",
        },
        encrypted,
        mode: want.mode,
        uid: want.uid,
        gid: want.gid,
        mtime: want.mtime.clone(),
        size: match &content {
            Content::Secret(s) => s.len() as u64,
            _ => want.size,
        },
        present,
        backup: kept,
        connection: connection_file(path),
        check: check.map(Checked::command),
        notes: notes.clone(),
    };
    if !ask(&preview)? {
        return Ok(Outcome::Declined);
    }

    // 4. The lock. What another run may have changed since it was looked at is
    // looked at again; the destination and the copy's content are below.
    *held = Some(fs.take_apply_lock(lock)?);
    if req.from.is_none() && choose(fs, req)? != copy {
        return Err(refuse(format!(
            "another run made a newer copy of {path} meanwhile"
        )));
    }
    if keep && !secret && before.kind == ObjKind::File && kept_encrypted(fs)? {
        return Err(refuse(format!(
            "another run made an encrypted copy of {path} meanwhile, and the present file would be kept in plaintext"
        )));
    }

    fs.leave_tree();

    // 5. The new file, complete, beside the destination.
    let permit = fs.mutation_permit()?;
    let (dir, name) = crate::paths::parent_and_name(path);
    let read_as_tree = match (&content, &tree) {
        (Content::Plain(_), Some(_)) => {
            Some(fs.read_private(&copy, want.size, secrets::MAX_SECRET_BYTES)?)
        }
        _ => None,
    };
    if !same_state(&before, &walk(fs)?) {
        return Err(refuse(format!("{path} changed meanwhile")));
    }
    let who = fs.tree_identity().cloned();
    let step = match &content {
        Content::Link(target) => {
            fs.stage_link(&permit, path, target, before.kind != ObjKind::Absent)?
        }
        Content::Plain(_) | Content::Secret(_) => {
            let bytes: &[u8] = match (&content, &read_as_tree) {
                (Content::Secret(s), _) => s.expose(),
                (_, Some(b)) => b,
                _ => b"",
            };
            // As the account of a tree, its attributes are set one by one;
            // otherwise `cp` puts all of them on the staged file.
            let pairs: Vec<(String, String)> = if who.is_some() {
                attrs
                    .attrs
                    .iter()
                    .filter(|(n, _)| {
                        n.starts_with("user.") || n.as_str() == "system.posix_acl_access"
                    })
                    .map(|(n, v)| (n.clone(), v.clone()))
                    .collect()
            } else {
                Vec::new()
            };
            let mode = if who.is_some() {
                want.mode & 0o7777
            } else {
                0o600
            };
            fs.stage_file(&permit, &dir, path, bytes, mode, want.uid, want.gid, &pairs)?
        }
    };
    let staged = match step {
        StageStep::Staged(s) => s,
        StageStep::Rejected(why) => {
            return Err(refuse(format!("{path} cannot be written here: {why}")))
        }
    };
    let payload = staged.payload_path();
    let proven = |fs: &mut TargetFs, at: &str| -> Result<()> {
        let st = fs.inspect(at)?;
        let mut same = st.kind == want.kind && (st.uid, st.gid) == (want.uid, want.gid);
        // The time a file system keeps can be coarser than nanoseconds.
        let seconds = |t: &str| t.split('.').next().unwrap_or(t).to_string();
        same &= seconds(&st.mtime) == seconds(&want.mtime);
        match &content {
            Content::Link(target) => same &= fs.readlink(at)? == *target,
            Content::Plain(digest) => same &= fs.sha256(at)?.as_deref() == Some(digest),
            Content::Secret(s) => {
                same &= st.size == s.len() as u64
                    && fs.read_private(at, st.size, secrets::MAX_SECRET_BYTES)?[..] == *s.expose()
            }
        }
        if want.kind == ObjKind::File {
            same &= st.mode == want.mode;
            let kept = |a: &crate::targetfs::Xattrs| -> Vec<(String, String)> {
                a.attrs
                    .iter()
                    .filter(|(n, _)| n.starts_with("user.") || n.starts_with("system.posix_acl"))
                    .map(|(n, v)| (n.clone(), v.clone()))
                    .collect()
            };
            same &= kept(&fs.xattrs(at)?) == kept(&attrs);
        }
        if same {
            Ok(())
        } else {
            Err(SinterError::apply(format!(
                "what was written for {path} is not what the copy says"
            )))
        }
    };
    let mut report = None;
    let mut checks = Vec::new();
    let ready = (|| -> Result<()> {
        match (&content, &who) {
            (Content::Plain(_), None) => fs.backup_copy(&permit, &copy, &payload)?,
            (Content::Secret(_), None) => fs.copy_attributes(&permit, &copy, &payload)?,
            (Content::Link(_), None) => {
                fs.set_link_owner(&permit, &payload, want.uid, want.gid)?;
                fs.set_mtime(&permit, &payload, &want.mtime)?;
            }
            (_, Some(_)) => fs.set_mtime(&permit, &payload, &want.mtime)?,
        }
        if want.kind == ObjKind::File {
            fs.settle_staged(&permit, &staged, path, before.kind != ObjKind::Absent)?;
        }
        proven(fs, &payload)?;
        if let Some(kind) = check {
            checks = fs.access_check(kind, &payload, path)?;
        }
        // 6. The present file, into the same store.
        if keep {
            fs.leave_tree();
            let sink = crate::progress::NoopSink;
            let mut stage = crate::progress::StageTracker::start(
                &sink,
                crate::progress::Stage::Backup,
                Some(1),
            );
            report = Some(backup::perform(fs, &paths, &settings, &run_id, &mut stage)?);
            stage.end(crate::progress::StageOutcome::Completed);
        }
        if !same_state(&before, &walk(fs)?) {
            return Err(SinterError::apply(format!("{path} changed meanwhile")));
        }
        Ok(())
    })();
    if let Err(mut e) = ready {
        fs.resume_identity(who);
        let cleanup = fs.discard_staged(&permit, &staged);
        e.message = format!("{}; {path} was not changed", e.message);
        if !cleanup.is_clean() {
            e.message = format!("{} ({})", e.message, cleanup.describe());
        }
        return Err(e);
    }

    // 7. The one step that changes the destination.
    let kind = if before.kind == ObjKind::Absent {
        PublishKind::New
    } else {
        PublishKind::Replace
    };
    // A sudoers file: replaced, checked in place and, when that fails, put back
    // by one process, since a later one might not get root any more.
    let step = if check == Some(Checked::Sudoers) {
        let present = (before.kind == ObjKind::File).then_some((before.dev, before.ino));
        match fs.access_swap(&permit, &staged, &name, present) {
            Ok(lines) => {
                checks.extend(lines);
                PublishStep::Published(fs.discard_staged(&permit, &staged))
            }
            // Without the lock the replacement was not even sent.
            Err(mut e) if e.mutation != MutationState::None && e.code != Some(applylock::LOST) => {
                e.message = format!("{path}: {}", e.message);
                if present.is_some() {
                    e.message = format!(
                        "{} (the previous file may be in {})",
                        e.message,
                        staged.path()
                    );
                }
                return Err(e);
            }
            Err(e) => PublishStep::NotPublished {
                cleanup: fs.discard_staged(&permit, &staged),
                why: e.message,
            },
        }
    } else {
        fs.publish_staged(&permit, &staged, kind, &name)
            .map_err(|mut e| {
                if e.code == Some(applylock::LOST) {
                    e.message = format!(
                        "{}; {path} was not changed, and what was prepared is left in {}",
                        e.message,
                        staged.path()
                    );
                }
                e
            })?
    };
    match step {
        PublishStep::Published(cleanup) => {
            if !cleanup.is_clean() {
                notes.push(cleanup.describe());
            }
            notes.extend(fs.take_label_notes());
        }
        PublishStep::NotPublished { cleanup, why } => {
            return Err(refuse(format!(
                "{path} could not be replaced: {why} ({})",
                cleanup.describe()
            )))
        }
        PublishStep::Rejected(why) => {
            return Err(refuse(format!("{path} could not be replaced: {why}")))
        }
    }
    let verified = walk(fs).and_then(|_| proven(fs, path));
    if let Err(mut e) = verified {
        e.message = format!(
            "{path} was replaced, but checking it afterwards failed: {}",
            e.message
        );
        return Err(e.changed());
    }
    Ok(Outcome::Restored {
        backup: report,
        notes,
        checks,
        lock: Box::default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::FakeTarget;

    const COPY: &str = "/etc/app/a.conf.kept";
    const PATH: &str = "/etc/app/a.conf";

    fn target() -> FakeTarget {
        FakeTarget::ubuntu2404()
            .with_fake_fs()
            .with_fs_dir("/etc/app")
            .with_fs_file(COPY, "old\n")
            .with_fs_file(PATH, "new\n")
    }

    /// One restore of the copy, and how often the question was asked.
    fn put_back(t: &FakeTarget, yes: bool, lock: applylock::Request) -> (Result<Outcome>, usize) {
        let place = Place {
            store: None,
            host: "h".into(),
        };
        let req = Request {
            path: PATH,
            from: Some(COPY),
            place: &place,
            backup: false,
            recipients: &[],
        };
        let mut asked = 0;
        let done = restore(
            RunOptions {
                mode: crate::engine::Mode::Apply,
                sudo: true,
                target: crate::engine::TargetSpec { ssh: None },
                verbose: false,
                fault: None,
                fake_target: Some(t.clone()),
            },
            &req,
            &lock,
            &mut |_| unreachable!("nothing is encrypted"),
            &mut |_| {
                asked += 1;
                Ok(yes)
            },
        );
        (done, asked)
    }

    fn lock() -> applylock::Request {
        applylock::Request::new("run-r")
    }

    #[test]
    fn a_restore_holds_the_lock_of_the_host_and_a_declined_one_does_not() {
        let t = target();
        let (done, asked) = put_back(&t, false, lock());
        assert!(matches!(done, Ok(Outcome::Declined)));
        assert_eq!((asked, t.host_lock.state().taken), (1, 0));
        let (done, _) = put_back(&t, true, lock());
        let Ok(Outcome::Restored { lock: l, .. }) = done else {
            panic!("{done:?}")
        };
        assert!(!l.notable());
        let s = t.host_lock.state();
        assert_eq!((s.taken, &s.holder, &s.record), (1, &None, &None));
        assert!(s.marks.len() > 4 && s.marks.last().unwrap() == "Q");
    }

    #[test]
    fn a_restore_is_refused_while_another_run_has_the_host() {
        for (name, code) in [
            ("busy", applylock::BUSY),
            ("cut", applylock::UNFINISHED),
            ("unsafe", applylock::UNSAFE),
            ("no flock", applylock::UNAVAILABLE),
        ] {
            let t = target();
            match name {
                "busy" => t.host_lock.state().holder = Some("run-x".into()),
                "cut" => t.host_lock.state().record = Some("run-x".into()),
                "unsafe" => t.host_lock.state().answer = Some("REFUSED unsafe-directory".into()),
                _ => t.host_lock.state().answer = Some("REFUSED missing-flock".into()),
            }
            let e = put_back(&t, true, lock()).0.unwrap_err();
            assert_eq!(e.code, Some(code), "{}", e.message);
            assert!(e.message.ends_with("nothing was changed"), "{}", e.message);
            assert!(t.host_lock.state().marks.is_empty());
            // The option helps only where there can be no lock.
            let (done, _) = put_back(&t, true, lock().allow_unavailable(true));
            if name == "no flock" {
                let Ok(Outcome::Restored { lock: l, .. }) = done else {
                    panic!("{done:?}")
                };
                assert_eq!(l.unavailable.as_deref(), Some("it has no `flock`"));
            } else {
                assert_eq!(done.unwrap_err().code, Some(code));
            }
        }
    }

    #[test]
    fn a_restore_that_loses_the_lock_is_never_reported_as_done() {
        let t = target();
        assert!(put_back(&t, true, lock()).0.is_ok());
        let marks = t.host_lock.state().marks.len();
        for n in 0..marks {
            let t = target();
            t.host_lock.state().ends_after = Some(n);
            let e = put_back(&t, true, lock()).0.unwrap_err();
            assert_eq!(e.code, Some(applylock::LOST), "{n}: {}", e.message);
            assert_eq!(e.kind, crate::error::ErrorKind::Indeterminate, "{n}");
            let e = put_back(&t, true, lock()).0.unwrap_err();
            assert_eq!(e.code, Some(applylock::UNFINISHED), "{n}");
        }
    }

    #[test]
    fn a_date_is_taken_off_and_nothing_else() {
        for (name, want) in [
            ("/s/x.20260101-000000Z", "/s/x"),
            ("/s/x.age.20260101-000000Z-12", "/s/x.age"),
            ("/s/x.2026", "/s/x.2026"),
            ("/s/x.20260101-000000Z-", "/s/x.20260101-000000Z-"),
            ("/s/x.20260101-000000Za", "/s/x.20260101-000000Za"),
            ("/s/ホスト.ホスト", "/s/ホスト.ホスト"),
        ] {
            assert_eq!(undated(name), want);
        }
    }

    #[test]
    fn a_copy_is_encrypted_by_its_name_and_the_path() {
        for (copy, path, want) in [
            ("/s/h/latest/etc/k.age", "/etc/k", true),
            ("/s/h/latest/etc/k.age.20260101-000000Z", "/etc/k", true),
            ("/s/h/latest/etc/k", "/etc/k", false),
            // An age file that was backed up as an ordinary file.
            ("/s/h/latest/etc/k.age", "/etc/k.age", false),
            ("/s/h/latest/etc/k.age.age", "/etc/k.age", true),
            ("/s/h/latest/etc/other.age", "/etc/k", true),
        ] {
            assert_eq!(is_encrypted_copy(copy, path), want, "{copy} {path}");
        }
    }

    #[test]
    fn a_record_names_the_copy_and_its_path() {
        let r = parse_record("latest\told\tencrypted\tfile\t-\t/s/h/latest/e/k.age.20260101-000000Z\t/e/k.age.20260101-000000Z").unwrap();
        assert_eq!(
            (&*r.path, r.newest, r.encrypted),
            ("/e/k", false, Some(true))
        );
        let r = parse_record("run\trun\t?\tfile\t-\t/s/r/e/a\tb\t/e/a\tb").unwrap();
        assert_eq!((&*r.path, &*r.copy), ("/e/a\tb", "/s/r/e/a\tb"));
        assert_eq!(r.encrypted, Some(false));
        let r = parse_record("run\trun\t?\tfile\t-\t/s/r/e/k.age\t/e/k.age").unwrap();
        assert_eq!((&*r.path, r.encrypted), ("/e/k.age", None));
        assert!(parse_record("nonsense").is_none());
        assert!(parse_record("a\tb\tc\td\te\t/s/x\t/y").is_none());
    }

    #[test]
    fn files_that_decide_about_the_connection() {
        for p in [
            "/etc/ssh/sshd_config",
            "/etc/ssh/sshd_config.d/10-x.conf",
            "/root/.ssh/authorized_keys",
            "/etc/firewalld/zones/public.xml",
            "/etc/nftables.conf",
            "/etc/NetworkManager/system-connections/eth0.nmconnection",
            "/etc/netplan/01.yaml",
            "/etc/sudoers.d/ops",
            "/usr/local/etc/sudoers.d/ops",
            "/etc/pam.d/sshd",
            "/etc/systemd/system/sshd.service.d/x.conf",
            "/usr/lib/systemd/system/ssh.socket",
            "/etc/systemd/system/sshd@.service",
        ] {
            assert!(connection_file(p), "{p}");
        }
        for p in [
            "/etc/sshx",
            "/etc/motd",
            "/etc/nginx/nginx.conf",
            "/etc/systemd/system/app.service",
            "/srv/ssh/x",
        ] {
            assert!(!connection_file(p), "{p}");
        }
    }
}
