//! Pre-apply backup of recipe-declared paths (`backup.paths`).
//!
//! This is deliberately not a backup product and not a rollback mechanism:
//! before `apply` mutates anything, each declared path is copied, on the
//! target itself, so an operator can inspect the previous state or put a file
//! back ([`crate::backup_restore`]). Sinter never restores on its own and never
//! prunes.
//!
//! Store (on the target):
//!
//! * `--sudo`: `/var/lib/sinter/backups`
//! * otherwise: `$HOME/.sinter/backups` of the target user
//! * a path's `directory`, else its recipe's `backup.directory`, else a project
//!   file's (DESIGN §40.6). One apply can use several.
//!
//! Below a store (DESIGN §40.12), with the original absolute path reproduced:
//!
//! * `timestamp: false` or absent: `<store>/<host>/latest/<path>`, one copy per
//!   state; the copy that was the newest gets a dated name when the path changed.
//! * `timestamp: true`: `<store>/<host>/<run-id>/<path>`, one copy per run, e.g.
//!   `/var/lib/sinter/backups/web01/20260928T101530Z-3f9a2c1d/etc/ssh/sshd_config`.
//!
//! `<host>` is the inventory's name of the target, never a group. The run id is
//! `<UTC timestamp>-<random>`, shared by every target of one invocation. The
//! layouts of earlier versions (`<store>/<run-id>/<path>`, and `<store>/<host>/<path>`
//! of v1.23.0) are never written again, moved or deleted. Store directories
//! Sinter creates are mode 0700 and every ancestor must pass the DESIGN §23
//! trust check.
//!
//! Semantics:
//!
//! * plan: lists the declared paths as planned; creates nothing, observes
//!   nothing.
//! * apply: copies every path before the first resource runs. Any failure
//!   aborts the invocation before any resource runs (exit 5); a partially
//!   written run directory is left in place and named in the error.
//! * audit: backups are not desired state and are not audited.
//! * An absent path is recorded as `absent` (the pre-apply state was "does
//!   not exist"); it is not a failure.
//! * Regular files, directories (recursively) and symlinks (as links, never
//!   followed) are copied with `cp -a`. Mode (including POSIX ACLs),
//!   ownership and timestamps must be preserved or the backup fails; other
//!   extended attributes and SELinux labels are preserved on a best-effort
//!   basis (GNU `cp -a`). Other object types (devices, FIFOs, sockets) fail.
//! * Content is never read by the controller and never printed; only paths,
//!   object kinds and the store location appear in output.
//! * A regular file in another account's directory tree is read as that account
//!   and written as root (DESIGN §40.7, [`crate::fsbackup`]). Nothing else in
//!   such a tree is copied.

use crate::error::{Result, SinterError};
use crate::progress::StageTracker;
use crate::targetfs::{ObjKind, TargetFs};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupStatus {
    /// Plan: would be copied by apply.
    Planned,
    /// Apply: copied; with one copy per state, the first of this path.
    BackedUp,
    /// Apply, one copy per state: it differed from the last backup, which
    /// keeps a dated name; the new copy has the undated one.
    Updated,
    /// Apply, one copy per state: the same as the last backup; nothing kept.
    Unchanged,
    /// Apply: the path did not exist; nothing to copy.
    Absent,
    /// Apply: copying this path failed (backup failure report only).
    Failed,
    /// Apply: not attempted because the backup failed earlier (backup
    /// failure report only).
    NotRun,
    /// A partial run left this declared backup out: nothing that runs needs
    /// it (DESIGN §49.6). Nothing was copied, checked or prepared for it.
    Skipped,
}

impl BackupStatus {
    pub fn label(self) -> &'static str {
        match self {
            BackupStatus::Planned => "planned",
            BackupStatus::BackedUp => "backed_up",
            BackupStatus::Updated => "updated",
            BackupStatus::Unchanged => "unchanged",
            BackupStatus::Absent => "absent",
            BackupStatus::Failed => "failed",
            BackupStatus::NotRun => "not_run",
            BackupStatus::Skipped => "skipped",
        }
    }
}

#[derive(Debug, Clone)]
pub struct BackupEntry {
    pub path: String,
    pub status: BackupStatus,
    /// `file`, `directory` or `symlink` when copied.
    pub kind: Option<&'static str>,
    /// Copy location on the target when copied.
    pub destination: Option<String>,
    /// The store this path goes to, when known: the host's directory in it,
    /// once the host is known.
    pub store: Option<String>,
    /// `updated`: where the backup that was the last one until now is kept.
    pub previous: Option<String>,
    /// Something the reader should know about this backup.
    pub note: Option<String>,
    /// The copy is encrypted to `backup.recipients` (DESIGN §40.13).
    pub encrypted: bool,
    /// Copied out of another account's directory tree.
    in_tree: bool,
}

impl BackupEntry {
    fn bare(path: &str, status: BackupStatus) -> BackupEntry {
        BackupEntry {
            path: path.to_string(),
            status,
            kind: None,
            destination: None,
            store: None,
            previous: None,
            note: None,
            encrypted: false,
            in_tree: false,
        }
    }
}

/// Which copies are encrypted, and to whom (DESIGN §40.13).
#[derive(Debug, Clone, Copy)]
pub struct Encryption<'a> {
    /// The age public keys of a path's copies (`backup.recipients`).
    pub recipients: &'a BTreeMap<String, Vec<String>>,
    /// The paths declared with `encrypt: true`.
    pub declared: &'a BTreeSet<String>,
    /// The files the recipe that declares the backups writes as secrets.
    pub secrets: &'a [SecretWrite],
}

impl Encryption<'_> {
    fn recipients_of(&self, path: &str) -> &[String] {
        self.recipients.get(path).map_or(&[], Vec::as_slice)
    }

    /// Whether the declaration alone makes this path's copy an encrypted one:
    /// it has recipients, and it is declared so, is exactly a file the recipe
    /// writes as a secret, or has a name that says secret. What no recipient
    /// makes acceptable (a directory that holds keys or password hashes) never is.
    pub fn covers(&self, path: &str) -> bool {
        let named = match system_secret(path) {
            Some((_, false)) => return false,
            named => named.is_some() || OLD_PASSWORD_FILES.contains(&path),
        };
        let written = || self.secrets.iter().any(|s| s.path.as_deref() == Some(path));
        !self.recipients_of(path).is_empty() && (named || self.declared.contains(path) || written())
    }
}

/// The name of an encrypted copy.
fn encrypted_name(path: &str) -> String {
    format!("{path}.age")
}

/// An encrypted copy takes a name that another declared path may have.
fn age_name_conflict(paths: &[String], encrypted: impl Fn(&str) -> bool) -> Option<String> {
    for p in paths.iter().filter(|p| encrypted(p)) {
        let name = encrypted_name(p);
        if let Some(q) = paths.iter().find(|q| *q != p && inside(q, &name)) {
            return Some(format!(
                "backup path {p} is kept encrypted as {name}, which is where the backup of the declared path {q} would be; declare the two with different directories in different recipes, or only one of them; nothing was backed up or changed"
            ));
        }
    }
    None
}

/// Public data: which set of recipients a copy was encrypted to.
fn recipients_digest(recipients: &[crate::secrets::Recipient]) -> String {
    let mut keys: Vec<String> = recipients.iter().map(|r| r.to_text()).collect();
    keys.sort();
    keys.dedup();
    let digest = <sha2::Sha256 as sha2::Digest>::digest(keys.join("\n").as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// `backup.recipients` as a recipe or a project file writes it: a non-empty
/// list of age public keys. The refusal never repeats the value, which may be
/// a private key put there by mistake.
pub fn parse_recipient_list(v: &crate::value::Value) -> std::result::Result<Vec<String>, String> {
    let bad = || "backup.recipients must be a non-empty list of age public keys (age1...)";
    let list = v.as_list().filter(|l| !l.is_empty()).ok_or_else(bad)?;
    let keys: Vec<&str> = list
        .iter()
        .map(|i| i.as_str().unwrap_or_default())
        .collect();
    parse_recipient_keys("backup.recipients", &keys)
}

/// The same check for keys given elsewhere; `name` says where in a refusal.
pub fn parse_recipient_keys(name: &str, keys: &[&str]) -> std::result::Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for (i, key) in keys.iter().enumerate() {
        let key = key.trim();
        if key.to_ascii_uppercase().contains("AGE-SECRET-KEY-") {
            return Err(format!(
                "{name}[{i}] is a private key, which never belongs in a recipe or a project file: name its public key (age1...), and treat this private key as disclosed"
            ));
        }
        match crate::secrets::parse_recipients(key).as_deref() {
            Ok([one]) if !key.contains('\n') => out.push(one.to_text()),
            _ => return Err(format!("{name}[{i}] is not an age public key (age1...)")),
        }
    }
    if out.len() > crate::secrets::MAX_RECIPIENTS {
        return Err(format!("{name} has too many keys"));
    }
    Ok(out)
}

/// How one path is stored (DESIGN §40.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    /// `timestamp: true`: `<store>/<host>/<run id>/<path>`.
    HostRun,
    /// `timestamp: false`, and the default since v1.24.0:
    /// `<store>/<host>/latest/<path>`, kept once per state.
    HostLatest,
}

/// The directory of the newest copies in a host's directory.
const LATEST: &str = "latest";

/// Where a run stores its backups: what the recipe says per path, then the
/// project file, then the defaults.
#[derive(Debug, Clone, Copy)]
pub struct Settings<'a> {
    pub stores: &'a BTreeMap<String, String>,
    /// `backup.timestamp` of the recipe that declares the path.
    pub timestamps: &'a BTreeMap<String, bool>,
    /// The project file's `backup.directory` and `backup.timestamp`.
    pub named_store: Option<&'a str>,
    pub timestamp: Option<bool>,
    /// The name the inventory (or `--host`) gives this target.
    pub host: &'a str,
    pub encryption: Encryption<'a>,
}

impl Settings<'_> {
    fn layout(&self, path: &str) -> Layout {
        match self.timestamps.get(path).copied().or(self.timestamp) {
            Some(true) => Layout::HostRun,
            Some(false) | None => Layout::HostLatest,
        }
    }

    fn root<'b>(&'b self, path: &str, default: &'b str) -> &'b str {
        self.stores
            .get(path)
            .map(String::as_str)
            .or(self.named_store)
            .unwrap_or(default)
    }

    /// The host's directory in a store.
    fn host_dir(&self, root: &str) -> String {
        format!("{}/{}", root, host_component(self.host))
    }

    /// The stores the run uses, each once, with the paths kept once per state
    /// there.
    fn host_stores<'p>(&self, paths: &'p [String], default: &str) -> Vec<(String, Vec<&'p str>)> {
        let mut out: Vec<(String, Vec<&str>)> = Vec::new();
        for p in paths {
            let layout = self.layout(p);
            let root = self.root(p, default);
            let i = out.iter().position(|(r, _)| r == root).unwrap_or_else(|| {
                out.push((root.to_string(), Vec::new()));
                out.len() - 1
            });
            if layout == Layout::HostLatest {
                out[i].1.push(p);
            }
        }
        out
    }
}

/// The directory name of a host: the inventory's name when it is a plain one,
/// else its plain characters and a digest, so that no name can lead anywhere
/// else and two names never share a directory by accident (the directory's
/// marker records the whole name as well).
pub fn host_component(name: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
    if name.len() <= 100
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.chars().all(plain)
    {
        return name.to_string();
    }
    let kept: String = name
        .chars()
        .map(|c| if plain(c) { c } else { '_' })
        .take(80)
        .collect();
    let digest = <sha2::Sha256 as sha2::Digest>::digest(name.as_bytes());
    let hex: String = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
    format!("h{kept}-{hex}")
}

/// The first component of a path may not be one of the names Sinter uses in a
/// host's directory.
fn check_reserved(paths: &[&str]) -> Result<()> {
    match paths.iter().find(|p| p.starts_with("/.sinter-")) {
        Some(p) => Err(SinterError::apply(format!(
            "backup path {p}: names that start with .sinter- at the root are Sinter's own in a \
             per-host backup directory"
        ))),
        None => Ok(()),
    }
}

/// The names of copies in a host's directory, one per state; those after `//`
/// are encrypted.
fn latest_names(paths: &[&str], encrypted: &BTreeSet<String>) -> Vec<String> {
    let (secret, plain): (Vec<&str>, Vec<&str>) =
        paths.iter().partition(|p| encrypted.contains(**p));
    let mut out: Vec<String> = plain.iter().map(|p| format!("{LATEST}{p}")).collect();
    if !secret.is_empty() {
        out.push("//".to_string());
        out.extend(
            secret
                .iter()
                .map(|p| encrypted_name(&format!("{LATEST}{p}"))),
        );
    }
    out
}

#[derive(Debug, Clone)]
pub struct BackupReport {
    /// Set by apply.
    pub run_id: Option<String>,
    /// Run directory on the target when there is exactly one, set by apply.
    pub directory: Option<String>,
    /// Every run directory this invocation made, in order.
    pub directories: Vec<String>,
    pub entries: Vec<BackupEntry>,
}

/// Store root for a target execution identity.
pub fn store_root(sudo: bool, home: &str) -> String {
    if sudo {
        "/var/lib/sinter/backups".to_string()
    } else {
        format!("{}/.sinter/backups", home.trim_end_matches('/'))
    }
}

/// The directories `perform` creates, in order, when they are absent: the
/// store's base and the store root. The run directory below the root is also
/// created, under a name no recipe can know in advance.
pub(crate) fn store_chain(sudo: bool, home: &str) -> Vec<String> {
    let base = if sudo {
        "/var/lib/sinter".to_string()
    } else {
        format!("{}/.sinter", home.trim_end_matches('/'))
    };
    vec![base, store_root(sudo, home)]
}

/// A fresh run id: `YYYYMMDDTHHMMSSZ-<8 hex>` (UTC).
pub fn new_run_id() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut rnd = [0u8; 4];
    let got = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut rnd));
    if got.is_err() {
        // Uniqueness is still enforced by the non-`-p` mkdir of the run dir.
        let n = std::process::id() ^ (now as u32);
        rnd = n.to_be_bytes();
    }
    format!(
        "{}-{:02x}{:02x}{:02x}{:02x}",
        utc_stamp(now),
        rnd[0],
        rnd[1],
        rnd[2],
        rnd[3]
    )
}

/// `YYYYMMDDTHHMMSSZ` for a Unix timestamp (proleptic Gregorian, UTC).
pub fn utc_stamp(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil-from-days (H. Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Plan-mode report: declared paths only; nothing observed or created.
/// `report` with the declared backups a partial run leaves out appended as
/// `skipped` entries; a report of only those when nothing else is backed up.
/// `None` when there is nothing to say.
pub fn with_skipped(report: Option<BackupReport>, skipped: &[String]) -> Option<BackupReport> {
    if skipped.is_empty() {
        return report;
    }
    let mut r = report.unwrap_or(BackupReport {
        run_id: None,
        directory: None,
        directories: Vec::new(),
        entries: Vec::new(),
    });
    for p in skipped {
        if !r.entries.iter().any(|e| &e.path == p) {
            r.entries.push(BackupEntry::bare(p, BackupStatus::Skipped));
        }
    }
    Some(r)
}

pub fn planned(paths: &[String]) -> BackupReport {
    planned_in(paths, &BTreeMap::new(), None)
}

/// [`planned`], saying where each path would go: what the recipe names, else
/// `fallback` when it is known.
pub fn planned_in(
    paths: &[String],
    stores: &BTreeMap<String, String>,
    fallback: Option<&str>,
) -> BackupReport {
    BackupReport {
        run_id: None,
        directory: None,
        directories: Vec::new(),
        entries: paths
            .iter()
            .map(|p| BackupEntry {
                store: stores
                    .get(p)
                    .cloned()
                    .or_else(|| fallback.map(str::to_string)),
                ..BackupEntry::bare(p, BackupStatus::Planned)
            })
            .collect(),
    }
}

/// [`planned_in`] for every layout: where apply would keep each path.
/// `encrypted` is the answer of [`check_planned_stores`].
pub(crate) fn planned_for(
    paths: &[String],
    set: &Settings<'_>,
    default: &str,
    encrypted: &BTreeSet<String>,
) -> BackupReport {
    let mut r = planned_in(paths, set.stores, Some(set.named_store.unwrap_or(default)));
    for e in &mut r.entries {
        let dir = set.host_dir(set.root(&e.path, default));
        e.encrypted = encrypted.contains(&e.path);
        if set.layout(&e.path) == Layout::HostLatest {
            let name = if e.encrypted {
                encrypted_name(&e.path)
            } else {
                e.path.clone()
            };
            e.destination = Some(format!("{dir}/{LATEST}{name}"));
        }
        e.store = Some(dir);
    }
    r
}

/// A store path from a recipe or a project file: absolute, normalized, not
/// the root directory (DESIGN §40.6). A pure check, made before anything runs.
pub fn validate_store_dir(path: &str) -> Result<()> {
    crate::paths::validate_path(path)
        .map_err(|e| SinterError::schema(format!("backup store {path}: {}", e.message)))?;
    if path == "/" {
        return Err(SinterError::schema(
            "backup store: the root directory cannot be the store",
        ));
    }
    if path.chars().any(char::is_control) {
        return Err(SinterError::schema(
            "backup store: the path has a control character",
        ));
    }
    Ok(())
}

/// What `plan` can say about a store named by the operator without creating
/// anything: the checks apply makes first. Read-only.
pub(crate) fn check_named_store(fs: &mut TargetFs, dir: &str, paths: &[String]) -> Result<()> {
    for p in paths {
        check_overlap(p, dir)?;
    }
    fs.check_trusted_parents_strict(dir)?;
    if fs.shared_parent() {
        return Err(SinterError::apply(format!(
            "backup store {dir} is directly in a shared directory (sticky and writable by other \
             accounts, such as /tmp), where anyone can make that name first; use another location"
        )));
    }
    let st = fs.inspect(dir)?;
    match st.kind {
        ObjKind::Absent => Ok(()),
        ObjKind::Dir => {
            check_existing_store_dir(fs, dir, &st)?;
            // The walk of the run directory judges the store itself (an ACL, which
            // the mode does not show): plan says what apply would. It only reads.
            fs.check_trusted_parents_strict(&format!("{dir}/run"))
        }
        other => Err(SinterError::apply(format!(
            "backup store path {} is a {}, not a directory",
            dir,
            other.describe()
        ))),
    }
}

/// `a` is `b` or lies inside it.
pub(crate) fn inside(a: &str, b: &str) -> bool {
    a == b || a.starts_with(&format!("{}/", b))
}

/// Declared paths may not overlap. One of two overlapping paths is a directory,
/// and a copy of it can leave whatever its owner put there in the run directory,
/// a symbolic link included, for the other copy to write through as the invocation
/// (DESIGN §40.7). A pure check on the declaration, so it holds in every phase.
pub fn check_declared_overlap(paths: &[String]) -> Result<()> {
    for (i, a) in paths.iter().enumerate() {
        for b in &paths[i + 1..] {
            if inside(a, b) || inside(b, a) {
                return Err(SinterError::schema(format!(
                    "backup paths {a} and {b} overlap: the copy of one could redirect the other; declare only one of them"
                )));
            }
        }
    }
    Ok(())
}

/// A file a resource of the run writes as a secret (v1.18.0 MIG-BACKUP-SAFETY):
/// the path of a sensitive (or `secret`) `file`, `template`, `file_merge`,
/// `ini_file`, `systemd_timer`, `sysctl` or `dnf_repository`, whatever its
/// `state`; both files of a sensitive `kernel_module`; `/etc/shadow` and
/// `/etc/shadow-` for a `user` with `password_hash`. `path: None` is a secret whose path is not
/// known before the run; `area` then says what is known about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretWrite {
    pub resource: String,
    pub path: Option<String>,
    pub area: Area,
}

/// Where a secret whose path is not known can be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Area {
    /// Nothing is known: every backup can cover it (fail closed).
    Anywhere,
    /// The type writes only at or below these paths, or below [`STATE_AREA`].
    Below(&'static [&'static str]),
    /// In the data directory of a PostgreSQL cluster. It can be anywhere an
    /// administrator put it, but `/etc` holds the host's static configuration,
    /// never a database: `initdb` needs a directory the `postgres` account
    /// owns. A path strictly below `/etc` therefore cannot cover it, unless a
    /// part of its name points to PostgreSQL (fail closed for a cluster
    /// somebody did put there). Everything outside `/etc` conflicts.
    PostgresData,
}

/// State and logs of the system, which the tools behind a resource type may
/// write to as well. Never assumed to be free of a secret one of them got.
const STATE_AREA: &[&str] = &["/var", "/run", "/boot"];

impl Area {
    /// The area of a resource type whose files the model does not track. A
    /// type that is not here can write anywhere. The lists hold more than the
    /// resource writes itself: also what the system's own tool for it writes.
    pub fn of_type(type_: &str) -> Self {
        Area::Below(match type_ {
            "hostname" => &[
                "/etc/hostname",
                "/etc/hosts",
                "/etc/machine-info",
                "/etc/mailname",
                "/etc/resolv.conf",
                "/etc/sysconfig/network",
            ],
            "locale" => &[
                "/etc/locale.conf",
                "/etc/locale.gen",
                "/etc/default",
                "/etc/environment",
                "/etc/vconsole.conf",
                "/etc/X11",
                "/usr/lib/locale",
            ],
            "timezone" => &["/etc/localtime", "/etc/timezone", "/etc/adjtime"],
            "tuned" => &[
                "/etc/tuned",
                "/etc/modprobe.d",
                "/etc/sysctl.conf",
                "/etc/sysctl.d",
                "/etc/systemd",
                "/etc/default",
                "/etc/grub.d",
                "/etc/kernel",
            ],
            "crypto_policy" => &["/etc/crypto-policies"],
            "nm_connection" => &[
                "/etc/NetworkManager",
                "/etc/sysconfig/network-scripts",
                "/etc/resolv.conf",
            ],
            "dnf_module" => &["/etc/dnf", "/etc/yum.repos.d"],
            "selinux_boolean" | "selinux_fcontext" | "selinux_port" => &["/etc/selinux"],
            "kernel_module" => &["/etc/modprobe.d", "/etc/modules-load.d", "/etc/modules"],
            "postgresql_role" => return Area::PostgresData,
            _ => return Area::Anywhere,
        })
    }

    /// Whether a copy of `b` can hold the secret.
    fn meets(self, b: &str) -> bool {
        match self {
            Area::Anywhere => true,
            _ if b == "/" => true,
            Area::Below(dirs) => dirs
                .iter()
                .chain(STATE_AREA)
                .any(|d| inside(d, b) || inside(b, d)),
            Area::PostgresData => {
                b == "/etc"
                    || !inside(b, "/etc")
                    || b.to_ascii_lowercase().split('/').any(|c| {
                        ["postgres", "pgsql", "pgdata", "pg_"]
                            .iter()
                            .any(|n| c.contains(n))
                    })
            }
        }
    }
}

/// The files `/etc/shadow` holds password hashes in (and the copy the shadow
/// tools keep next to it).
pub const SHADOW_FILES: &[&str] = &["/etc/shadow", "/etc/shadow-"];

/// The first conflict between the declared backups and the secrets the run
/// writes, as a refusal message, or `None`. A backup conflicts with a secret
/// when its path is the secret's path, an ancestor of it, or lies below it
/// (whole components; every path is a validated absolute path without `.`,
/// `..`, repeated or trailing separators, so the comparison is exact). A
/// secret whose path is not known conflicts with every backup in its
/// [`Area`], which is everything when nothing is known (fail closed).
/// Declaration only: nothing is observed or read, so the refusal comes before
/// any backup store, copy, secret read or change. The message names the
/// backup path and the resource, never the secret's path (it may be derived
/// from a sensitive value) and never a value.
pub fn secret_backup_conflict(backups: &[String], secrets: &[SecretWrite]) -> Option<String> {
    backup_conflict(
        backups,
        secrets,
        &Encryption {
            recipients: &BTreeMap::new(),
            declared: &BTreeSet::new(),
            secrets,
        },
    )
}

/// [`secret_backup_conflict`] for backups that can be encrypted (DESIGN
/// §40.13): a path whose copy is encrypted may be exactly a secret file, and a
/// secret whose place is unknown is no conflict for an encrypted copy. A directory that contains a secret, and a path inside one, stay
/// refused. `secrets` may hold those of other recipes of the run, which
/// `enc.secrets` does not: such a file needs `encrypt: true` where it is
/// declared.
pub fn backup_conflict(
    backups: &[String],
    secrets: &[SecretWrite],
    enc: &Encryption<'_>,
) -> Option<String> {
    let never = |b: &str| matches!(system_secret(b), Some((_, false)));
    for b in backups {
        for s in secrets {
            match &s.path {
                None if enc.covers(b) || !s.area.meets(b) => {}
                None => {
                    let place = match s.area {
                        Area::Below(d) => format!(
                            "; it can be at or below {}, {}",
                            d.join(", "),
                            STATE_AREA.join(", ")
                        ),
                        Area::PostgresData => "; it is in the data directory of a PostgreSQL cluster, which can be anywhere but in the configuration files below /etc".to_string(),
                        Area::Anywhere => String::new(),
                    };
                    let what = format!(
                        "may cover the secret resource {} writes, whose location is not known before the run{place}",
                        s.resource
                    );
                    return Some(refusal(b, &what, ENCRYPT_THIS));
                }
                Some(p) if p == b && enc.covers(b) => {}
                Some(p) if b == "/" || inside(p, b) || inside(b, p) => {
                    let what = format!(
                        "covers a file that resource {} writes as a secret",
                        s.resource
                    );
                    let hint = if never(b) {
                        ""
                    } else if p != b {
                        DECLARE_THE_FILE
                    } else if enc.secrets.contains(s) {
                        NAME_RECIPIENTS
                    } else {
                        ENCRYPT_TRUE
                    };
                    return Some(refusal(b, &what, hint));
                }
                Some(_) => {}
            }
        }
    }
    for b in backups.iter().filter(|b| !enc.covers(b)) {
        if let Some((what, encryptable)) = system_secret(b) {
            return Some(refusal(
                b,
                what,
                if encryptable { NAME_RECIPIENTS } else { "" },
            ));
        }
        if enc.declared.contains(b) {
            return Some(refusal(
                b,
                "is declared with encrypt: true, but there is no recipient to encrypt it to",
                NAME_RECIPIENTS,
            ));
        }
    }
    age_name_conflict(backups, |p| enc.covers(p))
}

const NAME_RECIPIENTS: &str = "; to keep this file encrypted instead, name age public keys in backup.recipients, in the recipe or the project file";
const DECLARE_THE_FILE: &str = "; to keep the secret file itself encrypted, declare exactly that file and name age public keys in backup.recipients";
const ENCRYPT_TRUE: &str = "; to keep this file encrypted instead, declare it with encrypt: true, and name age public keys in backup.recipients";
const ENCRYPT_THIS: &str = "; to keep this path in the same run, declare it with encrypt: true (one regular file), and name age public keys in backup.recipients";

fn refusal(b: &str, what: &str, instead: &str) -> String {
    format!(
        "backup_covers_secret: backup path {b} {what}; Sinter refuses backups that overlap with known secret paths identified by its safety checks (a copy without encryption is plaintext): remove that path from backup.paths or declare narrower paths that leave the secret out (there is no override){instead}; nothing was backed up or changed"
    )
}

/// The directory of the SSH host private keys every host has.
const SSH_HOST_KEY_DIR: &str = "/etc/ssh";

/// Secrets known without any resource (Owner instruction #8 §5, audit A-02):
/// the shadow files (`opasswd` is judged on the host, [`OLD_PASSWORDS`]) and the SSH host
/// private keys every host has, and a path
/// the existing secret-name classification of `discover`
/// ([`crate::discover::secret_name`]) names as a secret, except public key
/// material (`*.pub`, `authorized_keys`, `known_hosts`). A backup that is,
/// contains or lies inside one is refused. Declaration only: a directory is
/// not listed, so secrets elsewhere under a declared directory (a user's
/// `~/.ssh` under a declared home, a key under another name) are not known.
/// Re-audit N-02 (fail closed): a declared `.ssh` directory itself, and a
/// declared path that is or lies inside a directory named `private` (the
/// conventional place of TLS private keys, such as `/etc/pki/tls/private`),
/// are refused; a single public file inside `.ssh` is still allowed.
/// `true`: the path itself can be a single secret file, whose copy may be
/// encrypted (DESIGN §40.13).
fn system_secret(b: &str) -> Option<(&'static str, bool)> {
    if b == "/" || inside(SSH_HOST_KEY_DIR, b) {
        return Some(("covers the SSH host private keys of the host", false));
    }
    let hashes = || {
        SHADOW_FILES
            .iter()
            .chain(["/etc/gshadow", "/etc/gshadow-"].iter())
    };
    if hashes().any(|p| inside(p, b) || inside(b, p)) {
        let exactly = hashes().any(|p| *p == b);
        return Some(("covers the shadow password files of the host", exactly));
    }
    let base = b.rsplit('/').next().unwrap_or(b).to_ascii_lowercase();
    let in_private = b.split('/').any(|c| c.eq_ignore_ascii_case("private"));
    if base == ".ssh" || in_private {
        return Some((
            "is or lies inside a directory that holds private keys by convention (.ssh or private)",
            base != ".ssh" && base != "private",
        ));
    }
    let public = base.ends_with(".pub") || base == "authorized_keys" || base == "known_hosts";
    // v1.21.1 G2-PEM: a declared `.pem` file itself is not refused by its
    // name: plan and apply read it on the target and refuse it unless it is
    // only public certificates or public keys ([`check_backup_contents`]).
    // Its ancestors keep the name rule.
    let deferred = content_checked(b);
    let secret_ancestor = std::iter::successors(Some(b), |p| {
        p.rfind('/').filter(|&i| i > 0).map(|i| &p[..i])
    })
    .any(|p| {
        let pb = p.rsplit('/').next().unwrap_or(p).to_ascii_lowercase();
        let pub_p = pb.ends_with(".pub") || pb == "authorized_keys" || pb == "known_hosts";
        !(deferred && p == b) && !pub_p && crate::discover::secret_name(p) && !p.ends_with("/.ssh")
    });
    if !public && secret_ancestor {
        return Some(("is a file Sinter classifies as a secret by its name", true));
    }
    None
}

/// The old password hashes `pam_pwhistory` and `pam_unix remember=` keep. On most
/// hosts the file is absent or empty, so its size on the host decides (v1.24.0),
/// before anything is copied; the copy is then made without reading it
/// (`fsdedup.sh`, `bare`), so a hash written in between never reaches the store.
const OLD_PASSWORDS: &str = "/etc/security/opasswd";

/// It, the previous one the modules keep, and the one they are writing.
const OLD_PASSWORD_FILES: [&str; 3] = [
    OLD_PASSWORDS,
    "/etc/security/opasswd.old",
    "/etc/security/nopasswd",
];

/// Whether the copy of `path` has a copy of one of [`OLD_PASSWORD_FILES`] in it. A wider
/// directory is refused for the shadow files.
fn holds_old_passwords(path: &str) -> bool {
    OLD_PASSWORD_FILES.iter().any(|f| inside(f, path))
}

const OLD_PASSWORDS_FOUND: &str =
    "covers /etc/security/opasswd, which holds old password hashes on this host";
const OLD_PASSWORDS_INSTEAD: &str = "; the other files of /etc/security can be declared one by one, and /etc/security/opasswd itself is kept encrypted when it is declared and backup.recipients names age public keys";

/// Whether `at` holds nothing. Its size only: the
/// content is not read.
fn old_passwords_empty(fs: &mut TargetFs, at: &str) -> Result<bool> {
    let st = fs.inspect(at)?;
    match st.kind {
        ObjKind::Absent => Ok(true),
        ObjKind::File => Ok(st.size == 0),
        other => Err(SinterError::apply(format!("it is a {}", other.describe()))),
    }
}

/// [`old_passwords_empty`] on the host, before a plain copy.
fn check_old_passwords(fs: &mut TargetFs, path: &str) -> Result<()> {
    fs.set_writable_use(crate::targetfs::WritableUse::Refuse("a backup"));
    let empty = match fs.check_trusted_parents(OLD_PASSWORDS) {
        Err(e) if e.kind == crate::error::ErrorKind::Indeterminate => return Err(e),
        Err(_) if fs.absent_below_trusted_ancestors(OLD_PASSWORDS) => Ok(true),
        Err(e) => Err(e),
        Ok(_) => OLD_PASSWORD_FILES
            .iter()
            .filter(|f| inside(f, path))
            .try_fold(true, |empty, f| Ok(empty && old_passwords_empty(fs, f)?)),
    };
    let what = match empty {
        Ok(true) => return Ok(()),
        Ok(false) => OLD_PASSWORDS_FOUND.to_string(),
        Err(e) if e.kind == crate::error::ErrorKind::Indeterminate => return Err(e),
        Err(e) => format!(
            "covers /etc/security/opasswd, the file of old password hashes, which could not be examined ({})",
            e.message
        ),
    };
    Err(SinterError::schema(refusal(
        path,
        &what,
        OLD_PASSWORDS_INSTEAD,
    )))
}

/// A declared backup path whose secrecy its content decides (v1.21.1
/// G2-PEM): a `.pem` name (any case), which may hold a certificate or a
/// private key. The declaration check does not refuse it by that name
/// (the `.ssh` and `private` directory rules and the other names still
/// apply); plan and apply read it first ([`check_backup_contents`]).
pub(crate) fn content_checked(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    // v1.21.1 G2-PEM: a `*.pub` name is checked by its content as well; the
    // name alone never makes a file public (a private key saved as `.pub`
    // is refused).
    base.ends_with(".pem") || base.ends_with(".pub")
}

/// The content check of every [`content_checked`] backup path, read-only,
/// before any store is made or anything is copied (plan and apply run the
/// same check). The path gets the parent walk of a backup; an absent path
/// (also below a directory that does not exist yet) passes, since nothing is
/// copied for it. A regular file passes only when its whole content is
/// public key material ([`crate::collect_class::public_key_material`]:
/// certificates, CRLs, public keys, SSH public keys); a private key, a
/// certificate together with a private key, anything unknown, unreadable or
/// not a regular file is refused with `backup_covers_secret`. The message
/// never shows the content.
///
/// The content is read once here and copied by `cp -a` afterwards: between
/// the two only a principal the parent walk trusts can replace the file.
///
/// Answers the paths whose copies are encrypted: those the declaration makes so
/// (their content is not judged) and, where there are recipients, a file whose
/// content is not public.
pub(crate) fn check_backup_contents(
    fs: &mut TargetFs,
    paths: &[String],
    enc: &Encryption<'_>,
) -> Result<BTreeSet<String>> {
    let mut encrypted: BTreeSet<String> = paths.iter().filter(|p| enc.covers(p)).cloned().collect();
    for p in paths {
        if holds_old_passwords(p) && !encrypted.contains(p) {
            let verdict = check_old_passwords(fs, p);
            if fs.tree_identity().is_some() {
                fs.leave_tree();
            }
            verdict?;
        }
    }
    for p in paths.iter().filter(|p| content_checked(p)) {
        if encrypted.contains(p) {
            continue;
        }
        let verdict = backup_content_verdict(fs, p);
        if fs.tree_identity().is_some() {
            fs.leave_tree();
        }
        match verdict {
            Ok(None) => {}
            Ok(Some((_, true))) if !enc.recipients_of(p).is_empty() => {
                encrypted.insert(p.clone());
            }
            Ok(Some((what, file))) => {
                let hint = if file { NAME_RECIPIENTS } else { "" };
                return Err(SinterError::schema(refusal(p, what, hint)));
            }
            Err(e) if e.kind == crate::error::ErrorKind::Indeterminate => return Err(e),
            Err(e) => {
                return Err(SinterError::schema(refusal(
                    p,
                    &format!(
                        "is a .pem or .pub file whose content could not be checked ({}); only such \
                         a file that holds nothing but public certificates or public keys is \
                         backed up",
                        e.message
                    ),
                    "",
                )))
            }
        }
    }
    match age_name_conflict(paths, |p| encrypted.contains(p)) {
        Some(m) => Err(SinterError::schema(m)),
        None => Ok(encrypted),
    }
}

/// `None` when the path passes the content check, or why it does not, and
/// whether it is a regular file.
fn backup_content_verdict(fs: &mut TargetFs, path: &str) -> Result<Option<(&'static str, bool)>> {
    fs.set_writable_use(crate::targetfs::WritableUse::Refuse("a backup"));
    if let Err(e) = fs.check_trusted_parents(path) {
        if e.kind != crate::error::ErrorKind::Indeterminate
            && fs.absent_below_trusted_ancestors(path)
        {
            return Ok(None);
        }
        return Err(e);
    }
    let st = fs.inspect(path)?;
    match st.kind {
        ObjKind::Absent => Ok(None),
        ObjKind::File => {
            let bytes = zeroize::Zeroizing::new(fs.read_file(path)?);
            if crate::collect_class::is_public_key_material(&bytes) {
                Ok(None)
            } else {
                Ok(Some((
                    "is a .pem or .pub file that holds more than public certificates or public keys \
                     (a private key, a certificate with its key, or content Sinter cannot \
                     classify as public)",
                    true,
                )))
            }
        }
        _ => Ok(Some((
            "is a .pem or .pub name that is not a regular file, so its content cannot be \
             checked",
            false,
        ))),
    }
}

/// [`backup_conflict`] of a recipe with its own secrets, as a refusal.
pub fn check_backup_secrets(backups: &[String], enc: &Encryption<'_>) -> Result<()> {
    match backup_conflict(backups, enc.secrets, enc) {
        Some(m) => Err(SinterError::schema(m)),
        None => Ok(()),
    }
}

/// [`secret_backup_conflict`] as a refusal.
pub fn check_secret_backups(backups: &[String], secrets: &[SecretWrite]) -> Result<()> {
    match secret_backup_conflict(backups, secrets) {
        Some(m) => Err(SinterError::schema(m)),
        None => Ok(()),
    }
}

/// One store may not contain another: its run directories would lie in the other's
/// tree, and what one copy left there would be in the way of the other.
fn check_stores_apart(a: &str, b: &str) -> Result<()> {
    if a != b && (inside(a, b) || inside(b, a)) {
        return Err(SinterError::schema(format!(
            "backup stores {a} and {b} overlap: one would lie inside the other; use one store, or two apart"
        )));
    }
    Ok(())
}

/// What a recipe's declaration alone can say about its stores (DESIGN §40.6): no
/// path overlaps any store, whichever path names it, and no store contains another.
/// A pure check, so it holds in every phase.
pub fn check_declared_stores(paths: &[String], stores: &BTreeMap<String, String>) -> Result<()> {
    let dirs: Vec<&String> = stores.values().collect();
    for (i, a) in dirs.iter().enumerate() {
        for b in &dirs[i + 1..] {
            check_stores_apart(a, b)?;
        }
        for p in paths {
            check_overlap(p, a).map_err(|e| SinterError::schema(e.message))?;
        }
    }
    Ok(())
}

/// The stores of one run in the order of the declaration, each once.
fn roots_of<'a>(paths: &'a [String], set: &'a Settings<'a>, default: &'a str) -> Vec<&'a str> {
    let mut roots: Vec<&str> = Vec::new();
    for p in paths {
        let root = set.root(p, default);
        if !roots.contains(&root) {
            roots.push(root);
        }
    }
    roots
}

/// Whether the operator named this store, so that only its last directory is
/// Sinter's to make.
fn is_named(root: &str, default: &str, set: &Settings<'_>) -> bool {
    root != default || set.named_store == Some(root) || set.stores.values().any(|d| d == root)
}

/// The checks of every store a plan would use, read-only: what apply would refuse
/// before it makes anything. `named` is the project file's store.
pub(crate) fn check_planned_stores(
    fs: &mut TargetFs,
    paths: &[String],
    set: &Settings<'_>,
) -> Result<BTreeSet<String>> {
    let default = store_root(fs.sudo(), &fs.home_env());
    let roots = roots_of(paths, set, &default);
    for (i, a) in roots.iter().enumerate() {
        for b in &roots[i + 1..] {
            check_stores_apart(a, b)?;
        }
        for p in paths {
            check_overlap(p, a)?;
        }
    }
    // In the order apply checks: the content of `.pem` paths before any store.
    let encrypted = check_backup_contents(fs, paths, &set.encryption)?;
    for root in &roots {
        if is_named(root, &default, set) {
            check_named_store(fs, root, paths)?;
        }
    }
    // A host's directory that is there already: whose it is, and whether each
    // path has its name to itself. Read-only.
    for (root, latest) in set.host_stores(paths, &default) {
        check_reserved(&latest)?;
        let dir = set.host_dir(&root);
        let st = match fs.inspect(&root)?.kind {
            ObjKind::Dir => fs.inspect(&dir)?,
            _ => continue,
        };
        match st.kind {
            ObjKind::Absent => {}
            ObjKind::Dir => {
                check_existing_store_dir(fs, &dir, &st)?;
                fs.check_trusted_parents_strict(&format!("{dir}/run"))?;
                fs.dedup_check(&dir, set.host, &latest_names(&latest, &encrypted))?;
            }
            other => {
                return Err(SinterError::apply(format!(
                    "backup store path {} is a {}, not a directory",
                    dir,
                    other.describe()
                )))
            }
        }
    }
    Ok(encrypted)
}

/// Reject a declared path that contains, or lies inside, the store root.
pub fn check_overlap(path: &str, root: &str) -> Result<()> {
    if inside(root, path) || inside(path, root) {
        return Err(SinterError::apply(format!(
            "backup path {} overlaps the backup store {}",
            path, root
        )));
    }
    Ok(())
}

/// Where a backup failure happened, for the structured failure report.
struct Progress<'a> {
    run_id: &'a str,
    paths: &'a [String],
    /// Run directories this invocation has created so far.
    run_dirs: &'a [String],
    /// Entries completed before the failure.
    done: &'a [BackupEntry],
    /// The path whose copy failed, if the failure was per-path.
    failed: Option<&'a str>,
}

/// Build the apply error for a backup failure. The error carries a
/// structured [`BackupReport`] (paths, statuses, kinds, locations — never
/// content) so machine-readable output can report it; the message keeps the
/// human wording.
fn fail(p: &Progress<'_>, e: SinterError) -> SinterError {
    let where_ = if p.run_dirs.is_empty() {
        String::new()
    } else {
        format!(
            "; partial backup left at {} (not removed)",
            p.run_dirs.join(", ")
        )
    };
    let mut entries: Vec<BackupEntry> = p.done.to_vec();
    for path in &p.paths[p.done.len()..] {
        let status = if Some(path.as_str()) == p.failed {
            BackupStatus::Failed
        } else {
            BackupStatus::NotRun
        };
        entries.push(BackupEntry::bare(path, status));
    }
    let mut err = SinterError::apply(format!(
        "backup failed; no resource was executed: {}{}",
        e.message, where_
    ));
    err.backup = Some(Box::new(BackupReport {
        run_id: Some(p.run_id.to_string()),
        directory: match p.run_dirs {
            [one] => Some(one.clone()),
            _ => None,
        },
        directories: p.run_dirs.to_vec(),
        entries,
    }));
    err
}

/// Ensure `dir` exists as a trusted directory, creating it 0700 if absent.
/// The directory is created with `mkdir -m 0700` (RW-020), so with GNU
/// coreutils it never exists with a wider mode; the `chmod 0700` that follows
/// is kept, for a `mkdir` that sets the mode only after creating the entry.
fn ensure_dir(fs: &mut TargetFs, dir: &str) -> Result<()> {
    fs.check_trusted_parents_strict(dir)?;
    let permit = fs.mutation_permit()?;
    let st = fs.inspect(dir)?;
    match st.kind {
        ObjKind::Dir => check_existing_store_dir(fs, dir, &st),
        ObjKind::Absent => match fs.mkdir_store(&permit, dir) {
            Ok(()) => fs.chmod(&permit, dir, 0o700),
            Err(e) => {
                // A concurrent invocation may have created it between the
                // inspection and mkdir. Accept only a directory that passes
                // the same checks as a pre-existing one; never chmod it.
                let again = fs.inspect(dir)?;
                if again.kind == ObjKind::Dir {
                    check_existing_store_dir(fs, dir, &again)
                } else {
                    Err(e)
                }
            }
        },
        other => Err(SinterError::apply(format!(
            "backup store path {} is a {}, not a directory",
            dir,
            other.describe()
        ))),
    }
}

/// An existing store directory must be owned by a trusted principal and not
/// be group/other writable (its ACLs are checked by the later §23 check of
/// the run directory's ancestors).
pub(crate) fn check_existing_store_dir(
    fs: &TargetFs,
    dir: &str,
    st: &crate::targetfs::Stat,
) -> Result<()> {
    let trusted = st.uid == 0 || (!fs.sudo() && st.uid == fs.target_uid());
    if !trusted {
        return Err(SinterError::apply(format!(
            "backup store directory {} is owned by uid {}, outside the trusted set",
            dir, st.uid
        )));
    }
    if st.mode & 0o022 != 0 {
        return Err(SinterError::apply(format!(
            "backup store directory {} grants group or other write access",
            dir
        )));
    }
    Ok(())
}

/// Apply-mode backup. Runs before any resource; any error aborts apply.
///
/// `stage` observes the copy of each declared path (one item per path, with no
/// identity: a backup path is target data). Store setup before the first copy
/// is not an item. It never influences the copy.
pub(crate) fn perform(
    fs: &mut TargetFs,
    paths: &[String],
    set: &Settings<'_>,
    run_id: &str,
    stage: &mut StageTracker<'_>,
) -> Result<BackupReport> {
    // The private directories of the copies kept once per state. They never hold a
    // finished backup, so they go when the run is done with them.
    let mut stages: Vec<String> = Vec::new();
    let out = perform_in(fs, paths, set, run_id, stage, &mut stages);
    let name = stage_dir(run_id);
    let mut left: Option<String> = None;
    for dir in &stages {
        let gone = fs
            .mutation_permit()
            .and_then(|permit| fs.dedup_drop(&permit, dir, &name));
        if gone.is_err() {
            left = Some(format!("{dir}/{name}"));
        }
    }
    match (out, left) {
        (Ok(mut r), Some(l)) => {
            if let Some(e) = r.entries.last_mut() {
                e.note = Some(format!(
                    "the working directory {l} could not be removed; it is not a backup"
                ));
            }
            Ok(r)
        }
        (Err(mut e), Some(l)) => {
            e.message = format!(
                "{}; the working directory {l} is left, it is not a backup",
                e.message
            );
            Err(e)
        }
        (out, None) => out,
    }
}

fn stage_dir(run_id: &str) -> String {
    format!(".sinter-stage-{run_id}")
}

fn perform_in(
    fs: &mut TargetFs,
    paths: &[String],
    set: &Settings<'_>,
    run_id: &str,
    stage: &mut StageTracker<'_>,
    stages: &mut Vec<String>,
) -> Result<BackupReport> {
    let sudo = fs.sudo();
    let home = fs.home_env();
    let default = store_root(sudo, &home);
    let before_store = Progress {
        run_id,
        paths,
        run_dirs: &[],
        done: &[],
        failed: None,
    };
    check_declared_overlap(paths).map_err(|e| fail(&before_store, e))?;
    let encrypted =
        check_backup_contents(fs, paths, &set.encryption).map_err(|e| fail(&before_store, e))?;
    let roots = roots_of(paths, set, &default);
    for (i, a) in roots.iter().enumerate() {
        for b in &roots[i + 1..] {
            check_stores_apart(a, b).map_err(|e| fail(&before_store, e))?;
        }
        for p in paths {
            check_overlap(p, a).map_err(|e| fail(&before_store, e))?;
        }
    }
    let host_stores = set.host_stores(paths, &default);
    for (_, latest) in &host_stores {
        check_reserved(latest).map_err(|e| fail(&before_store, e))?;
    }
    // Every store is checked and made before the first copy, so a store that
    // cannot be used stops the apply with nothing copied.
    let mut run_dirs: Vec<String> = Vec::new();
    // The target's time before anything of a store was read, per host directory.
    let mut clocks: BTreeMap<String, String> = BTreeMap::new();
    for root in &roots {
        let failing = Progress {
            run_dirs: &run_dirs,
            ..before_store
        };
        if !is_named(root, &default, set) {
            // Create the store chain below an existing trusted base.
            for d in &store_chain(sudo, &home) {
                ensure_dir(fs, d).map_err(|e| fail(&failing, e))?;
            }
        } else {
            // Only the named directory is made: its parent is the operator's to have.
            check_named_store(fs, root, paths).map_err(|e| fail(&failing, e))?;
            ensure_dir(fs, root).map_err(|e| fail(&failing, e))?;
        }
        // The directories this run copies into.
        let mut bases: Vec<String> = Vec::new();
        if let Some((_, latest)) = host_stores.iter().find(|(r, _)| r == root) {
            let dir = set.host_dir(root);
            ensure_dir(fs, &dir).map_err(|e| fail(&failing, e))?;
            fs.check_trusted_parents_strict(&format!("{dir}/run"))
                .map_err(|e| fail(&failing, e))?;
            let permit = fs.mutation_permit()?;
            let clock = fs
                .dedup_open(&permit, &dir, set.host, &latest_names(latest, &encrypted))
                .map_err(|e| fail(&failing, e))?;
            clocks.insert(dir.clone(), clock);
            if paths
                .iter()
                .any(|p| set.root(p, &default) == *root && set.layout(p) == Layout::HostRun)
            {
                bases.push(format!("{dir}/{run_id}"));
            }
            if !latest.is_empty() {
                bases.push(format!("{dir}/{}", stage_dir(run_id)));
            }
        }
        for run_dir in bases {
            let failing = Progress {
                run_dirs: &run_dirs,
                ..before_store
            };
            fs.check_trusted_parents_strict(&run_dir)
                .map_err(|e| fail(&failing, e))?;
            let permit = fs.mutation_permit()?;
            // Plain (non `-p`) mkdir, mode 0700 from the start: an existing run
            // directory is a collision and fails. It is not ours, so the failure
            // report does not name it.
            fs.mkdir_store(&permit, &run_dir).map_err(|e| {
                fail(
                    &failing,
                    SinterError::apply(format!(
                        "cannot create backup run directory {} (collision or store error): {}",
                        run_dir, e.message
                    )),
                )
            })?;
            match run_dir.strip_suffix(&format!("/{}", stage_dir(run_id))) {
                Some(dir) => stages.push(dir.to_string()),
                None => run_dirs.push(run_dir.clone()),
            }
            let created = Progress {
                run_dirs: &run_dirs,
                ..before_store
            };
            fs.chmod(&permit, &run_dir, 0o700)
                .map_err(|e| fail(&created, e))?;
            if run_dir.ends_with(&stage_dir(run_id)) {
                let dir = format!("{run_dir}/{LATEST}");
                fs.mkdir_store(&permit, &dir)
                    .and_then(|()| fs.chmod(&permit, &dir, 0o700))
                    .map_err(|e| fail(&created, e))?;
            }
        }
    }

    let permit = fs.mutation_permit()?;
    let mut entries: Vec<BackupEntry> = Vec::new();
    for p in paths {
        stage.item_started(None);
        let root = set.root(p, &default);
        let layout = set.layout(p);
        let store = set.host_dir(root);
        let base = match layout {
            Layout::HostRun => format!("{store}/{run_id}"),
            Layout::HostLatest => format!("{store}/{}/{LATEST}", stage_dir(run_id)),
        };
        let clock = clocks.get(&store).map_or("", String::as_str);
        let copied = if encrypted.contains(p) {
            let to = Place {
                dir: &store,
                run: run_id,
                layout,
                clock,
            };
            copy_encrypted(fs, &permit, p, &to, set.encryption.recipients_of(p))
        } else {
            copy_one(fs, &permit, p, &store, &base).and_then(|mut entry| {
                // Compared and published only once the whole copy is there.
                if layout == Layout::HostLatest && entry.status == BackupStatus::BackedUp {
                    settle(
                        fs,
                        &permit,
                        &store,
                        &stage_dir(run_id),
                        clock,
                        None,
                        &mut entry,
                    )?;
                }
                Ok(entry)
            })
        }
        .map(|mut entry| {
            entry.store = Some(store);
            entry
        });
        match copied {
            Ok(entry) => entries.push(entry),
            Err(e) => {
                let at = Progress {
                    run_dirs: &run_dirs,
                    done: &entries,
                    failed: Some(p),
                    ..before_store
                };
                let kept = if layout == Layout::HostLatest {
                    "; the earlier backups of this path are kept"
                } else {
                    ""
                };
                let mut err = fail(
                    &at,
                    SinterError::apply(format!("{}: {}{kept}", p, e.message)),
                );
                // The copies this run published before the failure stay: the
                // record names their host directory, as after a completed run.
                if let Some(b) = &mut err.backup {
                    let holds = |s: &&String| {
                        let latest = format!("{s}/{LATEST}/");
                        let kept = |x: &BackupEntry| matches!(&x.destination, Some(d) if d.starts_with(&latest));
                        entries.iter().any(kept)
                    };
                    b.directories.extend(stages.iter().filter(holds).cloned());
                    b.directory = match &b.directories[..] {
                        [one] => Some(one.clone()),
                        _ => None,
                    };
                }
                return Err(err);
            }
        }
    }
    // Where the backups of this run are: its run directories and the host
    // directories it published into.
    run_dirs.extend(stages.iter().cloned());
    Ok(BackupReport {
        run_id: Some(run_id.to_string()),
        directory: match &run_dirs[..] {
            [one] => Some(one.clone()),
            _ => None,
        },
        directories: run_dirs,
        entries,
    })
}

/// Compare a staged copy with the last backup of its path and publish it if
/// it is not the same (`fsdedup.sh`, on the target). `clock` is the target's
/// time before the source was read: with it, an unchanged source says
/// "the same" where the copies cannot be compared, which is always so for an
/// encrypted copy (`to`: the digest of its recipients).
fn settle(
    fs: &mut TargetFs,
    permit: &crate::targetfs::MutationPermit,
    dir: &str,
    stage: &str,
    clock: &str,
    to: Option<&str>,
    entry: &mut BackupEntry,
) -> Result<()> {
    use crate::targetfs::Settled;
    let name = if to.is_some() {
        encrypted_name(&entry.path)
    } else {
        entry.path.clone()
    };
    let rel = format!("{LATEST}{name}");
    let source = (entry.kind == Some("file") && !entry.in_tree).then_some((&*entry.path, clock));
    let (settled, verified) = fs.dedup_settle(permit, dir, stage, &rel, source, to)?;
    let undated = format!("{dir}/{rel}");
    entry.destination = Some(undated.clone());
    match settled {
        Settled::New => {}
        Settled::Unchanged => entry.status = BackupStatus::Unchanged,
        Settled::Updated(suffix) => {
            entry.status = BackupStatus::Updated;
            entry.previous = Some(format!("{undated}.{suffix}"));
        }
        Settled::Older(suffix) => {
            entry.destination = Some(format!("{undated}.{suffix}"));
            entry.note = Some(
                "another run made a later backup meanwhile, which stays the undated one"
                    .to_string(),
            );
        }
    }
    if !verified {
        entry.note = Some(
            "kept as a new backup because it could not be compared in full with the last one \
             (is getfattr, package attr, installed on the target?)"
                .to_string(),
        );
    }
    Ok(())
}

/// Where one encrypted copy goes.
struct Place<'a> {
    /// The host's directory.
    dir: &'a str,
    run: &'a str,
    layout: Layout,
    clock: &'a str,
}

/// Keep one regular file encrypted (DESIGN §40.13). The controller reads it
/// into memory that is cleared, and only ciphertext goes back, into a private
/// directory of the store; the target puts the file's attributes on it and
/// refuses the copy when the file changed meanwhile.
fn copy_encrypted(
    fs: &mut TargetFs,
    permit: &crate::targetfs::MutationPermit,
    path: &str,
    to: &Place<'_>,
    recipients: &[String],
) -> Result<BackupEntry> {
    if !parents_accepted(fs, path)? {
        return Ok(BackupEntry::bare(path, BackupStatus::Absent));
    }
    if let Some(tree) = fs.tree_identity().cloned() {
        fs.leave_tree();
        return Err(SinterError::apply(format!(
            "in the directory tree of uid {} at {}: a file there is not kept encrypted, because \
             the account can replace it while it is read",
            tree.uid, tree.root
        )));
    }
    match fs.inspect(path)?.kind {
        ObjKind::Absent => return Ok(BackupEntry::bare(path, BackupStatus::Absent)),
        ObjKind::File => {}
        other => {
            return Err(SinterError::apply(format!(
                "a {} is not kept encrypted, only a regular file; declare the file itself",
                other.describe()
            )))
        }
    }
    let secret = |e: crate::secrets::SecretError| SinterError::apply(format!("encryption: {e}"));
    let keys = crate::secrets::parse_recipients(&recipients.join("\n")).map_err(secret)?;
    let digest = recipients_digest(&keys);
    let latest = to.layout == Layout::HostLatest;
    let name = encrypted_name(path);
    let mut entry = BackupEntry {
        kind: Some("file"),
        encrypted: true,
        ..BackupEntry::bare(path, BackupStatus::BackedUp)
    };
    let rel = format!("{LATEST}{name}");
    match fs.dedup_seen(to.dir, latest.then_some(&*rel), path, &digest, to.clock)? {
        None => {
            entry.status = BackupStatus::Unchanged;
            entry.destination = Some(format!("{}/{rel}", to.dir));
        }
        Some(source) => {
            let sealed = {
                let plain = fs.read_private(path, source.size, crate::secrets::MAX_SECRET_BYTES)?;
                crate::secrets::encrypt_to_recipients(&plain, &keys).map_err(secret)?
            };
            let (run, inside_run) = if latest {
                (stage_dir(to.run), rel.as_str())
            } else {
                (to.run.to_string(), name.trim_start_matches('/'))
            };
            fs.dedup_put(
                permit,
                to.dir,
                &run,
                inside_run,
                path,
                &source.identity,
                sealed,
            )?;
            entry.destination = Some(format!("{}/{run}/{inside_run}", to.dir));
            if latest {
                settle(
                    fs,
                    permit,
                    to.dir,
                    &run,
                    to.clock,
                    Some(&digest),
                    &mut entry,
                )?;
            }
        }
    }
    let (n, first) = fs.dedup_plain(to.dir, path.trim_start_matches('/'))?;
    if n > 0 {
        let old = format!(
            "{n} earlier plaintext {} of this path in the store, the first {first}; Sinter does \
             not delete a backup: remove what must not stay readable there",
            if n == 1 { "copy is" } else { "copies are" }
        );
        entry.note = Some(match entry.note.take() {
            Some(note) => format!("{note}; {old}"),
            None => old,
        });
    }
    Ok(entry)
}

/// The parent walk of a path to back up; `false` when the path is absent
/// because a directory above it is.
fn parents_accepted(fs: &mut TargetFs, path: &str) -> Result<bool> {
    // The walk itself is the invocation's. Inside another account's tree it
    // settles that account's identity, and the path is then handled as that
    // account only (DESIGN §40.7). A non-root invocation has no such tree: for it
    // this walk is the strict one.
    // DESIGN §63.2: a backup is a path-based copy of no resource, so the
    // allowance writable-parent (per resource, v1.22.0) never applies to it.
    fs.set_writable_use(crate::targetfs::WritableUse::Refuse("a backup"));
    let Err(e) = fs.check_trusted_parents(path) else {
        return Ok(true);
    };
    // v1.14.1 (BK-PARENT-ABSENT): a path below a directory that does not
    // exist yet is absent (DESIGN §4.12, §23): the first ancestor the walk
    // cannot accept must not exist, and every ancestor above it must pass
    // the same trust walk (ACLs included). A parent that cannot be read, a
    // symbolic link or an untrusted ancestor still fails, and so does an
    // indeterminate observation. Nothing is read or created for an absent
    // path, and no directory is created for it.
    if e.kind != crate::error::ErrorKind::Indeterminate && fs.absent_below_trusted_ancestors(path) {
        return Ok(false);
    }
    Err(e)
}

fn copy_one(
    fs: &mut TargetFs,
    permit: &crate::targetfs::MutationPermit,
    path: &str,
    store: &str,
    run_dir: &str,
) -> Result<BackupEntry> {
    if !parents_accepted(fs, path)? {
        return Ok(BackupEntry::bare(path, BackupStatus::Absent));
    }
    if let Some(tree) = fs.tree_identity().cloned() {
        if holds_old_passwords(path) {
            return Err(SinterError::apply(
                "old password hashes are not backed up from another account's tree",
            ));
        }
        return copy_from_tree(fs, permit, &tree, path, run_dir);
    }
    let st = fs.inspect(path)?;
    // The parents are trusted here, but a directory of another account is the top of
    // its tree: it is not walked as the invocation (DESIGN §40.7).
    if st.kind == ObjKind::Dir && !fs.is_trusted_owner(st.uid) {
        return Err(SinterError::apply(format!(
            "a directory owned by uid {} is not backed up: root does not walk a tree another account controls, and copying a live data directory file by file is not a consistent backup; list the files, and use the service's own backup tool for its data",
            st.uid
        )));
    }
    // FS2-A3. A directory directly in a shared directory is not copied: the
    // entry gate judged only the directory itself, and `cp -a` would read
    // everything below it as root, including what other accounts put there.
    // Refused before anything is read or created for it. A file or a symlink
    // there passed the gate (owned by a trusted principal, one hard link) and
    // is copied as before; a directory elsewhere is copied as before.
    if st.kind == ObjKind::Dir && fs.shared_parent() {
        return Err(SinterError::apply(
            "a directory directly in a shared directory (sticky and writable by other \
             accounts, such as /tmp) is not backed up: its contents can be placed there by \
             other accounts; list the files to back up instead",
        ));
    }
    let kind = match st.kind {
        ObjKind::Absent => return Ok(BackupEntry::bare(path, BackupStatus::Absent)),
        ObjKind::File => "file",
        ObjKind::Dir => "directory",
        ObjKind::Symlink => "symlink",
        other => {
            return Err(SinterError::apply(format!(
                "unsupported object type {} for backup",
                other.describe()
            )))
        }
    };
    let dest = format!("{}{}", run_dir, path);
    let (parent, _) = crate::paths::parent_and_name(path);
    if parent != "/" {
        fs.mkdir_p(permit, &format!("{}{}", run_dir, parent))?;
    }
    if holds_old_passwords(path) {
        let below = dest.strip_prefix(&format!("{store}/")).unwrap_or(&dest);
        let (run, rel) = below.split_once('/').unwrap_or((below, ""));
        fs.dedup_bare(permit, store, run, rel, path).map_err(|e| {
            let message = format!("{}{OLD_PASSWORDS_INSTEAD}", e.message);
            SinterError { message, ..e }
        })?;
    } else {
        fs.backup_copy(permit, path, &dest)?;
    }
    Ok(BackupEntry {
        kind: Some(kind),
        destination: Some(dest),
        ..BackupEntry::bare(path, BackupStatus::BackedUp)
    })
}

/// One path inside another account's tree. Every observation of it runs as the
/// account (the identity the walk just set); the checks here give the reason a
/// person can act on, and the script repeats them on what it really reads.
fn copy_from_tree(
    fs: &mut TargetFs,
    permit: &crate::targetfs::MutationPermit,
    tree: &crate::targetfs::TreeIdentity,
    path: &str,
    run_dir: &str,
) -> Result<BackupEntry> {
    let refuse = |what: String| {
        SinterError::apply(format!(
            "in the directory tree of uid {} at {}: {what}",
            tree.uid, tree.root
        ))
    };
    if tree.in_shared {
        return Err(refuse(
            "it is directly in a shared directory (such as /tmp), where any account can have \
             made it, and a backup has no owner to compare with; it is not backed up"
                .to_string(),
        ));
    }
    let st = fs.inspect(path)?;
    match st.kind {
        ObjKind::Absent => {
            fs.leave_tree();
            return Ok(BackupEntry::bare(path, BackupStatus::Absent));
        }
        ObjKind::File => {}
        ObjKind::Dir => {
            return Err(refuse(
                "a directory there is not backed up: root does not walk a tree another account \
                 controls, and copying a live data directory file by file is not a consistent \
                 backup; list the files, and use the service's own backup tool for its data"
                    .to_string(),
            ))
        }
        other => {
            return Err(refuse(format!(
                "a {} there is not backed up, only a regular file",
                other.describe()
            )))
        }
    }
    if st.uid != tree.uid {
        return Err(refuse(format!(
            "the file is owned by uid {}, not by the account of the tree",
            st.uid
        )));
    }
    if st.mode & 0o6000 != 0 {
        return Err(refuse("the file is setuid or setgid".to_string()));
    }
    let links = fs.hard_links(path)?;
    if links != 1 {
        return Err(refuse(format!(
            "the file has {links} hard links, so it is reachable under another name"
        )));
    }
    let x = fs.xattrs(path)?;
    if !x.inspected {
        return Err(refuse(
            "its access metadata cannot be inspected, so an ACL could be lost".to_string(),
        ));
    }
    let acl = x.attrs.contains_key("system.posix_acl_access");
    // From here on the invocation works in its own private run directory.
    fs.leave_tree();
    let dest = format!("{}{}", run_dir, path);
    let (parent, _) = crate::paths::parent_and_name(path);
    fs.mkdir_p(permit, &format!("{}{}", run_dir, parent))?;
    fs.backup_tree_copy(permit, tree, path, &dest, acl)?;
    Ok(BackupEntry {
        in_tree: true,
        kind: Some("file"),
        destination: Some(dest),
        ..BackupEntry::bare(path, BackupStatus::BackedUp)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::{Executor, FakeExecutor, FakeTarget};

    // -----------------------------------------------------------------
    // FS2-A3: a directory directly in a shared directory is not copied.
    // -----------------------------------------------------------------

    const RUN_DIR: &str = "/root/.sinter-test-run";

    fn shared_fs() -> TargetFs {
        let mut t = FakeTarget::ubuntu2404().with_fake_fs().as_root();
        {
            let fs = t.fs.as_mut().unwrap();
            fs.mkdir_node("/tmp", 0o1777, 0, 0);
            // A nested shared directory with a file of another account in it.
            fs.mkdir_node("/tmp/pub", 0o1777, 0, 0);
            fs.put_file("/tmp/pub/theirs", b"alice\n", 0o644, 1001, 1001);
            // A root-only directory directly in /tmp, and a root file and link.
            fs.mkdir_node("/tmp/rootdir", 0o755, 0, 0);
            fs.put_file("/tmp/rootdir/f", b"y\n", 0o644, 0, 0);
            fs.put_file("/tmp/one", b"mine\n", 0o644, 0, 0);
            fs.put_symlink("/tmp/lnk", "/etc/x", 0, 0);
            fs.put_file("/tmp/theirs.conf", b"alice\n", 0o644, 1001, 1001);
            // Not in a shared directory.
            fs.mkdir_node("/etc/app2", 0o755, 0, 0);
            fs.put_file("/etc/app2/a", b"z\n", 0o644, 0, 0);
            fs.mkdir_node("/root", 0o700, 0, 0);
            fs.mkdir_node(RUN_DIR, 0o700, 0, 0);
        }
        TargetFs::new_for(
            Executor::Fake(Box::new(FakeExecutor::new(t, false))),
            false,
            0,
            0,
            "/root".to_string(),
            Some(crate::platform::PackageBackend::Apt),
            true,
            false,
            true,
            None,
        )
    }

    fn copies(fs: &TargetFs) -> usize {
        fs.log()
            .iter()
            .filter(|c| c.program.ends_with("/cp"))
            .count()
    }

    fn made_dirs(fs: &TargetFs) -> usize {
        fs.log()
            .iter()
            .filter(|c| c.program.ends_with("/mkdir"))
            .count()
    }

    fn below_run_dir(fs: &TargetFs) -> Vec<String> {
        fs.fake_fs()
            .unwrap()
            .nodes
            .keys()
            .filter(|k| k.starts_with(&format!("{}/", RUN_DIR)))
            .cloned()
            .collect()
    }

    #[test]
    fn declared_paths_may_not_overlap_in_any_order() {
        let list = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        for bad in [
            ["/srv/app", "/srv"],
            ["/srv", "/srv/app"],
            ["/srv/app", "/srv/app/sub/x"],
        ] {
            let e = check_declared_overlap(&list(&bad)).unwrap_err();
            assert!(e.message.contains("overlap"), "{}", e.message);
        }
        assert!(check_declared_overlap(&list(&["/srv/app", "/srv/apple", "/srv/b/x"])).is_ok());
    }

    #[test]
    fn a_directory_directly_in_a_shared_directory_is_refused_before_anything_is_read_or_made() {
        // Both the nested shared directory (other accounts' files inside) and a
        // root-only directory: the rule is about where the directory is.
        for dir in ["/tmp/pub", "/tmp/rootdir"] {
            let mut fs = shared_fs();
            let permit = fs.mutation_permit().unwrap();
            let e = copy_one(&mut fs, &permit, dir, "/root", RUN_DIR).unwrap_err();
            assert!(
                e.message.contains("directly in a shared directory"),
                "{dir}: {}",
                e.message
            );
            assert!(!e.message.contains("1001"), "{dir}: no uid: {}", e.message);
            assert_eq!(copies(&fs), 0, "{dir}: cp -a is never run");
            assert_eq!(made_dirs(&fs), 0, "{dir}: nothing is made for it");
            assert!(
                below_run_dir(&fs).is_empty(),
                "{dir}: {:?}",
                below_run_dir(&fs)
            );
            // Nothing below the directory was read either: only `lstat`s of
            // the directory and of its ancestors were issued.
            for c in fs.log() {
                let reads_below = c.args.iter().any(|a| a.starts_with(&format!("{}/", dir)));
                assert!(!reads_below, "{dir}: {:?}", c);
            }
        }
    }

    #[test]
    fn files_and_links_in_a_shared_directory_and_directories_elsewhere_are_still_copied() {
        for (path, kind) in [
            ("/tmp/one", "file"),
            ("/tmp/lnk", "symlink"),
            ("/etc/app2", "directory"),
        ] {
            let mut fs = shared_fs();
            let permit = fs.mutation_permit().unwrap();
            let entry = copy_one(&mut fs, &permit, path, "/root", RUN_DIR)
                .unwrap_or_else(|e| panic!("{path}: {}", e.message));
            assert_eq!(entry.status, BackupStatus::BackedUp, "{path}");
            assert_eq!(entry.kind, Some(kind), "{path}");
            assert_eq!(copies(&fs), 1, "{path}");
            assert!(
                below_run_dir(&fs).contains(&format!("{}{}", RUN_DIR, path)),
                "{path}: {:?}",
                below_run_dir(&fs)
            );
        }
    }

    #[test]
    fn an_entry_of_another_account_in_a_shared_directory_is_still_refused_by_the_gate() {
        let mut fs = shared_fs();
        let permit = fs.mutation_permit().unwrap();
        let e = copy_one(&mut fs, &permit, "/tmp/theirs.conf", "/root", RUN_DIR).unwrap_err();
        assert!(e.message.contains("belongs to uid 1001"), "{}", e.message);
        assert_eq!(copies(&fs), 0);
    }

    #[test]
    fn utc_stamp_known_values() {
        assert_eq!(utc_stamp(0), "19700101T000000Z");
        assert_eq!(utc_stamp(951_782_400), "20000229T000000Z");
        assert_eq!(utc_stamp(1_790_590_530), "20260928T101530Z");
    }

    #[test]
    fn run_id_shape() {
        let id = new_run_id();
        let (stamp, rnd) = id.split_once('-').unwrap();
        assert_eq!(stamp.len(), 16);
        assert!(stamp.ends_with('Z'));
        assert_eq!(rnd.len(), 8);
        assert!(rnd.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn store_roots() {
        assert_eq!(store_root(true, "/root"), "/var/lib/sinter/backups");
        assert_eq!(store_root(false, "/home/u"), "/home/u/.sinter/backups");
        assert_eq!(store_root(false, "/home/u/"), "/home/u/.sinter/backups");
    }

    #[test]
    fn store_chains() {
        assert_eq!(
            store_chain(true, "/root"),
            ["/var/lib/sinter", "/var/lib/sinter/backups"]
        );
        assert_eq!(
            store_chain(false, "/home/u/"),
            ["/home/u/.sinter", "/home/u/.sinter/backups"]
        );
    }

    #[test]
    fn overlap_with_store_is_rejected() {
        let root = "/var/lib/sinter/backups";
        for p in [
            "/var",
            "/var/lib",
            "/var/lib/sinter",
            root,
            "/var/lib/sinter/backups/x",
        ] {
            assert!(check_overlap(p, root).is_err(), "{p}");
        }
        for p in ["/etc", "/var/lib/sinterx", "/var/lib/other"] {
            assert!(check_overlap(p, root).is_ok(), "{p}");
        }
    }

    /// MIG-BACKUP-SAFETY: path containment is by whole components, in both
    /// directions; an unresolved secret path conflicts with every backup;
    /// the message names the backup path and the resource, never the
    /// secret's own path.
    #[test]
    fn secret_backup_conflict_is_by_components_and_fails_closed() {
        let sw = |p: Option<&str>| SecretWrite {
            resource: "r1".into(),
            path: p.map(str::to_string),
            area: Area::Anywhere,
        };
        let k = [sw(Some("/etc/app/k"))];
        let v = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        for hit in ["/etc/app/k", "/etc/app", "/etc", "/etc/app/k/x"] {
            let m = secret_backup_conflict(&v(&[hit]), &k).expect(hit);
            assert!(m.starts_with("backup_covers_secret: backup path "), "{m}");
            assert!(
                m.contains(&format!("backup path {hit} ")) && m.contains("resource r1 "),
                "{m}"
            );
            assert!(
                m.contains("there is no override")
                    && m.contains("nothing was backed up or changed")
            );
            if hit != "/etc/app/k" && hit != "/etc/app/k/x" {
                assert!(!m.contains("/etc/app/k"), "{m}");
            }
            assert!(check_secret_backups(&v(&[hit]), &k).is_err());
        }
        for miss in [
            "/etc/ap",
            "/etc/app/kk",
            "/etc/app/k.bak",
            "/etc/appx",
            "/var",
            "/etc/other",
        ] {
            assert_eq!(secret_backup_conflict(&v(&[miss]), &k), None, "{miss}");
        }
        // The second of several backups, the second of several secrets.
        let two = [sw(Some("/srv/x")), sw(Some("/etc/app/k"))];
        assert!(secret_backup_conflict(&v(&["/opt", "/etc/app"]), &two).is_some());
        // Unresolved: any backup conflicts; no backup, no conflict.
        let m = secret_backup_conflict(&v(&["/opt/unrelated"]), &[sw(None)]).unwrap();
        assert!(m.contains("not known before the run"), "{m}");
        assert_eq!(secret_backup_conflict(&[], &[sw(None)]), None);
        assert!(check_secret_backups(&[], &k).is_ok());
    }

    /// Audit A-02 / Owner instruction #8 §5: the shadow files, the SSH host
    /// private keys and a path the existing secret-name classification names
    /// are secrets with no resource; public key material is not.
    #[test]
    fn system_secrets_are_refused_without_any_resource() {
        let v = |x: &str| vec![x.to_string()];
        for (b, why) in [
            ("/etc", "SSH host private keys"),
            ("/etc/ssh", "SSH host private keys"),
            ("/etc/shadow", "shadow password files"),
            ("/etc/gshadow-", "shadow password files"),
            ("/etc/ssh/ssh_host_ed25519_key", "by its name"),
            (
                "/etc/pki/tls/private/site.key",
                "private keys by convention",
            ),
            ("/srv/tls/site.key", "by its name"),
            ("/root/.ssh/id_ed25519", "by its name"),
            ("/srv/app/client.p12", "by its name"),
            // Re-audit N-02: a `.ssh` directory and a `private` directory.
            ("/root/.ssh", "private keys by convention"),
            ("/home/u/.ssh", "private keys by convention"),
            ("/etc/pki/tls/private", "private keys by convention"),
            ("/etc/ssl/private/notes.txt", "private keys by convention"),
        ] {
            let m = secret_backup_conflict(&v(b), &[]).unwrap_or_else(|| panic!("{b}"));
            assert!(
                m.contains(why) && m.contains(&format!("backup path {b} ")),
                "{m}"
            );
            assert!(m.contains("there is no override"), "{m}");
            // BS-C01: the message claims only what the check does.
            assert!(
                m.contains("refuses backups that overlap with known secret paths")
                    && !m.contains("never copies"),
                "{m}"
            );
        }
        for b in [
            "/etc/ssh/sshd_config",
            "/etc/ssh/sshd_config.d",
            "/etc/ssh/ssh_host_ed25519_key.pub",
            "/root/.ssh/authorized_keys",
            "/root/.ssh/known_hosts",
            "/root/.ssh/id_ed25519.pub",
            "/etc/pki/tls/certs",
            "/srv/privatebin",
            "/etc/nginx",
            "/etc/passwd",
            "/etc/shadowsocks",
            "/var/lib/app",
        ] {
            assert_eq!(secret_backup_conflict(&v(b), &[]), None, "{b}");
        }
    }

    #[test]
    fn planned_report_lists_paths_only() {
        let r = planned(&["/etc/a".to_string(), "/etc/b".to_string()]);
        assert!(r.run_id.is_none() && r.directory.is_none());
        assert_eq!(r.entries.len(), 2);
        assert!(r
            .entries
            .iter()
            .all(|e| e.status == BackupStatus::Planned && e.destination.is_none()));
    }
}
