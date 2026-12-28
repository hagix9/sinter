//! The cross-store host lock of the runner (ADR 0007 D5).
//!
//! Several operate stores (one per tunnel profile) can name the same host,
//! under the same or different target names. Their runners must never apply
//! to one host at the same time. The key of the lock is the executor
//! target's pinned `host_key_sha256`, so that aliases of one host collide.
//! For every approval the runner takes `<host_lock_dir>/<sha256>.lock` with
//! `flock(LOCK_EX | LOCK_NB)` for every target (deduplicated and sorted)
//! BEFORE the claim and keeps them until the run has ended (apply, backups,
//! handlers). If any lock is busy, every lock taken is released, nothing is
//! claimed and no host is contacted; the approval is looked at again at the
//! next poll until it expires. Locks are never waited for while others are
//! held, so two runners cannot deadlock. A lock file without a holder is
//! harmless (`flock` locks belong to open descriptors and vanish with the
//! process). After the lock and the claim, the runner's live re-plan catches
//! any drift a preceding apply caused.
//!
//! The directory (default `/var/lib/sinter-apply-hostlocks`) is checked fail
//! closed at start: a real directory reached without symbolic links, owned
//! by the runner account with mode 0700 and no ACL. Every runner sharing it
//! must therefore run as the same account (the default: one `sinter-runner`
//! account, separate stores and write keys).

use std::path::Path;

use super::accounts::Accounts;
use super::err;
use super::fsx::{self, Dir, Kind};
use super::layout;
use crate::error::Result;

/// Default directory of the host locks.
pub const DEFAULT_HOST_LOCK_DIR: &str = "/var/lib/sinter-apply-hostlocks";

/// The opened, checked host lock directory.
#[derive(Debug)]
pub struct HostLockDir {
    pub path: std::path::PathBuf,
    dir: Dir,
    uid: u32,
}

/// A lock file whose `flock` is held. Dropping unlocks it explicitly before
/// the descriptor closes: a program that another thread starts holds a copy
/// of every descriptor until its `exec`, and a `flock` lives as long as any
/// copy, so closing alone could leave the lock held for that window (the same
/// as `plugin::protect`'s `DirLock`).
#[derive(Debug)]
pub(super) struct HeldLock(std::fs::File);

impl HeldLock {
    /// Take the exclusive lock without waiting (`WouldBlock`: held already).
    pub(super) fn try_new(f: std::fs::File) -> std::io::Result<HeldLock> {
        // SAFETY: flock on a descriptor we own.
        let rc = unsafe {
            libc::flock(
                std::os::fd::AsRawFd::as_raw_fd(&f),
                libc::LOCK_EX | libc::LOCK_NB,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(HeldLock(f))
    }

    /// Another descriptor of the same open file, as a forked child has it.
    #[cfg(test)]
    pub(super) fn inherited_copy(&self) -> std::fs::File {
        self.0.try_clone().unwrap()
    }
}

impl Drop for HeldLock {
    fn drop(&mut self) {
        // SAFETY: the descriptor is owned and still open.
        unsafe {
            libc::flock(std::os::fd::AsRawFd::as_raw_fd(&self.0), libc::LOCK_UN);
        }
    }
}

/// Locks held for one approval; dropping releases them.
#[derive(Debug)]
pub struct HostLocks {
    pub(super) _files: Vec<HeldLock>,
    pub keys: Vec<String>,
}

impl HostLockDir {
    /// Open and check the directory (owner: the runner account, 0700).
    pub fn open(path: &Path, acc: &Accounts) -> Result<HostLockDir> {
        let shown = path.display().to_string();
        if !path.is_absolute() {
            return Err(err(format!(
                "host_lock_dir {}: must be an absolute path",
                shown
            )));
        }
        match std::fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(err(format!(
                    "host_lock_dir {}: is a symbolic link; refused",
                    shown
                )))
            }
            Ok(_) => {}
            Err(e) => {
                return Err(err(format!(
                "host_lock_dir {}: {} (create it: owner {}, mode 0700; sinter runner init does)",
                shown, e, acc.names.runner
            )))
            }
        }
        let td = crate::plugin::protect::TrustedDir::open_root(
            path,
            &crate::plugin::protect::Ancestors::All,
        )
        .map_err(|e| {
            err(format!(
                "host_lock_dir: {}",
                e.message.trim_start_matches("plugin: ")
            ))
        })?;
        let dir = Dir::from_fd(td.dup_fd()?, shown.clone());
        fsx::fs_keeps_ownership(dir.raw()).map_err(|e| err(format!("{}: {}", shown, e)))?;
        let st = dir.self_stat()?;
        layout::expect(
            &format!("host_lock_dir {}", shown),
            &st,
            Kind::Dir,
            acc.runner_uid,
            acc.runner_gid,
            0o700,
        )?;
        match fsx::has_acl(&dir, None) {
            Ok(false) => {}
            Ok(true) => {
                return Err(err(format!(
                    "host_lock_dir {}: carries an ACL; refused",
                    shown
                )))
            }
            Err(e) => return Err(err(format!("host_lock_dir {}: {}", shown, e))),
        }
        let d = HostLockDir {
            path: path.to_path_buf(),
            dir,
            uid: acc.runner_uid,
        };
        // Audit L-3: prove at start that a lock file can be created and
        // locked here (a unit whose ReadWritePaths= lacks the directory sees
        // it read-only and would otherwise fail only at the first claim).
        d.probe()?;
        Ok(d)
    }

    fn probe(&self) -> Result<()> {
        // A new entry must be creatable (a lock file for a host not seen
        // before is created at its first claim) and removable.
        let fresh = format!("runner-probe-{}.tmp", super::fsx::random_hex(8)?);
        match self.dir.create_excl(&fresh, b"", 0o600, None) {
            Ok(true) => self.dir.remove_file(&fresh)?,
            Ok(false) => {}
            Err(e) => {
                return Err(err(format!(
                    "host_lock_dir {}: cannot create a lock file ({}); is it writable for the runner (systemd ReadWritePaths=)?",
                    self.dir.shown,
                    e.message.trim_start_matches("operate: ")
                )))
            }
        }
        let name = "runner-probe.lock";
        let shown = format!("{}/{}", self.dir.shown, name);
        let (f, st) = self.dir.open_lock(name).map_err(|e| {
            err(format!(
                "host_lock_dir {}: cannot create a lock file ({}); is it writable for the runner (systemd ReadWritePaths=)?",
                self.dir.shown,
                e.message.trim_start_matches("operate: ")
            ))
        })?;
        if st.kind != Kind::File || st.uid != self.uid || st.nlink != 1 || st.mode & 0o077 != 0 {
            return Err(err(format!(
                "{}: a lock file must be a regular file of the runner account with mode 0600 and one link; refused",
                shown
            )));
        }
        // SAFETY: flock on a descriptor we own; released when `f` is dropped.
        let rc = unsafe {
            libc::flock(
                std::os::fd::AsRawFd::as_raw_fd(&f),
                libc::LOCK_EX | libc::LOCK_NB,
            )
        };
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            // Another runner probing at this instant: locking works.
            if e.raw_os_error() != Some(libc::EWOULDBLOCK) {
                return Err(err(format!("{}: flock: {}", shown, e)));
            }
        }
        Ok(())
    }

    /// Take every lock of `keys` (host key SHA-256 values, deduplicated and
    /// sorted here) without waiting. `Ok(None)`: one is held by another
    /// process; nothing is kept.
    pub fn try_lock_all(&self, keys: &[String]) -> Result<Option<HostLocks>> {
        let mut keys: Vec<String> = keys.to_vec();
        keys.sort();
        keys.dedup();
        let mut files = Vec::with_capacity(keys.len());
        for k in &keys {
            if !super::is_hex(k, 64) {
                return Err(err(
                    "host lock: a host key SHA-256 is not 64 lowercase hex digits",
                ));
            }
            let name = format!("{}.lock", k);
            let (f, st) = self.dir.open_lock(&name)?;
            let shown = format!("{}/{}", self.dir.shown, name);
            if st.kind != Kind::File || st.uid != self.uid || st.nlink != 1 || st.mode & 0o077 != 0
            {
                return Err(err(format!(
                    "{}: a lock file must be a regular file of the runner account with mode 0600 and one link; refused",
                    shown
                )));
            }
            match HeldLock::try_new(f) {
                Ok(l) => files.push(l),
                // Dropping `files` releases what was taken.
                Err(e) if e.raw_os_error() == Some(libc::EWOULDBLOCK) => return Ok(None),
                Err(e) => return Err(err(format!("{}: flock: {}", shown, e))),
            }
        }
        Ok(Some(HostLocks {
            _files: files,
            keys,
        }))
    }
}

/// The lock keys of an approval: the `host_key_sha256` of every approved
/// target, plus that of the live executor target of the same name (they
/// must be equal for the run to proceed; locking both is never weaker).
pub fn keys_for(body: &serde_json::Value, exec: &super::policy::Executor) -> Vec<String> {
    let mut out = Vec::new();
    for t in body["targets"].as_array().into_iter().flatten() {
        if let Some(k) = t["host_key_sha256"].as_str() {
            out.push(k.to_string());
        }
        if let Some(e) = t["name"].as_str().and_then(|n| exec.targets.get(n)) {
            out.push(e.host_key_sha256.clone());
        }
    }
    out.sort();
    out.dedup();
    out
}

/// One pinned target, for the consistency rules below.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    /// Where it comes from (store path), for messages.
    pub store: String,
    pub target: String,
    pub host: String,
    pub port: u16,
    pub host_key_sha256: String,
}

/// The pins of an executor configuration.
pub fn pins_of(store: &str, exec: &super::policy::Executor) -> Vec<Pin> {
    exec.targets
        .iter()
        .map(|(n, t)| Pin {
            store: store.to_string(),
            target: n.clone(),
            host: pin_host(&t.host),
            port: t.port,
            host_key_sha256: t.host_key_sha256.clone(),
        })
        .collect()
}

/// The host name a pin is compared under (V117-L13): case is ignored and
/// one trailing dot of an absolute DNS name (`db.example.`) is dropped, so
/// spellings of one name are one name. Only more pins can conflict through
/// this; nothing that conflicted before stops conflicting.
fn pin_host(host: &str) -> String {
    let h = host.trim().to_ascii_lowercase();
    match h.strip_suffix('.') {
        Some(rest) if !rest.is_empty() => rest.to_string(),
        _ => h,
    }
}

/// Audit M-2: the same host name and port (as written, before name
/// resolution) must carry the same pinned host key everywhere; two pins
/// for one name mean the lock keys would differ for one host.
pub fn pin_conflicts(pins: &[Pin]) -> Vec<String> {
    pin_conflict_pairs(pins)
        .into_iter()
        .map(|(i, j)| pin_conflict_message(&pins[i], &pins[j]))
        .collect()
}

/// The index pairs of [`pin_conflicts`].
pub fn pin_conflict_pairs(pins: &[Pin]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for (i, a) in pins.iter().enumerate() {
        for (j, b) in pins.iter().enumerate().skip(i + 1) {
            if a.host == b.host && a.port == b.port && a.host_key_sha256 != b.host_key_sha256 {
                out.push((i, j));
            }
        }
    }
    out
}

pub fn pin_conflict_message(a: &Pin, b: &Pin) -> String {
    format!(
        "{}:{} is pinned with different host keys (target {} in {} and target {} in {}); every name of one host must pin the same key",
        a.host, a.port, a.target, a.store, b.target, b.store
    )
}

/// Audit M-2, runner side: other operate stores next to this one (the
/// conventional `<dir>/sinter-apply` and `<dir>/sinter-apply-<name>`) must
/// use the same host lock directory and must not pin one host name and
/// port with another key. A sibling whose executor.toml cannot be read or
/// parsed is reported in the returned notes (its own runner refuses to
/// start); a conflict is an error. Stores elsewhere are not seen here
/// (`sinter serve check --all` checks every profile's store).
pub fn check_sibling_stores(store: &Path, own: &super::policy::Executor) -> Result<Vec<String>> {
    let mut notes = Vec::new();
    let Some(parent) = store.parent() else {
        return Ok(notes);
    };
    let own_name = store.file_name().map(|n| n.to_os_string());
    let mut pins = pins_of(&store.display().to_string(), own);
    let mut problems = Vec::new();
    let rd = match std::fs::read_dir(parent) {
        Ok(r) => r,
        Err(e) => {
            notes.push(format!("cannot list {}: {}", parent.display(), e));
            return Ok(notes);
        }
    };
    let mut names: Vec<std::ffi::OsString> =
        rd.filter_map(|e| e.ok().map(|e| e.file_name())).collect();
    names.sort();
    for n in names {
        let Some(s) = n.to_str() else { continue };
        if !(s == "sinter-apply" || s.starts_with("sinter-apply-")) || Some(&n) == own_name.as_ref()
        {
            continue;
        }
        let dir = parent.join(&n);
        match std::fs::symlink_metadata(&dir) {
            Ok(m) if m.is_dir() => {}
            _ => continue,
        }
        let ex = dir.join(super::layout::EXECUTOR);
        let bytes = match std::fs::symlink_metadata(&ex) {
            Ok(m) if m.is_file() && m.len() <= 1024 * 1024 => match std::fs::read(&ex) {
                Ok(b) => b,
                Err(e) => {
                    notes.push(format!("{}: {}", ex.display(), e));
                    continue;
                }
            },
            Ok(_) => {
                notes.push(format!(
                    "{}: not a regular file of at most 1 MiB",
                    ex.display()
                ));
                continue;
            }
            Err(_) => continue, // not a store (e.g. the host lock directory)
        };
        let other = match super::policy::Executor::parse(&bytes) {
            Ok(e) => e,
            Err(e) => {
                notes.push(format!("{}: {}", ex.display(), e.message));
                continue;
            }
        };
        if other.host_lock_dir() != own.host_lock_dir() {
            problems.push(format!(
                "store {} uses host_lock_dir {}, this store {}; every runner must share one host lock directory",
                dir.display(),
                other.host_lock_dir().display(),
                own.host_lock_dir().display()
            ));
        }
        pins.extend(pins_of(&dir.display().to_string(), &other));
    }
    problems.extend(pin_conflicts(&pins));
    if !problems.is_empty() {
        return Err(err(format!(
            "host lock consistency (ADR 0007): {}",
            problems.join("; ")
        )));
    }
    Ok(notes)
}

/// Audit M-2: the runner's known_hosts must hold exactly one key for the
/// target's connection identity, and it must be the pinned one. With one
/// known key the runner's host-key preference negotiates exactly that key,
/// so the lock key (the pin) is the key of the connection.
pub fn check_known_hosts_pin(exec: &super::policy::Executor, target: &str) -> Result<()> {
    let t = exec.target(target)?;
    let keys = crate::executor::known_host_keys(Path::new(&exec.known_hosts), &t.host, t.port)
        .map_err(|e| err(format!("target {}: {}", target, e.message)))?;
    match keys.as_slice() {
        [(_, sha)] if *sha == t.host_key_sha256 => Ok(()),
        [(_, _)] => Err(err(format!(
            "target {}: the key in known_hosts for this host is not the pinned host_key_sha256",
            target
        ))),
        [] => Err(err(format!(
            "target {}: known_hosts holds no key for this host",
            target
        ))),
        many => Err(err(format!(
            "target {}: known_hosts holds {} keys for this host; keep exactly the pinned one so that the negotiated key is the pinned key (ADR 0007)",
            target,
            many.len()
        ))),
    }
}
