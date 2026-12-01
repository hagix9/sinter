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

/// Locks held for one approval; dropping releases them.
#[derive(Debug)]
pub struct HostLocks {
    _files: Vec<std::fs::File>,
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
        Ok(HostLockDir {
            path: path.to_path_buf(),
            dir,
            uid: acc.runner_uid,
        })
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
            // SAFETY: flock on a descriptor we own.
            let rc = unsafe {
                libc::flock(
                    std::os::fd::AsRawFd::as_raw_fd(&f),
                    libc::LOCK_EX | libc::LOCK_NB,
                )
            };
            if rc != 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
                    // Release what was taken (dropping closes the descriptors).
                    drop(files);
                    return Ok(None);
                }
                return Err(err(format!("{}: flock: {}", shown, e)));
            }
            files.push(f);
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
