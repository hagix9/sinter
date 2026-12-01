//! Durable, symlink-safe file writes shared by `sinter secrets` and
//! `sinter serve init` / `rotate-key`.
//!
//! * [`full_sync`]: `fsync`, plus `F_FULLFSYNC` on macOS.
//! * [`create_exclusive`]: create a file that must not exist (`O_EXCL`,
//!   `O_NOFOLLOW`) and write it; removed again on failure.
//! * [`publish_new`]: write a temporary file next to the target, sync it and
//!   hard-link it to the final name, which never replaces an existing entry
//!   (falls back to [`create_exclusive`] where hard links are unavailable).
//! * [`replace`]: write a temporary file next to the target, sync it and
//!   rename it over the target (an atomic replacement).
//!
//! Nothing here ever follows a symbolic link at the final name or the
//! temporary name, and nothing is logged.
#![cfg(unix)]

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

/// `fsync`, and on macOS `F_FULLFSYNC` (plain `fsync` there does not force the
/// drive to flush its cache).
pub fn full_sync(f: &File) -> std::io::Result<()> {
    f.sync_all()?;
    #[cfg(target_os = "macos")]
    unsafe {
        libc::fcntl(f.as_raw_fd(), libc::F_FULLFSYNC);
    }
    #[cfg(not(target_os = "macos"))]
    let _ = f.as_raw_fd();
    Ok(())
}

/// Create `out` exclusively (it must not exist) and write `data` into it. The
/// file is visible while it is being written, so a failure removes it again.
pub fn create_exclusive(out: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(out)?;
    let r = f.write_all(data).and_then(|_| full_sync(&f));
    if r.is_err() {
        drop(f);
        let _ = std::fs::remove_file(out);
    }
    r
}

struct TempFile {
    path: PathBuf,
    armed: bool,
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn parent_of(out: &Path) -> PathBuf {
    match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// A synced temporary file next to `out`, mode `mode`, holding `data`.
fn write_temp(out: &Path, data: &[u8], mode: u32) -> std::io::Result<TempFile> {
    write_temp_file(out, data, mode, None).map(|(t, _)| t)
}

/// [`write_temp`], optionally handing the file to `owner` (uid, gid) through
/// its descriptor (`fchown`) before it is synced; returns the open file too.
fn write_temp_file(
    out: &Path,
    data: &[u8],
    mode: u32,
    owner: Option<(u32, u32)>,
) -> std::io::Result<(TempFile, File)> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let path = parent_of(out).join(format!(".sinter-tmp-{:x}-{:x}", std::process::id(), nanos));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)?;
    let tmp = TempFile { path, armed: true };
    if let Some((uid, gid)) = owner {
        fchown_fd(&f, uid, gid)?;
        // fchown may clear mode bits on some systems: set the mode again.
        if unsafe { libc::fchmod(f.as_raw_fd(), mode as libc::mode_t) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    f.write_all(data)?;
    full_sync(&f)?;
    Ok((tmp, f))
}

fn fchown_fd(f: &File, uid: u32, gid: u32) -> std::io::Result<()> {
    // SAFETY: an open descriptor; never follows a path.
    if unsafe { libc::fchown(f.as_raw_fd(), uid as libc::uid_t, gid as libc::gid_t) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// [`publish_new`] for a file that belongs to another account (a profile's
/// service user, ADR 0007): the ownership is set on the temporary file's
/// descriptor before the name appears, never through a path, so a symbolic
/// link planted in the directory can never redirect a `chown`. After the
/// hard link the final name must be that very file (device and inode
/// compared with the descriptor); otherwise the name is removed (unlinking
/// never follows a link) and the call fails. No fallback without hard links.
pub fn publish_new_owned(
    out: &Path,
    data: &[u8],
    mode: u32,
    owner: (u32, u32),
) -> std::io::Result<()> {
    publish_new_owned_hooked(out, data, mode, owner, &|_| {})
}

pub(crate) fn publish_new_owned_hooked(
    out: &Path,
    data: &[u8],
    mode: u32,
    owner: (u32, u32),
    before_link: &dyn Fn(&Path),
) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let (tmp, f) = write_temp_file(out, data, mode, Some(owner))?;
    before_link(&tmp.path);
    std::fs::hard_link(&tmp.path, out)?;
    let mine = f.metadata()?;
    let ok = std::fs::symlink_metadata(out).is_ok_and(|m| {
        m.file_type().is_file()
            && m.dev() == mine.dev()
            && m.ino() == mine.ino()
            && m.uid() == owner.0
    });
    drop(tmp);
    if !ok {
        let _ = std::fs::remove_file(out);
        return Err(std::io::Error::other(
            "the published file is not the file that was written (replaced while it was written)",
        ));
    }
    sync_dir(out);
    Ok(())
}

/// Open a directory without following a link, to hold it from creation
/// until [`chown_dir_verified`]. While the descriptor is open the directory's
/// inode cannot be freed, so its (device, inode) cannot be reused by a
/// replacement (ext4 reuses a freed inode number at once).
pub fn open_dir_nofollow(dir: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
}

/// `fchown` the directory `held` (opened by [`open_dir_nofollow`] right
/// after it was created) after checking that `dir`, opened again without
/// following a link, is still that same directory (device, inode). The
/// change goes to the held descriptor, never through the name.
pub fn chown_dir_verified(dir: &Path, held: &File, owner: (u32, u32)) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let h = held.metadata()?;
    let now = open_dir_nofollow(dir)?.metadata()?;
    if !h.is_dir() || !now.is_dir() || (now.dev(), now.ino()) != (h.dev(), h.ino()) {
        return Err(std::io::Error::other(
            "the directory was replaced after it was created",
        ));
    }
    fchown_fd(held, owner.0, owner.1)
}

fn sync_dir(out: &Path) {
    if let Ok(d) = File::open(parent_of(out)) {
        let _ = full_sync(&d);
    }
}

/// Publish `data` at `out`, which must not exist: never a replacement. The
/// content is complete and synced before the name appears (hard link), except
/// on filesystems without hard links, where an exclusive create is used.
/// Returns `AlreadyExists` if `out` exists (a symbolic link included).
pub fn publish_new(out: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    let tmp = write_temp(out, data, mode)?;
    match std::fs::hard_link(&tmp.path, out) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err(e),
        Err(_) => {
            drop(tmp);
            create_exclusive(out, data, mode)?;
            sync_dir(out);
            return Ok(());
        }
    }
    drop(tmp);
    sync_dir(out);
    Ok(())
}

/// Replace `out` atomically with `data` (rename over it). The caller checks
/// beforehand that `out` is the regular file it means to replace.
pub fn replace(out: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    let mut tmp = write_temp(out, data, mode)?;
    std::fs::rename(&tmp.path, out)?;
    tmp.armed = false;
    sync_dir(out);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn me() -> (u32, u32) {
        unsafe { (libc::geteuid(), libc::getegid()) }
    }

    /// Audit M-1: a temporary name replaced by a symbolic link between the
    /// write and the link never redirects ownership or content; the
    /// published name is removed and the call fails.
    #[test]
    fn owned_publish_is_descriptor_based_and_refuses_a_swapped_temp() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        let ok = d.path().join("key");
        publish_new_owned(&ok, b"secret", 0o600, me()).unwrap();
        let m = std::fs::metadata(&ok).unwrap();
        assert_eq!((m.uid(), m.permissions().mode() & 0o777), (me().0, 0o600));
        assert_eq!(std::fs::read(&ok).unwrap(), b"secret");
        let victim = d.path().join("victim");
        std::fs::write(&victim, b"untouched").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
        let out = d.path().join("key2");
        let v2 = victim.clone();
        let e = publish_new_owned_hooked(&out, b"secret", 0o600, me(), &move |tmp| {
            std::fs::remove_file(tmp).unwrap();
            std::os::unix::fs::symlink(&v2, tmp).unwrap();
        })
        .unwrap_err();
        assert!(
            e.to_string().contains("not the file that was written"),
            "{e}"
        );
        assert!(
            std::fs::symlink_metadata(&out).is_err(),
            "the bad name is removed"
        );
        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
        assert_eq!(
            std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o644
        );
        // An existing name is never replaced.
        assert!(publish_new_owned(&ok, b"x", 0o600, me()).is_err());
    }

    /// As root (Linux evidence): the file is handed to another account
    /// through its descriptor, and a swapped temporary name never changes
    /// the owner of the link's target.
    #[test]
    fn owned_publish_as_root_never_chowns_through_a_link() {
        use std::os::unix::fs::MetadataExt;
        if me().0 != 0 {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let ok = d.path().join("key");
        publish_new_owned(&ok, b"secret", 0o600, (65534, 65534)).unwrap();
        let m = std::fs::symlink_metadata(&ok).unwrap();
        assert_eq!((m.uid(), m.gid(), m.mode() & 0o777), (65534, 65534, 0o600));
        let victim = d.path().join("victim");
        std::fs::write(&victim, b"root file").unwrap();
        let v2 = victim.clone();
        assert!(publish_new_owned_hooked(
            &d.path().join("k2"),
            b"s",
            0o600,
            (65534, 65534),
            &move |tmp| {
                std::fs::remove_file(tmp).unwrap();
                std::os::unix::fs::symlink(&v2, tmp).unwrap();
            }
        )
        .is_err());
        let v = std::fs::metadata(&victim).unwrap();
        assert_eq!((v.uid(), v.gid()), (0, 0), "the link target stays root's");
    }

    #[test]
    fn directory_chown_refuses_a_replaced_directory() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a");
        std::fs::create_dir(&a).unwrap();
        let held = open_dir_nofollow(&a).unwrap();
        chown_dir_verified(&a, &held, me()).unwrap();
        // Replaced by a symbolic link to another directory: refused.
        let other = d.path().join("other");
        std::fs::create_dir(&other).unwrap();
        std::fs::remove_dir(&a).unwrap();
        std::os::unix::fs::symlink(&other, &a).unwrap();
        assert!(chown_dir_verified(&a, &held, me()).is_err());
        // Replaced by another directory: refused. The held descriptor keeps
        // the removed inode allocated, so even a file system that reuses
        // inode numbers at once (ext4) gives the new directory another one.
        std::fs::remove_file(&a).unwrap();
        std::fs::create_dir(&a).unwrap();
        assert!(chown_dir_verified(&a, &held, me()).is_err());
        // A symbolic link cannot be held either.
        let l = d.path().join("l");
        std::os::unix::fs::symlink(&other, &l).unwrap();
        assert!(open_dir_nofollow(&l).is_err());
    }

    #[test]
    fn publish_new_never_replaces_and_leaves_no_temp() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        publish_new(&p, b"one", 0o600).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"one");
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let e = publish_new(&p, b"two", 0o600).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&p).unwrap(), b"one");
        let names: Vec<_> = std::fs::read_dir(d.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "no temporary file may remain: {names:?}");
    }

    #[test]
    fn publish_new_refuses_a_symlink_at_the_name() {
        let d = tempfile::tempdir().unwrap();
        let victim = d.path().join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(publish_new(&link, b"x", 0o600).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
    }

    #[test]
    fn replace_is_atomic_and_keeps_mode() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        publish_new(&p, b"old", 0o600).unwrap();
        replace(&p, b"new", 0o600).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"new");
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let names: Vec<_> = std::fs::read_dir(d.path()).unwrap().collect();
        assert_eq!(names.len(), 1);
    }
}
