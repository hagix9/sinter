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

// ---------------------------------------------------------------------------
// Streaming no-clobber publication (v1.18.0 MIG-E1, design
// `migration-collect-restore.md` §8.5). An encrypted collection artifact is
// streamed into a temporary file in the output directory (ciphertext only)
// and published under its final name without ever replacing anything:
// Linux `renameat2(RENAME_NOREPLACE)`, macOS `renamex_np(RENAME_EXCL)`, and
// where the file system refuses those (EINVAL/ENOTSUP) a hard link followed by
// unlinking the temporary name. There is no non-atomic fallback: if none of
// the three works, nothing is published.
// ---------------------------------------------------------------------------

/// How a [`StreamTemp`] was published.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishMethod {
    /// `renameat2(..., RENAME_NOREPLACE)` (Linux).
    RenameNoReplace,
    /// `renamex_np(..., RENAME_EXCL)` (macOS).
    RenameExcl,
    /// `link` to the final name, then `unlink` of the temporary name.
    HardLink,
}

/// A temporary file being written in the directory of its final name,
/// created `O_CREAT | O_EXCL | O_NOFOLLOW` with mode 0600 and named
/// `.sinter-tmp-<pid>-<nanos>`. Removed when dropped unless published.
pub struct StreamTemp {
    path: PathBuf,
    file: Option<File>,
    armed: bool,
}

impl std::fmt::Debug for StreamTemp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StreamTemp(..)")
    }
}

impl Drop for StreamTemp {
    fn drop(&mut self) {
        self.file = None;
        if self.armed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

// Test seam: make the next publication behave as if the file system refused
// the no-replace rename (EINVAL), so the hard-link path runs.
#[cfg(test)]
thread_local! {
    pub(crate) static FORCE_LINK_FALLBACK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    // V19-MIG-20 F-09: make the next publication fail at the sync (EIO) or
    // at the rename (ENOSPC), so the failure path of each step is tested.
    pub(crate) static FAIL_PUBLISH_STEP: std::cell::Cell<Option<PublishStep>> = const { std::cell::Cell::new(None) };
}

/// The steps of [`StreamTemp::publish_noreplace`] a test can make fail.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PublishStep {
    Sync,
    Rename,
}

#[cfg(test)]
fn injected(step: PublishStep, errno: i32) -> std::io::Result<()> {
    if FAIL_PUBLISH_STEP.with(|c| c.get()) == Some(step) {
        FAIL_PUBLISH_STEP.with(|c| c.set(None));
        return Err(std::io::Error::from_raw_os_error(errno));
    }
    Ok(())
}

impl StreamTemp {
    /// Create the temporary file next to `out`.
    pub fn create(out: &Path) -> std::io::Result<StreamTemp> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let path = parent_of(out).join(format!(".sinter-tmp-{:x}-{:x}", std::process::id(), nanos));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        Ok(StreamTemp {
            path,
            file: Some(file),
            armed: true,
        })
    }

    /// The temporary name (for messages and tests).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The open file to write the ciphertext into.
    pub fn file(&mut self) -> &mut File {
        self.file
            .as_mut()
            .expect("the temporary file is open until published")
    }

    /// Sync the file and publish it as `out`, never replacing an existing
    /// name (a symbolic link included). On any failure the temporary file is
    /// removed (by `Drop`) and `out` is untouched.
    pub fn publish_noreplace(mut self, out: &Path) -> std::io::Result<PublishMethod> {
        if parent_of(out) != parent_of(&self.path) {
            return Err(std::io::Error::other(
                "the temporary file is not in the directory of the final name",
            ));
        }
        {
            let f = self.file.as_ref().expect("open until published");
            #[cfg(test)]
            injected(PublishStep::Sync, libc::EIO)?;
            f.flush_all()?;
        }
        self.file = None;
        #[cfg(test)]
        injected(PublishStep::Rename, libc::ENOSPC)?;
        let method = rename_noreplace(&self.path, out)?;
        // Published: from here on the final name holds the content. With the
        // hard-link method the temporary name is removed (a failure to remove
        // it leaves a second name of the same ciphertext, never plaintext).
        self.armed = false;
        if method == PublishMethod::HardLink {
            let _ = std::fs::remove_file(&self.path);
        }
        sync_dir(out);
        Ok(method)
    }
}

trait FlushAll {
    fn flush_all(&self) -> std::io::Result<()>;
}

impl FlushAll for File {
    fn flush_all(&self) -> std::io::Result<()> {
        full_sync(self)
    }
}

fn is_unsupported(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(code) if code == libc::EINVAL || code == libc::ENOTSUP || code == libc::ENOSYS
            || code == libc::EOPNOTSUPP
    )
}

/// Rename `from` to `to` without replacing `to`; see [`PublishMethod`].
fn rename_noreplace(from: &Path, to: &Path) -> std::io::Result<PublishMethod> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let f = CString::new(from.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::other("a path contains a NUL byte"))?;
    let t = CString::new(to.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::other("a path contains a NUL byte"))?;
    #[cfg(test)]
    let forced = FORCE_LINK_FALLBACK.with(|c| c.replace(false));
    #[cfg(not(test))]
    let forced = false;
    let first: std::io::Result<PublishMethod> = if forced {
        Err(std::io::Error::from_raw_os_error(libc::EINVAL))
    } else {
        native_noreplace(&f, &t)
    };
    match first {
        Ok(m) => Ok(m),
        Err(e) if is_unsupported(&e) => {
            std::fs::hard_link(from, to)?;
            Ok(PublishMethod::HardLink)
        }
        Err(e) => Err(e),
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn native_noreplace(f: &std::ffi::CStr, t: &std::ffi::CStr) -> std::io::Result<PublishMethod> {
    // SAFETY: two valid NUL-terminated paths relative to the working
    // directory (absolute or relative as given); the syscall reads them only.
    let r = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            f.as_ptr(),
            libc::AT_FDCWD,
            t.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if r == 0 {
        Ok(PublishMethod::RenameNoReplace)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn native_noreplace(f: &std::ffi::CStr, t: &std::ffi::CStr) -> std::io::Result<PublishMethod> {
    // SAFETY: two valid NUL-terminated paths; the call reads them only.
    let r = unsafe { libc::renamex_np(f.as_ptr(), t.as_ptr(), libc::RENAME_EXCL) };
    if r == 0 {
        Ok(PublishMethod::RenameExcl)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn native_noreplace(_f: &std::ffi::CStr, _t: &std::ffi::CStr) -> std::io::Result<PublishMethod> {
    Err(std::io::Error::from_raw_os_error(libc::ENOTSUP))
}

/// Bytes available to this (unprivileged) process on the file system that
/// holds `dir` (`statvfs`: `f_bavail * f_frsize`).
pub fn available_bytes(dir: &Path) -> std::io::Result<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::other("a path contains a NUL byte"))?;
    // SAFETY: zeroed POD struct filled by the call; `c` is a valid path.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::statvfs(c.as_ptr(), &mut st) };
    if r != 0 {
        return Err(std::io::Error::last_os_error());
    }
    #[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
    let avail = (st.f_bavail as u64).saturating_mul(st.f_frsize as u64);
    Ok(avail)
}

/// The free-space rule of an artifact (design §8.5): `planned` bytes plus
/// 1 % plus 64 MiB must be available in `dir`.
pub fn check_free_space(dir: &Path, planned: u64) -> std::io::Result<bool> {
    let need = planned
        .saturating_add(planned / 100)
        .saturating_add(64 * 1024 * 1024);
    Ok(available_bytes(dir)? >= need)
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
