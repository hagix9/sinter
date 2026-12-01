//! Descriptor-based file operations of the operate store (ADR 0005 §11 C-6,
//! M-6).
//!
//! Every call works on an open, checked directory descriptor with a name the
//! caller validated ([`name_ok`]); nothing follows a symbolic link; files are
//! created exclusively with an explicit mode and group set on the descriptor
//! (never the umask, never an inherited default); every durable write is
//! followed by `fsync` of the file and of its directory, and an fsync error
//! is an error.

use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;

use super::err;
use crate::error::Result;

/// A name inside the store: `[A-Za-z0-9._-]`, at most 128 bytes, not `.`,
/// `..` and not starting with `-`.
pub fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.starts_with('-')
        && name.len() <= 128
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn cname(name: &str) -> Result<CString> {
    if !name_ok(name) {
        return Err(err(format!("invalid store entry name {:?}", name)));
    }
    CString::new(name).map_err(|_| err("invalid store entry name"))
}

/// What an entry is, without following a final symbolic link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stat {
    pub kind: Kind,
    pub uid: u32,
    pub gid: u32,
    /// Permission and special bits (`& 0o7777`).
    pub mode: u32,
    pub nlink: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Dir,
    File,
    Symlink,
    Other,
}

fn stat_of(st: &libc::stat) -> Stat {
    let kind = match st.st_mode & libc::S_IFMT {
        libc::S_IFDIR => Kind::Dir,
        libc::S_IFREG => Kind::File,
        libc::S_IFLNK => Kind::Symlink,
        _ => Kind::Other,
    };
    Stat {
        kind,
        uid: st.st_uid,
        gid: st.st_gid,
        // mode_t and nlink_t differ by platform (u16/u32 on macOS, u32/u32 on
        // Linux aarch64, u32/u64 on Linux x86_64): the cast is needed on some
        // and a no-op on others.
        #[allow(clippy::unnecessary_cast)]
        mode: (st.st_mode as u32) & 0o7777,
        #[allow(clippy::unnecessary_cast)]
        nlink: st.st_nlink as u64,
        size: st.st_size as u64,
    }
}

/// An open directory of the store.
#[derive(Debug)]
pub struct Dir {
    fd: OwnedFd,
    /// The path shown in messages (never used to open anything).
    pub shown: String,
}

const DIR_FLAGS: i32 = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

fn openat_raw(dir: i32, c: &CString, flags: i32, mode: u32) -> std::io::Result<OwnedFd> {
    // SAFETY: `c` is NUL-terminated and `dir` is an open descriptor owned by
    // the caller; the mode argument is always passed (read only with O_CREAT).
    let fd = unsafe {
        libc::openat(
            dir,
            c.as_ptr(),
            flags | libc::O_CLOEXEC,
            mode as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a fresh descriptor nobody else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn fstat_fd(fd: i32) -> std::io::Result<Stat> {
    // SAFETY: an all-zero stat is a valid out value.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is an open descriptor and `st` a valid out pointer.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(stat_of(&st))
}

impl Dir {
    pub fn from_fd(fd: OwnedFd, shown: impl Into<String>) -> Dir {
        Dir {
            fd,
            shown: shown.into(),
        }
    }

    pub fn raw(&self) -> i32 {
        self.fd.as_raw_fd()
    }

    fn shown_of(&self, name: &str) -> String {
        format!("{}/{}", self.shown, name)
    }

    /// The directory's own status (from its descriptor).
    pub fn self_stat(&self) -> Result<Stat> {
        fstat_fd(self.raw()).map_err(|e| err(format!("{}: {}", self.shown, e)))
    }

    /// `None` when the entry does not exist.
    pub fn stat(&self, name: &str) -> Result<Option<Stat>> {
        let c = cname(name)?;
        // SAFETY: as above.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `c` is NUL-terminated, the descriptor is ours, `st` valid.
        let rc =
            unsafe { libc::fstatat(self.raw(), c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(err(format!("{}: {}", self.shown_of(name), e)));
        }
        Ok(Some(stat_of(&st)))
    }

    pub fn exists(&self, name: &str) -> Result<bool> {
        Ok(self.stat(name)?.is_some())
    }

    /// Open a subdirectory (never a symbolic link).
    pub fn open_dir(&self, name: &str) -> Result<Dir> {
        let c = cname(name)?;
        let fd = openat_raw(self.raw(), &c, DIR_FLAGS, 0).map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) || e.raw_os_error() == Some(libc::ENOTDIR) {
                err(format!(
                    "{}: refusing a symbolic link or non-directory",
                    self.shown_of(name)
                ))
            } else {
                err(format!("{}: cannot open: {}", self.shown_of(name), e))
            }
        })?;
        Ok(Dir {
            fd,
            shown: self.shown_of(name),
        })
    }

    /// Create a directory with exactly `mode` and group `gid` (when given),
    /// fsync this directory. Fails if it exists.
    pub fn mkdir(&self, name: &str, mode: u32, gid: Option<u32>) -> Result<Dir> {
        let c = cname(name)?;
        // SAFETY: valid descriptor and NUL-terminated name.
        if unsafe { libc::mkdirat(self.raw(), c.as_ptr(), 0o700) } != 0 {
            return Err(err(format!(
                "{}: cannot create: {}",
                self.shown_of(name),
                std::io::Error::last_os_error()
            )));
        }
        let d = self.open_dir(name)?;
        set_owner_mode(d.raw(), gid, mode).map_err(|e| err(format!("{}: {}", d.shown, e)))?;
        d.sync()?;
        self.sync()?;
        Ok(d)
    }

    /// `fsync` of this directory.
    pub fn sync(&self) -> Result<()> {
        // SAFETY: an open descriptor we own.
        if unsafe { libc::fsync(self.raw()) } != 0 {
            return Err(err(format!(
                "{}: fsync failed: {}",
                self.shown,
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    /// Create `name` exclusively with `data`, exact `mode` and group, fsync
    /// the file and this directory. `Ok(false)` when it already exists.
    pub fn create_excl(
        &self,
        name: &str,
        data: &[u8],
        mode: u32,
        gid: Option<u32>,
    ) -> Result<bool> {
        let c = cname(name)?;
        let fd = match openat_raw(
            self.raw(),
            &c,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
            0o600,
        ) {
            Ok(fd) => fd,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
            Err(e) => {
                return Err(err(format!(
                    "{}: cannot create: {}",
                    self.shown_of(name),
                    e
                )))
            }
        };
        let shown = self.shown_of(name);
        set_owner_mode(fd.as_raw_fd(), gid, mode).map_err(|e| err(format!("{}: {}", shown, e)))?;
        let mut f = File::from(fd);
        f.write_all(data)
            .and_then(|_| f.sync_all())
            .map_err(|e| err(format!("{}: cannot write: {}", shown, e)))?;
        self.sync()?;
        Ok(true)
    }

    /// Replace `name` atomically: temporary file (exclusive), data, mode,
    /// group, fsync, rename over `name`, fsync this directory.
    pub fn replace(&self, name: &str, data: &[u8], mode: u32, gid: Option<u32>) -> Result<()> {
        let tmp = format!(".{}.{}.tmp", name, random_hex(8)?);
        if !self.create_excl(&tmp, data, mode, gid)? {
            return Err(err(format!(
                "{}: temporary name collision",
                self.shown_of(name)
            )));
        }
        let (ct, cn) = (cname(&tmp)?, cname(name)?);
        // SAFETY: both names NUL-terminated, both relative to our descriptor.
        if unsafe { libc::renameat(self.raw(), ct.as_ptr(), self.raw(), cn.as_ptr()) } != 0 {
            let e = std::io::Error::last_os_error();
            // SAFETY: as above.
            unsafe { libc::unlinkat(self.raw(), ct.as_ptr(), 0) };
            return Err(err(format!(
                "{}: cannot replace: {}",
                self.shown_of(name),
                e
            )));
        }
        self.sync()
    }

    /// Publish `name` exclusively from a complete temporary file (link then
    /// unlink): readers never see a partial file, and an existing `name` is
    /// never replaced. `Ok(false)` when `name` exists.
    pub fn publish_excl(
        &self,
        name: &str,
        data: &[u8],
        mode: u32,
        gid: Option<u32>,
    ) -> Result<bool> {
        let tmp = format!(".{}.{}.tmp", name, random_hex(8)?);
        if !self.create_excl(&tmp, data, mode, gid)? {
            return Err(err(format!(
                "{}: temporary name collision",
                self.shown_of(name)
            )));
        }
        let (ct, cn) = (cname(&tmp)?, cname(name)?);
        // SAFETY: both names NUL-terminated, relative to our descriptor; no
        // AT_SYMLINK_FOLLOW.
        let rc = unsafe { libc::linkat(self.raw(), ct.as_ptr(), self.raw(), cn.as_ptr(), 0) };
        let link_err = std::io::Error::last_os_error();
        // SAFETY: as above.
        unsafe { libc::unlinkat(self.raw(), ct.as_ptr(), 0) };
        self.sync()?;
        if rc != 0 {
            if link_err.kind() == std::io::ErrorKind::AlreadyExists {
                return Ok(false);
            }
            return Err(err(format!(
                "{}: cannot publish: {}",
                self.shown_of(name),
                link_err
            )));
        }
        Ok(true)
    }

    /// Open `name` for appending (created with `mode`/`gid` when missing).
    /// Returns the file and whether it was created.
    pub fn open_append(&self, name: &str, mode: u32, gid: Option<u32>) -> Result<(File, bool)> {
        let c = cname(name)?;
        let shown = self.shown_of(name);
        match openat_raw(
            self.raw(),
            &c,
            libc::O_WRONLY | libc::O_APPEND | libc::O_NOFOLLOW,
            0,
        ) {
            Ok(fd) => Ok((File::from(fd), false)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let fd = openat_raw(
                    self.raw(),
                    &c,
                    libc::O_WRONLY
                        | libc::O_APPEND
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW,
                    0o600,
                )
                .map_err(|e| err(format!("{}: cannot create: {}", shown, e)))?;
                set_owner_mode(fd.as_raw_fd(), gid, mode)
                    .map_err(|e| err(format!("{}: {}", shown, e)))?;
                let f = File::from(fd);
                f.sync_all()
                    .map_err(|e| err(format!("{}: fsync failed: {}", shown, e)))?;
                self.sync()?;
                Ok((f, true))
            }
            Err(e) => Err(err(format!("{}: cannot open: {}", shown, e))),
        }
    }

    /// Remove a file entry (never follows a link: the entry itself goes).
    pub fn remove_file(&self, name: &str) -> Result<()> {
        let c = cname(name)?;
        // SAFETY: valid NUL-terminated name relative to our descriptor.
        if unsafe { libc::unlinkat(self.raw(), c.as_ptr(), 0) } != 0 {
            return Err(err(format!(
                "{}: cannot remove: {}",
                self.shown_of(name),
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    /// Open (creating with 0600 if missing) a lock file for `flock`: never a
    /// symbolic link, never blocking on a FIFO; returns the descriptor and
    /// its status (checked by the caller). Nothing is written to it.
    pub fn open_lock(&self, name: &str) -> Result<(File, Stat)> {
        let c = cname(name)?;
        let shown = self.shown_of(name);
        let fd = openat_raw(
            self.raw(),
            &c,
            libc::O_RDONLY | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0o600,
        )
        .map_err(|e| err(format!("{}: cannot open: {}", shown, e)))?;
        let st = fstat_fd(fd.as_raw_fd()).map_err(|e| err(format!("{}: {}", shown, e)))?;
        Ok((File::from(fd), st))
    }

    /// Read a regular file of at most `limit` bytes (never a symbolic link,
    /// never a FIFO), returning its bytes and the status checked on the open
    /// descriptor. The identity must be the same before and after the read.
    pub fn read(&self, name: &str, limit: u64) -> Result<(Vec<u8>, Stat)> {
        let c = cname(name)?;
        let shown = self.shown_of(name);
        let fd = openat_raw(
            self.raw(),
            &c,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0,
        )
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                err(format!("{}: refusing a symbolic link", shown))
            } else {
                err(format!("{}: cannot open: {}", shown, e.kind()))
            }
        })?;
        let before = fstat_fd(fd.as_raw_fd()).map_err(|e| err(format!("{}: {}", shown, e)))?;
        if before.kind != Kind::File {
            return Err(err(format!("{}: not a regular file", shown)));
        }
        if before.size > limit {
            return Err(err(format!(
                "{}: larger than the {} byte limit",
                shown, limit
            )));
        }
        let mut f = File::from(fd);
        let mut bytes = Vec::with_capacity(before.size as usize);
        (&mut f)
            .take(limit + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| err(format!("{}: cannot read: {}", shown, e.kind())))?;
        if bytes.len() as u64 > limit {
            return Err(err(format!(
                "{}: larger than the {} byte limit",
                shown, limit
            )));
        }
        let md = f
            .metadata()
            .map_err(|e| err(format!("{}: {}", shown, e.kind())))?;
        if md.len() != bytes.len() as u64 || md.size() != before.size {
            return Err(err(format!("{}: changed while it was being read", shown)));
        }
        Ok((bytes, before))
    }

    /// Entry names, sorted (without `.` and `..`). A non-UTF-8 name is an
    /// error.
    pub fn list(&self) -> Result<Vec<String>> {
        let dup = self
            .fd
            .try_clone()
            .map_err(|e| err(format!("{}: {}", self.shown, e)))?;
        let raw = std::os::fd::IntoRawFd::into_raw_fd(dup);
        // SAFETY: `raw` is a directory descriptor we own; fdopendir takes it.
        let dir = unsafe { libc::fdopendir(raw) };
        if dir.is_null() {
            // SAFETY: fdopendir failed, so `raw` is still ours.
            unsafe { libc::close(raw) };
            return Err(err(format!("{}: cannot list", self.shown)));
        }
        // SAFETY: valid DIR*.
        unsafe { libc::rewinddir(dir) };
        let mut names = Vec::new();
        let mut bad = false;
        loop {
            // SAFETY: valid until closedir.
            let ent = unsafe { libc::readdir(dir) };
            if ent.is_null() {
                break;
            }
            // SAFETY: d_name is NUL-terminated inside *ent.
            let n = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
            match n.to_str() {
                Ok(".") | Ok("..") => {}
                Ok(s) => names.push(s.to_string()),
                Err(_) => bad = true,
            }
        }
        // SAFETY: closed once.
        unsafe { libc::closedir(dir) };
        if bad {
            return Err(err(format!("{}: contains a non-UTF-8 name", self.shown)));
        }
        names.sort();
        Ok(names)
    }
}

/// `fchown(-1, gid)` when a group is given, then `fchmod(mode)`.
fn set_owner_mode(fd: i32, gid: Option<u32>, mode: u32) -> std::io::Result<()> {
    if let Some(g) = gid {
        // SAFETY: an open descriptor; uid -1 keeps the owner.
        if unsafe { libc::fchown(fd, u32::MAX as libc::uid_t, g as libc::gid_t) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    // SAFETY: an open descriptor.
    if unsafe { libc::fchmod(fd, mode as libc::mode_t) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// `n` random bytes as lowercase hex.
pub fn random_hex(n: usize) -> Result<String> {
    let mut b = vec![0u8; n];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| err(format!("cannot read random bytes: {}", e)))?;
    Ok(b.iter().map(|x| format!("{:02x}", x)).collect())
}

/// Whether the file system of `fd` keeps POSIX ownership. macOS: refused
/// when mounted with ownership ignored (`MNT_IGNORE_OWNERSHIP`, "noowners").
/// Linux: only ext4, XFS, Btrfs and tmpfs are accepted (fail closed for
/// FAT, NTFS, FUSE, network file systems and anything unknown).
pub fn fs_keeps_ownership(fd: i32) -> std::result::Result<(), String> {
    // SAFETY: an all-zero statfs is a valid out value.
    let mut sf: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: an open descriptor and a valid out pointer.
    if unsafe { libc::fstatfs(fd, &mut sf) } != 0 {
        return Err(format!(
            "cannot read the file system: {}",
            std::io::Error::last_os_error()
        ));
    }
    #[cfg(target_os = "macos")]
    {
        const MNT_IGNORE_OWNERSHIP: u32 = 0x0020_0000;
        if sf.f_flags & MNT_IGNORE_OWNERSHIP != 0 {
            return Err("the file system ignores ownership (mounted noowners)".into());
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        const ACCEPTED: &[(i64, &str)] = &[
            (0xEF53, "ext4"),
            (0x5846_5342, "xfs"),
            (0x9123_683E, "btrfs"),
            (0x0102_1994, "tmpfs"),
        ];
        let t = sf.f_type as i64;
        if ACCEPTED.iter().any(|(m, _)| *m == t) {
            Ok(())
        } else {
            Err(format!(
                "file system type {:#x} is not one of ext4, xfs, btrfs, tmpfs",
                t
            ))
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = sf;
        Err("unsupported platform for the operate store".into())
    }
}

/// Whether `name` in directory `dir` carries an access ACL (fail closed: an
/// error other than "no ACL" counts as present).
pub fn has_acl(dir: &Dir, name: Option<&str>) -> std::result::Result<bool, String> {
    #[cfg(target_os = "linux")]
    {
        // Read the POSIX ACL extended attributes through /proc/self/fd so the
        // checked descriptor, not a path, is used.
        let path = match name {
            Some(n) => format!("/proc/self/fd/{}/{}", dir.raw(), n),
            None => format!("/proc/self/fd/{}", dir.raw()),
        };
        let c = CString::new(path).map_err(|_| "bad path".to_string())?;
        for attr in ["system.posix_acl_access", "system.posix_acl_default"] {
            let a = CString::new(attr).unwrap();
            // SAFETY: valid NUL-terminated strings; a null buffer with size 0
            // asks for the size only. lgetxattr does not follow the final link.
            let rc = unsafe { libc::lgetxattr(c.as_ptr(), a.as_ptr(), std::ptr::null_mut(), 0) };
            if rc >= 0 {
                return Ok(true);
            }
            let e = std::io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::ENODATA) | Some(libc::ENOTSUP) => {}
                _ => return Err(format!("cannot read ACLs: {}", e)),
            }
        }
        Ok(false)
    }
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn acl_get_link_np(path: *const libc::c_char, ty: libc::c_int) -> *mut libc::c_void;
            fn acl_get_entry(
                acl: *mut libc::c_void,
                id: libc::c_int,
                entry: *mut *mut libc::c_void,
            ) -> libc::c_int;
            fn acl_free(p: *mut libc::c_void) -> libc::c_int;
        }
        const ACL_TYPE_EXTENDED: libc::c_int = 0x0000_0100;
        const ACL_FIRST_ENTRY: libc::c_int = 0;
        // macOS has no /proc: resolve the directory descriptor's path
        // (F_GETPATH) and append the checked name; the store's ancestors are
        // checked not writable by other accounts, so the name cannot be
        // swapped meanwhile.
        let mut buf = vec![0u8; libc::PATH_MAX as usize];
        // SAFETY: F_GETPATH writes at most PATH_MAX bytes into `buf`.
        if unsafe { libc::fcntl(dir.raw(), libc::F_GETPATH, buf.as_mut_ptr()) } != 0 {
            return Err("cannot resolve the store path".into());
        }
        let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
        let mut p = String::from_utf8_lossy(&buf[..end]).to_string();
        if let Some(n) = name {
            p.push('/');
            p.push_str(n);
        }
        let c = CString::new(p).map_err(|_| "bad path".to_string())?;
        // SAFETY: valid NUL-terminated path; the returned ACL is freed below.
        let acl = unsafe { acl_get_link_np(c.as_ptr(), ACL_TYPE_EXTENDED) };
        if acl.is_null() {
            let e = std::io::Error::last_os_error();
            return match e.raw_os_error() {
                // No extended ACL on this entry (macOS reports ENOENT).
                Some(libc::ENOENT) | Some(libc::ENOTSUP) | Some(0) | None => Ok(false),
                _ => Err(format!("cannot read ACLs: {}", e)),
            };
        }
        let mut entry: *mut libc::c_void = std::ptr::null_mut();
        // SAFETY: `acl` is a valid ACL; `entry` a valid out pointer.
        let rc = unsafe { acl_get_entry(acl, ACL_FIRST_ENTRY, &mut entry) };
        // SAFETY: freed once.
        unsafe { acl_free(acl) };
        Ok(rc == 0)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (dir, name);
        Err("unsupported platform".into())
    }
}
