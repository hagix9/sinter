//! Protected reading of the plugin root on the controller (DESIGN §38.5).
//!
//! The root is resolved once (an operator-configured path may contain
//! symbolic links, e.g. from a dotfile manager) and then walked again from
//! `/` one component at a time with `O_NOFOLLOW`, so a link introduced after
//! resolution is refused. Every directory is checked on its open descriptor:
//!
//! * an ancestor of the root must be owned by root or by this user, and not
//!   writable by group or others unless it is sticky (like `/tmp`);
//! * the root and its `catalogs`/`plugins` directories must be owned by root
//!   or by this user and not writable by group or others (no sticky
//!   exception);
//! * a file must be a regular file (a final symlink is refused), owned by
//!   root or by this user, not writable by group or others, and not larger
//!   than the limit.
//!
//! A file is read from the descriptor that was checked, and its identity
//! (device, inode, size, modification and change time) must be the same
//! before and after the read; the digest is taken over exactly the bytes
//! that are then parsed. On macOS an extended ACL that lets anyone change a
//! trusted object is refused (R7, D-R6-2); elsewhere the mode checks cover
//! POSIX ACLs through the ACL mask (DESIGN §38.5).

use crate::error::SinterError;
use sha2::{Digest, Sha256};
use std::path::Path;

/// The bytes of one protected file and their SHA-256 (lowercase hex).
pub(crate) struct Loaded {
    pub bytes: Vec<u8>,
    pub sha256: String,
    /// Permission bits of the file as checked on its descriptor.
    pub mode: u32,
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

fn refuse(msg: impl Into<String>) -> SinterError {
    SinterError::schema(format!("plugin: {}", msg.into()))
}

/// A file or directory name the loader builds itself. Never a path.
fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= 128
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

#[cfg(unix)]
mod imp {
    use super::{name_ok, refuse, sha256_hex, Loaded};
    use crate::error::Result;
    use std::ffi::CString;
    use std::fs::File;
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Component, Path};

    /// Which directories above the root are checked. Production always
    /// checks every ancestor; tests may start the ancestor checks at a
    /// boundary they created (the shared test volume is not under their
    /// control), while still walking every component with `O_NOFOLLOW`.
    pub(crate) enum Ancestors {
        All,
        #[cfg(test)]
        Below(std::path::PathBuf),
    }

    pub(crate) struct TrustedDir {
        fd: OwnedFd,
        shown: String,
    }

    fn euid() -> u32 {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() }
    }

    fn owner_ok(md: &std::fs::Metadata) -> bool {
        md.uid() == 0 || md.uid() == euid()
    }

    fn openat(
        dir: Option<&OwnedFd>,
        name: &std::ffi::OsStr,
        flags: i32,
    ) -> std::io::Result<OwnedFd> {
        let c = CString::new(name.as_bytes())
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        let base = dir.map(|d| d.as_raw_fd()).unwrap_or(libc::AT_FDCWD);
        // The mode argument is always passed: `openat` reads it whenever
        // `O_CREAT` is set (lock files and temporary files), and leaving the
        // variadic argument out made the mode undefined (on Linux, files were
        // created with mode 000). Without `O_CREAT` it is ignored. A file this
        // creates is private (0600, less the umask); callers that need an
        // exact mode set it on the descriptor afterwards.
        // SAFETY: `c` is a valid NUL-terminated string and `base` is either
        // AT_FDCWD or a descriptor this function's caller owns.
        let fd = unsafe {
            libc::openat(
                base,
                c.as_ptr(),
                flags | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` was just returned by openat and is owned by nobody else.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn fstat(fd: &OwnedFd) -> std::io::Result<std::fs::Metadata> {
        let dup = fd.try_clone()?;
        File::from(dup).metadata()
    }

    const DIR_FLAGS: i32 = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;

    fn open_err(shown: &str, e: std::io::Error) -> crate::error::SinterError {
        if e.raw_os_error() == Some(libc::ELOOP) || e.raw_os_error() == Some(libc::ENOTDIR) {
            refuse(format!(
                "{}: refusing a symbolic link or non-directory",
                shown
            ))
        } else {
            refuse(format!("{}: cannot open: {}", shown, e.kind()))
        }
    }

    impl TrustedDir {
        pub(crate) fn open_root(path: &Path, ancestors: &Ancestors) -> Result<TrustedDir> {
            let shown_root = super::shown(path);
            let real = std::fs::canonicalize(path).map_err(|e| {
                refuse(format!(
                    "{}: cannot resolve the plugin root: {}",
                    shown_root,
                    e.kind()
                ))
            })?;
            let boundary: Option<std::path::PathBuf> = match ancestors {
                Ancestors::All => None,
                #[cfg(test)]
                Ancestors::Below(b) => Some(
                    std::fs::canonicalize(b)
                        .map_err(|e| refuse(format!("test boundary: {}", e.kind())))?,
                ),
            };
            let comps: Vec<_> = real.components().collect();
            if !matches!(comps.first(), Some(Component::RootDir)) {
                return Err(refuse(format!(
                    "{}: plugin root must be absolute",
                    shown_root
                )));
            }
            let mut fd =
                openat(None, std::ffi::OsStr::new("/"), DIR_FLAGS).map_err(|e| open_err("/", e))?;
            let mut walked = std::path::PathBuf::from("/");
            let last = comps.len() - 1;
            for (i, c) in comps.iter().enumerate() {
                if i > 0 {
                    let Component::Normal(n) = c else {
                        return Err(refuse(format!("{}: unexpected path component", shown_root)));
                    };
                    walked.push(n);
                    fd = openat(Some(&fd), n, DIR_FLAGS)
                        .map_err(|e| open_err(&super::shown(&walked), e))?;
                }
                let md = fstat(&fd)
                    .map_err(|e| refuse(format!("{}: {}", super::shown(&walked), e.kind())))?;
                let shown = super::shown(&walked);
                if i == last {
                    check_strict_dir(&fd, &md, &shown)?;
                } else if boundary.as_ref().is_none_or(|b| walked.starts_with(b)) {
                    if !owner_ok(&md) {
                        return Err(refuse(format!(
                            "{}: an ancestor of the plugin root is owned by another user",
                            shown
                        )));
                    }
                    let mode = md.mode();
                    if mode & 0o022 != 0 && mode & 0o1000 == 0 {
                        return Err(refuse(format!(
                            "{}: an ancestor of the plugin root is writable by group or others (mode {:o}). The plugin root (or HOME) must be below directories that only you or root can change, so not on a shared or external volume with open permissions",
                            shown,
                            mode & 0o7777
                        )));
                    }
                    acl_ok(&fd, &shown)?;
                }
            }
            Ok(TrustedDir {
                fd,
                shown: shown_root,
            })
        }

        pub(crate) fn subdir(&self, name: &str) -> Result<TrustedDir> {
            let shown = format!("{}/{}", self.shown, name);
            if !name_ok(name) {
                return Err(refuse(format!("{}: invalid name", shown)));
            }
            let fd = openat(Some(&self.fd), std::ffi::OsStr::new(name), DIR_FLAGS)
                .map_err(|e| open_err(&shown, e))?;
            let md = fstat(&fd).map_err(|e| refuse(format!("{}: {}", shown, e.kind())))?;
            check_strict_dir(&fd, &md, &shown)?;
            Ok(TrustedDir { fd, shown })
        }

        /// Open, check and read one file of this directory (at most `limit`
        /// bytes). `after_open` is a test seam between the checks on the
        /// opened descriptor and the read; production passes a no-op.
        pub(crate) fn read_file_with(
            &self,
            name: &str,
            limit: usize,
            after_open: &mut dyn FnMut(),
        ) -> Result<Loaded> {
            self.read_file_inner(name, limit, after_open, false)
        }

        /// Like [`Self::read_file_with`], and also refuses a file with more
        /// than one hard link (used by the Skills registry, whose snapshot
        /// files are never linked).
        pub(crate) fn read_file_nolink(&self, name: &str, limit: usize) -> Result<Loaded> {
            self.read_file_inner(name, limit, &mut || {}, true)
        }

        /// [`Self::read_file_nolink`] with the test seam of
        /// [`Self::read_file_with`] (third-party trust store, v1.19.0 G-1).
        pub(crate) fn read_file_nolink_with(
            &self,
            name: &str,
            limit: usize,
            after_open: &mut dyn FnMut(),
        ) -> Result<Loaded> {
            self.read_file_inner(name, limit, after_open, true)
        }

        fn read_file_inner(
            &self,
            name: &str,
            limit: usize,
            after_open: &mut dyn FnMut(),
            refuse_links: bool,
        ) -> Result<Loaded> {
            let shown = format!("{}/{}", self.shown, name);
            if !name_ok(name) {
                return Err(refuse(format!("{}: invalid name", shown)));
            }
            let fd = openat(
                Some(&self.fd),
                std::ffi::OsStr::new(name),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            )
            .map_err(|e| {
                if e.raw_os_error() == Some(libc::ELOOP) {
                    refuse(format!("{}: refusing a symbolic link", shown))
                } else if e.kind() == std::io::ErrorKind::NotFound {
                    refuse(format!("{}: not installed", shown))
                } else {
                    refuse(format!("{}: cannot open: {}", shown, e.kind()))
                }
            })?;
            let before = fstat(&fd).map_err(|e| refuse(format!("{}: {}", shown, e.kind())))?;
            if !before.file_type().is_file() {
                return Err(refuse(format!("{}: not a regular file", shown)));
            }
            if !owner_ok(&before) {
                return Err(refuse(format!("{}: owned by another user", shown)));
            }
            if refuse_links && before.nlink() != 1 {
                return Err(refuse(format!("{}: has more than one hard link", shown)));
            }
            if before.mode() & 0o022 != 0 {
                return Err(refuse(format!(
                    "{}: writable by group or others (mode {:o})",
                    shown,
                    before.mode() & 0o7777
                )));
            }
            acl_ok(&fd, &shown)?;
            if before.len() > limit as u64 {
                return Err(refuse(format!(
                    "{}: larger than the {} byte limit",
                    shown, limit
                )));
            }
            after_open();
            let mut file = File::from(fd);
            let mut bytes = Vec::with_capacity(before.len() as usize);
            (&mut file)
                .take(limit as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| refuse(format!("{}: cannot read: {}", shown, e.kind())))?;
            if bytes.len() > limit {
                return Err(refuse(format!(
                    "{}: larger than the {} byte limit",
                    shown, limit
                )));
            }
            let after = file
                .metadata()
                .map_err(|e| refuse(format!("{}: {}", shown, e.kind())))?;
            let same = before.dev() == after.dev()
                && before.ino() == after.ino()
                && before.len() == after.len()
                && before.mtime() == after.mtime()
                && before.mtime_nsec() == after.mtime_nsec()
                && before.ctime() == after.ctime()
                && before.ctime_nsec() == after.ctime_nsec()
                && bytes.len() as u64 == after.len();
            if !same {
                return Err(refuse(format!(
                    "{}: changed while it was being read",
                    shown
                )));
            }
            let sha256 = sha256_hex(&bytes);
            Ok(Loaded {
                bytes,
                sha256,
                mode: before.mode() & 0o7777,
            })
        }

        pub(crate) fn shown(&self) -> &str {
            &self.shown
        }

        /// A duplicate of this directory's checked descriptor (the operate
        /// store, ADR 0005 §11 C-6, continues its own checks from it).
        pub(crate) fn dup_fd(&self) -> Result<OwnedFd> {
            self.fd
                .try_clone()
                .map_err(|e| refuse(format!("{}: {}", self.shown, e.kind())))
        }

        /// A duplicate of this directory's checked descriptor with its shown
        /// path. The undo keeps it open so the directory's inode cannot be
        /// reused while the undo is pending.
        pub(crate) fn try_clone(&self) -> Result<TrustedDir> {
            Ok(TrustedDir {
                fd: self.dup_fd()?,
                shown: self.shown.clone(),
            })
        }

        /// The entries of this directory (without `.` and `..`), read from
        /// its descriptor, each classified without following links. Sorted
        /// by name. A name that is not UTF-8 is refused.
        pub(crate) fn list(&self) -> Result<Vec<(String, Entry)>> {
            let dup = self
                .fd
                .try_clone()
                .map_err(|e| refuse(format!("{}: {}", self.shown, e.kind())))?;
            let raw = std::os::fd::IntoRawFd::into_raw_fd(dup);
            // SAFETY: `raw` is a valid directory descriptor we own; on success
            // fdopendir takes ownership and closedir closes it.
            let dir = unsafe { libc::fdopendir(raw) };
            if dir.is_null() {
                // SAFETY: fdopendir failed, so `raw` is still ours to close.
                unsafe { libc::close(raw) };
                return Err(refuse(format!("{}: cannot list", self.shown)));
            }
            // SAFETY: `dir` is a valid DIR*; rewinding is defined.
            unsafe { libc::rewinddir(dir) };
            let mut names = Vec::new();
            let mut bad = false;
            loop {
                // SAFETY: `dir` is valid until closedir below.
                let ent = unsafe { libc::readdir(dir) };
                if ent.is_null() {
                    break;
                }
                // SAFETY: d_name is a NUL-terminated array inside *ent.
                let cname = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
                match cname.to_str() {
                    Ok(".") | Ok("..") => {}
                    Ok(n) => names.push(n.to_string()),
                    Err(_) => bad = true,
                }
            }
            // SAFETY: `dir` came from fdopendir and is closed once.
            unsafe { libc::closedir(dir) };
            if bad {
                return Err(refuse(format!("{}: contains a non-UTF-8 name", self.shown)));
            }
            names.sort();
            let mut out = Vec::with_capacity(names.len());
            for n in names {
                let e = self.entry(&n)?;
                out.push((n, e));
            }
            Ok(out)
        }

        // -------------------------------------------------------------
        // Writing (PM-3, DESIGN §38.16). Every call works on this
        // directory's descriptor with a name the caller built (`name_ok`),
        // never follows a symbolic link, and never changes the mode or
        // owner of an existing file or directory.
        // -------------------------------------------------------------

        /// What `name` is, without following a final symbolic link.
        pub(crate) fn entry(&self, name: &str) -> Result<Entry> {
            let shown = format!("{}/{}", self.shown, name);
            let c = cname(name, &shown)?;
            // SAFETY: an all-zero `stat` is a valid value to be overwritten.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: `c` is NUL-terminated, `st` is a valid out pointer and
            // the descriptor is owned by `self`.
            let rc = unsafe {
                libc::fstatat(
                    self.fd.as_raw_fd(),
                    c.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc != 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::NotFound {
                    return Ok(Entry::Absent);
                }
                return Err(refuse(format!("{}: {}", shown, e.kind())));
            }
            Ok(match st.st_mode & libc::S_IFMT {
                libc::S_IFDIR => Entry::Dir,
                libc::S_IFREG => Entry::File,
                _ => Entry::Other,
            })
        }

        /// Create the directory `name` (mode 0700, whatever the umask) and
        /// open it with the strict checks (on macOS a dangerous ACL entry it
        /// inherited is refused, D-R6-2). `Ok(false)`
        /// when it already existed (then it is only opened and checked).
        ///
        /// A failure after `mkdirat` created the directory says so
        /// (`published`), so the caller can remove it again.
        pub(crate) fn make_dir(
            &self,
            name: &str,
        ) -> std::result::Result<(bool, TrustedDir), WriteFailure> {
            let shown = format!("{}/{}", self.shown, name);
            let c = cname(name, &shown).map_err(WriteFailure::before)?;
            // SAFETY: valid NUL-terminated name and owned descriptor.
            let rc = unsafe { libc::mkdirat(self.fd.as_raw_fd(), c.as_ptr(), 0o700) };
            let created = if rc == 0 {
                true
            } else {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() != Some(libc::EEXIST) {
                    return Err(WriteFailure::before(refuse(format!(
                        "{}: cannot create: {}",
                        shown,
                        e.kind()
                    ))));
                }
                false
            };
            let after = |e: crate::error::SinterError| WriteFailure {
                error: e,
                published: created,
            };
            hook(&format!("after-mkdir:{}", name)).map_err(after)?;
            let fd = openat(Some(&self.fd), std::ffi::OsStr::new(name), DIR_FLAGS)
                .map_err(|e| after(open_err(&shown, e)))?;
            if created {
                fchmod(&fd, 0o700, &shown).map_err(after)?;
            }
            let md = fstat(&fd).map_err(|e| after(refuse(format!("{}: {}", shown, e.kind()))))?;
            check_strict_dir(&fd, &md, &shown).map_err(after)?;
            Ok((created, TrustedDir { fd, shown }))
        }

        /// Write `bytes` to a new temporary file of this directory (mode
        /// 0600, checked on its descriptor) and fsync it. Returns its name.
        fn write_temp(&self, name: &str, bytes: &[u8]) -> Result<String> {
            self.write_temp_ident(name, bytes, &mut None)
                .map(|(t, _)| t)
        }

        /// [`Self::write_temp`], also returning the (device, inode) of the
        /// new file, read from its own descriptor. When the write fails and
        /// the temporary file cannot be removed again, its name is put in
        /// `left` (G1-N03: reported, never removed later by guesswork).
        fn write_temp_ident(
            &self,
            name: &str,
            bytes: &[u8],
            left: &mut Option<String>,
        ) -> Result<(String, (u64, u64))> {
            use std::io::Write;
            let tmp = format!(".{}.tmp-{}-{:08x}", name, pid(), temp_nonce());
            let shown = format!("{}/{}", self.shown, tmp);
            let fd = openat(
                Some(&self.fd),
                std::ffi::OsStr::new(&tmp),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
            )
            .map_err(|e| refuse(format!("{}: cannot create: {}", shown, e.kind())))?;
            let result = (|| -> Result<(u64, u64)> {
                fchmod(&fd, 0o600, &shown)?;
                let md = fstat(&fd).map_err(|e| refuse(format!("{}: {}", shown, e.kind())))?;
                if !md.file_type().is_file() || !owner_ok(&md) || md.mode() & 0o077 != 0 {
                    return Err(refuse(format!(
                        "{}: the new file is not a private regular file (mode {:o})",
                        shown,
                        md.mode() & 0o7777
                    )));
                }
                // An entry inherited from the directory would make it
                // writable by others although its mode is 0600.
                acl_ok(&fd, &shown)?;
                let mut f = File::from(
                    fd.try_clone()
                        .map_err(|e| refuse(format!("{}: {}", shown, e.kind())))?,
                );
                f.write_all(bytes)
                    .and_then(|_| f.sync_all())
                    .map_err(|e| refuse(format!("{}: cannot write: {}", shown, e.kind())))?;
                Ok((md.dev(), md.ino()))
            })();
            match result {
                Ok(id) => Ok((tmp, id)),
                Err(e) => {
                    if self.unlink_temp(name, &tmp).is_err() {
                        *left = Some(tmp);
                    }
                    Err(e)
                }
            }
        }

        /// Create the new file `name` with `bytes`: written to a private
        /// temporary file, fsynced, then hard-linked to `name`, which fails
        /// when `name` exists (an existing file is never replaced), and the
        /// temporary name removed. The directory is fsynced.
        ///
        /// A failure after the link was made (`published`) means `name` now
        /// exists with these bytes even though making that durable failed.
        pub(crate) fn place_new_file(
            &self,
            name: &str,
            bytes: &[u8],
        ) -> std::result::Result<(), WriteFailure> {
            self.place_new_file_at(name, bytes, &mut Placed::default())
        }

        /// [`Self::place_new_file`], recording in `out` what the caller needs
        /// to take the file back safely (the third-party store's undo,
        /// v1.19.0 G1-M06): the (device, inode) of the new file once it
        /// exists and an open descriptor of that very inode, also when the
        /// call then fails. The open descriptor keeps the inode allocated,
        /// so a later file at the same name cannot reuse its number while the
        /// undo is pending.
        pub(crate) fn place_new_file_at(
            &self,
            name: &str,
            bytes: &[u8],
            out: &mut Placed,
        ) -> std::result::Result<(), WriteFailure> {
            let shown = format!("{}/{}", self.shown, name);
            let c = cname(name, &shown).map_err(WriteFailure::before)?;
            let (tmp, id) = self
                .write_temp_ident(name, bytes, &mut out.leftover_temp)
                .map_err(WriteFailure::before)?;
            let ct = cname(&tmp, &shown).map_err(WriteFailure::before)?;
            // SAFETY: valid names, both relative to the owned descriptor.
            let rc = unsafe {
                libc::linkat(
                    self.fd.as_raw_fd(),
                    ct.as_ptr(),
                    self.fd.as_raw_fd(),
                    c.as_ptr(),
                    0,
                )
            };
            let linked = if rc == 0 {
                out.ident = Some(id);
                match openat(
                    Some(&self.fd),
                    std::ffi::OsStr::new(name),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
                ) {
                    Ok(fd) => match fstat(&fd) {
                        Ok(md)
                            if md.file_type().is_file()
                                && owner_ok(&md)
                                && (md.dev(), md.ino()) == id =>
                        {
                            out.guard = Some(File::from(fd));
                            Ok(())
                        }
                        Ok(_) => Err(WriteFailure::after(refuse(format!(
                            "{}: the file just linked is not the one created; it is left in place",
                            shown
                        )))),
                        Err(e) => Err(WriteFailure::after(refuse(format!(
                            "{}: {}",
                            shown,
                            e.kind()
                        )))),
                    },
                    Err(e) => Err(WriteFailure::after(refuse(format!(
                        "{}: cannot hold the file just linked: {}",
                        shown,
                        e.kind()
                    )))),
                }
            } else {
                let e = std::io::Error::last_os_error();
                Err(WriteFailure::before(
                    if e.raw_os_error() == Some(libc::EEXIST) {
                        refuse(format!("{}: already exists; it is never replaced", shown))
                    } else {
                        refuse(format!("{}: cannot create: {}", shown, e.kind()))
                    },
                ))
            };
            // The temporary name goes whether or not the link was made. When
            // it cannot be removed, that is reported apart from the outcome
            // of the link (G1-N03): the new file is published (or not)
            // either way. After a link the leftover is a second name of the
            // new file (two hard links: readers that refuse linked files, and
            // the undo, then refuse it); `sinter plugin verify` lists the
            // name as orphan-temp. Nothing removes it later.
            if self.unlink_temp(name, &tmp).is_err() {
                out.leftover_temp = Some(tmp);
            }
            linked?;
            hook(&format!("sync-after-link:{}", name))
                .and_then(|_| self.sync())
                .map_err(WriteFailure::after)
        }

        /// Replace `name` atomically with `bytes` (a private temporary file,
        /// fsynced, renamed over `name`; the directory is fsynced).
        ///
        /// A failure after the rename (`published`) means `name` now has the
        /// new bytes even though making that durable failed.
        pub(crate) fn replace_file(
            &self,
            name: &str,
            bytes: &[u8],
        ) -> std::result::Result<(), WriteFailure> {
            let shown = format!("{}/{}", self.shown, name);
            let c = cname(name, &shown).map_err(WriteFailure::before)?;
            let tmp = self.write_temp(name, bytes).map_err(WriteFailure::before)?;
            let ct = cname(&tmp, &shown).map_err(WriteFailure::before)?;
            // SAFETY: valid names, both relative to the owned descriptor.
            let rc = unsafe {
                libc::renameat(
                    self.fd.as_raw_fd(),
                    ct.as_ptr(),
                    self.fd.as_raw_fd(),
                    c.as_ptr(),
                )
            };
            if rc != 0 {
                let e = std::io::Error::last_os_error();
                let _ = self.unlink(&tmp);
                return Err(WriteFailure::before(refuse(format!(
                    "{}: cannot replace: {}",
                    shown,
                    e.kind()
                ))));
            }
            hook(&format!("sync-after-rename:{}", name))
                .and_then(|_| self.sync())
                .map_err(WriteFailure::after)
        }

        /// Remove the temporary file `tmp` made for `name` (test builds can
        /// make it fail at `unlink-temp:<name>`).
        fn unlink_temp(&self, name: &str, tmp: &str) -> std::io::Result<()> {
            if hook(&format!("unlink-temp:{}", name)).is_err() {
                return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
            }
            self.unlink(tmp)
        }

        fn unlink(&self, name: &str) -> std::io::Result<()> {
            let c = CString::new(name)
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
            // SAFETY: valid name relative to the owned descriptor.
            if unsafe { libc::unlinkat(self.fd.as_raw_fd(), c.as_ptr(), 0) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }

        /// Remove the file `name` of this directory (never a directory, never
        /// through a link: `unlinkat` removes the link itself).
        pub(crate) fn remove_file(&self, name: &str) -> Result<()> {
            let shown = format!("{}/{}", self.shown, name);
            cname(name, &shown)?;
            hook(&format!("remove:{}", name))?;
            self.unlink(name)
                .map_err(|e| refuse(format!("{}: cannot remove: {}", shown, e.kind())))
        }

        /// Remove the file `name` and fsync the directory. A failure after
        /// the file was removed (`published`) means it is gone even though
        /// making that durable failed.
        pub(crate) fn remove_file_synced(
            &self,
            name: &str,
        ) -> std::result::Result<(), WriteFailure> {
            self.remove_file(name).map_err(WriteFailure::before)?;
            hook(&format!("sync-after-unlink:{}", name))
                .and_then(|_| self.sync())
                .map_err(WriteFailure::after)
        }

        /// Remove the empty directory `name` of this directory.
        pub(crate) fn remove_dir(&self, name: &str) -> Result<()> {
            let shown = format!("{}/{}", self.shown, name);
            let c = cname(name, &shown)?;
            // SAFETY: valid name relative to the owned descriptor.
            if unsafe { libc::unlinkat(self.fd.as_raw_fd(), c.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
                let e = std::io::Error::last_os_error();
                return Err(refuse(format!("{}: cannot remove: {}", shown, e.kind())));
            }
            Ok(())
        }

        /// Take back a file this process created (the third-party store's
        /// undo before a commit, v1.19.0 G1-M06): `name` is removed only when
        /// it is still that file. The open descriptor of the placed inode
        /// (`guard`) must still be that regular file, of this user, with one
        /// hard link and the recorded (device, inode); because it keeps the
        /// inode allocated, another file cannot reuse its number. The name is
        /// then opened without following a link and must be that same inode
        /// with exactly the bytes with `sha256` (read through the opened
        /// descriptor). The name is checked again just before `unlinkat`, and
        /// the directory is fsynced afterwards. Anything else is a refusal
        /// and nothing is removed.
        pub(crate) fn remove_own_file(
            &self,
            name: &str,
            ident: (u64, u64),
            sha256: &str,
            limit: usize,
            guard: Option<&File>,
        ) -> std::result::Result<(), WriteFailure> {
            let shown = format!("{}/{}", self.shown, name);
            let not_ours = |why: &str| {
                WriteFailure::before(refuse(format!("{}: {}; it is left in place", shown, why)))
            };
            let Some(guard) = guard else {
                return Err(not_ours(
                    "the descriptor of the file this command created is not held",
                ));
            };
            let gmd = guard
                .metadata()
                .map_err(|e| WriteFailure::before(refuse(format!("{}: {}", shown, e.kind()))))?;
            if !gmd.file_type().is_file()
                || !owner_ok(&gmd)
                || gmd.nlink() != 1
                || (gmd.dev(), gmd.ino()) != ident
            {
                return Err(not_ours("no longer the file this command created"));
            }
            cname(name, &shown).map_err(WriteFailure::before)?;
            let fd = openat(
                Some(&self.fd),
                std::ffi::OsStr::new(name),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            )
            .map_err(|e| {
                WriteFailure::before(refuse(format!("{}: cannot open: {}", shown, e.kind())))
            })?;
            let md = fstat(&fd)
                .map_err(|e| WriteFailure::before(refuse(format!("{}: {}", shown, e.kind()))))?;
            if !md.file_type().is_file() || !owner_ok(&md) || md.nlink() != 1 {
                return Err(not_ours(
                    "not a regular file of this user with one hard link",
                ));
            }
            if (md.dev(), md.ino()) != ident {
                return Err(not_ours("no longer the file this command created"));
            }
            let mut bytes = Vec::new();
            File::from(fd)
                .take(limit as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| {
                    WriteFailure::before(refuse(format!("{}: cannot read: {}", shown, e.kind())))
                })?;
            if bytes.len() > limit || sha256_hex(&bytes) != sha256 {
                return Err(not_ours("its bytes are not the ones this command wrote"));
            }
            hook(&format!("before-undo-unlink:{}", name)).map_err(WriteFailure::before)?;
            if self.ident_of(name).map_err(WriteFailure::before)? != Some(ident) {
                return Err(not_ours("no longer the file this command created"));
            }
            self.remove_file_synced(name)
        }

        /// Take back a directory this process created: removed only when the
        /// open descriptor of the placed inode (`guard`) is still that
        /// directory with the recorded (device, inode), and `name` is still
        /// that same directory (never through a link) and empty (`rmdir`
        /// semantics); the directory is fsynced afterwards. Holding `guard`
        /// keeps the inode allocated, so another directory cannot reuse its
        /// number while the undo is pending.
        pub(crate) fn remove_own_dir(
            &self,
            name: &str,
            ident: (u64, u64),
            guard: Option<&TrustedDir>,
        ) -> Result<()> {
            let shown = format!("{}/{}", self.shown, name);
            let Some(guard) = guard else {
                return Err(refuse(format!(
                    "{}: the descriptor of the directory this command created is not held; it is left in place",
                    shown
                )));
            };
            let gmd = fstat(&guard.fd).map_err(|e| refuse(format!("{}: {}", shown, e.kind())))?;
            if !gmd.file_type().is_dir() || (gmd.dev(), gmd.ino()) != ident {
                return Err(refuse(format!(
                    "{}: no longer the directory this command created; it is left in place",
                    shown
                )));
            }
            if self.entry(name)? != Entry::Dir || self.ident_of(name)? != Some(ident) {
                return Err(refuse(format!(
                    "{}: no longer the directory this command created; it is left in place",
                    shown
                )));
            }
            self.remove_dir(name)?;
            self.sync()
        }

        /// fsync this directory.
        pub(crate) fn sync(&self) -> Result<()> {
            let f = File::from(
                self.fd
                    .try_clone()
                    .map_err(|e| refuse(format!("{}: {}", self.shown, e.kind())))?,
            );
            f.sync_all()
                .map_err(|e| refuse(format!("{}: cannot sync: {}", self.shown, e.kind())))
        }

        /// Take the exclusive lock `name` of this directory (a private
        /// regular file, created when missing, never through a link) without
        /// waiting: another holder is a refusal.
        ///
        /// The lock file is this user's private file, mode 0600. A lock file of
        /// this user that an earlier build left with another mode (000 on
        /// Linux, which this user cannot open) is set back to 0600 on that very
        /// file, never through a link (`fchmodat` with `AT_SYMLINK_NOFOLLOW`).
        pub(crate) fn lock(&self, name: &str) -> Result<DirLock> {
            let shown = format!("{}/{}", self.shown, name);
            let c = cname(name, &shown)?;
            let open = || {
                openat(
                    Some(&self.fd),
                    std::ffi::OsStr::new(name),
                    libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_NONBLOCK,
                )
            };
            let refused = |e: std::io::Error| {
                if e.raw_os_error() == Some(libc::ELOOP) {
                    refuse(format!("{}: refusing a symbolic link", shown))
                } else {
                    refuse(format!("{}: cannot open: {}", shown, e.kind()))
                }
            };
            // The mode is set back only on this user's own lock file: a
            // regular file with exactly one hard link (G1-M02: never a second
            // name of another file of this user), and the file opened
            // afterwards must be that very inode.
            let mut repaired: Option<(u64, u64)> = None;
            let fd = match open() {
                Ok(fd) => fd,
                Err(e) if e.raw_os_error() == Some(libc::EACCES) => {
                    let Some(id) = self.own_regular_file(name)? else {
                        return Err(refused(e));
                    };
                    repaired = Some(id);
                    // SAFETY: valid name relative to the owned descriptor; the
                    // flag makes the call act on the name itself, never on the
                    // target of a link.
                    let rc = unsafe {
                        libc::fchmodat(
                            self.fd.as_raw_fd(),
                            c.as_ptr(),
                            0o600,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    };
                    if rc != 0 {
                        let e = std::io::Error::last_os_error();
                        return Err(refuse(format!(
                            "{}: cannot open, and cannot set it back to mode 0600: {}",
                            shown,
                            e.kind()
                        )));
                    }
                    open().map_err(refused)?
                }
                Err(e) => return Err(refused(e)),
            };
            let md = fstat(&fd).map_err(|e| refuse(format!("{}: {}", shown, e.kind())))?;
            if !md.file_type().is_file() || !owner_ok(&md) {
                return Err(refuse(format!(
                    "{}: not a regular file of this user",
                    shown
                )));
            }
            // A lock file is never linked: a second hard link could be
            // another file of this user, whose mode must not change (G1-M02).
            if md.nlink() != 1 {
                return Err(refuse(format!(
                    "{}: has more than one hard link (a lock file never has); remove it if it is a leftover",
                    shown
                )));
            }
            if repaired.is_some_and(|id| id != (md.dev(), md.ino())) {
                return Err(refuse(format!(
                    "{}: changed while its mode was set back",
                    shown
                )));
            }
            if md.uid() == euid() {
                // This user's lock file is always exactly 0600 (also when the
                // umask removed bits from a new one, or an earlier build left
                // another mode).
                if md.mode() & 0o7777 != 0o600 {
                    fchmod(&fd, 0o600, &shown)?;
                }
            } else if md.mode() & 0o077 != 0 {
                return Err(refuse(format!(
                    "{}: writable or readable by others (mode {:o})",
                    shown,
                    md.mode() & 0o7777
                )));
            }
            acl_ok(&fd, &shown)?;
            // SAFETY: the descriptor is owned and open.
            if unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                let e = std::io::Error::last_os_error();
                return Err(if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
                    refuse(format!(
                        "{}: another plugin install or remove is running on this root",
                        shown
                    ))
                } else {
                    refuse(format!("{}: cannot lock: {}", shown, e.kind()))
                });
            }
            Ok(DirLock {
                _fd: fd,
                id: (md.dev(), md.ino()),
            })
        }

        /// The (device, inode) of this directory.
        pub(crate) fn ident(&self) -> Result<(u64, u64)> {
            let md =
                fstat(&self.fd).map_err(|e| refuse(format!("{}: {}", self.shown, e.kind())))?;
            Ok((md.dev(), md.ino()))
        }

        /// The (device, inode) of `name` in this directory, without following
        /// a final link; `None` when it does not exist.
        pub(crate) fn ident_of(&self, name: &str) -> Result<Option<(u64, u64)>> {
            let shown = format!("{}/{}", self.shown, name);
            let c = cname(name, &shown)?;
            // SAFETY: an all-zero `stat` is a valid value to be overwritten.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: `c` is NUL-terminated, `st` is a valid out pointer and
            // the descriptor is owned by `self`.
            let rc = unsafe {
                libc::fstatat(
                    self.fd.as_raw_fd(),
                    c.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc != 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::NotFound {
                    return Ok(None);
                }
                return Err(refuse(format!("{}: {}", shown, e.kind())));
            }
            #[allow(clippy::unnecessary_cast)]
            Ok(Some((st.st_dev as u64, st.st_ino as u64)))
        }

        /// Whether `lock` is the lock file `name` of this directory (the S3
        /// audit note: a commit checks that the caller holds this root's lock).
        pub(crate) fn holds(&self, lock: &DirLock, name: &str) -> Result<bool> {
            Ok(self.ident_of(name)? == Some(lock.id))
        }
    }

    /// What [`TrustedDir::place_new_file_at`] made: the (device, inode) of
    /// the new file once its name exists, an open descriptor of that inode
    /// (held by the caller until the undo decision so its number cannot be
    /// reused), and a temporary file left behind.
    #[derive(Debug, Default)]
    pub(crate) struct Placed {
        pub ident: Option<(u64, u64)>,
        /// An open descriptor of the file just linked. `None` when opening
        /// it failed; the undo then refuses to remove the file.
        pub guard: Option<File>,
        /// The temporary name of this call that could not be removed again
        /// (in the same directory). After the link it is a second hard link
        /// of the new file. No reader opens it by that name; it is reported,
        /// never removed later.
        pub leftover_temp: Option<String>,
    }

    /// A write that failed, and whether its change was already visible
    /// (`published`: the link, rename, removal or directory creation took
    /// place; only making it durable, or a later check, failed).
    #[derive(Debug)]
    pub(crate) struct WriteFailure {
        pub error: crate::error::SinterError,
        pub published: bool,
    }

    impl WriteFailure {
        fn before(error: crate::error::SinterError) -> Self {
            WriteFailure {
                error,
                published: false,
            }
        }
        fn after(error: crate::error::SinterError) -> Self {
            WriteFailure {
                error,
                published: true,
            }
        }
    }

    /// Test-only failure injection at a named point of a write (for example
    /// `sync-after-link:trust.toml`). Compiled only into test builds: in
    /// every other build `hook` always succeeds and nothing can arm it.
    #[cfg(test)]
    pub(crate) mod hooks {
        use std::cell::RefCell;
        thread_local! {
            static FAIL: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        }
        /// Fail at these points on this thread until [`clear`].
        pub(crate) fn fail_at(points: &[&str]) {
            FAIL.with(|f| *f.borrow_mut() = points.iter().map(|p| p.to_string()).collect());
        }
        pub(crate) fn clear() {
            FAIL.with(|f| f.borrow_mut().clear());
        }
        pub(super) fn armed(point: &str) -> bool {
            FAIL.with(|f| f.borrow().iter().any(|p| p == point))
        }
    }

    #[cfg(test)]
    fn hook(point: &str) -> Result<()> {
        if hooks::armed(point) {
            return Err(refuse(format!("injected failure at {}", point)));
        }
        Ok(())
    }

    #[cfg(not(test))]
    #[inline(always)]
    fn hook(_point: &str) -> Result<()> {
        Ok(())
    }

    impl TrustedDir {
        /// The (device, inode) of `name` when it is a regular file (not a
        /// link) owned by this user with exactly one hard link.
        fn own_regular_file(&self, name: &str) -> Result<Option<(u64, u64)>> {
            let shown = format!("{}/{}", self.shown, name);
            let c = cname(name, &shown)?;
            // SAFETY: an all-zero `stat` is a valid value to be overwritten.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: valid name, out pointer and owned descriptor.
            let rc = unsafe {
                libc::fstatat(
                    self.fd.as_raw_fd(),
                    c.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc != 0 {
                return Ok(None);
            }
            #[allow(clippy::unnecessary_cast)]
            let one_link = st.st_nlink as u64 == 1;
            #[allow(clippy::unnecessary_cast)]
            Ok(
                (st.st_mode & libc::S_IFMT == libc::S_IFREG && st.st_uid == euid() && one_link)
                    .then_some((st.st_dev as u64, st.st_ino as u64)),
            )
        }
    }

    /// What a name of a directory is (without following a final link).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Entry {
        Absent,
        Dir,
        File,
        /// A symbolic link, FIFO, socket or device.
        Other,
    }

    /// An exclusive `flock` held until dropped.
    pub(crate) struct DirLock {
        _fd: OwnedFd,
        /// (device, inode) of the lock file.
        id: (u64, u64),
    }

    impl Drop for DirLock {
        /// Release the lock explicitly before the descriptor closes. A child
        /// that another thread forks holds a copy of every descriptor until
        /// its `exec` (O_CLOEXEC closes it only then), and a `flock` lives as
        /// long as any copy of the open file description: without this, the
        /// lock could outlive its holder for that window, and the next lock on
        /// the root would be refused as "running".
        fn drop(&mut self) {
            // SAFETY: the descriptor is owned and still open.
            unsafe {
                libc::flock(self._fd.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }

    fn cname(name: &str, shown: &str) -> Result<CString> {
        if !name_ok(name) {
            return Err(refuse(format!("{}: invalid name", shown)));
        }
        CString::new(name).map_err(|_| refuse(format!("{}: invalid name", shown)))
    }

    fn fchmod(fd: &OwnedFd, mode: libc::mode_t, shown: &str) -> Result<()> {
        // SAFETY: the descriptor is owned and open.
        if unsafe { libc::fchmod(fd.as_raw_fd(), mode) } != 0 {
            let e = std::io::Error::last_os_error();
            return Err(refuse(format!("{}: cannot set mode: {}", shown, e.kind())));
        }
        Ok(())
    }

    fn temp_nonce() -> u32 {
        use std::time::{SystemTime, UNIX_EPOCH};
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        n ^ (pid().rotate_left(16))
    }

    /// This process's id, for temporary names only.
    fn pid() -> u32 {
        // SAFETY: getpid has no preconditions and cannot fail.
        unsafe { libc::getpid() as u32 }
    }

    /// Create the directories of `path` that do not exist yet, from its
    /// deepest existing ancestor, each with mode 0700 and without following
    /// a symbolic link (DESIGN §38.16). The existing part is resolved once
    /// and walked again from `/` with the ancestor checks of `open_root`.
    /// Returns the directories created, outermost first. Nothing is created
    /// when `path` exists (a dangling link counts as existing: opening it is
    /// then refused).
    ///
    /// On failure the directories created so far are returned with the
    /// error, so the caller can remove them again.
    #[allow(clippy::type_complexity)]
    pub(crate) fn create_missing_dirs(
        path: &Path,
        ancestors: &Ancestors,
    ) -> std::result::Result<
        Vec<std::path::PathBuf>,
        (crate::error::SinterError, Vec<std::path::PathBuf>),
    > {
        let mut created = Vec::new();
        match missing_dirs(path, ancestors, Some(&mut created)) {
            Ok(_) => Ok(created),
            Err(e) => Err((e, created)),
        }
    }

    /// The directories [`create_missing_dirs`] would create, after the same
    /// ancestor checks, without creating anything.
    pub(crate) fn create_missing_dirs_plan(
        path: &Path,
        ancestors: &Ancestors,
    ) -> Result<Vec<std::path::PathBuf>> {
        missing_dirs(path, ancestors, None)
    }

    /// Open an existing directory that is an ancestor of a plugin root (the
    /// ancestor rules: owned by root or this user, not writable by group or
    /// others unless sticky), walking every component without following a
    /// link. Used only to remove a directory install itself created.
    pub(crate) fn open_dir_relaxed(path: &Path, ancestors: &Ancestors) -> Result<TrustedDir> {
        let shown_root = super::shown(path);
        let real = std::fs::canonicalize(path)
            .map_err(|e| refuse(format!("{}: cannot resolve: {}", shown_root, e.kind())))?;
        let (fd, _) = walk_ancestors(&real, ancestors, &shown_root)?;
        Ok(TrustedDir {
            fd,
            shown: shown_root,
        })
    }

    /// Walk `real` (canonical) from `/` without following links, applying
    /// the ancestor rules to every component (below the test boundary).
    fn walk_ancestors(
        real: &Path,
        ancestors: &Ancestors,
        shown_root: &str,
    ) -> Result<(OwnedFd, std::path::PathBuf)> {
        let boundary: Option<std::path::PathBuf> = match ancestors {
            Ancestors::All => None,
            #[cfg(test)]
            Ancestors::Below(b) => Some(
                std::fs::canonicalize(b)
                    .map_err(|e| refuse(format!("test boundary: {}", e.kind())))?,
            ),
        };
        let check_ancestor = |fd: &OwnedFd, walked: &Path| -> Result<()> {
            let shown = super::shown(walked);
            let md = fstat(fd).map_err(|e| refuse(format!("{}: {}", shown, e.kind())))?;
            if !md.file_type().is_dir() {
                return Err(refuse(format!("{}: not a directory", shown)));
            }
            if boundary.as_ref().is_none_or(|b| walked.starts_with(b)) {
                if !owner_ok(&md) {
                    return Err(refuse(format!(
                        "{}: an ancestor of the plugin root is owned by another user",
                        shown
                    )));
                }
                let mode = md.mode();
                if mode & 0o022 != 0 && mode & 0o1000 == 0 {
                    return Err(refuse(format!(
                        "{}: an ancestor of the plugin root is writable by group or others (mode {:o}). The plugin root (or HOME) must be below directories that only you or root can change, so not on a shared or external volume with open permissions",
                        shown,
                        mode & 0o7777
                    )));
                }
                acl_ok(fd, &shown)?;
            }
            Ok(())
        };
        let mut fd =
            openat(None, std::ffi::OsStr::new("/"), DIR_FLAGS).map_err(|e| open_err("/", e))?;
        let mut walked = std::path::PathBuf::from("/");
        check_ancestor(&fd, &walked)?;
        for c in real.components().skip(1) {
            let Component::Normal(n) = c else {
                return Err(refuse(format!("{}: unexpected path component", shown_root)));
            };
            walked.push(n);
            fd =
                openat(Some(&fd), n, DIR_FLAGS).map_err(|e| open_err(&super::shown(&walked), e))?;
            check_ancestor(&fd, &walked)?;
        }
        Ok((fd, walked))
    }

    /// With `created`, create the missing directories and record each one in
    /// it as soon as it exists; without, only list them.
    fn missing_dirs(
        path: &Path,
        ancestors: &Ancestors,
        created: Option<&mut Vec<std::path::PathBuf>>,
    ) -> Result<Vec<std::path::PathBuf>> {
        let shown_root = super::shown(path);
        if std::fs::symlink_metadata(path).is_ok() {
            return Ok(Vec::new());
        }
        if !path.is_absolute() {
            return Err(refuse(format!(
                "{}: plugin root must be absolute",
                shown_root
            )));
        }
        let mut base = path.to_path_buf();
        let mut missing: Vec<std::ffi::OsString> = Vec::new();
        loop {
            match std::fs::symlink_metadata(&base) {
                Ok(_) => break,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let name = base.file_name().map(|n| n.to_os_string()).ok_or_else(|| {
                        refuse(format!("{}: no existing directory above it", shown_root))
                    })?;
                    missing.push(name);
                    base = base
                        .parent()
                        .ok_or_else(|| {
                            refuse(format!("{}: no existing directory above it", shown_root))
                        })?
                        .to_path_buf();
                }
                Err(e) => return Err(refuse(format!("{}: {}", shown_root, e.kind()))),
            }
        }
        missing.reverse();
        for n in &missing {
            if !n.to_str().is_some_and(name_ok) {
                return Err(refuse(format!(
                    "{}: a directory to create has an unsupported name",
                    shown_root
                )));
            }
        }
        let real = std::fs::canonicalize(&base).map_err(|e| {
            refuse(format!(
                "{}: cannot resolve: {}",
                super::shown(&base),
                e.kind()
            ))
        })?;
        let (mut fd, mut walked) = walk_ancestors(&real, ancestors, &shown_root)?;
        let Some(created) = created else {
            let mut out = Vec::new();
            let mut p = base.clone();
            for n in &missing {
                p.push(n);
                out.push(p.clone());
            }
            return Ok(out);
        };
        let mut shown_path = base.clone();
        for n in &missing {
            shown_path.push(n);
            let dir = TrustedDir {
                fd,
                shown: super::shown(&walked),
            };
            let name = n.to_str().expect("checked above");
            let (made, sub) = match dir.make_dir(name) {
                Ok(x) => x,
                Err(w) => {
                    if w.published {
                        created.push(shown_path.clone());
                    }
                    return Err(w.error);
                }
            };
            walked.push(n);
            if made {
                created.push(shown_path.clone());
                hook(&format!("sync-after-mkdir:{}", name))?;
                dir.sync()?;
            }
            fd = sub.fd;
        }
        Ok(created.clone())
    }

    fn check_strict_dir(fd: &OwnedFd, md: &std::fs::Metadata, shown: &str) -> Result<()> {
        if !md.file_type().is_dir() {
            return Err(refuse(format!("{}: not a directory", shown)));
        }
        if !owner_ok(md) {
            return Err(refuse(format!("{}: owned by another user", shown)));
        }
        if md.mode() & 0o022 != 0 {
            return Err(refuse(format!(
                "{}: writable by group or others (mode {:o})",
                shown,
                md.mode() & 0o7777
            )));
        }
        acl_ok(fd, shown)
    }

    /// R7 (D-R6-2): refuse an object whose extended ACL lets anyone change
    /// it or the names in it. On macOS an ACL entry grants rights the mode
    /// does not show, so a directory or file with mode 0700/0600 can still
    /// be writable by others. Read through the open descriptor (never the
    /// path again); never changed or removed. On other systems this is a
    /// no-op: a POSIX ACL entry for a named user or group is limited by the
    /// ACL mask, which is the group bits of the mode, so the mode checks
    /// already refuse an entry with effective write.
    fn acl_ok(fd: &OwnedFd, shown: &str) -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            macos_acl::check(fd.as_raw_fd()).map_err(|why| refuse(format!("{}: {}", shown, why)))
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (fd, shown);
            Ok(())
        }
    }

    /// The macOS extended ACL of an open object (D-R6-2). Fail closed: no
    /// ACL is accepted; deny entries only take rights away and are accepted
    /// (macOS puts "everyone deny delete" on the home folder and its standard
    /// folders); an allow entry for anyone (also the owner, also one that
    /// only children inherit) with a permission to change the object or the
    /// names in it is refused, as is every error, an unknown entry kind and
    /// an entry that cannot be read.
    #[cfg(target_os = "macos")]
    pub(crate) mod macos_acl {
        use std::os::raw::{c_int, c_void};

        // <sys/acl.h> of the macOS SDK; the libc crate does not export them
        // for Apple targets. The functions are in libSystem (always linked).
        const ACL_TYPE_EXTENDED: c_int = 0x0000_0100;
        const ACL_FIRST_ENTRY: c_int = 0;
        const ACL_NEXT_ENTRY: c_int = -1;
        pub(crate) const ACL_EXTENDED_ALLOW: c_int = 1;
        pub(crate) const ACL_EXTENDED_DENY: c_int = 2;
        /// `ACL_MAX_ENTRIES` of <sys/acl.h>: an ACL holds at most this many
        /// entries (`struct _acl` has an array of this size).
        pub(crate) const ACL_MAX_ENTRIES: usize = 128;
        /// `_FILESEC_REMOVE_ACL` of <sys/fcntl.h>: a marker, not an ACL,
        /// which `acl_get_fd_np` can hand back through `filesec_get_property`.
        const FILESEC_REMOVE_ACL: usize = 1;

        const ACL_WRITE_DATA: u64 = 1 << 2; // ACL_ADD_FILE on a directory
        const ACL_DELETE: u64 = 1 << 4;
        const ACL_APPEND_DATA: u64 = 1 << 5; // ACL_ADD_SUBDIRECTORY
        const ACL_DELETE_CHILD: u64 = 1 << 6;
        const ACL_WRITE_ATTRIBUTES: u64 = 1 << 8;
        const ACL_WRITE_EXTATTRIBUTES: u64 = 1 << 10;
        const ACL_WRITE_SECURITY: u64 = 1 << 12;
        const ACL_CHANGE_OWNER: u64 = 1 << 13;

        /// The same set for directories and files (0x3574).
        pub(crate) const DANGEROUS: u64 = ACL_WRITE_DATA
            | ACL_DELETE
            | ACL_APPEND_DATA
            | ACL_DELETE_CHILD
            | ACL_WRITE_ATTRIBUTES
            | ACL_WRITE_EXTATTRIBUTES
            | ACL_WRITE_SECURITY
            | ACL_CHANGE_OWNER;

        /// One step of the enumeration (R8, R7-ACL-N01).
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(crate) enum Step {
            /// `acl_get_entry` returned 0: an entry.
            Entry,
            /// The documented end: -1 with errno `EINVAL` after the last entry
            /// (also at `ACL_FIRST_ENTRY` of an ACL without entries). Apple's
            /// Libc (`posix1e/acl_entry.c`) has no other way to return -1
            /// for an ACL obtained from `acl_get_fd_np`: its other -1 path is
            /// an invalid ACL object (bad magic), also `EINVAL`.
            End,
            /// Anything else: another return value, or -1 with an errno
            /// other than `EINVAL` (also errno left at 0). Refused.
            Failed(c_int, c_int),
        }

        /// What `check` needs from the ACL library. The real one calls
        /// libSystem; tests substitute one that injects failures which the
        /// real API cannot be made to produce safely.
        pub(crate) trait Api {
            /// `Ok(true)`: an ACL was obtained; `Ok(false)`: the object has no
            /// extended ACL (NULL with `ENOENT`); `Err(errno)` otherwise.
            fn open(&mut self, fd: c_int) -> Result<bool, c_int>;
            fn next(&mut self, first: bool) -> Step;
            fn tag(&mut self) -> Result<c_int, c_int>;
            fn mask(&mut self) -> Result<u64, c_int>;
        }

        extern "C" {
            fn acl_get_fd_np(fd: c_int, ty: c_int) -> *mut c_void;
            fn acl_get_entry(acl: *mut c_void, id: c_int, entry: *mut *mut c_void) -> c_int;
            fn acl_get_tag_type(entry: *mut c_void, tag: *mut c_int) -> c_int;
            fn acl_get_permset_mask_np(entry: *mut c_void, mask: *mut u64) -> c_int;
            fn acl_free(p: *mut c_void) -> c_int;
        }

        fn errno() -> c_int {
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
        }

        fn clear_errno() {
            // SAFETY: __error() returns this thread's errno location.
            unsafe { *libc::__error() = 0 };
        }

        /// The real library. Frees the ACL on every path.
        struct Real {
            acl: *mut c_void,
            entry: *mut c_void,
        }

        impl Drop for Real {
            fn drop(&mut self) {
                if !self.acl.is_null() && self.acl as usize != FILESEC_REMOVE_ACL {
                    // SAFETY: obtained from acl_get_fd_np, freed exactly once.
                    unsafe { acl_free(self.acl) };
                }
            }
        }

        impl Api for Real {
            fn open(&mut self, fd: c_int) -> Result<bool, c_int> {
                // errno is cleared first, so that a NULL without a new errno
                // is not taken for ENOENT left over from an earlier call.
                clear_errno();
                // SAFETY: `fd` is an open descriptor owned by the caller.
                let raw = unsafe { acl_get_fd_np(fd, ACL_TYPE_EXTENDED) };
                if raw.is_null() {
                    return match errno() {
                        libc::ENOENT => Ok(false),
                        e => Err(e),
                    };
                }
                if raw as usize == FILESEC_REMOVE_ACL {
                    return Err(0);
                }
                self.acl = raw;
                Ok(true)
            }
            fn next(&mut self, first: bool) -> Step {
                let id = if first {
                    ACL_FIRST_ENTRY
                } else {
                    ACL_NEXT_ENTRY
                };
                let mut entry: *mut c_void = std::ptr::null_mut();
                clear_errno();
                // SAFETY: valid ACL and out pointer; the entry belongs to it.
                let rc = unsafe { acl_get_entry(self.acl, id, &mut entry) };
                match (rc, errno()) {
                    (0, _) if !entry.is_null() => {
                        self.entry = entry;
                        Step::Entry
                    }
                    (-1, libc::EINVAL) => Step::End,
                    (rc, e) => Step::Failed(rc, e),
                }
            }
            fn tag(&mut self) -> Result<c_int, c_int> {
                let mut tag: c_int = 0;
                // SAFETY: valid entry and out pointer.
                match unsafe { acl_get_tag_type(self.entry, &mut tag) } {
                    0 => Ok(tag),
                    _ => Err(errno()),
                }
            }
            fn mask(&mut self) -> Result<u64, c_int> {
                let mut mask: u64 = 0;
                // SAFETY: valid entry and out pointer.
                match unsafe { acl_get_permset_mask_np(self.entry, &mut mask) } {
                    0 => Ok(mask),
                    _ => Err(errno()),
                }
            }
        }

        /// `Ok(())` when the object behind `fd` has no extended ACL or only
        /// harmless entries; `Err(reason)` otherwise.
        pub(crate) fn check(fd: c_int) -> Result<(), String> {
            check_with(
                &mut Real {
                    acl: std::ptr::null_mut(),
                    entry: std::ptr::null_mut(),
                },
                fd,
            )
        }

        pub(crate) fn check_with(api: &mut impl Api, fd: c_int) -> Result<(), String> {
            let shown_errno = |e: c_int| std::io::Error::from_raw_os_error(e).kind();
            match api.open(fd) {
                Ok(true) => {}
                Ok(false) => return Ok(()),
                Err(0) => return Err("cannot read its ACL (no error reported)".into()),
                Err(e) => return Err(format!("cannot read its ACL: {}", shown_errno(e))),
            }
            // At most ACL_MAX_ENTRIES entries, then the documented end.
            for i in 0..=ACL_MAX_ENTRIES {
                match api.next(i == 0) {
                    Step::End => return Ok(()),
                    Step::Failed(rc, e) => {
                        return Err(format!(
                            "cannot read its ACL: listing its entries failed (return {}, errno {})",
                            rc, e
                        ))
                    }
                    Step::Entry if i == ACL_MAX_ENTRIES => {
                        return Err("its ACL has too many entries".into())
                    }
                    Step::Entry => {}
                }
                let tag = api
                    .tag()
                    .map_err(|e| format!("cannot read its ACL: an entry's kind (errno {})", e))?;
                match tag {
                    ACL_EXTENDED_DENY => continue,
                    ACL_EXTENDED_ALLOW => {}
                    _ => return Err("its ACL has an entry of an unknown kind".into()),
                }
                let mask = api.mask().map_err(|e| {
                    format!("cannot read its ACL: an entry's permissions (errno {})", e)
                })?;
                if mask & DANGEROUS != 0 {
                    return Err(format!(
                        "an ACL entry allows changing it (permissions {:#x}); the ACL is left unchanged (remove that entry yourself if it is not wanted)",
                        mask & DANGEROUS
                    ));
                }
            }
            unreachable!("the loop returns at or before entry ACL_MAX_ENTRIES + 1")
        }
    }
}

#[cfg(all(unix, test))]
pub(crate) use imp::hooks;
#[cfg(all(target_os = "macos", test))]
pub(crate) use imp::macos_acl;
#[cfg(unix)]
pub(crate) use imp::{
    create_missing_dirs, create_missing_dirs_plan, open_dir_relaxed, Ancestors, DirLock, Entry,
    Placed, TrustedDir, WriteFailure,
};

#[cfg(not(unix))]
mod imp_other {
    use super::refuse;
    use crate::error::Result;
    use std::path::Path;

    pub(crate) enum Ancestors {
        All,
    }

    /// Resource Plugins need the descriptor-based checks above, which this
    /// platform does not provide: refuse (fail closed).
    pub(crate) struct TrustedDir;

    impl TrustedDir {
        pub(crate) fn open_root(_path: &Path, _a: &Ancestors) -> Result<TrustedDir> {
            Err(refuse("Resource Plugins require a Unix controller"))
        }
        pub(crate) fn subdir(&self, _name: &str) -> Result<TrustedDir> {
            Err(refuse("Resource Plugins require a Unix controller"))
        }
        pub(crate) fn read_file_with(
            &self,
            _name: &str,
            _limit: usize,
            _after_open: &mut dyn FnMut(),
        ) -> Result<super::Loaded> {
            Err(refuse("Resource Plugins require a Unix controller"))
        }
        pub(crate) fn shown(&self) -> &str {
            ""
        }
    }
}

#[cfg(not(unix))]
pub(crate) use imp_other::{Ancestors, TrustedDir};

/// A path for messages: control characters are escaped.
pub(crate) fn shown(path: &Path) -> String {
    path.to_string_lossy().escape_debug().to_string()
}
