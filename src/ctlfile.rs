//! Controller files of one load (v1.18.0 SR1; design `low3-approval-binding.md`
//! §3.2 S2-4 and S2-11).
//!
//! A recipe reads two kinds of files on the controller: the body of a
//! `template` and the `source` of a `file`. Before SR1 each was read again by
//! every reader (the load read a template twice, then every plan, apply and
//! audit run read it again), with no size bound and following a symbolic link.
//! On a local approval path the re-plan and the apply are two runs, so the
//! apply could use other bytes than the re-plan compared with the approval.
//!
//! Here every such file is read **at most once per load** (one
//! [`Registry`] per prepared recipe, shared by every model frozen from it and
//! by every clone of those models), through [`read_bounded`]:
//!
//! * at most [`MAX_FILE_BYTES`] per file and [`MAX_TOTAL_BYTES`] for all the
//!   files of the load; more is a refusal, never a truncation;
//! * the last path component is opened with `O_NOFOLLOW` (a symbolic link is
//!   detected, never silently followed; see [`ControllerFile::followed_symlink`])
//!   and must be a regular file (`O_NONBLOCK`: a FIFO cannot block the read);
//! * a change while the file is read (another inode under the name, another
//!   size, modification or change time, fewer or more bytes than the size) is
//!   detected and refuses the file;
//! * the same file under two spellings (same device and inode) is read once.
//!
//! The bytes stay in controller memory only ([`Zeroizing`]), are never
//! written to disk, and this module never prints them, a digest of them or
//! (in [`std::fmt::Debug`]) the path. Templates are read when the model is
//! frozen (as before); a `file` `source` is read when a run first needs it,
//! or before any contact on an approval path ([`crate::model::Model::prefetch_controller_files`]).
//! Every later reader, in the same run or another run of the same model, gets
//! the same bytes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use zeroize::Zeroizing;

/// Most bytes of one controller file (16 MiB, the bound of a decrypted
/// secret, [`crate::secrets::MAX_SECRET_BYTES`]).
pub const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;

/// Most bytes of all the controller files of one load (64 MiB).
pub const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// Most bytes of controller files held at once by the whole process, all
/// loads together (a bundle loads one [`Registry`] per recipe): 256 MiB
/// (v1.18.0 AB1, SR1 audit LOW-4 (a)). More is a refusal
/// ([`Refusal::ProcessExceeded`]), never a truncation. Released when the
/// last holder of a file drops it.
pub const MAX_PROCESS_BYTES: usize = 256 * 1024 * 1024;

/// The bytes of controller files the process holds (see
/// [`MAX_PROCESS_BYTES`]).
pub(crate) struct LiveBytes {
    used: std::sync::atomic::AtomicUsize,
    cap: usize,
}

impl LiveBytes {
    pub(crate) const fn new(cap: usize) -> LiveBytes {
        LiveBytes {
            used: std::sync::atomic::AtomicUsize::new(0),
            cap,
        }
    }

    /// Reserve `n` bytes; `false` (nothing reserved) when that would pass
    /// the cap.
    pub(crate) fn reserve(&self, n: usize) -> bool {
        use std::sync::atomic::Ordering;
        self.used
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |u| {
                u.checked_add(n).filter(|t| *t <= self.cap)
            })
            .is_ok()
    }

    pub(crate) fn release(&self, n: usize) {
        use std::sync::atomic::Ordering;
        let _ = self
            .used
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |u| {
                Some(u.saturating_sub(n))
            });
    }

    #[cfg(test)]
    pub(crate) fn used(&self) -> usize {
        self.used.load(std::sync::atomic::Ordering::SeqCst)
    }
}

static LIVE: LiveBytes = LiveBytes::new(MAX_PROCESS_BYTES);

/// Why a controller file has no usable bytes. Value-free: no byte of the
/// file, no digest and no path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    NotFound,
    /// Not a regular file (a directory, a FIFO, a device...).
    NotRegular,
    /// Larger than the per-file bound.
    TooLarge,
    /// The files of this load together exceed the total bound.
    TotalExceeded,
    /// The controller files the whole process holds would exceed
    /// [`MAX_PROCESS_BYTES`].
    ProcessExceeded,
    /// The file changed while it was read.
    Changed,
    /// Any other failure to open or read it.
    Unreadable(std::io::ErrorKind),
}

impl Refusal {
    /// A short reason (no path, no content).
    pub fn reason(&self) -> String {
        match self {
            Refusal::NotFound => "not found".to_string(),
            Refusal::NotRegular => "not a regular file".to_string(),
            Refusal::TooLarge => format!("larger than the {} byte limit", MAX_FILE_BYTES),
            Refusal::TotalExceeded => format!(
                "the controller files of this run exceed the {} byte total limit",
                MAX_TOTAL_BYTES
            ),
            Refusal::ProcessExceeded => format!(
                "the controller files held by this process exceed the {} byte limit",
                MAX_PROCESS_BYTES
            ),
            Refusal::Changed => "it changed while it was read".to_string(),
            Refusal::Unreadable(k) => format!("cannot be read ({})", k),
        }
    }
}

/// The bytes of one controller file as read once, or why there are none.
pub struct ControllerFile {
    outcome: std::result::Result<Zeroizing<Vec<u8>>, Refusal>,
    /// The last component of the path was a symbolic link. Outside an
    /// approval path it is followed (as before SR1); an approval path
    /// refuses it ([`ControllerFile::approval_refusal`]).
    followed_symlink: bool,
    /// Bytes reserved in the process-wide count (released on drop).
    reserved: usize,
    /// The process-wide count the bytes are reserved in ([`LIVE`]; a test
    /// registry may name a smaller one).
    live: &'static LiveBytes,
}

impl Drop for ControllerFile {
    fn drop(&mut self) {
        if self.reserved > 0 {
            self.live.release(self.reserved);
        }
    }
}

impl std::fmt::Debug for ControllerFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControllerFile")
            .field(
                "outcome",
                &self.outcome.as_ref().map(|b| format!("{} bytes", b.len())),
            )
            .field("followed_symlink", &self.followed_symlink)
            .finish()
    }
}

impl ControllerFile {
    /// The bytes, or why there are none.
    pub fn bytes(&self) -> std::result::Result<&[u8], Refusal> {
        match &self.outcome {
            Ok(b) => Ok(b.as_slice()),
            Err(r) => Err(*r),
        }
    }

    pub fn followed_symlink(&self) -> bool {
        self.followed_symlink
    }

    /// Why an approval path (design S2-4, S2-11) cannot use this file: any
    /// refusal, or a symbolic link. `None`: usable.
    pub fn approval_refusal(&self) -> Option<String> {
        match &self.outcome {
            Err(r) => Some(r.reason()),
            Ok(_) if self.followed_symlink => Some("it is a symbolic link".to_string()),
            Ok(_) => None,
        }
    }
}

/// Bounds of one load (tests use smaller ones).
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub file: usize,
    pub total: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            file: MAX_FILE_BYTES,
            total: MAX_TOTAL_BYTES,
        }
    }
}

#[derive(Default)]
struct SharedState {
    total: usize,
    /// (device, inode) -> the file read under that identity.
    by_identity: BTreeMap<(u64, u64), Arc<ControllerFile>>,
}

struct Shared {
    limits: Limits,
    state: Mutex<SharedState>,
    /// The process-wide count ([`LIVE`] outside tests).
    live: &'static LiveBytes,
}

/// One controller file as named by a resource: the `source` text as frozen
/// (after variable interpolation) and the resolved path. Read at most once
/// ([`ControllerSource::load`]); every clone of the model shares it.
pub struct ControllerSource {
    spelled: String,
    path: PathBuf,
    cell: OnceLock<Arc<ControllerFile>>,
    shared: Arc<Shared>,
}

impl std::fmt::Debug for ControllerSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // No path and no source text: either may come from a sensitive
        // variable.
        f.debug_struct("ControllerSource")
            .field("loaded", &self.cell.get())
            .finish()
    }
}

impl ControllerSource {
    /// The `source` text the model was frozen with.
    pub fn spelled(&self) -> &str {
        &self.spelled
    }

    /// The resolved path (for diagnostics of non-sensitive resources only).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The file, read now if no reader of this load read it yet.
    pub fn load(&self) -> Arc<ControllerFile> {
        self.cell
            .get_or_init(|| read_shared(&self.path, &self.shared))
            .clone()
    }

    /// The file if it was read; never reads.
    pub fn loaded(&self) -> Option<Arc<ControllerFile>> {
        self.cell.get().cloned()
    }
}

/// The controller files of one load (one per prepared recipe). Cloning
/// shares it.
#[derive(Clone)]
pub struct Registry {
    shared: Arc<Shared>,
    sources: Arc<Mutex<Sources>>,
}

/// (resolved path, spelled source) -> its source.
type Sources = BTreeMap<(PathBuf, String), Arc<ControllerSource>>;

impl Default for Registry {
    fn default() -> Self {
        Registry::with_limits(Limits::default())
    }
}

impl Registry {
    pub fn with_limits(limits: Limits) -> Registry {
        Registry {
            shared: Arc::new(Shared {
                limits,
                state: Mutex::new(SharedState::default()),
                live: &LIVE,
            }),
            sources: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// A registry counting its bytes in `live` instead of the process-wide
    /// count (test support for the wiring of [`MAX_PROCESS_BYTES`]).
    #[cfg(test)]
    pub(crate) fn with_live(limits: Limits, live: &'static LiveBytes) -> Registry {
        let mut r = Registry::with_limits(limits);
        Arc::get_mut(&mut r.shared).unwrap().live = live;
        r
    }

    /// The source `spelled` of a resource declared in `origin` (relative to
    /// the directory of `origin`, as the load always resolved it). Nothing is
    /// read here.
    pub fn source(&self, origin: &str, spelled: &str) -> Arc<ControllerSource> {
        let path = resolve(origin, spelled);
        let mut m = self.sources.lock().unwrap_or_else(|e| e.into_inner());
        m.entry((path.clone(), spelled.to_string()))
            .or_insert_with(|| {
                Arc::new(ControllerSource {
                    spelled: spelled.to_string(),
                    path,
                    cell: OnceLock::new(),
                    shared: self.shared.clone(),
                })
            })
            .clone()
    }
}

/// `source` as the load resolves it: an absolute path as written, a
/// relative one against the directory of the recipe that names it.
pub fn resolve(origin: &str, spelled: &str) -> PathBuf {
    let p = Path::new(spelled);
    if p.is_absolute() {
        return p.to_path_buf();
    }
    Path::new(origin)
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(p)
}

fn read_shared(path: &Path, shared: &Shared) -> Arc<ControllerFile> {
    let read = read_bounded(path, shared.limits.file);
    let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
    match read {
        Err(r) => Arc::new(ControllerFile {
            outcome: Err(r),
            followed_symlink: false,
            reserved: 0,
            live: shared.live,
        }),
        Ok(r) => {
            if let Some(f) = st.by_identity.get(&r.identity) {
                // The same file under another spelling: the bytes already
                // read (the later read is dropped and zeroized).
                return f.clone();
            }
            let file = if st.total.saturating_add(r.bytes.len()) > shared.limits.total {
                ControllerFile {
                    outcome: Err(Refusal::TotalExceeded),
                    followed_symlink: r.followed_symlink,
                    reserved: 0,
                    live: shared.live,
                }
            } else if !shared.live.reserve(r.bytes.len()) {
                // The bytes read are dropped (and zeroized) here.
                ControllerFile {
                    outcome: Err(Refusal::ProcessExceeded),
                    followed_symlink: r.followed_symlink,
                    reserved: 0,
                    live: shared.live,
                }
            } else {
                st.total += r.bytes.len();
                let reserved = r.bytes.len();
                ControllerFile {
                    outcome: Ok(r.bytes),
                    followed_symlink: r.followed_symlink,
                    reserved,
                    live: shared.live,
                }
            };
            let file = Arc::new(file);
            st.by_identity.insert(r.identity, file.clone());
            file
        }
    }
}

/// What one bounded read returned.
pub struct Read {
    pub bytes: Zeroizing<Vec<u8>>,
    pub identity: (u64, u64),
    pub followed_symlink: bool,
}

#[cfg(test)]
type MidRead = Box<dyn FnOnce(&Path)>;

#[cfg(test)]
thread_local! {
    /// Test hook: called once the file is open and its size known, before
    /// the bytes are read (simulates another process changing it then).
    pub(crate) static MID_READ: std::cell::RefCell<Option<MidRead>> =
        std::cell::RefCell::new(None);
}

/// Read `path` once: at most `limit` bytes (more is [`Refusal::TooLarge`],
/// nothing is truncated), the last component opened without following a
/// symbolic link, a regular file only, and refused if it changed while it
/// was read. A symbolic link is reported ([`Read::followed_symlink`]) and its
/// target read with the same checks, so that a caller outside an approval
/// path keeps working with a linked file.
pub fn read_bounded(path: &Path, limit: usize) -> std::result::Result<Read, Refusal> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let open = |follow: bool| {
        let mut flags = libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY;
        if !follow {
            flags |= libc::O_NOFOLLOW;
        }
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(path)
    };
    let classify = |e: std::io::Error| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Refusal::NotFound
        } else {
            Refusal::Unreadable(e.kind())
        }
    };
    let (file, followed) = match open(false) {
        Ok(f) => (f, false),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => (open(true).map_err(classify)?, true),
        Err(e) => return Err(classify(e)),
    };
    let before = file.metadata().map_err(|e| Refusal::Unreadable(e.kind()))?;
    if !before.file_type().is_file() {
        return Err(Refusal::NotRegular);
    }
    if before.size() > limit as u64 {
        return Err(Refusal::TooLarge);
    }
    #[cfg(test)]
    MID_READ.with(|h| {
        if let Some(f) = h.borrow_mut().take() {
            f(path)
        }
    });
    // One buffer of the size read plus one byte, never grown (SR1 audit
    // LOW-4 (b)): a file that grows while it is read fills the extra byte
    // and is refused as changed, and no reallocation leaves an earlier,
    // unzeroized copy of its bytes behind.
    let want = before.size() as usize;
    let mut bytes = Zeroizing::new(vec![0u8; want + 1]);
    let mut n = 0usize;
    while n < bytes.len() {
        match (&file).read(&mut bytes[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Refusal::Unreadable(e.kind())),
        }
    }
    bytes.truncate(n);
    if bytes.len() > limit {
        return Err(Refusal::TooLarge);
    }
    let after = file.metadata().map_err(|e| Refusal::Unreadable(e.kind()))?;
    let same = |a: &std::fs::Metadata, b: &std::fs::Metadata| {
        a.dev() == b.dev()
            && a.ino() == b.ino()
            && a.size() == b.size()
            && a.mtime() == b.mtime()
            && a.mtime_nsec() == b.mtime_nsec()
            && a.ctime() == b.ctime()
            && a.ctime_nsec() == b.ctime_nsec()
    };
    if !same(&before, &after) || bytes.len() as u64 != before.size() {
        return Err(Refusal::Changed);
    }
    // The name still names the inode that was read (not renamed over while
    // it was read).
    let named = if followed {
        std::fs::metadata(path)
    } else {
        std::fs::symlink_metadata(path)
    };
    match named {
        Ok(n) if n.dev() == before.dev() && n.ino() == before.ino() => {}
        _ => return Err(Refusal::Changed),
    }
    Ok(Read {
        bytes,
        identity: (before.dev(), before.ino()),
        followed_symlink: followed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn a_file_is_read_once_and_shared_by_every_reader() {
        let d = dir();
        let p = d.path().join("a.txt");
        std::fs::write(&p, "one").unwrap();
        let reg = Registry::default();
        let origin = d.path().join("r.yaml").display().to_string();
        let s = reg.source(&origin, "a.txt");
        assert!(s.loaded().is_none(), "nothing is read when registered");
        let first = s.load();
        std::fs::write(&p, "two").unwrap();
        // The same source, another resource with the same spelling, and a
        // clone of the registry: the bytes read first.
        assert_eq!(s.load().bytes().unwrap(), b"one");
        assert_eq!(reg.source(&origin, "a.txt").load().bytes().unwrap(), b"one");
        assert_eq!(
            reg.clone().source(&origin, "a.txt").load().bytes().unwrap(),
            b"one"
        );
        assert!(Arc::ptr_eq(&first, &s.load()));
        // Another spelling of the same file (same inode): read once.
        let abs = p.display().to_string();
        let other = reg.source(&origin, &abs);
        assert!(Arc::ptr_eq(&first, &other.load()));
        assert_eq!(other.load().bytes().unwrap(), b"one");
    }

    #[test]
    fn the_same_inode_under_two_spellings_gives_the_same_bytes() {
        let d = dir();
        let p = d.path().join("a.txt");
        std::fs::write(&p, "one").unwrap();
        let reg = Registry::default();
        let origin = d.path().join("r.yaml").display().to_string();
        let a = reg.source(&origin, "a.txt").load();
        // Rewritten in place (same inode): the second spelling still gets
        // the bytes of the first read.
        std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&p)
            .and_then(|mut f| std::io::Write::write_all(&mut f, b"two"))
            .unwrap();
        let b = reg.source(&origin, &format!("./{}", "a.txt")).load();
        assert!(Arc::ptr_eq(&a, &b));
        assert_eq!(b.bytes().unwrap(), b"one");
    }

    #[test]
    fn the_per_file_and_total_limits_refuse_without_truncating() {
        let d = dir();
        let origin = d.path().join("r.yaml").display().to_string();
        std::fs::write(d.path().join("big"), vec![b'x'; 11]).unwrap();
        std::fs::write(d.path().join("ten"), vec![b'x'; 10]).unwrap();
        std::fs::write(d.path().join("six"), vec![b'y'; 6]).unwrap();
        std::fs::write(d.path().join("four"), vec![b'z'; 4]).unwrap();
        let reg = Registry::with_limits(Limits {
            file: 10,
            total: 16,
        });
        assert_eq!(
            reg.source(&origin, "big").load().bytes().unwrap_err(),
            Refusal::TooLarge
        );
        assert_eq!(reg.source(&origin, "ten").load().bytes().unwrap().len(), 10);
        assert_eq!(reg.source(&origin, "six").load().bytes().unwrap().len(), 6);
        // 10 + 6 = 16 is the total: one more byte is refused, not cut.
        let four = reg.source(&origin, "four").load();
        assert_eq!(four.bytes().unwrap_err(), Refusal::TotalExceeded);
        assert!(four.approval_refusal().unwrap().contains("total limit"));
        // A refused file did not count.
        let reg = Registry::with_limits(Limits {
            file: 10,
            total: 16,
        });
        let _ = reg.source(&origin, "big").load();
        assert_eq!(reg.source(&origin, "ten").load().bytes().unwrap().len(), 10);
        assert_eq!(reg.source(&origin, "four").load().bytes().unwrap().len(), 4);
    }

    #[test]
    fn a_symbolic_link_is_detected_and_refused_on_an_approval_path() {
        let d = dir();
        std::fs::write(d.path().join("real"), "body").unwrap();
        std::os::unix::fs::symlink(d.path().join("real"), d.path().join("link")).unwrap();
        let reg = Registry::default();
        let origin = d.path().join("r.yaml").display().to_string();
        let f = reg.source(&origin, "link").load();
        // Outside an approval path the link is followed, as before SR1.
        assert_eq!(f.bytes().unwrap(), b"body");
        assert!(f.followed_symlink());
        assert_eq!(f.approval_refusal().unwrap(), "it is a symbolic link");
        // The real file is fine.
        let g = Registry::default().source(&origin, "real").load();
        assert!(g.approval_refusal().is_none());
        // A dangling link is not found.
        std::os::unix::fs::symlink(d.path().join("none"), d.path().join("dangling")).unwrap();
        assert_eq!(
            Registry::default()
                .source(&origin, "dangling")
                .load()
                .bytes()
                .unwrap_err(),
            Refusal::NotFound
        );
    }

    #[test]
    fn a_directory_or_fifo_is_not_a_regular_file_and_never_blocks() {
        let d = dir();
        std::fs::create_dir(d.path().join("sub")).unwrap();
        let fifo = d.path().join("fifo");
        let c = std::ffi::CString::new(fifo.display().to_string()).unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let origin = d.path().join("r.yaml").display().to_string();
        for name in ["sub", "fifo"] {
            assert_eq!(
                Registry::default()
                    .source(&origin, name)
                    .load()
                    .bytes()
                    .unwrap_err(),
                Refusal::NotRegular,
                "{name}"
            );
        }
        assert_eq!(
            Registry::default()
                .source(&origin, "missing")
                .load()
                .bytes()
                .unwrap_err(),
            Refusal::NotFound
        );
    }

    #[test]
    fn a_change_while_the_file_is_read_is_refused() {
        let d = dir();
        let origin = d.path().join("r.yaml").display().to_string();
        // Grown in place after the size was taken.
        std::fs::write(d.path().join("grow"), "abc").unwrap();
        MID_READ.with(|h| {
            *h.borrow_mut() = Some(Box::new(|p: &Path| {
                let mut f = std::fs::OpenOptions::new().append(true).open(p).unwrap();
                std::io::Write::write_all(&mut f, b"defg").unwrap();
            }))
        });
        let f = Registry::default().source(&origin, "grow").load();
        assert_eq!(f.bytes().unwrap_err(), Refusal::Changed);
        // Renamed over (another inode under the name) while open.
        std::fs::write(d.path().join("swap"), "abc").unwrap();
        let other = d.path().join("other");
        std::fs::write(&other, "xyz").unwrap();
        MID_READ.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |p: &Path| {
                std::fs::rename(&other, p).unwrap();
            }))
        });
        let f = Registry::default().source(&origin, "swap").load();
        assert_eq!(f.bytes().unwrap_err(), Refusal::Changed);
        // Replaced by a symbolic link while open.
        std::fs::write(d.path().join("tolink"), "abc").unwrap();
        std::fs::write(d.path().join("target"), "abc").unwrap();
        let target = d.path().join("target");
        MID_READ.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |p: &Path| {
                std::fs::remove_file(p).unwrap();
                std::os::unix::fs::symlink(&target, p).unwrap();
            }))
        });
        let f = Registry::default().source(&origin, "tolink").load();
        assert_eq!(f.bytes().unwrap_err(), Refusal::Changed);
        // Untouched: read.
        let f = Registry::default().source(&origin, "target").load();
        assert_eq!(f.bytes().unwrap(), b"abc");
    }

    /// SR1 audit LOW-4 (b): one buffer of the size plus one byte, never
    /// grown (no reallocation leaves an unzeroized copy behind); a file
    /// that grows while it is read, by a little or by a lot, is refused.
    #[test]
    fn the_read_buffer_is_never_grown() {
        let d = dir();
        let p = d.path().join("f");
        std::fs::write(&p, vec![b'a'; 4096]).unwrap();
        let r = read_bounded(&p, MAX_FILE_BYTES).unwrap();
        assert_eq!(r.bytes.len(), 4096);
        assert_eq!(r.bytes.capacity(), 4097, "one allocation of size + 1");
        for grow in [1usize, 1024 * 1024] {
            std::fs::write(&p, b"abc").unwrap();
            MID_READ.with(|h| {
                *h.borrow_mut() = Some(Box::new(move |p: &Path| {
                    let mut f = std::fs::OpenOptions::new().append(true).open(p).unwrap();
                    std::io::Write::write_all(&mut f, &vec![b'z'; grow]).unwrap();
                }))
            });
            assert_eq!(
                read_bounded(&p, MAX_FILE_BYTES).err(),
                Some(Refusal::Changed),
                "grown by {grow}"
            );
        }
    }

    /// SR1 audit LOW-4 (a): the process-wide count of held controller
    /// bytes refuses past its cap (never truncates) and is released.
    #[test]
    fn the_process_wide_cap_refuses_and_releases() {
        let live = LiveBytes::new(10);
        assert!(live.reserve(6));
        assert!(!live.reserve(5), "6 + 5 > 10");
        assert_eq!(live.used(), 6, "a refused reservation reserves nothing");
        assert!(live.reserve(4));
        assert!(!live.reserve(1));
        live.release(6);
        assert_eq!(live.used(), 4);
        assert!(live.reserve(6));
        assert!(!live.reserve(usize::MAX), "no overflow");
        live.release(usize::MAX);
        assert_eq!(live.used(), 0, "never below zero");
        assert!(Refusal::ProcessExceeded.reason().contains("byte limit"));
        // The process count is released when the last holder drops a file.
        let d = dir();
        std::fs::write(d.path().join("x"), vec![b'x'; 1000]).unwrap();
        let origin = d.path().join("r.yaml").display().to_string();
        let f = Registry::default().source(&origin, "x").load();
        assert_eq!(f.reserved, 1000);
        assert!(LIVE.used() >= 1000);
    }

    /// AB1-L1 (independent audit AUDIT-AB1-STAGE2, mutant MA): a read
    /// through a registry is refused, never truncated, when the process
    /// count is full, and the count is released when the holder drops it.
    #[test]
    fn a_read_past_the_process_cap_is_refused_and_released_on_drop() {
        let live: &'static LiveBytes = Box::leak(Box::new(LiveBytes::new(1500)));
        let d = dir();
        for n in ["a", "b", "c"] {
            std::fs::write(d.path().join(n), vec![b'x'; 1000]).unwrap();
        }
        let origin = d.path().join("r.yaml").display().to_string();
        let reg = Registry::with_live(Limits::default(), live);
        let a = reg.source(&origin, "a").load();
        assert_eq!(a.bytes().map(|b| b.len()), Ok(1000));
        assert_eq!(live.used(), 1000);
        let b = Registry::with_live(Limits::default(), live)
            .source(&origin, "b")
            .load();
        assert_eq!(
            b.bytes(),
            Err(Refusal::ProcessExceeded),
            "refused, not truncated"
        );
        assert_eq!(live.used(), 1000, "a refused read reserves nothing");
        drop(a);
        drop(reg);
        assert_eq!(live.used(), 0, "released with the last holder");
        let c = Registry::with_live(Limits::default(), live)
            .source(&origin, "c")
            .load();
        assert_eq!(c.bytes().map(|b| b.len()), Ok(1000));
    }

    #[test]
    fn debug_shows_no_path_and_no_byte() {
        let d = dir();
        let p = d.path().join("secret-name-canary.txt");
        std::fs::write(&p, "BODY_CANARY_7f3a").unwrap();
        let origin = d.path().join("r.yaml").display().to_string();
        let s = Registry::default().source(&origin, "secret-name-canary.txt");
        let before = format!("{:?}", s);
        let _ = s.load();
        let after = format!("{:?}", s);
        for t in [before, after] {
            assert!(!t.contains("canary"), "{t}");
            assert!(!t.contains("BODY"), "{t}");
        }
        assert!(format!("{:?}", s).contains("16 bytes"));
    }
}
