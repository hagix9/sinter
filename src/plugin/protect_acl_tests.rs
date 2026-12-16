//! R7 (D-R6-2): macOS extended ACLs on trusted objects. Every test works in
//! its own temporary directory, adds an ACL entry with `/bin/chmod +a`,
//! checks that the protect layer refuses (or accepts) the object, and checks
//! that the ACL is unchanged afterwards (never repaired or removed). The
//! temporary directory's ACLs are removed by the test (`chmod -R -N`) only so
//! that it can be deleted.

use super::install::{self, InstallRequest, RootSpec};
use super::protect::{self, Ancestors, TrustedDir};
use super::{bundle::FIRST_PARTY_BUNDLE, FIRST_PARTY_CATALOGS};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Tmp {
    _t: tempfile::TempDir,
    boundary: PathBuf,
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = Command::new("/bin/chmod")
            .arg("-R")
            .arg("-N")
            .arg(&self.boundary)
            .status();
    }
}

fn tmp() -> Tmp {
    let t = tempfile::tempdir().unwrap();
    let boundary = std::fs::canonicalize(t.path()).unwrap();
    std::fs::set_permissions(&boundary, std::fs::Permissions::from_mode(0o700)).unwrap();
    Tmp { _t: t, boundary }
}

fn dir(p: &Path) {
    std::fs::create_dir_all(p).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
}

fn file(p: &Path, bytes: &[u8]) {
    std::fs::write(p, bytes).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn add_acl(p: &Path, entry: &str) {
    let st = Command::new("/bin/chmod")
        .arg("+a")
        .arg(entry)
        .arg(p)
        .status()
        .unwrap();
    assert!(st.success(), "chmod +a {:?} {}", entry, p.display());
}

/// `ls -led` of the object: its mode line and ACL entries.
fn acl_of(p: &Path) -> String {
    let o = Command::new("/bin/ls").arg("-led").arg(p).output().unwrap();
    let s = String::from_utf8_lossy(&o.stdout).to_string();
    // drop the date and size columns, keep mode and the ACL lines
    let mut lines = s.lines();
    let first = lines
        .next()
        .unwrap_or("")
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string();
    std::iter::once(first)
        .chain(lines.map(|l| l.trim().to_string()))
        .collect::<Vec<_>>()
        .join("\n")
}

fn root(t: &Tmp, rel: &str) -> PathBuf {
    t.boundary.join(rel)
}

fn open(t: &Tmp, p: &Path) -> Result<TrustedDir, String> {
    TrustedDir::open_root(p, &Ancestors::Below(t.boundary.clone())).map_err(|e| e.message)
}

fn refused_for_acl(r: Result<impl Sized, String>, what: &str) {
    match r {
        Ok(_) => panic!(
            "{}: accepted although an ACL entry allows changing it",
            what
        ),
        Err(m) => assert!(
            m.contains("an ACL entry allows changing it"),
            "{}: {}",
            what,
            m
        ),
    }
}

const WRITE_ENTRIES: &[&str] = &[
    "everyone allow add_file",
    "everyone allow add_subdirectory",
    "everyone allow delete_child",
    "everyone allow delete",
    "everyone allow writeattr",
    "everyone allow writeextattr",
    "everyone allow writesecurity",
    "everyone allow chown",
    "group:staff allow add_file",
    "everyone allow add_file,directory_inherit,only_inherit",
];

#[test]
fn a_root_with_an_allow_entry_that_changes_it_is_refused() {
    for entry in WRITE_ENTRIES {
        let t = tmp();
        let r = root(&t, "plugins");
        dir(&r);
        add_acl(&r, entry);
        let before = acl_of(&r);
        refused_for_acl(open(&t, &r), entry);
        assert_eq!(acl_of(&r), before, "{}: the ACL was changed", entry);
    }
}

#[test]
fn deny_entries_read_entries_and_no_acl_are_accepted() {
    for entry in [
        None,
        Some("everyone deny delete"),
        Some("everyone deny add_file,delete_child"),
        Some("everyone allow list,search,readattr,readextattr,readsecurity"),
    ] {
        let t = tmp();
        let r = root(&t, "plugins");
        dir(&r);
        // and a file with a read-only entry is read
        file(&r.join("a.toml"), b"x = 1\n");
        add_acl(&r.join("a.toml"), "everyone allow read,readattr");
        if let Some(e) = entry {
            add_acl(&r, e);
        }
        let d = open(&t, &r).unwrap_or_else(|m| panic!("{:?}: {}", entry, m));
        assert!(
            d.read_file_with("a.toml", 1024, &mut || {}).is_ok(),
            "{:?}",
            entry
        );
    }
}

#[test]
fn an_ancestor_below_the_checked_range_with_an_allow_entry_is_refused() {
    let t = tmp();
    let anc = root(&t, "home/.config");
    dir(&anc);
    let r = anc.join("sinter/plugins");
    dir(&r);
    add_acl(&anc, "everyone allow add_subdirectory");
    let before = acl_of(&anc);
    refused_for_acl(open(&t, &r), "open_root ancestor");
    refused_for_acl(
        protect::open_dir_relaxed(&r, &Ancestors::Below(t.boundary.clone())).map_err(|e| e.message),
        "open_dir_relaxed ancestor",
    );
    let missing = anc.join("new/plugins");
    refused_for_acl(
        protect::create_missing_dirs_plan(&missing, &Ancestors::Below(t.boundary.clone()))
            .map_err(|e| e.message),
        "create_missing_dirs_plan ancestor",
    );
    assert!(!anc.join("new").exists());
    assert_eq!(acl_of(&anc), before);
}

#[test]
fn a_subdirectory_and_a_file_with_an_allow_entry_are_refused() {
    let t = tmp();
    let r = root(&t, "plugins");
    dir(&r);
    dir(&r.join("catalogs"));
    add_acl(&r.join("catalogs"), "everyone allow delete_child");
    file(&r.join("trust.toml"), b"x = 1\n");
    add_acl(&r.join("trust.toml"), "everyone allow append");
    let (b1, b2) = (acl_of(&r.join("catalogs")), acl_of(&r.join("trust.toml")));
    let d = open(&t, &r).unwrap();
    refused_for_acl(d.subdir("catalogs").map_err(|e| e.message), "subdir");
    refused_for_acl(
        d.read_file_with("trust.toml", 1024, &mut || {})
            .map_err(|e| e.message),
        "read_file_with",
    );
    refused_for_acl(
        d.read_file_nolink("trust.toml", 1024)
            .map_err(|e| e.message),
        "read_file_nolink",
    );
    // even an allow entry for this user (documented strictness)
    let me = std::env::var("USER").unwrap_or_default();
    if !me.is_empty() {
        file(&r.join("own.toml"), b"x = 1\n");
        add_acl(&r.join("own.toml"), &format!("user:{} allow write", me));
        refused_for_acl(
            d.read_file_with("own.toml", 1024, &mut || {})
                .map_err(|e| e.message),
            "own allow write",
        );
    }
    assert_eq!(acl_of(&r.join("catalogs")), b1);
    assert_eq!(acl_of(&r.join("trust.toml")), b2);
}

#[test]
fn a_lock_file_with_an_allow_entry_is_refused_and_left_unchanged() {
    let t = tmp();
    let r = root(&t, "plugins");
    dir(&r);
    file(&r.join(".lock"), b"");
    add_acl(&r.join(".lock"), "everyone allow write");
    let before = acl_of(&r.join(".lock"));
    let d = open(&t, &r).unwrap();
    refused_for_acl(d.lock(".lock").map(|_| ()).map_err(|e| e.message), "lock");
    assert_eq!(
        acl_of(&r.join(".lock")),
        before,
        "the lock file's ACL or mode was changed"
    );
}

#[test]
fn a_directory_or_file_that_inherits_an_allow_entry_is_refused() {
    let t = tmp();
    let r = root(&t, "plugins");
    dir(&r);
    let d = open(&t, &r).unwrap();
    // the entry is added after the root was opened and checked, so the new
    // directory and the new temporary file inherit it
    add_acl(
        &r,
        "everyone allow add_file,delete,file_inherit,directory_inherit,only_inherit",
    );
    match d.make_dir("catalogs") {
        Ok(_) => panic!("make_dir accepted a directory with an inherited allow entry"),
        Err(w) => {
            assert!(
                w.published,
                "the directory was created: the caller must know"
            );
            assert!(
                w.error.message.contains("an ACL entry allows changing it"),
                "{}",
                w.error.message
            );
        }
    }
    match d.place_new_file("x.toml", b"x = 1\n") {
        Ok(_) => panic!("a new file with an inherited allow entry was placed"),
        Err(w) => {
            assert!(!w.published, "the file must not be linked to its name");
            assert!(
                w.error.message.contains("an ACL entry allows changing it"),
                "{}",
                w.error.message
            );
        }
    }
    assert!(!r.join("x.toml").exists());
}

#[test]
fn a_first_party_install_into_a_root_with_an_allow_entry_changes_nothing() {
    let t = tmp();
    let r = root(&t, "home/.config/sinter/plugins");
    dir(&r);
    add_acl(&r, "everyone allow add_file,delete_child");
    let before = acl_of(&r);
    let spec = RootSpec {
        path: r.clone(),
        boundary: Some(t.boundary.clone()),
    };
    let rq = InstallRequest {
        target: Some(super::PluginRef {
            id: "firewalld".into(),
            version: "0.2.0".into(),
        }),
        allow_mutate: vec![],
        allow_mutate_for: vec![],
    };
    let res = install::plan_install_with(&spec, &rq, FIRST_PARTY_BUNDLE, FIRST_PARTY_CATALOGS);
    let m = res.err().map(|e| e.message).unwrap_or_default();
    assert!(m.contains("an ACL entry allows changing it"), "plan: {}", m);
    assert_eq!(std::fs::read_dir(&r).unwrap().count(), 0);
    assert_eq!(acl_of(&r), before);
}

// ---------------------------------------------------------------------------
// R8 (R7-ACL-N01): how the ACL enumeration ends. The real API (above and
// below) covers: no ACL, an ACL that lists normally to its end, dangerous
// allow, deny only, read-only allow, inherited entries, an ACL emptied of
// its entries. A substitute `Api` covers what the real API cannot be made to
// produce safely: a failing enumeration, an ACL that cannot be obtained, a
// NULL without errno, an unknown entry kind, entries that cannot be read,
// the entry limit.
// ---------------------------------------------------------------------------

use super::protect::macos_acl::{
    self, Api, Step, ACL_EXTENDED_ALLOW, ACL_EXTENDED_DENY, ACL_MAX_ENTRIES,
};
use std::os::fd::AsRawFd;

#[derive(Clone)]
struct Fake {
    open: Result<bool, i32>,
    /// One per call of `next`: (step, tag, mask).
    steps: Vec<(Step, Result<i32, i32>, Result<u64, i32>)>,
    at: usize,
}

impl Api for Fake {
    fn open(&mut self, _fd: i32) -> Result<bool, i32> {
        self.open
    }
    fn next(&mut self, first: bool) -> Step {
        assert_eq!(first, self.at == 0, "FIRST only on the first call");
        let s = self.steps.get(self.at).map(|s| s.0).unwrap_or(Step::End);
        self.at += 1;
        s
    }
    fn tag(&mut self) -> Result<i32, i32> {
        self.steps[self.at - 1].1
    }
    fn mask(&mut self) -> Result<u64, i32> {
        self.steps[self.at - 1].2
    }
}

fn fake(
    open: Result<bool, i32>,
    steps: Vec<(Step, Result<i32, i32>, Result<u64, i32>)>,
) -> Result<(), String> {
    macos_acl::check_with(&mut Fake { open, steps, at: 0 }, -1)
}

const ALLOW_READ: (Step, Result<i32, i32>, Result<u64, i32>) =
    (Step::Entry, Ok(ACL_EXTENDED_ALLOW), Ok(1 << 1));
const DENY_ALL: (Step, Result<i32, i32>, Result<u64, i32>) =
    (Step::Entry, Ok(ACL_EXTENDED_DENY), Ok(u64::MAX));
const END: (Step, Result<i32, i32>, Result<u64, i32>) = (Step::End, Ok(0), Ok(0));

#[test]
fn r8_the_documented_end_is_the_only_normal_end() {
    // no ACL, an empty ACL, read entries and deny entries that end normally
    assert_eq!(fake(Ok(false), vec![]), Ok(()));
    assert_eq!(fake(Ok(true), vec![END]), Ok(()));
    assert_eq!(fake(Ok(true), vec![ALLOW_READ, DENY_ALL, END]), Ok(()));
    // the same entries, but the enumeration fails instead of ending
    for (rc, e) in [
        (-1, libc::EIO),
        (-1, libc::ENOMEM),
        (-1, 0),
        (1, 0),
        (-2, libc::EINVAL),
    ] {
        for prefix in [vec![], vec![ALLOW_READ], vec![ALLOW_READ, DENY_ALL]] {
            let mut steps = prefix.clone();
            steps.push((Step::Failed(rc, e), Ok(0), Ok(0)));
            let r = fake(Ok(true), steps);
            assert!(
                matches!(&r, Err(m) if m.contains("listing its entries failed")),
                "rc {} errno {} after {} entries: {:?}",
                rc,
                e,
                prefix.len(),
                r
            );
        }
    }
}

#[test]
fn r8_an_acl_that_cannot_be_obtained_is_refused() {
    for e in [
        libc::ENOTSUP,
        libc::EACCES,
        libc::EBADF,
        libc::ENOMEM,
        libc::EINVAL,
    ] {
        let r = fake(Err(e), vec![]);
        assert!(
            matches!(&r, Err(m) if m.contains("cannot read its ACL")),
            "{}: {:?}",
            e,
            r
        );
    }
    // NULL without a new errno (errno is cleared before the call), or the
    // _FILESEC_REMOVE_ACL marker
    let r = fake(Err(0), vec![]);
    assert!(
        matches!(&r, Err(m) if m.contains("no error reported")),
        "{:?}",
        r
    );
}

#[test]
fn r8_unknown_or_unreadable_entries_are_refused() {
    for (step, want) in [
        ((Step::Entry, Ok(0), Ok(0)), "unknown kind"), // ACL_UNDEFINED_TAG
        ((Step::Entry, Ok(3), Ok(0)), "unknown kind"),
        ((Step::Entry, Err(libc::EINVAL), Ok(0)), "an entry's kind"),
        (
            (Step::Entry, Ok(ACL_EXTENDED_ALLOW), Err(libc::EINVAL)),
            "an entry's permissions",
        ),
        (
            (Step::Entry, Ok(ACL_EXTENDED_ALLOW), Ok(1 << 2)),
            "allows changing it",
        ),
    ] {
        let r = fake(Ok(true), vec![ALLOW_READ, step, END]);
        assert!(
            matches!(&r, Err(m) if m.contains(want)),
            "{}: {:?}",
            want,
            r
        );
    }
}

#[test]
fn r8_the_entry_limit_is_the_sdk_limit() {
    let mut steps = vec![ALLOW_READ; ACL_MAX_ENTRIES];
    steps.push(END);
    assert_eq!(fake(Ok(true), steps), Ok(()), "128 entries, then the end");
    let mut steps = vec![ALLOW_READ; ACL_MAX_ENTRIES + 1];
    steps.push(END);
    let r = fake(Ok(true), steps);
    assert!(
        matches!(&r, Err(m) if m.contains("too many entries")),
        "{:?}",
        r
    );
}

/// The real API: an object whose only entry was removed again (the ACL may
/// stay, without entries) is accepted; a file with many harmless entries is
/// listed to its documented end.
#[test]
fn r8_real_api_empty_and_long_acls_end_normally() {
    let t = tmp();
    let p = root(&t, "f");
    file(&p, b"x");
    add_acl(&p, "everyone allow read");
    let st = Command::new("/bin/chmod")
        .arg("-a")
        .arg("everyone allow read")
        .arg(&p)
        .status()
        .unwrap();
    assert!(st.success());
    let f = std::fs::File::open(&p).unwrap();
    assert_eq!(macos_acl::check(f.as_raw_fd()), Ok(()), "{}", acl_of(&p));
    let q = root(&t, "g");
    file(&q, b"x");
    for i in 0..20 {
        let e = if i % 2 == 0 {
            "everyone deny delete"
        } else {
            "everyone allow readattr"
        };
        add_acl(&q, e);
    }
    let g = std::fs::File::open(&q).unwrap();
    assert_eq!(macos_acl::check(g.as_raw_fd()), Ok(()), "{}", acl_of(&q));
    add_acl(&q, "everyone allow writeattr");
    let g = std::fs::File::open(&q).unwrap();
    assert!(macos_acl::check(g.as_raw_fd()).is_err());
}
