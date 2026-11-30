//! The store layout table (ADR 0005 §11 C-6) and its start-up check.
//!
//! `<store>` (default `/var/lib/sinter-apply`) is reached with the plugin
//! root's descriptor walk ([`crate::plugin::protect::TrustedDir`]: resolved
//! once, then walked from `/` with `O_NOFOLLOW`, every ancestor owned by root
//! or this user and not writable by others unless sticky). Every entry of the
//! table is then checked from the store's descriptor without following links:
//! type, owner, group and exact mode (no setuid, setgid or sticky bit), no
//! ACL, and the file system must keep ownership. Unexpected entries in the
//! store root are refused. Any deviation is fatal, for the runner, for
//! `sinter mcp --profile operate` and for the approver CLI alike.
//!
//! | Path | Owner | Group | Mode (dir / file) |
//! |---|---|---|---|
//! | `<store>/` | root | root | 0755 |
//! | `policy.toml`, `allowed_signers` | root | root | 0644 |
//! | `executor.toml` | root | sinter-runner | 0640 |
//! | `requests/` | sinter-mcp | approver's group | 0750 / 0644 (see below) |
//! | `approvals/` | approver | sinter-runner | 0750 / 0640 |
//! | `used/` (+ `request/`, `refused/`, `cancel/`) | sinter-runner | sinter-runner | 0700 / 0600 |
//! | `runs/`, `runs/<id>/`, `runs/<id>/public/` | sinter-runner | sinter-runview | 0750 / 0640 |
//! | `runs/<id>/full/` | sinter-runner | sinter-runner | 0700 / 0600 |
//! | `ledger/`, `ledger/runner.jsonl` | sinter-runner | sinter-runview | 0750 / 0640 |
//!
//! Request files are 0644 inside the 0750 `requests/` directory: Linux gives
//! a new file its creator's group, the table allows no setgid directory, and
//! `sinter-mcp` must not join the approver's group (§10 L-7); the directory
//! still limits readers to the approver's group, exactly as 0640 files would.

use std::path::{Path, PathBuf};

use super::accounts::Accounts;
use super::err;
use super::fsx::{self, Dir, Kind, Stat};
use crate::error::Result;

/// One row of the table for an entry of the store root.
#[derive(Debug, Clone, Copy)]
pub struct Row {
    pub name: &'static str,
    pub kind: Kind,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

pub const POLICY: &str = "policy.toml";
pub const SIGNERS: &str = "allowed_signers";
pub const EXECUTOR: &str = "executor.toml";
pub const REQUESTS: &str = "requests";
pub const APPROVALS: &str = "approvals";
pub const USED: &str = "used";
pub const RUNS: &str = "runs";
pub const LEDGER: &str = "ledger";

/// Mode of request files (see the module documentation).
pub const REQUEST_FILE_MODE: u32 = 0o644;

/// The rows for the entries of the store root.
pub fn table(a: &Accounts) -> Vec<Row> {
    vec![
        Row {
            name: POLICY,
            kind: Kind::File,
            uid: a.root_uid,
            gid: a.root_gid,
            mode: 0o644,
        },
        Row {
            name: SIGNERS,
            kind: Kind::File,
            uid: a.root_uid,
            gid: a.root_gid,
            mode: 0o644,
        },
        Row {
            name: EXECUTOR,
            kind: Kind::File,
            uid: a.root_uid,
            gid: a.runner_gid,
            mode: 0o640,
        },
        Row {
            name: REQUESTS,
            kind: Kind::Dir,
            uid: a.mcp_uid,
            gid: a.approver_gid,
            mode: 0o750,
        },
        Row {
            name: APPROVALS,
            kind: Kind::Dir,
            uid: a.approver_uid,
            gid: a.runner_gid,
            mode: 0o750,
        },
        Row {
            name: USED,
            kind: Kind::Dir,
            uid: a.runner_uid,
            gid: a.runner_gid,
            mode: 0o700,
        },
        Row {
            name: RUNS,
            kind: Kind::Dir,
            uid: a.runner_uid,
            gid: a.runview_gid,
            mode: 0o750,
        },
        Row {
            name: LEDGER,
            kind: Kind::Dir,
            uid: a.runner_uid,
            gid: a.runview_gid,
            mode: 0o750,
        },
    ]
}

/// An opened, checked store.
#[derive(Debug)]
pub struct Store {
    pub path: PathBuf,
    pub root: Dir,
    pub acc: Accounts,
}

/// Check that `st` is exactly the expected entry.
pub fn expect(shown: &str, st: &Stat, kind: Kind, uid: u32, gid: u32, mode: u32) -> Result<()> {
    if st.kind != kind {
        return Err(err(format!(
            "{}: wrong file type ({:?}, expected {:?}); refusing (symbolic links are never followed)",
            shown, st.kind, kind
        )));
    }
    if st.uid != uid || st.gid != gid {
        return Err(err(format!(
            "{}: owner {}:{} (expected {}:{})",
            shown, st.uid, st.gid, uid, gid
        )));
    }
    if st.mode != mode {
        return Err(err(format!(
            "{}: mode {:04o} (expected {:04o})",
            shown, st.mode, mode
        )));
    }
    if kind == Kind::File && st.nlink != 1 {
        return Err(err(format!("{}: has more than one hard link", shown)));
    }
    Ok(())
}

/// Check one entry of `dir` against a row, ACL included.
pub fn check_entry(
    dir: &Dir,
    name: &str,
    kind: Kind,
    uid: u32,
    gid: u32,
    mode: u32,
) -> Result<Stat> {
    let shown = format!("{}/{}", dir.shown, name);
    let st = dir
        .stat(name)?
        .ok_or_else(|| err(format!("{}: missing (run `sinter runner init`)", shown)))?;
    expect(&shown, &st, kind, uid, gid, mode)?;
    match fsx::has_acl(dir, Some(name)) {
        Ok(false) => {}
        Ok(true) => return Err(err(format!("{}: carries an ACL; refused", shown))),
        Err(e) => return Err(err(format!("{}: {}", shown, e))),
    }
    Ok(st)
}

/// Open the store at `path` and check the whole table.
pub fn open(path: &Path, acc: &Accounts) -> Result<Store> {
    let shown = path.display().to_string();
    if !path.is_absolute() {
        return Err(err(format!("{}: the store path must be absolute", shown)));
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(err(format!(
                "{}: the store is a symbolic link; refused",
                shown
            )))
        }
        Ok(_) => {}
        Err(e) => return Err(err(format!("{}: {}", shown, e))),
    }
    let td = crate::plugin::protect::TrustedDir::open_root(
        path,
        &crate::plugin::protect::Ancestors::All,
    )
    .map_err(|e| {
        err(format!(
            "store: {}",
            e.message.trim_start_matches("plugin: ")
        ))
    })?;
    let root = Dir::from_fd(td.dup_fd()?, shown.clone());
    fsx::fs_keeps_ownership(root.raw()).map_err(|e| err(format!("{}: {}", shown, e)))?;
    let st = root.self_stat()?;
    expect(&shown, &st, Kind::Dir, acc.root_uid, acc.root_gid, 0o755)?;
    match fsx::has_acl(&root, None) {
        Ok(false) => {}
        Ok(true) => return Err(err(format!("{}: carries an ACL; refused", shown))),
        Err(e) => return Err(err(format!("{}: {}", shown, e))),
    }
    let rows = table(acc);
    for name in root.list()? {
        if !rows.iter().any(|r| r.name == name) {
            return Err(err(format!(
                "{}/{}: unexpected entry in the store; refused",
                shown, name
            )));
        }
    }
    for r in &rows {
        check_entry(&root, r.name, r.kind, r.uid, r.gid, r.mode)?;
    }
    Ok(Store {
        path: path.to_path_buf(),
        root,
        acc: acc.clone(),
    })
}

impl Store {
    pub fn dir(&self, name: &str) -> Result<Dir> {
        self.root.open_dir(name)
    }

    /// Read a root-owned configuration file of the store (policy,
    /// allowed_signers, executor), rechecking its row.
    pub fn read_config(&self, name: &str, limit: u64) -> Result<Vec<u8>> {
        let row = table(&self.acc)
            .into_iter()
            .find(|r| r.name == name && r.kind == Kind::File)
            .ok_or_else(|| err(format!("{} is not a store configuration file", name)))?;
        let (bytes, st) = self.root.read(name, limit)?;
        expect(
            &format!("{}/{}", self.root.shown, name),
            &st,
            Kind::File,
            row.uid,
            row.gid,
            row.mode,
        )?;
        Ok(bytes)
    }
}

/// Create the store layout under an existing empty directory `path`
/// (tests and `sinter runner init --apply` as root). Owners are set only
/// when this process may (root); in tests every row's owner is the caller.
pub fn create(
    path: &Path,
    acc: &Accounts,
    policy: &[u8],
    signers: &[u8],
    executor: &[u8],
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| err(format!("{}: {}", path.display(), e)))?;
    chown(path, acc.root_uid, acc.root_gid)?;
    let root = Dir::from_fd(
        std::fs::File::open(path)
            .map_err(|e| err(format!("{}: {}", path.display(), e)))?
            .into(),
        path.display().to_string(),
    );
    for r in table(acc) {
        let data: Option<&[u8]> = match r.name {
            POLICY => Some(policy),
            SIGNERS => Some(signers),
            EXECUTOR => Some(executor),
            _ => None,
        };
        match data {
            Some(d) => {
                if !root.create_excl(r.name, d, r.mode, None)? {
                    return Err(err(format!("{}/{} exists", path.display(), r.name)));
                }
            }
            None => {
                root.mkdir(r.name, r.mode, None)?;
            }
        }
        chown(&path.join(r.name), r.uid, r.gid)?;
    }
    Ok(())
}

fn chown(p: &Path, uid: u32, gid: u32) -> Result<()> {
    let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes())
        .map_err(|_| err("invalid path"))?;
    // SAFETY: valid NUL-terminated path; lchown never follows a final link.
    if unsafe { libc::lchown(c.as_ptr(), uid, gid) } != 0 {
        return Err(err(format!(
            "{}: cannot set owner {}:{}: {}",
            p.display(),
            uid,
            gid,
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}
