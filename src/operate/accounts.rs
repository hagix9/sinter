//! The three accounts of ADR 0005 §3 and their separation (§11 H-2, §10 L-7).
//!
//! `sinter-runner` executes approved work, `sinter-mcp` serves the tunnel and
//! writes requests, and one named approver signs. Their uids must differ;
//! `sinter-mcp` must be in neither the runner group nor the approver's
//! primary group. The C-6 layout needs these memberships: the runner and
//! `sinter-mcp` and the approver in `sinter-runview` (the runner sets that
//! group on the files it publishes), and the approver in the runner group
//! (the approver CLI sets it on the approvals it publishes; Linux gives a
//! new file the creator's group, and the layout allows no setgid bit).

use std::ffi::{CStr, CString};

use super::err;
use crate::error::Result;

/// Numeric identities of the operate accounts, resolved once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accounts {
    /// Owner of the store root, `policy.toml`, `allowed_signers`,
    /// `executor.toml` (0 in production).
    pub root_uid: u32,
    pub root_gid: u32,
    pub runner_uid: u32,
    pub runner_gid: u32,
    pub mcp_uid: u32,
    pub mcp_gid: u32,
    pub approver_uid: u32,
    /// The approver's primary group (group of `requests/`).
    pub approver_gid: u32,
    pub runview_gid: u32,
    /// Names, for messages and membership checks.
    pub names: Names,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Names {
    pub runner: String,
    pub mcp: String,
    pub approver: String,
    pub runview: String,
}

#[derive(Debug, Clone)]
struct Pw {
    uid: u32,
    gid: u32,
}

fn getpw(name: &str) -> Result<Pw> {
    let c = CString::new(name).map_err(|_| err("invalid account name"))?;
    let mut buf = vec![0 as libc::c_char; 16384];
    // SAFETY: zeroed passwd is a valid out value.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: all pointers valid for the call; buffer length given.
    let rc =
        unsafe { libc::getpwnam_r(c.as_ptr(), &mut pw, buf.as_mut_ptr(), buf.len(), &mut out) };
    if rc != 0 || out.is_null() {
        return Err(err(format!("account {} does not exist", name)));
    }
    Ok(Pw {
        uid: pw.pw_uid,
        gid: pw.pw_gid,
    })
}

fn getgr(name: &str) -> Result<u32> {
    let c = CString::new(name).map_err(|_| err("invalid group name"))?;
    let mut buf = vec![0 as libc::c_char; 65536];
    // SAFETY: zeroed group is a valid out value.
    let mut gr: libc::group = unsafe { std::mem::zeroed() };
    let mut out: *mut libc::group = std::ptr::null_mut();
    // SAFETY: as above.
    let rc =
        unsafe { libc::getgrnam_r(c.as_ptr(), &mut gr, buf.as_mut_ptr(), buf.len(), &mut out) };
    if rc != 0 || out.is_null() {
        return Err(err(format!("group {} does not exist", name)));
    }
    Ok(gr.gr_gid)
}

/// The groups of account `name` (primary included), from the group database.
pub fn groups_of(name: &str, primary: u32) -> Result<Vec<u32>> {
    let c = CString::new(name).map_err(|_| err("invalid account name"))?;
    let mut n: libc::c_int = 256;
    loop {
        let mut v: Vec<libc::gid_t> = vec![0; n as usize];
        let mut count = n;
        // SAFETY: `v` holds `count` entries; getgrouplist writes at most that.
        #[cfg(target_os = "macos")]
        let rc = unsafe {
            libc::getgrouplist(
                c.as_ptr(),
                primary as libc::c_int,
                v.as_mut_ptr() as *mut libc::c_int,
                &mut count,
            )
        };
        #[cfg(not(target_os = "macos"))]
        let rc = unsafe { libc::getgrouplist(c.as_ptr(), primary, v.as_mut_ptr(), &mut count) };
        if rc >= 0 {
            v.truncate(count.max(0) as usize);
            return Ok(v);
        }
        if n > 65536 {
            return Err(err(format!("cannot read the groups of {}", name)));
        }
        n *= 4;
    }
}

/// The user name of a uid, for messages.
pub fn user_name(uid: u32) -> String {
    let mut buf = vec![0 as libc::c_char; 16384];
    // SAFETY: as in getpw.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: valid pointers.
    let rc = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut out) };
    if rc != 0 || out.is_null() {
        return format!("uid {}", uid);
    }
    // SAFETY: pw_name points into `buf`, NUL-terminated.
    unsafe { CStr::from_ptr(pw.pw_name) }
        .to_string_lossy()
        .to_string()
}

impl Accounts {
    /// Resolve the configured names and check the separation and the
    /// memberships the layout needs. Any deviation is fatal.
    pub fn resolve(names: &Names) -> Result<Accounts> {
        let r = getpw(&names.runner)?;
        let m = getpw(&names.mcp)?;
        let a = getpw(&names.approver)?;
        let runview_gid = getgr(&names.runview)?;
        let acc = Accounts {
            root_uid: 0,
            root_gid: 0,
            runner_uid: r.uid,
            runner_gid: r.gid,
            mcp_uid: m.uid,
            mcp_gid: m.gid,
            approver_uid: a.uid,
            approver_gid: a.gid,
            runview_gid,
            names: names.clone(),
        };
        acc.check_separation()?;
        acc.check_memberships(
            &groups_of(&names.runner, r.gid)?,
            &groups_of(&names.mcp, m.gid)?,
            &groups_of(&names.approver, a.gid)?,
        )?;
        Ok(acc)
    }

    /// Distinct, non-root uids; distinct runner and approver primary groups
    /// (§10 L-7).
    pub fn check_separation(&self) -> Result<()> {
        let uids = [self.runner_uid, self.mcp_uid, self.approver_uid];
        if uids.contains(&0) {
            return Err(err("no operate account may be root"));
        }
        if self.runner_uid == self.mcp_uid
            || self.runner_uid == self.approver_uid
            || self.mcp_uid == self.approver_uid
        {
            return Err(err(
                "the runner, sinter-mcp and approver accounts must have distinct uids (ADR 0005 §10 L-7)",
            ));
        }
        if self.runner_gid == self.approver_gid
            || self.mcp_gid == self.runner_gid
            || self.mcp_gid == self.approver_gid
            || self.runview_gid == self.runner_gid
            || self.runview_gid == self.approver_gid
        {
            return Err(err(
                "the runner, sinter-mcp and approver primary groups and sinter-runview must be distinct groups",
            ));
        }
        Ok(())
    }

    /// Memberships (group lists include the primary group).
    pub fn check_memberships(&self, runner: &[u32], mcp: &[u32], approver: &[u32]) -> Result<()> {
        if mcp.contains(&self.runner_gid) {
            return Err(err(format!(
                "{} must not be a member of the runner group (ADR 0005 §10 L-7)",
                self.names.mcp
            )));
        }
        if mcp.contains(&self.approver_gid) {
            return Err(err(format!(
                "{} must not be a member of the approver's group (ADR 0005 §10 L-7)",
                self.names.mcp
            )));
        }
        for (who, gs) in [
            (&self.names.runner, runner),
            (&self.names.mcp, mcp),
            (&self.names.approver, approver),
        ] {
            if !gs.contains(&self.runview_gid) {
                return Err(err(format!(
                    "{} must be a member of {} (run store view)",
                    who, self.names.runview
                )));
            }
        }
        if !approver.contains(&self.runner_gid) {
            return Err(err(format!(
                "{} must be a member of the runner group (it publishes approvals with that group)",
                self.names.approver
            )));
        }
        if runner.contains(&self.approver_gid) {
            return Err(err(format!(
                "{} must not be a member of the approver's group",
                self.names.runner
            )));
        }
        Ok(())
    }

    /// Test accounts: every role is the calling user (macOS development and
    /// unit tests; the separation itself is tested separately and on Linux).
    #[cfg(test)]
    pub fn single_user_for_tests() -> Accounts {
        // SAFETY: no preconditions.
        let (u, g) = unsafe { (libc::geteuid(), libc::getegid()) };
        Accounts {
            root_uid: u,
            root_gid: g,
            runner_uid: u,
            runner_gid: g,
            mcp_uid: u,
            mcp_gid: g,
            approver_uid: u,
            approver_gid: g,
            runview_gid: g,
            names: Names {
                runner: "runner".into(),
                mcp: "mcp".into(),
                approver: "approver".into(),
                runview: "runview".into(),
            },
        }
    }
}

/// Which process checks its identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Runner,
    Mcp,
    Approver,
}

impl Role {
    pub fn label(self) -> &'static str {
        match self {
            Role::Runner => "sinter runner",
            Role::Mcp => "sinter mcp --profile operate",
            Role::Approver => "the approver CLI",
        }
    }
}

/// This process must run as the configured account of its role (§11 H-2:
/// `sinter mcp --profile operate` refuses the approver's and the runner's
/// uid; the runner refuses any other; the approver CLI likewise).
pub fn check_identity(role: Role, euid: u32, acc: &Accounts) -> Result<()> {
    let want = match role {
        Role::Runner => acc.runner_uid,
        Role::Mcp => acc.mcp_uid,
        Role::Approver => acc.approver_uid,
    };
    if role == Role::Mcp && (euid == acc.approver_uid || euid == acc.runner_uid) && euid != want {
        return Err(err(format!(
            "{} refuses to run as the approver or runner account ({}); start it as {} (for example through sudo -u {})",
            role.label(),
            user_name(euid),
            acc.names.mcp,
            acc.names.mcp
        )));
    }
    if euid != want {
        return Err(err(format!(
            "{} must run as its configured account (expected uid {}, running as {})",
            role.label(),
            want,
            user_name(euid)
        )));
    }
    if role == Role::Mcp && (want == acc.approver_uid || want == acc.runner_uid) {
        return Err(err(
            "the sinter-mcp account must differ from the approver and runner accounts",
        ));
    }
    Ok(())
}
